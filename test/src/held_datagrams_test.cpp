// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "held_datagrams.h"

#include <stddef.h>
#include <stdint.h>

#include "ip_route_test_access.h"
#include "net_bytes.h"
#include "output_fakes.h"

namespace
{
    using namespace minimaltcpip;

    constexpr uint8_t PROTOCOL = 17;
    constexpr uint32_t MOST = held_datagrams::MAX_HELD;

    const ip_address IPV4_HOP = ipv4_address(10, 0, 2, 2);
    const ip_address IPV4_SOURCE = ipv4_address(10, 0, 2, 15);
    const ip_address IPV6_HOP = *ip_address::from_string("fe80::2");
    const ip_address IPV6_SOURCE = *ip_address::from_string("fe80::15");

    ip_route Way(const ip_address &hop, uint32_t link = 0)
    {
        return ip_route_test_access::make(link, hop);
    }

    //  Another hop of either family for each number.

    ip_route Another(uint32_t number)
    {
        const uint8_t last = static_cast<uint8_t>(100 + number);

        return (number % 2 == 0) ? Way(ipv4_address(10, 0, 2, last)) : Way(ipv6_address(0xFE80, 0, 0, 0, 0, 0, 0, last));
    }

    control_block_id Owner(uint32_t number)
    {
        return {.kind_ = control_block_kind::ECHO, .slot_ = number, .generation_ = 1};
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(HeldDatagramsTests)
    {
        stack_statistics statistics;
        RecordingListener listener;
        held_datagrams held{statistics, listener};

        //  Each carries its number, to its next hop.

        void Hold(const ip_route &way, uint32_t number, control_block_id owner, stack_time now = At(0))
        {
            const bool is_ipv4 = way.next_hop().is_ipv4();
            byte_buffer<4> data;

            data.append_be32(number);
            held.hold(way,
                      ip_datagram(PROTOCOL, {.source_ = is_ipv4 ? IPV4_SOURCE : IPV6_SOURCE, .destination_ = way.next_hop()}, 0,
                                  {.header_ = byte_view(), .data_ = data.view()}),
                      now, owner);
        }

        void Hold(const ip_route &way, uint32_t number, stack_time now = At(0))
        {
            Hold(way, number, Owner(number), now);
        }

        //  The numbers of those released for the hop, in order, as the digits of one number.

        uint32_t Released(const ip_route &way, bool sent = true)
        {
            uint32_t numbers = 0;

            held.release(way, [&](const ip_datagram &datagram, control_block_id)
                         {
                             const byte_view bytes = datagram.bytes();

                             CHECK_TRUE(datagram.destination() == way.next_hop());
                             numbers = (numbers * 10) + bytes.be32(bytes.length() - 4);

                             return sent;
                         });

            return numbers;
        }

        void CheckReported(uint32_t index, uint32_t number, send_failure failure)
        {
            CHECK_TRUE(index < listener.count_);
            CHECK_TRUE(listener.reports_[index].owner_ == Owner(number));
            CHECK_EQUAL(static_cast<int>(failure), static_cast<int>(listener.reports_[index].failure_));
        }

        uint64_t Dropped() const
        {
            return statistics.value(stack_counters::HELD_FRAMES_DROPPED);
        }
    };
#pragma GCC diagnostic pop

    TEST(HeldDatagramsTests, AHopsDatagramsAreReleasedOldestFirstAndOnce)
    {
        CHECK_TRUE(held.is_empty());

        Hold(Way(IPV6_HOP), 1);
        Hold(Way(IPV4_HOP), 2);
        Hold(Way(IPV6_HOP), 3);

        CHECK_EQUAL(13U, Released(Way(IPV6_HOP)));
        CHECK_EQUAL(0U, Released(Way(IPV6_HOP)));
        CHECK_FALSE(held.is_empty());

        //  The last one held is in the first place, and is still the last to go.

        Hold(Way(IPV4_HOP), 4);
        CHECK_EQUAL(24U, Released(Way(IPV4_HOP)));
        CHECK_TRUE(held.is_empty());
        CHECK_EQUAL(0U, listener.count_);
        CHECK_EQUAL(0U, Dropped());
    }

    TEST(HeldDatagramsTests, AHopIsOneAddressOnOneLink)
    {
        Hold(Way(IPV6_HOP, 1), 1);
        Hold(Way(*ip_address::from_string("::ffff:10.0.2.2")), 2);

        CHECK_EQUAL(0U, Released(Way(IPV6_HOP)));
        CHECK_EQUAL(0U, Released(Way(IPV4_HOP)));
        CHECK_EQUAL(1U, Released(Way(IPV6_HOP, 1)));
    }

    TEST(HeldDatagramsTests, AHopIsTheSameWhateverAddressIsSentFrom)
    {
        Hold(ip_route_test_access::make(0, IPV6_HOP, IPV6_SOURCE), 1);
        Hold(Way(IPV6_HOP), 2);

        CHECK_EQUAL(12U, Released(Way(IPV6_HOP)));
    }

    TEST(HeldDatagramsTests, TheOwnerOfOneThatCantGoOutIsToldAfterwards)
    {
        Hold(Way(IPV6_HOP), 1);
        Hold(Way(IPV6_HOP), 2);

        held.release(Way(IPV6_HOP), [&](const ip_datagram &, control_block_id owner)
                     {
                         CHECK_EQUAL(0U, listener.count_);
                         return owner == Owner(2);
                     });

        CHECK_EQUAL(1U, listener.count_);
        CheckReported(0, 1, send_failure::NOT_SENT);
        CHECK_TRUE(held.is_empty());
    }

    TEST(HeldDatagramsTests, BothFamiliesShareThePlacesAndTheHopWithTheMostGivesOneUp)
    {
        Hold(Way(IPV4_HOP), 1);

        for (uint32_t number = 2; number <= MOST; number++)
        {
            Hold(Way(IPV6_HOP), number);
        }

        Hold(Way(IPV4_HOP), MOST + 1);

        CHECK_EQUAL(1U, Dropped());
        CHECK_EQUAL(1U, listener.count_);
        CheckReported(0, 2, send_failure::NOT_SENT);
        CHECK_EQUAL(10 + MOST + 1, Released(Way(IPV4_HOP)));
    }

    TEST(HeldDatagramsTests, WithAsManyHopsAsPlacesANewOneTakesTheOldest)
    {
        for (uint32_t number = 0; number < MOST; number++)
        {
            Hold(Another(number), number);
        }

        Hold(Another(MOST), MOST);

        CHECK_EQUAL(1U, listener.count_);
        CheckReported(0, 0, send_failure::NOT_SENT);
        CHECK_EQUAL(0U, Released(Another(0)));
        CHECK_EQUAL(MOST, Released(Another(MOST)));
    }

    TEST(HeldDatagramsTests, AnOwnerIsntToldThatItsOwnNewerOneTookThePlace)
    {
        for (uint32_t number = 1; number <= MOST + 1; number++)
        {
            Hold(Way(IPV6_HOP), number, Owner(1));
        }

        CHECK_EQUAL(1U, Dropped());
        CHECK_EQUAL(0U, listener.count_);
    }

    TEST(HeldDatagramsTests, OnlyTheLatestReplyIsHeldAndApartFromOurOwn)
    {
        for (uint32_t number = 1; number <= MOST; number++)
        {
            Hold(Way(IPV4_HOP), number);
        }

        Hold(Way(IPV4_HOP), 5, held_datagrams::NO_OWNER);
        CHECK_EQUAL(0U, Dropped());

        Hold(Way(IPV6_HOP), 6, held_datagrams::NO_OWNER);
        CHECK_EQUAL(1U, Dropped());
        CHECK_EQUAL(0U, listener.count_);
        CHECK_EQUAL(6U, Released(Way(IPV6_HOP)));

        //  Our own never takes the place of a reply.

        Hold(Way(IPV6_HOP), 7, held_datagrams::NO_OWNER);
        Hold(Way(IPV4_HOP), 8);
        CHECK_EQUAL(7U, Released(Way(IPV6_HOP)));
    }

    TEST(HeldDatagramsTests, AHopsAreDroppedAtOnceAndTheirOwnersToldWhenReported)
    {
        held_datagrams::failed_sends failed;

        Hold(Way(IPV6_HOP), 1);
        Hold(Way(IPV4_HOP), 2);
        Hold(Way(IPV6_HOP), 3);

        held.drop(Way(IPV6_HOP), send_failure::UNRESOLVED, failed);
        CHECK_EQUAL(2U, Dropped());
        CHECK_EQUAL(0U, listener.count_);
        CHECK_EQUAL(0U, Released(Way(IPV6_HOP)));

        held.report(failed);
        CHECK_EQUAL(2U, listener.count_);
        CheckReported(0, 1, send_failure::UNRESOLVED);
        CheckReported(1, 3, send_failure::UNRESOLVED);
        CHECK_EQUAL(2U, Released(Way(IPV4_HOP)));
    }

    TEST(HeldDatagramsTests, ALinkIsDroppedForOneFamilyAlone)
    {
        Hold(Way(IPV6_HOP), 1);
        Hold(Way(IPV4_HOP), 2);
        Hold(Way(IPV6_HOP, 1), 3);

        held.drop_link(0, ip_family::IPV6);

        CHECK_EQUAL(1U, Dropped());
        CHECK_EQUAL(1U, listener.count_);
        CheckReported(0, 1, send_failure::NOT_SENT);
        CHECK_EQUAL(2U, Released(Way(IPV4_HOP)));
        CHECK_EQUAL(3U, Released(Way(IPV6_HOP, 1)));
    }

    TEST(HeldDatagramsTests, EachIsDroppedWhenItsOwnTimeIsUp)
    {
        CHECK_EQUAL(NO_DEADLINE, held.next_deadline());

        Hold(Way(IPV6_HOP), 1, At(10));
        Hold(Way(IPV6_HOP), 2, At(0));
        CHECK_EQUAL(At(0) + held_datagrams::HOLD_TIME, held.next_deadline());

        held.poll(At(0) + held_datagrams::HOLD_TIME - 1ms);
        CHECK_EQUAL(0U, listener.count_);

        held.poll(At(0) + held_datagrams::HOLD_TIME);
        CHECK_EQUAL(1U, listener.count_);
        CheckReported(0, 2, send_failure::UNRESOLVED);
        CHECK_EQUAL(At(10) + held_datagrams::HOLD_TIME, held.next_deadline());

        held.poll(At(10) + held_datagrams::HOLD_TIME);
        CHECK_TRUE(held.is_empty());
        CHECK_EQUAL(NO_DEADLINE, held.next_deadline());
        CHECK_EQUAL(2U, Dropped());
    }
} // namespace
