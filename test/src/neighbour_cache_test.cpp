// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "neighbour_cache.h"

#include <stdint.h>

#include <array>
#include <optional>

#include "neighbour_message_builder.h"
#include "neighbour_messages.h"

namespace
{
    using namespace minimaltcpip;

    using State = neighbour_cache::entry_state;

    constexpr uint32_t ENTRIES = neighbour_cache::ENTRIES;
    constexpr uint32_t OTHERS_ENTRIES = neighbour_cache::OTHERS_ENTRIES;

    const ipv6_address PEER(0x2001, 0xDB8, 0, 0, 0, 0, 0, 2);
    const ipv6_address ROUTER(0xFE80, 0, 0, 0, 0, 0, 0, 2);
    const mac_address PEER_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x02);
    const mac_address OTHER_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x77);

    constexpr neighbour_use OURS = neighbour_use::OURS;
    constexpr neighbour_use OTHERS = neighbour_use::OTHERS;

    ipv6_address Neighbour(uint32_t number)
    {
        return ipv6_address(0x2001, 0xDB8, 0, 0, 0, 0, 1, static_cast<uint16_t>(number));
    }

    mac_address HardwareOf(uint32_t number)
    {
        return mac_address(0x02, 0x54, 0x4E, 0x00, 0x01, static_cast<uint8_t>(number));
    }

    //  What PEER says of itself.

    neighbour_advertisement Told(const minstd::optional<mac_address> &hardware, bool solicited, bool override)
    {
        return {.source_ = PEER, .target_ = PEER, .target_hardware_ = hardware, .solicited_ = solicited, .override_ = override};
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(NeighbourCacheTests)
    {
        neighbour_cache cache;

        uint32_t solicited = 0;
        uint32_t probed = 0;
        uint32_t failed = 0;
        ipv6_address last_asked;
        mac_address last_probed;

        TEST_SETUP()
        {
            cache.start(1);
        }

        void Poll(stack_time now)
        {
            cache.poll(
                now,
                [&](const ipv6_address &ip_address)
                {
                    solicited++;
                    last_asked = ip_address;
                },
                [&](const ipv6_address &ip_address, const mac_address &hardware)
                {
                    probed++;
                    last_asked = ip_address;
                    last_probed = hardware;
                },
                [&](const ipv6_address &)
                { failed++; });
        }

        //  At each deadline up to and including 'end'.

        void PollUntil(stack_time end)
        {
            while (cache.next_deadline() <= end)
            {
                Poll(cache.next_deadline());
            }
        }

        neighbour_cache::entry EntryFor(const ipv6_address &ip_address) const
        {
            neighbour_cache::entry found;

            cache.for_each([&](const neighbour_cache::entry &held)
                           {
                               if (held.ip_address_ == ip_address)
                               {
                                   found = held;
                               }
                           });

            return found;
        }

        uint32_t Held() const
        {
            uint32_t held = 0;

            cache.for_each([&](const neighbour_cache::entry &)
                           { held++; });

            return held;
        }

        void CheckState(State expected, const ipv6_address &ip_address = PEER) const
        {
            CHECK_EQUAL(static_cast<int>(expected), static_cast<int>(EntryFor(ip_address).state_));
        }

        //  PEER's entry alone, in this state, with PEER_MAC unless it is INCOMPLETE.  The time it got there.

        stack_time Reach(State state)
        {
            cache.start(1);

            if (state == State::INCOMPLETE)
            {
                (void)cache.resolve(PEER, At(0), OURS);
            }
            else if (state != State::FREE)
            {
                (void)cache.update(PEER, PEER_MAC, At(0), true);
            }

            if (state == State::REACHABLE)
            {
                (void)cache.update(Told(minstd::nullopt, true, false), At(0));
            }

            if ((state == State::DELAY) || (state == State::PROBE))
            {
                (void)cache.lookup(PEER, At(0), OURS);
            }

            if (state == State::PROBE)
            {
                Poll(At(5000));
            }

            CheckState(state);

            return (state == State::PROBE) ? At(5000) : At(0);
        }
    };
#pragma GCC diagnostic pop

    //  RFC 4861 Appendix C's table, for an advertisement.

    TEST(NeighbourCacheTests, AnAdvertisementMovesEachStateAsRfc4861Says)
    {
        struct Case
        {
            minstd::optional<mac_address>   hardware_;
            bool                            solicited_, override_;
            State                           from_incomplete_;
            State                           from_known_;            //  FREE: it stays as it was
            State                           from_reachable_;
            bool                            replaces_;
        };

        const minstd::optional<mac_address> none;
        const Case cases[] = {
            {none, false, false, State::INCOMPLETE, State::FREE, State::REACHABLE, false},
            {none, false, true, State::INCOMPLETE, State::FREE, State::REACHABLE, false},
            {none, true, false, State::INCOMPLETE, State::REACHABLE, State::REACHABLE, false},
            {none, true, true, State::INCOMPLETE, State::REACHABLE, State::REACHABLE, false},
            {PEER_MAC, false, false, State::STALE, State::FREE, State::REACHABLE, false},
            {PEER_MAC, false, true, State::STALE, State::FREE, State::REACHABLE, false},
            {PEER_MAC, true, false, State::REACHABLE, State::REACHABLE, State::REACHABLE, false},
            {PEER_MAC, true, true, State::REACHABLE, State::REACHABLE, State::REACHABLE, false},
            {OTHER_MAC, false, false, State::STALE, State::FREE, State::STALE, false},
            {OTHER_MAC, true, false, State::REACHABLE, State::FREE, State::STALE, false},
            {OTHER_MAC, false, true, State::STALE, State::STALE, State::STALE, true},
            {OTHER_MAC, true, true, State::REACHABLE, State::REACHABLE, State::REACHABLE, true},
        };

        for (const Case &given : cases)
        {
            const neighbour_advertisement told = Told(given.hardware_, given.solicited_, given.override_);

            stack_time now = Reach(State::INCOMPLETE);

            CHECK_EQUAL(given.hardware_.has_value(), cache.update(told, now));
            CheckState(given.from_incomplete_);

            if (given.hardware_)
            {
                CHECK_TRUE(EntryFor(PEER).mac_address_ == *given.hardware_);
            }

            for (const State from : {State::REACHABLE, State::STALE, State::DELAY, State::PROBE})
            {
                now = Reach(from);

                const stack_time was_due = EntryFor(PEER).deadline_;

                CHECK_TRUE(cache.update(told, now));
                CHECK_TRUE(EntryFor(PEER).mac_address_ == (given.replaces_ ? OTHER_MAC : PEER_MAC));

                if (from == State::REACHABLE)
                {
                    CheckState(given.from_reachable_);
                }
                else if (given.from_known_ == State::FREE)
                {
                    CheckState(from);
                    CHECK_EQUAL(was_due, EntryFor(PEER).deadline_);
                }
                else
                {
                    CheckState(given.from_known_);
                }
            }

            //  One nobody asked for makes no entry.

            Reach(State::FREE);
            CHECK_FALSE(cache.update(told, At(0)));
            CHECK_EQUAL(0U, Held());
        }
    }

    //  The table's other rows: a solicitation, a router's messages or a redirect.

    TEST(NeighbourCacheTests, AnyOtherMessageGivesAnAddressThatIsNotYetConfirmed)
    {
        Reach(State::INCOMPLETE);
        CHECK_TRUE(cache.update(PEER, PEER_MAC, At(0), false));
        CheckState(State::STALE);
        CHECK_EQUAL(NO_DEADLINE, cache.next_deadline());
        CHECK_TRUE(EntryFor(PEER).mac_address_ == PEER_MAC);

        for (const State from : {State::REACHABLE, State::STALE, State::DELAY, State::PROBE})
        {
            const stack_time now = Reach(from);

            CHECK_TRUE(cache.update(PEER, PEER_MAC, now, true));
            CheckState(from);

            CHECK_TRUE(cache.update(PEER, OTHER_MAC, now, true));
            CheckState(State::STALE);
            CHECK_EQUAL(NO_DEADLINE, cache.next_deadline());
            CHECK_TRUE(EntryFor(PEER).mac_address_ == OTHER_MAC);
        }

        Reach(State::FREE);
        CHECK_FALSE(cache.update(PEER, PEER_MAC, At(0), false));
        CHECK_EQUAL(0U, Held());
        CHECK_TRUE(cache.update(PEER, PEER_MAC, At(0), true));
        CheckState(State::STALE);
        CHECK_EQUAL(static_cast<int>(OTHERS), static_cast<int>(EntryFor(PEER).use_));
    }

    TEST(NeighbourCacheTests, AnUnansweredHostIsAskedThreeTimesASecondApartThenForgotten)
    {
        CHECK_FALSE(cache.lookup(PEER, At(0), OURS).has_value());
        CHECK_TRUE(cache.resolve(PEER, At(0), OURS));                   //  the caller sends the first
        CHECK_FALSE(cache.resolve(PEER, At(10), OURS));
        CHECK_FALSE(cache.lookup(PEER, At(10), OURS).has_value());
        CHECK_FALSE(cache.knows(PEER));

        for (uint32_t second = 1; second <= 2; second++)
        {
            CHECK_EQUAL(At(1000 * second), cache.next_deadline());
            Poll(At((1000 * second) - 1));
            CHECK_EQUAL(second - 1, solicited);
            Poll(At(1000 * second));
            CHECK_EQUAL(second, solicited);
            CHECK_TRUE(last_asked == PEER);
        }

        Poll(At(2999));
        CHECK_EQUAL(0U, failed);
        Poll(At(3000));
        CHECK_EQUAL(1U, failed);
        CHECK_EQUAL(2U, solicited);
        CHECK_EQUAL(0U, probed);
        CHECK_EQUAL(0U, Held());
        CHECK_EQUAL(NO_DEADLINE, cache.next_deadline());

        //  The next datagram to it begins again.

        CHECK_TRUE(cache.resolve(PEER, At(3000), OURS));
    }

    TEST(NeighbourCacheTests, OneNotConfirmedLatelyIsAskedOnlyOnceUsed)
    {
        Reach(State::STALE);
        Poll(At(1000000));
        CheckState(State::STALE);
        CHECK_TRUE(cache.knows(PEER));
        CheckState(State::STALE);

        //  It is sent to at once, and given 5 s to show that it arrives.

        CHECK_TRUE(cache.lookup(PEER, At(1000000), OURS).value() == PEER_MAC);
        CheckState(State::DELAY);
        CHECK_EQUAL(At(1005000), cache.next_deadline());
        CHECK_TRUE(cache.lookup(PEER, At(1004000), OURS).has_value());
        Poll(At(1004999));
        CHECK_EQUAL(0U, probed);

        for (uint32_t second = 0; second < 3; second++)
        {
            CHECK_EQUAL(At(1005000 + (1000 * second)), cache.next_deadline());
            Poll(cache.next_deadline());
            CheckState(State::PROBE);
            CHECK_EQUAL(second + 1, probed);
            CHECK_TRUE(last_asked == PEER);
            CHECK_TRUE(last_probed == PEER_MAC);
            CHECK_TRUE(cache.lookup(PEER, At(1005000 + (1000 * second)), OURS).has_value());
        }

        Poll(At(1007999));
        CHECK_EQUAL(0U, failed);
        Poll(At(1008000));
        CHECK_EQUAL(1U, failed);
        CHECK_EQUAL(3U, probed);
        CHECK_EQUAL(0U, solicited);
        CHECK_FALSE(cache.knows(PEER));
    }

    TEST(NeighbourCacheTests, OneThatWasSlowToAnswerIsStillAskedThreeTimesLater)
    {
        (void)cache.resolve(PEER, At(0), OURS);
        PollUntil(At(2000));
        CHECK_EQUAL(2U, solicited);

        CHECK_TRUE(cache.update(PEER, PEER_MAC, At(2500), false));
        (void)cache.lookup(PEER, At(2500), OURS);
        PollUntil(At(20000));

        CHECK_EQUAL(3U, probed);
        CHECK_EQUAL(2U, solicited);
        CHECK_EQUAL(1U, failed);
    }

    TEST(NeighbourCacheTests, TheSameSeedGivesTheSameTimes)
    {
        stack_time first;

        for (const uint64_t seed : {5, 5, 6})
        {
            cache.start(seed);
            (void)cache.update(PEER, PEER_MAC, At(0), true);
            (void)cache.update(Told(PEER_MAC, true, false), At(0));

            if (first == stack_time())
            {
                first = cache.next_deadline();
            }

            CHECK_EQUAL(seed == 5, cache.next_deadline() == first);
        }
    }

    TEST(NeighbourCacheTests, AConfirmedOneIsGoodForAboutTheReachableTime)
    {
        milliseconds least = 1000000ms;
        milliseconds most = 0ms;

        for (uint32_t seed = 1; seed <= 200; seed++)
        {
            cache.start(seed);
            (void)cache.resolve(PEER, At(0), OURS);
            (void)cache.update(Told(PEER_MAC, true, false), At(100));

            const milliseconds reachable = cache.next_deadline() - At(100);

            least = minstd::min(least, reachable);
            most = minstd::max(most, reachable);

            CHECK_TRUE(cache.lookup(PEER, At(99) + reachable, OURS).has_value());
            CheckState(State::REACHABLE);

            //  Its time is up, whichever is called first.

            if ((seed % 2) == 0)
            {
                Poll(At(100) + reachable);
                CheckState(State::STALE);
                CHECK_EQUAL(NO_DEADLINE, cache.next_deadline());
            }

            (void)cache.lookup(PEER, At(100) + reachable, OURS);
            CheckState(State::DELAY);
        }

        CHECK_TRUE((least >= 15000ms) && (least < 16000ms));
        CHECK_TRUE((most > 44000ms) && (most <= 45000ms));
    }

    TEST(NeighbourCacheTests, ARouterSetsTheTimingWithinLimits)
    {
        struct Case
        {
            milliseconds reachable_, retransmit_;
            milliseconds least_, most_, interval_;
        };

        for (const Case &given : {Case{0ms, 0ms, 15000ms, 45000ms, 1000ms}, Case{60000ms, 2000ms, 30000ms, 90000ms, 2000ms}, Case{1ms, 1ms, 0ms, 1ms, 100ms},
                                  Case{3600000ms, 100ms, 1800000ms, 5400000ms, 100ms}, Case{4294967295ms, 4294967295ms, 1800000ms, 5400000ms, 10000ms}})
        {
            cache.start(7);
            cache.learn_timing(router_advertisement_builder(ROUTER).timing(given.reachable_, given.retransmit_).received());

            (void)cache.resolve(PEER, At(0), OURS);
            CHECK_EQUAL(At(0) + given.interval_, cache.next_deadline());
            Poll(cache.next_deadline());
            CHECK_EQUAL(At(0) + (2 * given.interval_), cache.next_deadline());

            (void)cache.update(Told(PEER_MAC, true, false), At(0));
            CHECK_TRUE(cache.next_deadline() >= At(0) + given.least_);
            CHECK_TRUE(cache.next_deadline() <= At(0) + given.most_);
        }

        //  What one leaves unspecified stays as the last one set it, until the interface starts again.

        cache.learn_timing(router_advertisement_builder(ROUTER).received());
        (void)cache.update(Told(PEER_MAC, true, false), At(0));
        CHECK_TRUE(cache.next_deadline() >= At(1800000));

        cache.start(7);
        (void)cache.resolve(PEER, At(0), OURS);
        CHECK_EQUAL(At(1000), cache.next_deadline());
        (void)cache.update(Told(PEER_MAC, true, false), At(0));
        CHECK_TRUE(cache.next_deadline() <= At(45000));

        cache.start(7);
        (void)cache.resolve(PEER, At(0), OURS);

        cache.learn_timing(router_advertisement_builder(ROUTER).timing(0ms, 2000ms).received());
        cache.learn_timing(router_advertisement_builder(ROUTER).received());
        Poll(At(1000));
        CHECK_EQUAL(At(3000), cache.next_deadline());
    }

    TEST(NeighbourCacheTests, ADoubtedOneIsAskedOnceItIsUsed)
    {
        Reach(State::REACHABLE);
        cache.doubt(PEER);
        CheckState(State::STALE);
        CHECK_EQUAL(NO_DEADLINE, cache.next_deadline());

        for (const State from : {State::FREE, State::INCOMPLETE, State::STALE, State::DELAY, State::PROBE})
        {
            Reach(from);

            const stack_time was_due = cache.next_deadline();

            cache.doubt(PEER);
            CheckState(from);
            CHECK_EQUAL(was_due, cache.next_deadline());
        }
    }

    TEST(NeighbourCacheTests, WhenFullOtherHostsTakeNoMoreThanTheirShare)
    {
        stack_time now = At(0);

        for (uint32_t i = 0; i < ENTRIES; i++)
        {
            CHECK_TRUE(cache.resolve(Neighbour(i), Tick(now), OURS));
            CHECK_TRUE(cache.update(Neighbour(i), HardwareOf(i), now, false));
        }

        (void)cache.lookup(Neighbour(0), Tick(now), OURS);

        for (uint32_t i = 0; i < 3 * ENTRIES; i++)
        {
            CHECK_TRUE(cache.update(Neighbour(100 + i), HardwareOf(100 + i), Tick(now), true));
            CHECK_EQUAL(ENTRIES, Held());
        }

        //  Ours that were used longest ago went, for the share, and then theirs alone.

        for (uint32_t i = 0; i < ENTRIES; i++)
        {
            CHECK_EQUAL((i == 0) || (i > OTHERS_ENTRIES), cache.knows(Neighbour(i)));
            CHECK_EQUAL(i >= ENTRIES - OTHERS_ENTRIES, cache.knows(Neighbour(100 + (2 * ENTRIES) + i)));
        }

        //  Ours take theirs back down to their share at most: the rest is whoever was used longest ago.

        CHECK_TRUE(cache.resolve(Neighbour(50), Tick(now), OURS));
        CHECK_EQUAL(ENTRIES, Held());
        CHECK_FALSE(cache.knows(Neighbour(OTHERS_ENTRIES + 1)));
        CHECK_TRUE(cache.knows(Neighbour(OTHERS_ENTRIES + 2)));
    }

    TEST(NeighbourCacheTests, AnEntryWeUseIsOursFromThenOn)
    {
        stack_time now = At(0);

        CHECK_TRUE(cache.update(PEER, PEER_MAC, Tick(now), true));
        (void)cache.lookup(PEER, Tick(now), OTHERS);
        CHECK_EQUAL(static_cast<int>(OTHERS), static_cast<int>(EntryFor(PEER).use_));
        (void)cache.lookup(PEER, Tick(now), OURS);
        (void)cache.lookup(PEER, Tick(now), OTHERS);
        CHECK_EQUAL(static_cast<int>(OURS), static_cast<int>(EntryFor(PEER).use_));

        for (uint32_t i = 0; i < 3 * ENTRIES; i++)
        {
            (void)cache.resolve(Neighbour(i), Tick(now), OTHERS);
        }

        CHECK_TRUE(cache.knows(PEER));

        //  So is one being resolved for a reply, once we send to it too.

        CHECK_FALSE(cache.resolve(Neighbour((3 * ENTRIES) - 1), Tick(now), OURS));
        CHECK_EQUAL(static_cast<int>(OURS), static_cast<int>(EntryFor(Neighbour((3 * ENTRIES) - 1)).use_));
    }

    TEST(NeighbourCacheTests, APollMayAskForMore)
    {
        for (uint32_t i = 0; i < ENTRIES; i++)
        {
            (void)cache.resolve(Neighbour(i), At(0), OURS);
        }

        PollUntil(At(2000));
        CHECK_EQUAL(2 * ENTRIES, solicited);

        //  Each that fails has another looked for, some in places this poll has yet to reach.

        minstd::array<uint32_t, ENTRIES> failures{};
        uint32_t next = 100;

        cache.poll(
            At(3000), [&](const ipv6_address &)
            { FAIL("solicited before its time"); },
            [&](const ipv6_address &, const mac_address &)
            { FAIL("probed"); },
            [&](const ipv6_address &ip_address)
            {
                CHECK_TRUE(cache.resolve(Neighbour(next++), At(3000), OURS));

                for (uint32_t i = 0; i < ENTRIES; i++)
                {
                    failures[i] += (ip_address == Neighbour(i)) ? 1 : 0;
                }
            });

        for (const uint32_t count : failures)
        {
            CHECK_EQUAL(1U, count);
        }

        CHECK_EQUAL(ENTRIES, Held());
        CHECK_EQUAL(At(4000), cache.next_deadline());
    }

    TEST(NeighbourCacheTests, StartingForgetsEverything)
    {
        (void)cache.resolve(PEER, At(0), OURS);
        cache.start(2);

        CHECK_EQUAL(0U, Held());
        CHECK_EQUAL(NO_DEADLINE, cache.next_deadline());
        CHECK_FALSE(cache.knows(ipv6_address()));
        CHECK_FALSE(cache.lookup(ipv6_address(), At(0), OURS).has_value());
    }
} // namespace
