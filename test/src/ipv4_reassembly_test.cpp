// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "ipv4_reassembly.h"

#include <array>

#include <string.h>

namespace
{
    using namespace minimaltcpip;

    using Code = ipv4_reassembler::add_result_code;

    const ipv4_address SOURCE(10, 0, 2, 2);
    const ipv4_address DESTINATION(10, 0, 2, 15);

    struct FragmentSpec
    {
        size_t offset_ = 0;
        bool more_ = false;
        uint16_t identification_ = 1;
        ipv4_address source_ = SOURCE;
        ipv4_address destination_ = DESTINATION;
        uint8_t protocol_ = ipv4_header::PROTOCOL_UDP;
        size_t header_length_ = ipv4_header::SIZE;
    };

    byte_buffer<ipv4_header::MAX_SIZE + ipv4_datagram::CAPACITY> PacketFor(const FragmentSpec &spec, byte_view data)
    {
        byte_buffer<ipv4_header::MAX_SIZE + ipv4_datagram::CAPACITY> packet;

        packet.append(static_cast<uint8_t>(0x40 | (spec.header_length_ / 4)));
        packet.append(0);
        packet.append_be16(static_cast<uint16_t>(spec.header_length_ + data.length()));
        packet.append_be16(spec.identification_);
        packet.append_be16(static_cast<uint16_t>((spec.more_ ? 0x2000 : 0) | (spec.offset_ / 8)));
        packet.append(64);
        packet.append(spec.protocol_);
        packet.append_be16(0);
        packet.append_be32(spec.source_.value());
        packet.append_be32(spec.destination_.value());
        packet.append_zeros(spec.header_length_ - ipv4_header::SIZE);
        packet.put_be16(10, internet_checksum(packet.view()));
        packet.append(data);

        return packet;
    }

    ipv4_reassembler::add_result Add(ipv4_reassembler &reassembler, const FragmentSpec &spec, byte_view data, uint64_t now = 0, uint32_t link = 0)
    {
        const auto packet = PacketFor(spec, data);
        const ipv4_header::parse_result header = ipv4_header::parse(packet.view());

        CHECK_TRUE(header.has_value());

        return reassembler.add(link, *header, now);
    }

    int CodeOf(const ipv4_reassembler::add_result &result)
    {
        return static_cast<int>(result.result_code());
    }

    constexpr int INCOMPLETE = static_cast<int>(Code::INCOMPLETE);
    constexpr int SUCCESS = static_cast<int>(Code::SUCCESS);
    constexpr int OVERLAP = static_cast<int>(Code::OVERLAP);
    constexpr int TOO_LONG = static_cast<int>(Code::TOO_LONG);
    constexpr int MALFORMED = static_cast<int>(Code::MALFORMED);

    constexpr size_t DATA_LENGTH = 43;      //  16 + 16 + 11

    struct Pattern
    {
        minstd::array<uint8_t, ipv4_datagram::CAPACITY> bytes_;

        Pattern()
        {
            for (size_t i = 0; i < bytes_.size(); i++)
            {
                bytes_[i] = static_cast<uint8_t>(i * 7 + 1);
            }
        }

        byte_view at(size_t offset, size_t length) const
        {
            return byte_view(bytes_).subview(offset, length);
        }
    };

    const Pattern DATA;

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(Ipv4ReassemblyTests)
    {
        ipv4_reassembler reassembler;
    };
#pragma GCC diagnostic pop

    TEST(Ipv4ReassemblyTests, EveryArrivalOrderRebuildsTheDatagram)
    {
        const minstd::array<minstd::array<uint32_t, 3>, 6> orders = {{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}}};
        const minstd::array<size_t, 3> offsets = {0, 16, 32};
        const minstd::array<size_t, 3> lengths = {16, 16, 11};

        for (const auto &order : orders)
        {
            CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = offsets[order[0]], .more_ = order[0] != 2}, DATA.at(offsets[order[0]], lengths[order[0]]))));
            CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = offsets[order[1]], .more_ = order[1] != 2}, DATA.at(offsets[order[1]], lengths[order[1]]))));

            const ipv4_reassembler::add_result whole =
                Add(reassembler, {.offset_ = offsets[order[2]], .more_ = order[2] != 2}, DATA.at(offsets[order[2]], lengths[order[2]]));

            CHECK_EQUAL(SUCCESS, CodeOf(whole));

            const ipv4_header::parse_result header = ipv4_header::parse(*whole);

            CHECK_TRUE(header.has_value());
            CHECK_FALSE(header->is_fragment());
            CHECK_EQUAL(ipv4_header::SIZE + DATA_LENGTH, header->total_length());
            CHECK_EQUAL(1, header->identification());
            CHECK_TRUE(header->source() == SOURCE);
            CHECK_TRUE(header->destination() == DESTINATION);
            CHECK_TRUE(header->payload() == DATA.at(0, DATA_LENGTH));
        }

        CHECK_EQUAL(ipv4_reassembler::NO_DEADLINE, reassembler.next_deadline());
    }

    TEST(Ipv4ReassemblyTests, ARepeatedFragmentChangesNothing)
    {
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true}, DATA.at(0, 16))));
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true}, DATA.at(0, 16))));
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 24, .more_ = false}, DATA.at(24, 19))));
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 24, .more_ = false}, DATA.at(24, 19))));

        const ipv4_reassembler::add_result whole = Add(reassembler, {.offset_ = 16, .more_ = true}, DATA.at(16, 8));

        CHECK_EQUAL(SUCCESS, CodeOf(whole));
        CHECK_TRUE(ipv4_header::parse(*whole)->payload() == DATA.at(0, DATA_LENGTH));
    }

    TEST(Ipv4ReassemblyTests, AFragmentThatOverlapsDiscardsTheDatagram)
    {
        //  Part of it new, part of it held.

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true}, DATA.at(0, 16))));
        CHECK_EQUAL(OVERLAP, CodeOf(Add(reassembler, {.offset_ = 8, .more_ = true}, DATA.at(8, 16))));
        CHECK_EQUAL(ipv4_reassembler::NO_DEADLINE, reassembler.next_deadline());

        //  The same place, with other bytes: what the second copy says must not win.

        minstd::array<uint8_t, 16> changed{};

        memcpy(changed.data(), DATA.at(0, 16).data(), changed.size());
        changed[3] ^= 0xFF;

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true}, DATA.at(0, 16))));
        CHECK_EQUAL(OVERLAP, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true}, byte_view(changed))));

        //  What was held went with it, so the rest alone completes nothing.

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false}, DATA.at(16, 27))));
    }

    TEST(Ipv4ReassemblyTests, FragmentsThatDisagreeOnTheEndDiscardTheDatagram)
    {
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false}, DATA.at(16, 8))));
        CHECK_EQUAL(OVERLAP, CodeOf(Add(reassembler, {.offset_ = 32, .more_ = false}, DATA.at(32, 8))));

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false}, DATA.at(16, 8))));
        CHECK_EQUAL(OVERLAP, CodeOf(Add(reassembler, {.offset_ = 24, .more_ = true}, DATA.at(24, 8))));

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 32, .more_ = true}, DATA.at(32, 8))));
        CHECK_EQUAL(OVERLAP, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false}, DATA.at(16, 8))));

        CHECK_EQUAL(ipv4_reassembler::NO_DEADLINE, reassembler.next_deadline());
    }

    TEST(Ipv4ReassemblyTests, AMalformedFragmentIsRefusedAndLeavesTheDatagramAlone)
    {
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true}, DATA.at(0, 16))));

        CHECK_EQUAL(MALFORMED, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = true}, DATA.at(16, 7))));
        CHECK_EQUAL(MALFORMED, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = true}, byte_view())));
        CHECK_EQUAL(MALFORMED, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false}, byte_view())));

        CHECK_EQUAL(SUCCESS, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false}, DATA.at(16, 27))));
    }

    TEST(Ipv4ReassemblyTests, ADatagramPastTheLimitIsDiscardedAndOneAtItIsWhole)
    {
        const size_t largest = ipv4_reassembler::MAX_DATAGRAM - ipv4_header::SIZE;

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true}, DATA.at(0, 16))));
        CHECK_EQUAL(TOO_LONG, CodeOf(Add(reassembler, {.offset_ = largest, .more_ = false}, DATA.at(0, 1))));
        CHECK_EQUAL(ipv4_reassembler::NO_DEADLINE, reassembler.next_deadline());
        CHECK_EQUAL(TOO_LONG, CodeOf(Add(reassembler, {.offset_ = 8184, .more_ = false}, DATA.at(0, 8))));

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true}, DATA.at(0, 800))));

        const ipv4_reassembler::add_result whole = Add(reassembler, {.offset_ = 800, .more_ = false}, DATA.at(800, largest - 800));

        CHECK_EQUAL(SUCCESS, CodeOf(whole));
        CHECK_EQUAL(ipv4_reassembler::MAX_DATAGRAM, ipv4_header::parse(*whole)->total_length());
        CHECK_TRUE(ipv4_header::parse(*whole)->payload() == DATA.at(0, largest));

        //  Options count towards the limit.

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true, .header_length_ = 40}, DATA.at(0, 800))));
        CHECK_EQUAL(TOO_LONG, CodeOf(Add(reassembler, {.offset_ = 800, .more_ = false}, DATA.at(800, largest - 800))));
    }

    TEST(Ipv4ReassemblyTests, TheFirstFragmentsOptionsAreKept)
    {
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false}, DATA.at(16, 27))));

        const ipv4_reassembler::add_result whole = Add(reassembler, {.offset_ = 0, .more_ = true, .header_length_ = 24}, DATA.at(0, 16));

        CHECK_EQUAL(SUCCESS, CodeOf(whole));

        const ipv4_header::parse_result header = ipv4_header::parse(*whole);

        CHECK_TRUE(header.has_value());
        CHECK_EQUAL(24, header->header_length());
        CHECK_EQUAL(24 + DATA_LENGTH, header->total_length());
        CHECK_TRUE(header->payload() == DATA.at(0, DATA_LENGTH));
    }

    TEST(Ipv4ReassemblyTests, DatagramsAreToldApartByLinkAddressesIdentificationAndProtocol)
    {
        const minstd::array<FragmentSpec, 4> others = {{{.offset_ = 16, .identification_ = 2},
                                                        {.offset_ = 16, .source_ = ipv4_address(10, 0, 2, 3)},
                                                        {.offset_ = 16, .destination_ = ipv4_address(10, 0, 2, 255)},
                                                        {.offset_ = 16, .protocol_ = ipv4_header::PROTOCOL_ICMP}}};

        for (const FragmentSpec &other : others)
        {
            ipv4_reassembler fresh;

            CHECK_EQUAL(INCOMPLETE, CodeOf(Add(fresh, {.offset_ = 0, .more_ = true}, DATA.at(0, 16))));
            CHECK_EQUAL(INCOMPLETE, CodeOf(Add(fresh, other, DATA.at(16, 27))));
            CHECK_EQUAL(SUCCESS, CodeOf(Add(fresh, {.offset_ = 16, .more_ = false}, DATA.at(16, 27))));
        }

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true}, DATA.at(0, 16), 0, 0)));
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false}, DATA.at(16, 27), 0, 1)));
        CHECK_EQUAL(SUCCESS, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false}, DATA.at(16, 27), 0, 0)));
    }

    TEST(Ipv4ReassemblyTests, AFullTableGivesUpTheDatagramThatExpiresFirst)
    {
        for (uint16_t id = 1; id <= ipv4_reassembler::MAX_DATAGRAMS; id++)
        {
            CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true, .identification_ = id}, DATA.at(0, 16), id)));
        }

        CHECK_EQUAL(0, reassembler.evictions());
        CHECK_EQUAL(1 + ipv4_reassembler::TIMEOUT_MS, reassembler.next_deadline());

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true, .identification_ = 99}, DATA.at(0, 16), 100)));
        CHECK_EQUAL(1, reassembler.evictions());
        CHECK_EQUAL(2 + ipv4_reassembler::TIMEOUT_MS, reassembler.next_deadline());

        CHECK_EQUAL(SUCCESS, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false, .identification_ = 2}, DATA.at(16, 27), 101)));
        CHECK_EQUAL(SUCCESS, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false, .identification_ = 3}, DATA.at(16, 8), 101)));

        //  The one given up has to start again.

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false, .identification_ = 1}, DATA.at(16, 8), 101)));
    }

    TEST(Ipv4ReassemblyTests, AnExpiredDatagramReportsItsFirstFragmentIfItCame)
    {
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true, .identification_ = 1}, DATA.at(0, 24), 1000)));
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false, .identification_ = 2}, DATA.at(16, 8), 2000)));
        CHECK_EQUAL(1000 + ipv4_reassembler::TIMEOUT_MS, reassembler.next_deadline());

        uint32_t expired = 0;
        size_t quote_length = 0;
        uint16_t quoted_fragment_field = 0;
        bool quoted_data = false;

        auto note = [&](uint32_t link, byte_view quote)
        {
            CHECK_EQUAL(0, link);
            expired++;
            quote_length = quote.length();
            quoted_fragment_field = quote.be16(6);
            quoted_data = (quote.subview(ipv4_header::SIZE) == DATA.at(0, 8));
        };

        reassembler.poll(1000 + ipv4_reassembler::TIMEOUT_MS - 1, note);
        CHECK_EQUAL(0, expired);

        reassembler.poll(1000 + ipv4_reassembler::TIMEOUT_MS, note);
        CHECK_EQUAL(1, expired);
        CHECK_EQUAL(ipv4_header::SIZE + 8, quote_length);
        CHECK_EQUAL(0x2000, quoted_fragment_field);
        CHECK_TRUE(quoted_data);
        CHECK_EQUAL(2000 + ipv4_reassembler::TIMEOUT_MS, reassembler.next_deadline());

        reassembler.poll(2000 + ipv4_reassembler::TIMEOUT_MS, note);
        CHECK_EQUAL(2, expired);
        CHECK_EQUAL(0, quote_length);
        CHECK_EQUAL(ipv4_reassembler::NO_DEADLINE, reassembler.next_deadline());
    }

    TEST(Ipv4ReassemblyTests, ForgettingALinkLeavesTheOthers)
    {
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true}, DATA.at(0, 16), 0, 0)));
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true}, DATA.at(0, 16), 0, 1)));

        reassembler.forget(1);

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false}, DATA.at(16, 27), 0, 1)));
        CHECK_EQUAL(SUCCESS, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false}, DATA.at(16, 27), 0, 0)));
    }
} // namespace
