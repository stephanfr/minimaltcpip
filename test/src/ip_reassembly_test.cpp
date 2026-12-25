// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "ip_reassembly.h"

#include <array>

#include <string.h>

#include "ipv6_builder.h"

namespace
{
    using namespace minimaltcpip;

    using Code = ip_reassembler::add_result_code;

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

    byte_buffer<ipv4_header::MAX_SIZE + ip_datagram::CAPACITY> PacketFor(const FragmentSpec &spec, byte_view data)
    {
        byte_buffer<ipv4_header::MAX_SIZE + ip_datagram::CAPACITY> packet;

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

    ip_reassembler::add_result Add(ip_reassembler &reassembler, const FragmentSpec &spec, byte_view data, stack_time now = stack_time(), uint32_t link = 0)
    {
        const auto packet = PacketFor(spec, data);
        const ipv4_header::parse_result header = ipv4_header::parse(packet.view());

        CHECK_TRUE(header.has_value());

        return reassembler.add(link, *header, now);
    }

    int CodeOf(const ip_reassembler::add_result &result)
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
        minstd::array<uint8_t, ip_datagram::CAPACITY> bytes_;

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

    const ipv6_address IPV6_SOURCE(0x2001, 0xDB8, 0, 0, 0, 0, 0, 2);
    const ipv6_address IPV6_DESTINATION(0x2001, 0xDB8, 0, 0, 0, 0, 0, 0x15);

    constexpr uint8_t UDP = ipv4_header::PROTOCOL_UDP;

    ipv6_builder Ipv6Packet()
    {
        return ipv6_builder(IPV6_SOURCE, IPV6_DESTINATION);
    }

    ip_reassembler::add_result Add(ip_reassembler &reassembler, const ipv6_builder &packet, stack_time now = stack_time(), uint32_t link = 0)
    {
        const ipv6_packet::parse_result parsed = ipv6_packet::parse(ipv6_header::parse(packet.bytes()).value());

        CHECK_TRUE(parsed.has_value());
        CHECK_TRUE(parsed->fragment().has_value());

        return reassembler.add(link, *parsed, now);
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(IpReassemblyTests)
    {
        ip_reassembler reassembler;
    };

    TEST_GROUP(Ipv6ReassemblyTests)
    {
        ip_reassembler reassembler;

        //  16, 16 and 11 bytes of UDP, the last two with headers of their own, which are dropped.

        ipv6_builder Piece(uint32_t which)
        {
            switch (which)
            {
            case 0:
                return Ipv6Packet().options(ipv6_builder::HOP_BY_HOP).routing(0, 0).fragment(0, true, 0x12345678).payload(UDP, DATA.at(0, 16));

            case 1:
                return Ipv6Packet().fragment(16, true, 0x12345678).payload(UDP, DATA.at(16, 16));

            default:
                return Ipv6Packet().options(ipv6_builder::DESTINATION_OPTIONS).fragment(32, false, 0x12345678).payload(UDP, DATA.at(32, 11));
            }
        }
    };
#pragma GCC diagnostic pop

    TEST(IpReassemblyTests, EveryArrivalOrderRebuildsTheDatagram)
    {
        const minstd::array<minstd::array<uint32_t, 3>, 6> orders = {{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}}};
        const minstd::array<size_t, 3> offsets = {0, 16, 32};
        const minstd::array<size_t, 3> lengths = {16, 16, 11};

        for (const auto &order : orders)
        {
            CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = offsets[order[0]], .more_ = order[0] != 2}, DATA.at(offsets[order[0]], lengths[order[0]]))));
            CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = offsets[order[1]], .more_ = order[1] != 2}, DATA.at(offsets[order[1]], lengths[order[1]]))));

            const ip_reassembler::add_result whole =
                Add(reassembler, {.offset_ = offsets[order[2]], .more_ = order[2] != 2}, DATA.at(offsets[order[2]], lengths[order[2]]));

            CHECK_EQUAL(SUCCESS, CodeOf(whole));

            const ipv4_header::parse_result header = ipv4_header::parse(*whole);

            CHECK_TRUE(header.has_value());
            CHECK_FALSE(header->is_fragment());
            CHECK_EQUAL(ipv4_header::SIZE + DATA_LENGTH, header->total_length());
            CHECK_EQUAL(1, header->identification());
            CHECK_TRUE(header->source() == SOURCE);
            CHECK_TRUE(header->destination() == DESTINATION);
            CHECK_TRUE(equal_bytes(header->payload(), DATA.at(0, DATA_LENGTH)));
        }

        CHECK_EQUAL(NO_DEADLINE, reassembler.next_deadline());
    }

    TEST(IpReassemblyTests, ARepeatedFragmentChangesNothing)
    {
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true}, DATA.at(0, 16))));
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true}, DATA.at(0, 16))));
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 24, .more_ = false}, DATA.at(24, 19))));
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 24, .more_ = false}, DATA.at(24, 19))));

        const ip_reassembler::add_result whole = Add(reassembler, {.offset_ = 16, .more_ = true}, DATA.at(16, 8));

        CHECK_EQUAL(SUCCESS, CodeOf(whole));
        CHECK_TRUE(equal_bytes(ipv4_header::parse(*whole)->payload(), DATA.at(0, DATA_LENGTH)));
    }

    TEST(IpReassemblyTests, AFragmentThatOverlapsDiscardsTheDatagram)
    {
        //  Part of it new, part of it held.

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true}, DATA.at(0, 16))));
        CHECK_EQUAL(OVERLAP, CodeOf(Add(reassembler, {.offset_ = 8, .more_ = true}, DATA.at(8, 16))));
        CHECK_EQUAL(NO_DEADLINE, reassembler.next_deadline());

        //  The same place, with other bytes: what the second copy says must not win.

        minstd::array<uint8_t, 16> changed{};

        memcpy(changed.data(), DATA.at(0, 16).data(), changed.size());
        changed[3] ^= 0xFF;

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true}, DATA.at(0, 16))));
        CHECK_EQUAL(OVERLAP, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true}, byte_view(changed))));

        //  What was held went with it, so the rest alone completes nothing.

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false}, DATA.at(16, 27))));
    }

    TEST(IpReassemblyTests, FragmentsThatDisagreeOnTheEndDiscardTheDatagram)
    {
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false}, DATA.at(16, 8))));
        CHECK_EQUAL(OVERLAP, CodeOf(Add(reassembler, {.offset_ = 32, .more_ = false}, DATA.at(32, 8))));

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false}, DATA.at(16, 8))));
        CHECK_EQUAL(OVERLAP, CodeOf(Add(reassembler, {.offset_ = 24, .more_ = true}, DATA.at(24, 8))));

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 32, .more_ = true}, DATA.at(32, 8))));
        CHECK_EQUAL(OVERLAP, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false}, DATA.at(16, 8))));

        CHECK_EQUAL(NO_DEADLINE, reassembler.next_deadline());
    }

    TEST(IpReassemblyTests, AMalformedFragmentIsRefusedAndLeavesTheDatagramAlone)
    {
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true}, DATA.at(0, 16))));

        CHECK_EQUAL(MALFORMED, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = true}, DATA.at(16, 7))));
        CHECK_EQUAL(MALFORMED, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = true}, byte_view())));
        CHECK_EQUAL(MALFORMED, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false}, byte_view())));

        CHECK_EQUAL(SUCCESS, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false}, DATA.at(16, 27))));
    }

    TEST(IpReassemblyTests, ADatagramPastTheLimitIsDiscardedAndOneAtItIsWhole)
    {
        const size_t largest = ip_reassembler::MAX_DATAGRAM - ipv4_header::SIZE;

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true}, DATA.at(0, 16))));
        CHECK_EQUAL(TOO_LONG, CodeOf(Add(reassembler, {.offset_ = largest, .more_ = false}, DATA.at(0, 1))));
        CHECK_EQUAL(NO_DEADLINE, reassembler.next_deadline());
        CHECK_EQUAL(TOO_LONG, CodeOf(Add(reassembler, {.offset_ = 8184, .more_ = false}, DATA.at(0, 8))));

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true}, DATA.at(0, 800))));

        const ip_reassembler::add_result whole = Add(reassembler, {.offset_ = 800, .more_ = false}, DATA.at(800, largest - 800));

        CHECK_EQUAL(SUCCESS, CodeOf(whole));
        CHECK_EQUAL(ip_reassembler::MAX_DATAGRAM, ipv4_header::parse(*whole)->total_length());
        CHECK_TRUE(equal_bytes(ipv4_header::parse(*whole)->payload(), DATA.at(0, largest)));

        //  Options count towards the limit.

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true, .header_length_ = 40}, DATA.at(0, 800))));
        CHECK_EQUAL(TOO_LONG, CodeOf(Add(reassembler, {.offset_ = 800, .more_ = false}, DATA.at(800, largest - 800))));
    }

    TEST(IpReassemblyTests, TheFirstFragmentsOptionsAreKept)
    {
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false}, DATA.at(16, 27))));

        const ip_reassembler::add_result whole = Add(reassembler, {.offset_ = 0, .more_ = true, .header_length_ = 24}, DATA.at(0, 16));

        CHECK_EQUAL(SUCCESS, CodeOf(whole));

        const ipv4_header::parse_result header = ipv4_header::parse(*whole);

        CHECK_TRUE(header.has_value());
        CHECK_EQUAL(24, header->header_length());
        CHECK_EQUAL(24 + DATA_LENGTH, header->total_length());
        CHECK_TRUE(equal_bytes(header->payload(), DATA.at(0, DATA_LENGTH)));
    }

    TEST(IpReassemblyTests, DatagramsAreToldApartByLinkAddressesIdentificationAndProtocol)
    {
        const minstd::array<FragmentSpec, 4> others = {{{.offset_ = 16, .identification_ = 2},
                                                        {.offset_ = 16, .source_ = ipv4_address(10, 0, 2, 3)},
                                                        {.offset_ = 16, .destination_ = ipv4_address(10, 0, 2, 255)},
                                                        {.offset_ = 16, .protocol_ = ipv4_header::PROTOCOL_ICMP}}};

        for (const FragmentSpec &other : others)
        {
            ip_reassembler fresh;

            CHECK_EQUAL(INCOMPLETE, CodeOf(Add(fresh, {.offset_ = 0, .more_ = true}, DATA.at(0, 16))));
            CHECK_EQUAL(INCOMPLETE, CodeOf(Add(fresh, other, DATA.at(16, 27))));
            CHECK_EQUAL(SUCCESS, CodeOf(Add(fresh, {.offset_ = 16, .more_ = false}, DATA.at(16, 27))));
        }

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true}, DATA.at(0, 16), At(0), 0)));
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false}, DATA.at(16, 27), At(0), 1)));
        CHECK_EQUAL(SUCCESS, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false}, DATA.at(16, 27), At(0), 0)));
    }

    TEST(IpReassemblyTests, AFullTableGivesUpTheDatagramThatExpiresFirst)
    {
        for (uint16_t id = 1; id <= ip_reassembler::MAX_DATAGRAMS; id++)
        {
            CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true, .identification_ = id}, DATA.at(0, 16), At(id))));
        }

        CHECK_EQUAL(0, reassembler.evictions());
        CHECK_EQUAL(At(1) + ip_reassembler::TIMEOUT, reassembler.next_deadline());

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true, .identification_ = 99}, DATA.at(0, 16), At(100))));
        CHECK_EQUAL(1, reassembler.evictions());
        CHECK_EQUAL(At(2) + ip_reassembler::TIMEOUT, reassembler.next_deadline());

        CHECK_EQUAL(SUCCESS, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false, .identification_ = 2}, DATA.at(16, 27), At(101))));
        CHECK_EQUAL(SUCCESS, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false, .identification_ = 3}, DATA.at(16, 8), At(101))));

        //  The one given up has to start again.

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false, .identification_ = 1}, DATA.at(16, 8), At(101))));
    }

    TEST(IpReassemblyTests, AnExpiredDatagramReportsItsFirstFragmentIfItCame)
    {
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true, .identification_ = 1}, DATA.at(0, 24), At(1000))));
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false, .identification_ = 2}, DATA.at(16, 8), At(2000))));
        CHECK_EQUAL(At(1000) + ip_reassembler::TIMEOUT, reassembler.next_deadline());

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
            quoted_data = equal_bytes(quote.subview(ipv4_header::SIZE), DATA.at(0, 8));
        };

        reassembler.poll(At(1000) + ip_reassembler::TIMEOUT - 1ms, note);
        CHECK_EQUAL(0, expired);

        reassembler.poll(At(1000) + ip_reassembler::TIMEOUT, note);
        CHECK_EQUAL(1, expired);
        CHECK_EQUAL(ipv4_header::SIZE + 8, quote_length);
        CHECK_EQUAL(0x2000, quoted_fragment_field);
        CHECK_TRUE(quoted_data);
        CHECK_EQUAL(At(2000) + ip_reassembler::TIMEOUT, reassembler.next_deadline());

        reassembler.poll(At(2000) + ip_reassembler::TIMEOUT, note);
        CHECK_EQUAL(2, expired);
        CHECK_EQUAL(0, quote_length);
        CHECK_EQUAL(NO_DEADLINE, reassembler.next_deadline());
    }

    TEST(IpReassemblyTests, ForgettingALinkLeavesTheOthers)
    {
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true}, DATA.at(0, 16), At(0), 0)));
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true}, DATA.at(0, 16), At(0), 1)));

        reassembler.forget(1, ip_family::IPV4);

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false}, DATA.at(16, 27), At(0), 1)));
        CHECK_EQUAL(SUCCESS, CodeOf(Add(reassembler, {.offset_ = 16, .more_ = false}, DATA.at(16, 27), At(0), 0)));
    }

    TEST(Ipv6ReassemblyTests, EveryArrivalOrderRebuildsThePacketWithoutItsFragmentHeader)
    {
        const minstd::array<minstd::array<uint32_t, 3>, 6> orders = {{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}}};
        const ipv6_builder expected = Ipv6Packet().options(ipv6_builder::HOP_BY_HOP).routing(0, 0).payload(UDP, DATA.at(0, DATA_LENGTH));

        for (const auto &order : orders)
        {
            CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, Piece(order[0]))));
            CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, Piece(order[1]))));

            const ip_reassembler::add_result whole = Add(reassembler, Piece(order[2]));

            CHECK_EQUAL(SUCCESS, CodeOf(whole));
            CHECK_TRUE(equal_bytes(*whole, expected.bytes()));
        }

        CHECK_EQUAL(NO_DEADLINE, reassembler.next_deadline());
    }

    TEST(Ipv6ReassemblyTests, WithNoOtherHeadersTheFixedOneNamesTheProtocol)
    {
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, Ipv6Packet().fragment(0, true).payload(UDP, DATA.at(0, 8)))));

        const ip_reassembler::add_result whole = Add(reassembler, Ipv6Packet().fragment(8, false).payload(UDP, DATA.at(8, 1)));

        CHECK_EQUAL(SUCCESS, CodeOf(whole));
        CHECK_TRUE(equal_bytes(*whole, Ipv6Packet().payload(UDP, DATA.at(0, 9)).bytes()));
    }

    TEST(Ipv6ReassemblyTests, ForgettingALinkForOneFamilyLeavesTheOthers)
    {
        const ipv6_builder first = Ipv6Packet().fragment(0, true).payload(UDP, DATA.at(0, 8));
        const ipv6_builder last = Ipv6Packet().fragment(8, false).payload(UDP, DATA.at(8, 1));

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, first)));
        reassembler.forget(0, ip_family::IPV4);
        CHECK_EQUAL(SUCCESS, CodeOf(Add(reassembler, last)));

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, first)));
        reassembler.forget(0, ip_family::IPV6);
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, last)));
    }

    //  The protocol is the first fragment's, whatever the others say, and isn't part of the key (RFC 8200 4.5).

    TEST(Ipv6ReassemblyTests, TheFirstFragmentNamesTheProtocol)
    {
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, Ipv6Packet().fragment(16, false).payload(253, DATA.at(16, 8)))));

        const ip_reassembler::add_result whole = Add(reassembler, Ipv6Packet().fragment(0, true).payload(UDP, DATA.at(0, 16)));

        CHECK_EQUAL(SUCCESS, CodeOf(whole));
        CHECK_EQUAL(UDP, ipv6_header::parse(*whole)->next_header());
    }

    TEST(Ipv6ReassemblyTests, PacketsAreToldApartByLinkAddressesAndAllOfTheIdentification)
    {
        const ipv6_address another(0x2001, 0xDB8, 0, 0, 0, 0, 0, 3);
        const ipv6_builder first = Ipv6Packet().fragment(0, true, 0x00010002).payload(UDP, DATA.at(0, 16));
        const ipv6_builder last = Ipv6Packet().fragment(16, false, 0x00010002).payload(UDP, DATA.at(16, 8));
        const ipv6_builder others[] = {Ipv6Packet().fragment(16, false, 0x00000002).payload(UDP, DATA.at(16, 8)),
                                       ipv6_builder(another, IPV6_DESTINATION).fragment(16, false, 0x00010002).payload(UDP, DATA.at(16, 8)),
                                       ipv6_builder(IPV6_SOURCE, another).fragment(16, false, 0x00010002).payload(UDP, DATA.at(16, 8))};

        for (const ipv6_builder &other : others)
        {
            ip_reassembler fresh;

            CHECK_EQUAL(INCOMPLETE, CodeOf(Add(fresh, first)));
            CHECK_EQUAL(INCOMPLETE, CodeOf(Add(fresh, other)));
            CHECK_EQUAL(INCOMPLETE, CodeOf(Add(fresh, last, At(0), 1)));
            CHECK_EQUAL(SUCCESS, CodeOf(Add(fresh, last)));
        }
    }

    TEST(Ipv6ReassemblyTests, BothFamiliesShareTheSlotsButNeverADatagram)
    {
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, {.offset_ = 0, .more_ = true, .identification_ = 7}, DATA.at(0, 16))));
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, Ipv6Packet().fragment(16, false, 7).payload(UDP, DATA.at(16, 8)))));

        const ip_reassembler::add_result ipv4 = Add(reassembler, {.offset_ = 16, .more_ = false, .identification_ = 7}, DATA.at(16, 8));

        CHECK_EQUAL(SUCCESS, CodeOf(ipv4));
        CHECK_TRUE(equal_bytes(ipv4_header::parse(*ipv4)->payload(), DATA.at(0, 24)));

        const ip_reassembler::add_result ipv6 = Add(reassembler, Ipv6Packet().fragment(0, true, 7).payload(UDP, DATA.at(0, 16)));

        CHECK_EQUAL(SUCCESS, CodeOf(ipv6));
        CHECK_TRUE(equal_bytes(*ipv6, Ipv6Packet().payload(UDP, DATA.at(0, 24)).bytes()));
    }

    TEST(Ipv6ReassemblyTests, AnOverlapDiscardsThePacketAndARepeatDoesNot)
    {
        const ipv6_builder first = Ipv6Packet().fragment(0, true).payload(UDP, DATA.at(0, 16));

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, first)));
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, first)));
        CHECK_EQUAL(OVERLAP, CodeOf(Add(reassembler, Ipv6Packet().fragment(8, true).payload(UDP, DATA.at(8, 16)))));
        CHECK_EQUAL(NO_DEADLINE, reassembler.next_deadline());
    }

    TEST(Ipv6ReassemblyTests, APacketUpToTheLimitIsWhole)
    {
        constexpr size_t LARGEST = ip_reassembler::MAX_DATAGRAM - ipv6_header::SIZE;

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, Ipv6Packet().fragment(0, true).payload(UDP, DATA.at(0, 800)))));

        const ip_reassembler::add_result whole = Add(reassembler, Ipv6Packet().fragment(800, false).payload(UDP, DATA.at(800, LARGEST - 800)));

        CHECK_EQUAL(SUCCESS, CodeOf(whole));
        CHECK_EQUAL(ip_reassembler::MAX_DATAGRAM, whole->length());
        CHECK_TRUE(equal_bytes(ipv6_header::parse(*whole)->bytes().subview(ipv6_header::SIZE), DATA.at(0, LARGEST)));

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, Ipv6Packet().fragment(0, true).payload(UDP, DATA.at(0, 800)))));
        CHECK_EQUAL(TOO_LONG, CodeOf(Add(reassembler, Ipv6Packet().fragment(800, false).payload(UDP, DATA.at(800, LARGEST - 800 + 1)))));
        CHECK_EQUAL(NO_DEADLINE, reassembler.next_deadline());
    }

    TEST(Ipv6ReassemblyTests, TheFirstFragmentsHeadersMustFitTheirRoom)
    {
        const auto fragment_with = [](size_t options, size_t offset, bool more)
        {
            byte_buffer<128> padding;

            padding.append(1);
            padding.append(static_cast<uint8_t>(options - 4));
            padding.append_zeros(options - 4);

            return Ipv6Packet().options(ipv6_builder::HOP_BY_HOP, padding.view()).fragment(offset, more).payload(UDP, DATA.at(offset, more ? 16 : 8));
        };

        //  A later one's aren't kept, so they may be of any length.

        const ipv6_builder last = fragment_with(72, 16, false);

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, fragment_with(64, 0, true))));

        const ip_reassembler::add_result whole = Add(reassembler, last);

        CHECK_EQUAL(SUCCESS, CodeOf(whole));
        CHECK_EQUAL(ipv6_header::SIZE + 64 + 24, whole->length());
        CHECK_TRUE(equal_bytes(ipv6_packet::parse(ipv6_header::parse(*whole).value())->payload(), DATA.at(0, 24)));

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, last)));
        CHECK_EQUAL(TOO_LONG, CodeOf(Add(reassembler, fragment_with(72, 0, true))));
        CHECK_EQUAL(NO_DEADLINE, reassembler.next_deadline());
    }

    TEST(Ipv6ReassemblyTests, AfterAMinuteTheFirstFragmentIsQuotedWhole)
    {
        const stack_time expires = At(1000) + minstd::chrono::seconds(60);
        const ipv6_builder first = Ipv6Packet().options(ipv6_builder::HOP_BY_HOP).fragment(0, true).payload(UDP, DATA.at(0, 1200));
        uint32_t expired = 0;
        bool quoted = false;

        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, Ipv6Packet().fragment(1200, true).payload(UDP, DATA.at(1200, 8)), At(1000))));
        CHECK_EQUAL(INCOMPLETE, CodeOf(Add(reassembler, first, At(2000))));
        CHECK_EQUAL(expires, reassembler.next_deadline());

        const auto note = [&](uint32_t, byte_view quote)
        {
            expired++;
            quoted = equal_bytes(quote, first.bytes());
        };

        reassembler.poll(expires - 1ms, note);
        CHECK_EQUAL(0, expired);
        reassembler.poll(expires, note);
        CHECK_EQUAL(1, expired);
        CHECK_TRUE(quoted);
    }
} // namespace
