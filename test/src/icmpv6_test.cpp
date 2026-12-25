// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "icmpv6.h"

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <concepts>

#include "icmp.h"
#include "ip_datagram.h"
#include "ip_endpoints.h"
#include "ip_packet.h"
#include "ipv4.h"
#include "ipv6.h"
#include "ipv6_builder.h"
#include "net_bytes.h"
#include "tcp.h"
#include "udp.h"

namespace
{
    using namespace minimaltcpip;

    constexpr uint8_t ICMPV6 = ipv6_header::PROTOCOL_ICMPV6;
    constexpr uint8_t UDP = ipv4_header::PROTOCOL_UDP;
    constexpr uint8_t TCP = ipv4_header::PROTOCOL_TCP;

    constexpr size_t FIXED = ipv6_header::SIZE;

    const ipv6_address HOST(0x2001, 0xDB8, 0, 0, 0, 0, 0, 0x15);
    const ipv6_address PEER(0x2001, 0xDB8, 1, 0, 0, 0, 0, 2);
    const ipv6_endpoints TO_PEER = {.source_ = HOST, .destination_ = PEER};
    const ipv6_endpoints TO_HOST = {.source_ = PEER, .destination_ = HOST};
    const ipv4_endpoints OVER_IPV4 = {.source_ = ipv4_address(10, 0, 2, 15), .destination_ = ipv4_address(10, 0, 2, 2)};

    constexpr icmp_error_fields PORT_UNREACHABLE = {.type_ = icmpv6::DESTINATION_UNREACHABLE, .code_ = icmpv6::CODE_PORT_UNREACHABLE};

    constexpr minstd::array<uint8_t, 5> HELLO = {'h', 'e', 'l', 'l', 'o'};

    //  Identifier 0x5E01, sequence 7 and HELLO, as another implementation builds it.

    constexpr minstd::array<uint8_t, 53> ECHO_HELLO = {
        0x60, 0x00, 0x00, 0x00, 0x00, 0x0D, 0x3A, 0x40,
        0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x15,
        0x20, 0x01, 0x0D, 0xB8, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        0x80, 0x00, 0x82, 0x53, 0x5E, 0x01, 0x00, 0x07, 0x68, 0x65, 0x6C, 0x6C, 0x6F};

    //  The next hop's MTU is 1400, and the quote is cut to 4 bytes.

    constexpr minstd::array<uint8_t, 12> TOO_BIG_1400 = {0x02, 0x00, 0x3C, 0xB7, 0x00, 0x00, 0x05, 0x78, 0x60, 0x00, 0x00, 0x00};

    static_assert(minstd::convertible_to<ipv6_endpoints, ip_endpoints> && !minstd::convertible_to<ip_endpoints, ipv6_endpoints> &&
                  !minstd::convertible_to<ipv4_endpoints, ipv6_endpoints>);

    //  Each result points into the bytes it was read from.

    ip_packet PacketIn(byte_view bytes)
    {
        return ipv6_packet::parse(ipv6_header::parse(bytes).value()).value();
    }

    icmp_message::parse_result MessageIn(const ip_datagram &datagram)
    {
        return icmp_message::parse(PacketIn(datagram.bytes()));
    }

    //  A message of any type, its checksum right, at the end of a packet.

    ipv6_builder Message(const ipv6_address &source, const ipv6_address &destination, uint8_t type)
    {
        const ip_datagram datagram = icmpv6_echo_datagram_for({.source_ = source, .destination_ = destination}, {.type_ = type, .identifier_ = 1, .sequence_ = 2}, byte_view(HELLO));

        return ipv6_builder(source, destination).payload(ICMPV6, datagram.bytes().subview(FIXED));
    }

    bool MayAnswer(const ipv6_builder &packet, const icmp_error_fields &error = PORT_UNREACHABLE)
    {
        return icmpv6::may_answer(ipv6_header::parse(packet.bytes()).value(), error);
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(Icmpv6Tests)
    {};

    TEST_GROUP(Icmpv6QuoteTests)
    {};

    TEST_GROUP(Icmpv6ErrorRuleTests)
    {};

    TEST_GROUP(UdpOverIpv6Tests)
    {};
#pragma GCC diagnostic pop

    TEST(Icmpv6Tests, AnEchoIsBuiltAndReadAsAnotherHostDoes)
    {
        const ip_datagram datagram = icmpv6_echo_datagram_for(TO_PEER, {.type_ = icmpv6::ECHO_REQUEST, .identifier_ = 0x5E01, .sequence_ = 7}, byte_view(HELLO));

        CHECK_TRUE(equal_bytes(datagram.bytes(), byte_view(ECHO_HELLO)));

        const icmp_message::parse_result message = icmp_message::parse(PacketIn(byte_view(ECHO_HELLO)));

        CHECK_TRUE(message.has_value());
        CHECK_TRUE(message->family() == ip_family::IPV6);
        CHECK_EQUAL(icmpv6::ECHO_REQUEST, message->type());
        CHECK_EQUAL(0, message->code());
        CHECK_EQUAL(0x5E01, message->identifier());
        CHECK_EQUAL(7, message->sequence());
        CHECK_TRUE(equal_bytes(message->payload(), byte_view(HELLO)));
    }

    TEST(Icmpv6Tests, AnErrorCarriesItsParameterAndAsMuchOfThePacketAsFits)
    {
        const minstd::array<uint8_t, 4> start = {0x60, 0, 0, 0};
        const ip_datagram too_big = icmpv6_error_datagram_for(TO_PEER, {.type_ = icmpv6::PACKET_TOO_BIG, .code_ = 0, .parameter_ = 1400}, byte_view(start));

        CHECK_TRUE(equal_bytes(too_big.bytes().subview(FIXED), byte_view(TOO_BIG_1400)));
        CHECK_EQUAL(1400, MessageIn(too_big)->next_hop_mtu());

        const ip_datagram jumbo = icmpv6_error_datagram_for(TO_PEER, {.type_ = icmpv6::PACKET_TOO_BIG, .code_ = 0, .parameter_ = 0x12345678}, byte_view(start));

        CHECK_EQUAL(0x12345678U, MessageIn(jumbo)->next_hop_mtu());

        //  IPv4's is in the last 2 bytes, after 2 that RFC 1191 leaves unused.

        const ip_datagram ipv4 = icmp_error_datagram_for(
            OVER_IPV4, 1, {.type_ = icmp_message::DESTINATION_UNREACHABLE, .code_ = icmp_message::CODE_FRAGMENTATION_NEEDED, .parameter_ = 0x12340578}, byte_view(start));

        CHECK_EQUAL(1400, icmp_message::parse(ipv4_header::parse(ipv4.bytes()).value())->next_hop_mtu());

        byte_buffer<2000> data;

        data.append_zeros(2000);

        const ip_datagram longest = icmpv6_echo_datagram_for(TO_HOST, {.type_ = icmpv6::ECHO_REQUEST, .identifier_ = 1, .sequence_ = 1}, data.view());

        CHECK_EQUAL(1500, longest.length());
        CHECK_TRUE(MessageIn(longest).has_value());

        const ip_datagram error = icmpv6_error_datagram_for(TO_PEER, PORT_UNREACHABLE, longest.bytes());

        CHECK_EQUAL(1280, error.length());
        CHECK_TRUE(MessageIn(error).has_value());
        CHECK_EQUAL(icmpv6::DESTINATION_UNREACHABLE, MessageIn(error)->type());
        CHECK_EQUAL(icmpv6::CODE_PORT_UNREACHABLE, MessageIn(error)->code());
        CHECK_TRUE(equal_bytes(MessageIn(error)->payload(), longest.bytes().first(1232)));
    }

    //  The checksum covers the addresses, so a message that reached another host by mistake is refused.

    TEST(Icmpv6Tests, AMessageThatIsShortChangedOrNotItsFamilysIsRefused)
    {
        const ipv6_builder whole = Message(PEER, HOST, icmpv6::ECHO_REQUEST);
        const auto parse = [](const ipv6_builder &packet)
        { return icmp_message::parse(PacketIn(packet.bytes())); };

        CHECK_TRUE(parse(whole).has_value());

        for (const size_t offset : {size_t(8), size_t(39), FIXED, FIXED + 1, FIXED + 2, whole.length() - 1})
        {
            ipv6_builder changed = whole;

            changed.flip(offset, 0x01);
            CHECK_PARSE_ERROR(icmp_message::parse_result_code::BAD_CHECKSUM, parse(changed));
        }

        CHECK_PARSE_ERROR(icmp_message::parse_result_code::TOO_SHORT, parse(ipv6_builder(whole).cut(FIXED + 7)));
        CHECK_PARSE_ERROR(icmp_message::parse_result_code::NOT_ICMP, parse(ipv6_builder(PEER, HOST).payload(UDP, byte_view(HELLO))));

        const ip_datagram over_ipv4(ICMPV6, OVER_IPV4, 1, {.header_ = whole.bytes().subview(FIXED), .data_ = {}});

        CHECK_PARSE_ERROR(icmp_message::parse_result_code::NOT_ICMP, icmp_message::parse(ipv4_header::parse(over_ipv4.bytes()).value()));
    }

    TEST(Icmpv6Tests, EveryTypeAndCodeHasItsErrorKind)
    {
        const auto expected = [](uint32_t type, uint32_t code)
        {
            switch (type)
            {
            case 1:
                return (code == 4) ? icmp_error_kind::PORT_UNREACHABLE : icmp_error_kind::OTHER_UNREACHABLE;
            case 2:
                return icmp_error_kind::PACKET_TOO_BIG;
            case 3:
                return icmp_error_kind::TIME_EXCEEDED;
            case 4:
                return icmp_error_kind::PARAMETER_PROBLEM;
            default:
                return icmp_error_kind::NONE;
            }
        };

        for (uint32_t type = 0; type <= UINT8_MAX; type++)
        {
            CHECK_EQUAL(type < 128, icmpv6::is_error(static_cast<uint8_t>(type)));

            for (uint32_t code = 0; code <= UINT8_MAX; code++)
            {
                CHECK_EQUAL(static_cast<int>(expected(type, code)), static_cast<int>(icmpv6::error_kind(static_cast<uint8_t>(type), static_cast<uint8_t>(code))));
            }
        }
    }

    //  Type 3 is "time exceeded" in ICMPv6, and "unreachable" in ICMPv4.

    TEST(Icmpv6Tests, AMessagesKindIsByItsOwnFamilysNumbers)
    {
        const ip_datagram ipv6 = icmpv6_error_datagram_for(TO_HOST, {.type_ = 3, .code_ = 3}, byte_view());
        const ip_datagram ipv4 = icmp_error_datagram_for(OVER_IPV4, 1, {.type_ = 3, .code_ = 3}, byte_view());

        CHECK_TRUE(MessageIn(ipv6)->error_kind() == icmp_error_kind::TIME_EXCEEDED);
        CHECK_TRUE(icmp_message::parse(ipv4_header::parse(ipv4.bytes()).value())->error_kind() == icmp_error_kind::PORT_UNREACHABLE);
    }

    TEST(Icmpv6QuoteTests, AnErrorNamesWhatItIsAbout)
    {
        const auto quote_of = [](const ip_datagram &error)
        { return icmp_quote::parse(MessageIn(error).value()); };

        const ip_datagram echo = icmpv6_echo_datagram_for(TO_PEER, {.type_ = icmpv6::ECHO_REQUEST, .identifier_ = 0x5E03, .sequence_ = 42}, byte_view(HELLO));
        const ip_datagram udp = udp_datagram_for(TO_PEER, 1, {.source_ = udp_port(49152), .destination_ = udp_port(53)}, byte_view(HELLO));
        const ip_datagram tcp = tcp_segment_for(TO_PEER, 1, {.ports_ = {.source_ = tcp_port(49153), .destination_ = tcp_port(443)}, .sequence_ = tcp_sequence(0xDEADBEEF)}, {});

        //  The header, and the 8 bytes every quote holds.

        const ip_datagram about_echo = icmpv6_error_datagram_for(TO_HOST, PORT_UNREACHABLE, echo.bytes().first(FIXED + 8));
        const ip_datagram about_udp = icmpv6_error_datagram_for(TO_HOST, PORT_UNREACHABLE, udp.bytes().first(FIXED + 8));
        const ip_datagram about_tcp = icmpv6_error_datagram_for(TO_HOST, PORT_UNREACHABLE, tcp.bytes().first(FIXED + 8));
        const icmp_quote::parse_result echo_quote = quote_of(about_echo);
        const icmp_quote::parse_result udp_quote = quote_of(about_udp);
        const icmp_quote::parse_result tcp_quote = quote_of(about_tcp);

        for (const icmp_quote::parse_result &quote : {echo_quote, udp_quote, tcp_quote})
        {
            CHECK_TRUE(quote.has_value());
            CHECK_TRUE(quote->source() == HOST);
            CHECK_TRUE(quote->destination() == PEER);
        }

        CHECK_TRUE(echo_quote->echo_request());
        CHECK_EQUAL(0x5E03, echo_quote->identifier());
        CHECK_EQUAL(42, echo_quote->sequence());
        CHECK_EQUAL(echo.length(), echo_quote->total_length());

        CHECK_FALSE(udp_quote->echo_request());
        CHECK_EQUAL(UDP, udp_quote->protocol());
        CHECK_EQUAL(udp_port(49152), udp_quote->source_port());
        CHECK_EQUAL(udp_port(53), udp_quote->destination_port());
        CHECK_EQUAL(tcp_port(), udp_quote->tcp_source_port());

        CHECK_EQUAL(TCP, tcp_quote->protocol());
        CHECK_EQUAL(tcp_port(49153), tcp_quote->tcp_source_port());
        CHECK_EQUAL(tcp_port(443), tcp_quote->tcp_destination_port());
        CHECK_EQUAL(0xDEADBEEFU, tcp_quote->tcp_sequence_number().value());
        CHECK_EQUAL(udp_port(), tcp_quote->source_port());
    }

    TEST(Icmpv6QuoteTests, AQuoteCutShortOrOfTheOtherFamilyIsRefused)
    {
        using Code = icmp_quote::parse_result_code;

        const ip_datagram ipv6 = udp_datagram_for(TO_PEER, 1, {.source_ = udp_port(49152), .destination_ = udp_port(53)}, byte_view(HELLO));
        const ip_datagram ipv4 = udp_datagram_for(OVER_IPV4, 1, {.source_ = udp_port(49152), .destination_ = udp_port(53)}, ipv6.bytes());

        for (const size_t length : {size_t(0), FIXED - 1, FIXED + 7})
        {
            const ip_datagram error = icmpv6_error_datagram_for(TO_HOST, PORT_UNREACHABLE, ipv6.bytes().first(length));

            CHECK_PARSE_ERROR(Code::TOO_SHORT, icmp_quote::parse(MessageIn(error).value()));
        }

        const ip_datagram ipv4_in_icmpv6 = icmpv6_error_datagram_for(TO_HOST, PORT_UNREACHABLE, ipv4.bytes());
        const ip_datagram ipv6_in_icmp = icmp_error_datagram_for(OVER_IPV4, 1, {.type_ = icmp_message::DESTINATION_UNREACHABLE, .code_ = 3}, ipv6.bytes());

        CHECK_PARSE_ERROR(Code::WRONG_VERSION, icmp_quote::parse(MessageIn(ipv4_in_icmpv6).value()));
        CHECK_PARSE_ERROR(Code::WRONG_VERSION, icmp_quote::parse(icmp_message::parse(ipv4_header::parse(ipv6_in_icmp.bytes()).value()).value()));
    }

    TEST(Icmpv6ErrorRuleTests, AnErrorOrARedirectIsNeverAnswered)
    {
        for (uint32_t type = 0; type <= UINT8_MAX; type++)
        {
            CHECK_EQUAL((type >= 128) && (type != 137), MayAnswer(Message(PEER, HOST, static_cast<uint8_t>(type))));
        }

        //  Nor behind extension headers, the one at fault included, or in a first fragment.

        const minstd::array<uint8_t, 1> unknown_option = {0x80};
        const minstd::array<uint8_t, 8> error = {icmpv6::TIME_EXCEEDED};
        const minstd::array<uint8_t, 8> echo = {icmpv6::ECHO_REQUEST};
        const ipv6_builder behind = ipv6_builder(PEER, HOST).options(ipv6_builder::DESTINATION_OPTIONS, byte_view(unknown_option)).fragment(0, true);

        CHECK_FALSE(MayAnswer(ipv6_builder(behind).payload(ICMPV6, byte_view(error))));
        CHECK_TRUE(MayAnswer(ipv6_builder(behind).payload(ICMPV6, byte_view(echo))));

        //  One that isn't ICMPv6 may start with any byte, and a later fragment may be of anything.

        CHECK_TRUE(MayAnswer(ipv6_builder(PEER, HOST).payload(UDP, byte_view(error))));
        CHECK_TRUE(MayAnswer(ipv6_builder(PEER, HOST).fragment(8, false).payload(ICMPV6, byte_view(error))));
    }

    TEST(Icmpv6ErrorRuleTests, OnlyTwoErrorsAnswerAPacketSentToAGroup)
    {
        constexpr icmp_error_fields TOO_BIG = {.type_ = icmpv6::PACKET_TOO_BIG, .code_ = 0};
        constexpr icmp_error_fields OPTION = {.type_ = icmpv6::PARAMETER_PROBLEM, .code_ = 2};
        constexpr icmp_error_fields HEADER = {.type_ = icmpv6::PARAMETER_PROBLEM, .code_ = 0};
        constexpr icmp_error_fields REASSEMBLY = {.type_ = icmpv6::TIME_EXCEEDED, .code_ = icmpv6::CODE_REASSEMBLY_TIME_EXCEEDED};
        constexpr icmp_error_fields UNREACHABLE_2 = {.type_ = icmpv6::DESTINATION_UNREACHABLE, .code_ = 2};

        const ipv6_builder to_group = ipv6_builder(PEER, ipv6_address::all_nodes()).payload(UDP, byte_view(HELLO));
        const ipv6_builder to_host = ipv6_builder(PEER, HOST).payload(UDP, byte_view(HELLO));

        for (const icmp_error_fields &error : {TOO_BIG, OPTION, HEADER, REASSEMBLY, UNREACHABLE_2, PORT_UNREACHABLE})
        {
            CHECK_TRUE(MayAnswer(to_host, error));
        }

        CHECK_TRUE(MayAnswer(to_group, TOO_BIG));
        CHECK_TRUE(MayAnswer(to_group, OPTION));

        for (const icmp_error_fields &error : {HEADER, REASSEMBLY, UNREACHABLE_2, PORT_UNREACHABLE})
        {
            CHECK_FALSE(MayAnswer(to_group, error));
        }
    }

    TEST(Icmpv6ErrorRuleTests, ASourceThatIsNotOneHostIsNeverAnswered)
    {
        for (const ipv6_address &source : {ipv6_address(), ipv6_address::loopback(), ipv6_address::all_nodes(), ipv6_address(0, 0, 0, 0, 0, 0xFFFF, 0x0A00, 0x0202)})
        {
            CHECK_FALSE(MayAnswer(ipv6_builder(source, HOST).payload(UDP, byte_view(HELLO))));
        }
    }

    TEST(UdpOverIpv6Tests, ADatagramMustHaveAChecksum)
    {
        const auto without_checksum = [](const ip_datagram &datagram, size_t header_length)
        {
            byte_editor<128> edited(datagram.bytes());

            edited.set_be16(header_length + 6, 0);

            return edited;
        };
        const udp_ports ports = {.source_ = udp_port(6000), .destination_ = udp_port(5000)};
        const ip_datagram ipv6 = udp_datagram_for(TO_HOST, 1, ports, byte_view(HELLO));
        const byte_editor<128> bare_ipv6 = without_checksum(ipv6, FIXED);
        const byte_editor<128> bare_ipv4 = without_checksum(udp_datagram_for(OVER_IPV4, 1, ports, byte_view(HELLO)), ipv4_header::SIZE);

        CHECK_TRUE(udp_datagram::parse(PacketIn(ipv6.bytes())).has_value());
        CHECK_PARSE_ERROR(udp_datagram::parse_result_code::BAD_CHECKSUM, udp_datagram::parse(PacketIn(bare_ipv6.bytes())));
        CHECK_TRUE(udp_datagram::parse(ipv4_header::parse(bare_ipv4.bytes()).value()).has_value());
    }
} // namespace
