// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "neighbour_messages.h"

#include <stddef.h>
#include <stdint.h>

#include <array>

#include "icmpv6.h"
#include "ip_datagram.h"
#include "ipv4.h"
#include "ipv6_builder.h"
#include "neighbour_message_builder.h"
#include "net_bytes.h"

namespace
{
    using namespace minimaltcpip;

    using Code = neighbour_message::parse_result_code;

    constexpr uint8_t ICMPV6 = ipv6_header::PROTOCOL_ICMPV6;

    const ipv6_address HOST(0x2001, 0xDB8, 0, 0, 0, 0, 0, 0x15);
    const ipv6_address PEER(0x2001, 0xDB8, 0, 0, 0, 0, 0, 2);
    const ipv6_address REMOTE(0x2001, 0xDB8, 7, 0, 0, 0, 0, 9);
    const ipv6_address HOST_LINK_LOCAL(0xFE80, 0, 0, 0, 0, 0, 0, 1);
    const ipv6_address ROUTER(0xFE80, 0, 0, 0, 0, 0, 0, 2);
    const ipv6_address UNSPECIFIED;
    const mac_address HOST_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x01);
    const mac_address ROUTER_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x02);

    const ipv6_endpoints PEER_TO_HOST = {.source_ = PEER, .destination_ = HOST};
    const ipv6_endpoints ROUTER_TO_HOST = {.source_ = ROUTER, .destination_ = HOST};

    //  Each of these four as another program builds it, checksum included.

    //  Whether anyone has 2001:db8::15, with the nonce 0x010203040506.

    constexpr minstd::array<uint8_t, 72> ADDRESS_CHECK = {
        0x60, 0x00, 0x00, 0x00, 0x00, 0x20, 0x3A, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01, 0xFF, 0x00, 0x00, 0x15, 0x87, 0x00, 0x35, 0xB0, 0x00, 0x00, 0x00, 0x00,
        0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x15,
        0x0E, 0x01, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06};

    //  HOST's answer to PEER.

    constexpr minstd::array<uint8_t, 72> ANSWER = {
        0x60, 0x00, 0x00, 0x00, 0x00, 0x20, 0x3A, 0xFF, 0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x15, 0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x88, 0x00, 0x3B, 0xF7, 0x60, 0x00, 0x00, 0x00,
        0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x15,
        0x02, 0x01, 0x02, 0x54, 0x4E, 0x00, 0x00, 0x01};

    constexpr minstd::array<uint8_t, 56> ROUTERS_ASKED_FOR = {
        0x60, 0x00, 0x00, 0x00, 0x00, 0x10, 0x3A, 0xFF, 0xFE, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xFF, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x85, 0x00, 0x2B, 0xD8, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x01, 0x02, 0x54, 0x4E, 0x00, 0x00, 0x01};

    //  Managed and other configuration, for 1800 s, reachable for 30 s and asked each second, then ROUTER_MAC, an MTU of
    //      1480, 2001:db8:1::/64 for 86400 and 14400 s, and two DNS servers for 600 s.

    constexpr minstd::array<uint8_t, 144> ROUTER_ADVERTISED = {
        0x60, 0x00, 0x00, 0x00, 0x00, 0x68, 0x3A, 0xFF, 0xFE, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xFF, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x86, 0x00, 0x1B, 0x58, 0x40, 0xC0, 0x07, 0x08,
        0x00, 0x00, 0x75, 0x30, 0x00, 0x00, 0x03, 0xE8, 0x01, 0x01, 0x02, 0x54, 0x4E, 0x00, 0x00, 0x02,
        0x05, 0x01, 0x00, 0x00, 0x00, 0x00, 0x05, 0xC8, 0x03, 0x04, 0x40, 0xC0, 0x00, 0x01, 0x51, 0x80,
        0x00, 0x00, 0x38, 0x40, 0x00, 0x00, 0x00, 0x00, 0x20, 0x01, 0x0D, 0xB8, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x19, 0x05, 0x00, 0x00, 0x00, 0x00, 0x02, 0x58,
        0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x53,
        0xFE, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x53};

    using Body = byte_buffer<256>;

    //  A message whose header ends in 'rest', its checksum right.

    ip_datagram Message(uint8_t type, const ipv6_endpoints &endpoints, const Body &body, uint32_t rest = 0)
    {
        return icmpv6_datagram_for(endpoints, {.type_ = type, .rest_ = rest, .hop_limit_ = 255}, body.view());
    }

    Body Bytes(const ipv6_address &first)
    {
        return Body(first.bytes());
    }

    Body Bytes(const ipv6_address &first, const ipv6_address &second)
    {
        Body body(first.bytes());

        body.append(second.bytes());

        return body;
    }

    Body WithOption(Body body, uint8_t type, const mac_address &hardware)
    {
        body.append(type);
        body.append(1);
        body.append(hardware.bytes());

        return body;
    }

    ip_datagram Solicitation(const ipv6_endpoints &endpoints, const ipv6_address &target)
    {
        return Message(icmpv6::NEIGHBOUR_SOLICITATION, endpoints, Bytes(target));
    }

    ip_datagram Advertisement(const ipv6_endpoints &endpoints, const ipv6_address &target, uint32_t flags = 0)
    {
        return Message(icmpv6::NEIGHBOUR_ADVERTISEMENT, endpoints, Bytes(target), flags);
    }

    ip_datagram Redirect(const ipv6_endpoints &endpoints, const ipv6_address &target, const ipv6_address &destination)
    {
        return Message(icmpv6::REDIRECT, endpoints, Bytes(target, destination));
    }

    void CheckReads(const ip_datagram &datagram)
    {
        const neighbour_message::parse_result message = read_neighbour_message(datagram.bytes());

        STRCMP_EQUAL("success", message ? "success" : neighbour_message::to_string(message.error()).data());
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(NeighbourMessageTests)
    {};

    TEST_GROUP(NeighbourMessageRuleTests)
    {};

    TEST_GROUP(RouterAdvertisementTests)
    {};

    TEST_GROUP(NeighbourMessageFuzzTests)
    {};
#pragma GCC diagnostic pop

    TEST(NeighbourMessageTests, AnAddressCheckIsBuiltAndReadAsAnotherHostDoes)
    {
        const ip_datagram datagram = neighbour_solicitation_datagram_for(
            {.source_ = UNSPECIFIED, .target_ = HOST, .source_hardware_ = minstd::nullopt, .nonce_ = 0x010203040506ULL}, HOST.solicited_node());

        CHECK_TRUE(equal_bytes(datagram.bytes(), byte_view(ADDRESS_CHECK)));

        const neighbour_message message = read_neighbour_message(byte_view(ADDRESS_CHECK)).value();
        const neighbour_solicitation asked = message.solicitation().value();

        CHECK_TRUE(asked.source_ == UNSPECIFIED);
        CHECK_TRUE(asked.target_ == HOST);
        CHECK_FALSE(asked.source_hardware_.has_value());
        CHECK_EQUAL(0x010203040506ULL, asked.nonce_.value());
        CHECK_FALSE(message.advertisement() || message.router() || message.redirect());
    }

    TEST(NeighbourMessageTests, ASolicitationGivesItsSendersHardwareAddress)
    {
        const ip_datagram datagram = neighbour_solicitation_datagram_for(
            {.source_ = PEER, .target_ = HOST, .source_hardware_ = ROUTER_MAC, .nonce_ = minstd::nullopt}, HOST);
        const neighbour_solicitation asked = read_neighbour_message(datagram.bytes())->solicitation().value();

        const ip_datagram expected = Message(icmpv6::NEIGHBOUR_SOLICITATION, PEER_TO_HOST, WithOption(Bytes(HOST), 1, ROUTER_MAC));

        CHECK_TRUE(equal_bytes(datagram.bytes(), expected.bytes()));
        CHECK_TRUE(asked.source_ == PEER);
        CHECK_TRUE(asked.source_hardware_ == ROUTER_MAC);
        CHECK_FALSE(asked.nonce_.has_value());
    }

    TEST(NeighbourMessageTests, AnAnswerIsBuiltAndReadAsAnotherHostDoes)
    {
        const ip_datagram datagram = neighbour_advertisement_datagram_for(
            {.source_ = HOST, .target_ = HOST, .target_hardware_ = HOST_MAC, .solicited_ = true, .override_ = true}, PEER);

        CHECK_TRUE(equal_bytes(datagram.bytes(), byte_view(ANSWER)));

        const neighbour_message message = read_neighbour_message(byte_view(ANSWER)).value();
        const neighbour_advertisement told = message.advertisement().value();

        CHECK_TRUE(told.source_ == HOST);
        CHECK_TRUE(told.target_ == HOST);
        CHECK_TRUE(told.target_hardware_ == HOST_MAC);
        CHECK_FALSE(message.solicitation() || message.router() || message.redirect());
    }

    TEST(NeighbourMessageTests, EachFlagOfAnAdvertisementIsItsOwn)
    {
        struct Case
        {
            uint32_t flags_;
            bool router_, solicited_, override_;
        };

        for (const Case &set : {Case{0, false, false, false}, Case{0x80000000, true, false, false}, Case{0x40000000, false, true, false},
                                Case{0x20000000, false, false, true}, Case{0x1FFFFFFF, false, false, false}})
        {
            const ip_datagram datagram = Advertisement(PEER_TO_HOST, PEER, set.flags_);
            const neighbour_advertisement told = read_neighbour_message(datagram.bytes())->advertisement().value();

            CHECK_EQUAL(set.router_, told.router_);
            CHECK_EQUAL(set.solicited_, told.solicited_);
            CHECK_EQUAL(set.override_, told.override_);
            CHECK_FALSE(told.target_hardware_.has_value());

            const ip_datagram built = neighbour_advertisement_datagram_for(
                {.source_ = PEER, .target_ = PEER, .router_ = set.router_, .solicited_ = set.solicited_, .override_ = set.override_}, HOST);

            CHECK_EQUAL(set.flags_ & 0xE0000000, ipv6_header::parse(built.bytes())->upper_layer()->bytes_.be32(4));
        }
    }

    TEST(NeighbourMessageTests, ARouterSolicitationGoesToEveryRouterAndIsNotForAHost)
    {
        const ip_datagram datagram = router_solicitation_datagram_for({.source_ = HOST_LINK_LOCAL, .source_hardware_ = HOST_MAC});
        const ip_datagram unaddressed = router_solicitation_datagram_for({.source_ = UNSPECIFIED, .source_hardware_ = minstd::nullopt});

        CHECK_TRUE(equal_bytes(datagram.bytes(), byte_view(ROUTERS_ASKED_FOR)));
        CHECK_EQUAL(48U, unaddressed.length());
        CHECK_PARSE_ERROR(Code::OTHER_TYPE, read_neighbour_message(byte_view(ROUTERS_ASKED_FOR)));
    }

    TEST(NeighbourMessageTests, ARedirectNamesABetterFirstHop)
    {
        const ip_datagram datagram = Message(icmpv6::REDIRECT, ROUTER_TO_HOST, WithOption(Bytes(HOST_LINK_LOCAL, REMOTE), 2, HOST_MAC));
        const neighbour_message message = read_neighbour_message(datagram.bytes()).value();
        const ipv6_redirect sent = message.redirect().value();

        CHECK_TRUE(sent.router_ == ROUTER);
        CHECK_TRUE(sent.target_ == HOST_LINK_LOCAL);
        CHECK_TRUE(sent.destination_ == REMOTE);
        CHECK_TRUE(sent.target_hardware_ == HOST_MAC);
        CHECK_FALSE(message.solicitation() || message.advertisement() || message.router());
    }

    TEST(NeighbourMessageTests, AnOptionIsReadOnceItIsOneWeKnow)
    {
        const minstd::array<uint8_t, 16> unknown = {200, 2, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
        const minstd::array<uint8_t, 16> too_long = {1, 2, 2, 9, 9, 9, 9, 9, 0, 0, 0, 0, 0, 0, 0, 0};
        Body body = Bytes(HOST);

        body.append(byte_view(unknown));
        body.append(byte_view(too_long));
        body = WithOption(body, 2, HOST_MAC);               //  the target's, which a solicitation has no use for
        body = WithOption(body, 1, ROUTER_MAC);
        body = WithOption(body, 1, HOST_MAC);

        const ip_datagram datagram = Message(icmpv6::NEIGHBOUR_SOLICITATION, PEER_TO_HOST, body);

        CHECK_TRUE(read_neighbour_message(datagram.bytes())->solicitation()->source_hardware_ == ROUTER_MAC);

        //  A group's can't be a host's.

        const ip_datagram group = Message(icmpv6::NEIGHBOUR_SOLICITATION, PEER_TO_HOST, WithOption(Bytes(HOST), 1, mac_address(0x33, 0x33, 0, 0, 0, 1)));

        CHECK_FALSE(read_neighbour_message(group.bytes())->solicitation()->source_hardware_.has_value());
    }

    TEST(NeighbourMessageTests, OptionsThatWereNeverCheckedAreStillReadOnlyToTheirEnd)
    {
        const minstd::array<uint8_t, 16> bytes = {1, 1, 2, 0, 0, 0, 0, 5, 1, 0, 2, 0, 0, 0, 0, 6};
        const neighbour_options no_length{byte_view(bytes)};
        const neighbour_options cut{byte_view(bytes).first(9)};
        uint32_t visited = 0;

        for (const neighbour_options &options : {no_length, cut, neighbour_options(byte_view())})
        {
            options.for_each(1, [&](byte_view)
                             { visited++; });
        }

        CHECK_EQUAL(2U, visited);
        CHECK_FALSE(no_length.are_whole() || cut.are_whole());
        CHECK_TRUE(neighbour_options(byte_view()).are_whole());
        CHECK_TRUE(no_length.hardware(1) == mac_address(2, 0, 0, 0, 0, 5));
    }

    //  255 can't have been forwarded, so everyone off the link is shut out.

    TEST(NeighbourMessageRuleTests, OnlyAWholeMessageFromTheLinkIsRead)
    {
        const ip_datagram good = Solicitation(PEER_TO_HOST, HOST);
        const byte_view message = good.bytes().subview(ipv6_header::SIZE);
        ipv6_builder whole = ipv6_builder(PEER, HOST).payload(ICMPV6, message);
        ipv6_builder fragment = ipv6_builder(PEER, HOST).fragment(0, false).payload(ICMPV6, message);

        whole.set(7, 255);
        CHECK_TRUE(read_neighbour_message(whole.bytes()).has_value());

        whole.set(7, 254);
        CHECK_PARSE_ERROR(Code::BAD_HOP_LIMIT, read_neighbour_message(whole.bytes()));

        fragment.set(7, 255);
        CHECK_PARSE_ERROR(Code::FRAGMENTED, read_neighbour_message(fragment.bytes()));

        const ip_datagram other_code = icmpv6_datagram_for(PEER_TO_HOST, {.type_ = icmpv6::NEIGHBOUR_SOLICITATION, .code_ = 1, .hop_limit_ = 255}, HOST.bytes());

        CHECK_PARSE_ERROR(Code::BAD_CODE, read_neighbour_message(other_code.bytes()));
    }

    TEST(NeighbourMessageRuleTests, AMessageShorterThanItsTypesIsRefused)
    {
        struct Case
        {
            uint8_t type_;
            size_t body_;
        };

        for (const Case &least : {Case{icmpv6::ROUTER_ADVERTISEMENT, 8}, Case{icmpv6::NEIGHBOUR_SOLICITATION, 16}, Case{icmpv6::NEIGHBOUR_ADVERTISEMENT, 16}, Case{icmpv6::REDIRECT, 32}})
        {
            Body body = Bytes(ROUTER, ROUTER);

            body = Body(body.view().first(least.body_));
            CheckReads(Message(least.type_, ROUTER_TO_HOST, body));

            const ip_datagram cut = Message(least.type_, ROUTER_TO_HOST, Body(body.view().first(least.body_ - 1)));

            CHECK_PARSE_ERROR(Code::TOO_SHORT, read_neighbour_message(cut.bytes()));
        }
    }

    TEST(NeighbourMessageRuleTests, AnOptionHasALengthAndEndsWithinTheMessage)
    {
        const minstd::array<uint8_t, 8> no_length = {1, 0, 0, 0, 0, 0, 0, 0};
        const minstd::array<uint8_t, 8> past_the_end = {1, 2, 0, 0, 0, 0, 0, 0};
        const minstd::array<uint8_t, 8> unknown = {200, 1, 0, 0, 0, 0, 0, 0};

        for (const byte_view option : {byte_view(no_length), byte_view(past_the_end), byte_view(unknown).first(7), byte_view(unknown).first(1)})
        {
            Body body = Bytes(HOST);

            body.append(byte_view(unknown));
            CheckReads(Message(icmpv6::NEIGHBOUR_SOLICITATION, PEER_TO_HOST, body));

            body.append(option);

            const ip_datagram datagram = Message(icmpv6::NEIGHBOUR_SOLICITATION, PEER_TO_HOST, body);

            CHECK_PARSE_ERROR(Code::BAD_OPTION, read_neighbour_message(datagram.bytes()));
        }
    }

    TEST(NeighbourMessageRuleTests, ASolicitationsAddressesMustAgree)
    {
        const ipv6_address group = HOST.solicited_node();

        CheckReads(Solicitation(PEER_TO_HOST, HOST));
        CheckReads(Solicitation({.source_ = PEER, .destination_ = group}, HOST));
        CheckReads(Solicitation({.source_ = UNSPECIFIED, .destination_ = group}, HOST));

        //  A check goes to its target's group and names no hardware address, as its sender has none to answer to.

        for (const ip_datagram &bad : {Solicitation(PEER_TO_HOST, ipv6_address::all_nodes()), Solicitation({.source_ = UNSPECIFIED, .destination_ = HOST}, HOST),
                                       Solicitation({.source_ = UNSPECIFIED, .destination_ = ipv6_address::all_nodes()}, HOST),
                                       Message(icmpv6::NEIGHBOUR_SOLICITATION, {.source_ = UNSPECIFIED, .destination_ = group}, WithOption(Bytes(HOST), 1, HOST_MAC))})
        {
            CHECK_PARSE_ERROR(Code::BAD_ADDRESS, read_neighbour_message(bad.bytes()));
        }
    }

    TEST(NeighbourMessageRuleTests, AnAdvertisementsAddressesMustAgree)
    {
        constexpr uint32_t SOLICITED = 0x40000000;
        const ipv6_endpoints to_all = {.source_ = PEER, .destination_ = ipv6_address::all_nodes()};

        CheckReads(Advertisement(PEER_TO_HOST, PEER, SOLICITED));
        CheckReads(Advertisement(to_all, PEER));

        for (const ip_datagram &bad : {Advertisement(to_all, PEER, SOLICITED), Advertisement(PEER_TO_HOST, ipv6_address::all_nodes())})
        {
            CHECK_PARSE_ERROR(Code::BAD_ADDRESS, read_neighbour_message(bad.bytes()));
        }
    }

    TEST(NeighbourMessageRuleTests, ARoutersMessagesComeFromItsLinkLocalAddress)
    {
        CheckReads(router_advertisement_builder(ROUTER).datagram());
        CheckReads(Redirect(ROUTER_TO_HOST, HOST_LINK_LOCAL, REMOTE));
        CheckReads(Redirect(ROUTER_TO_HOST, REMOTE, REMOTE));           //  it is on the link

        for (const ip_datagram &bad : {router_advertisement_builder(PEER).datagram(), Redirect(PEER_TO_HOST, HOST_LINK_LOCAL, REMOTE), Redirect(ROUTER_TO_HOST, PEER, REMOTE),
                                       Redirect(ROUTER_TO_HOST, HOST_LINK_LOCAL, ipv6_address::all_nodes())})
        {
            CHECK_PARSE_ERROR(Code::BAD_ADDRESS, read_neighbour_message(bad.bytes()));
        }
    }

    TEST(NeighbourMessageRuleTests, AnyOtherTypeIsSomeoneElses)
    {
        for (const uint8_t type : {1, 2, 3, 4, 128, 129, 130, 132, 133, 138, 143, 255})
        {
            const ip_datagram datagram = Message(type, PEER_TO_HOST, Bytes(HOST));

            CHECK_PARSE_ERROR(Code::OTHER_TYPE, read_neighbour_message(datagram.bytes()));
        }

        //  IPv4 has other uses for these numbers.

        const ip_datagram ipv4 = icmp_echo_datagram_for({.source_ = ipv4_address(10, 0, 2, 2), .destination_ = ipv4_address(10, 0, 2, 15)}, 1,
                                                        {.type_ = icmpv6::NEIGHBOUR_SOLICITATION, .identifier_ = 1, .sequence_ = 1}, HOST.bytes());
        const ip_packet packet = ipv4_header::parse(ipv4.bytes()).value();

        CHECK_PARSE_ERROR(Code::OTHER_TYPE, neighbour_message::parse(packet, icmp_message::parse(packet).value()));
    }

    TEST(NeighbourMessageRuleTests, EveryResultHasAName)
    {
        for (const Code code : {Code::SUCCESS, Code::OTHER_TYPE, Code::BAD_HOP_LIMIT, Code::BAD_CODE, Code::FRAGMENTED, Code::TOO_SHORT, Code::BAD_OPTION, Code::BAD_ADDRESS})
        {
            CHECK_FALSE(neighbour_message::to_string(code) == neighbour_message::to_string(static_cast<Code>(99)));
        }
    }

    TEST(RouterAdvertisementTests, ReadsAsAnotherRouterBuildsIt)
    {
        const ipv6_address first_server(0x2001, 0xDB8, 0, 0, 0, 0, 0, 0x53);
        const ipv6_address second_server(0xFE80, 0, 0, 0, 0, 0, 0, 0x53);
        const ipv6_prefix network = {.ip_address_ = ipv6_address(0x2001, 0xDB8, 1, 0, 0, 0, 0, 0), .length_ = 64};
        const neighbour_message message = read_neighbour_message(byte_view(ROUTER_ADVERTISED)).value();
        const router_advertisement advertised = message.router().value();

        CHECK_FALSE(message.solicitation() || message.advertisement() || message.redirect());
        CHECK_TRUE(advertised.router() == ROUTER);
        CHECK_TRUE(advertised.lifetime() == 1800s);
        CHECK_TRUE(advertised.managed());
        CHECK_TRUE(advertised.other_configuration());
        CHECK_EQUAL(milliseconds(30000), advertised.reachable_time());
        CHECK_EQUAL(milliseconds(1000), advertised.retransmit_interval());
        CHECK_TRUE(advertised.source_hardware() == ROUTER_MAC);
        CHECK_TRUE(advertised.mtu() == 1480U);

        uint32_t prefixes = 0;
        uint32_t servers = 0;

        advertised.for_each_prefix([&](const advertised_prefix &prefix)
                                   {
                                       prefixes++;
                                       CHECK_TRUE(prefix.prefix_.ip_address_ == network.ip_address_);
                                       CHECK_EQUAL(64U, prefix.prefix_.length_);
                                       CHECK_TRUE(prefix.on_link_);
                                       CHECK_TRUE(prefix.autonomous_);
                                       CHECK_TRUE(prefix.lifetimes_.valid_ == 86400s);
                                       CHECK_TRUE(prefix.lifetimes_.preferred_ == 14400s);
                                   });
        advertised.for_each_dns_server([&](const advertised_dns_server &server)
                                       {
                                           CHECK_TRUE(server.ip_address_ == ((servers == 0) ? first_server : second_server));
                                           CHECK_TRUE(server.lifetime_ == 600s);
                                           servers++;
                                       });

        CHECK_EQUAL(1U, prefixes);
        CHECK_EQUAL(2U, servers);

        //  As this library's tests build them from here on.

        const ip_datagram built = router_advertisement_builder(ROUTER)
                                      .flags(router_advertisement_builder::MANAGED | router_advertisement_builder::OTHER_CONFIGURATION)
                                      .timing(30000ms, 1000ms)
                                      .hardware(ROUTER_MAC)
                                      .mtu(1480)
                                      .prefix(network, {.valid_ = 86400s, .preferred_ = 14400s})
                                      .dns_servers({first_server, second_server}, 600s)
                                      .datagram();

        CHECK_TRUE(equal_bytes(built.bytes(), byte_view(ROUTER_ADVERTISED)));
    }

    TEST(RouterAdvertisementTests, SaysNothingOfWhatItLeavesOut)
    {
        const ip_datagram datagram = router_advertisement_builder(ROUTER).lifetime(0s).datagram();
        const router_advertisement advertised = read_neighbour_message(datagram.bytes())->router().value();
        uint32_t options = 0;

        advertised.for_each_prefix([&](const advertised_prefix &)
                                   { options++; });
        advertised.for_each_dns_server([&](const advertised_dns_server &)
                                       { options++; });

        CHECK_EQUAL(0U, options);
        CHECK_TRUE(advertised.lifetime() == 0s);
        CHECK_FALSE(advertised.managed());
        CHECK_FALSE(advertised.other_configuration());
        CHECK_FALSE(advertised.source_hardware().has_value());
        CHECK_FALSE(advertised.mtu().has_value());
    }

    TEST(RouterAdvertisementTests, EveryNumberIsReadWhole)
    {
        const ip_datagram datagram = router_advertisement_builder(ROUTER).lifetime(65535s).timing(4294967295ms, 4294967294ms).mtu(0x12345678).datagram();
        const router_advertisement advertised = read_neighbour_message(datagram.bytes())->router().value();

        CHECK_TRUE(advertised.lifetime() == 65535s);
        CHECK_EQUAL(milliseconds(4294967295), advertised.reachable_time());
        CHECK_EQUAL(milliseconds(4294967294), advertised.retransmit_interval());
        CHECK_EQUAL(0x12345678U, advertised.mtu().value());
    }

    TEST(RouterAdvertisementTests, EachFlagIsItsOwn)
    {
        for (const bool managed : {false, true})
        {
            const ip_datagram datagram = router_advertisement_builder(ROUTER)
                                             .flags(managed ? router_advertisement_builder::MANAGED : router_advertisement_builder::OTHER_CONFIGURATION)
                                             .prefix({.ip_address_ = HOST, .length_ = 64}, {}, managed ? router_advertisement_builder::ON_LINK : router_advertisement_builder::AUTONOMOUS)
                                             .datagram();
            const router_advertisement advertised = read_neighbour_message(datagram.bytes())->router().value();

            CHECK_EQUAL(managed, advertised.managed());
            CHECK_EQUAL(!managed, advertised.other_configuration());

            advertised.for_each_prefix([&](const advertised_prefix &prefix)
                                       {
                                           CHECK_EQUAL(managed, prefix.on_link_);
                                           CHECK_EQUAL(!managed, prefix.autonomous_);
                                       });
        }
    }

    TEST(RouterAdvertisementTests, EveryPrefixIsGivenWithoutTheBitsPastItsLength)
    {
        router_advertisement_builder builder(ROUTER);

        for (const uint32_t length : {0U, 63U, 64U, 128U, 129U, 255U})
        {
            builder.prefix({.ip_address_ = ipv6_address(0x2001, 0xDB8, 1, 3, 0, 0, 0, 9), .length_ = length});
        }

        const minstd::array<uint8_t, 8> cut_short = {3, 1, 64, 0xC0, 0, 0, 0, 0};
        const ip_datagram datagram = builder.option(byte_view(cut_short)).datagram();
        const ipv6_address networks[] = {ipv6_address(), ipv6_address(0x2001, 0xDB8, 1, 2, 0, 0, 0, 0), ipv6_address(0x2001, 0xDB8, 1, 3, 0, 0, 0, 0),
                                         ipv6_address(0x2001, 0xDB8, 1, 3, 0, 0, 0, 9)};
        uint32_t given = 0;

        read_neighbour_message(datagram.bytes())->router()->for_each_prefix([&](const advertised_prefix &prefix)
                                                                           {
                                                                               CHECK_TRUE(given < 4);
                                                                               CHECK_TRUE(prefix.prefix_.ip_address_ == networks[given]);
                                                                               given++;
                                                                           });

        CHECK_EQUAL(4U, given);
    }

    TEST(RouterAdvertisementTests, EveryWholeDnsServerOfEachOptionIsGiven)
    {
        const minstd::array<uint8_t, 16> half_a_server = {25, 2, 0, 0, 0, 0, 0, 9, 0x20, 0x01, 0, 0, 0, 0, 0, 0};
        const ip_datagram datagram = router_advertisement_builder(ROUTER).dns_servers({HOST}, 5s).option(byte_view(half_a_server)).dns_servers({PEER, REMOTE}).datagram();
        const ipv6_address servers[] = {HOST, PEER, REMOTE};
        uint32_t given = 0;

        read_neighbour_message(datagram.bytes())->router()->for_each_dns_server([&](const advertised_dns_server &server)
                                                                               {
                                                                                   CHECK_TRUE(given < 3);
                                                                                   CHECK_TRUE(server.ip_address_ == servers[given]);
                                                                                   CHECK_TRUE(server.lifetime_ == ((given == 0) ? 5s : INFINITE_LIFETIME));
                                                                                   given++;
                                                                               });

        CHECK_EQUAL(3U, given);
    }

    TEST(RouterAdvertisementTests, AnInfiniteLifetimeNeverEnds)
    {
        CHECK_EQUAL(At(7000), lifetime_end(At(0), 7s));
        CHECK_EQUAL(At(5 + 4294967294000), lifetime_end(At(5), INFINITE_LIFETIME - 1s));
        CHECK_EQUAL(NO_DEADLINE, lifetime_end(At(5), INFINITE_LIFETIME));
    }

    //  Random bytes after each type's header, their checksum right.  What must hold: nothing is read past the message,
    //      which ASan sees, and whatever is read is of its type alone.

    TEST(NeighbourMessageFuzzTests, NoMessageIsReadPastItsEnd)
    {
        constexpr uint32_t MESSAGES = 50000;

        uint32_t state = 0x2545F491;
        uint32_t read = 0;
        uint32_t options = 0;

        const auto below = [&state](uint32_t limit)
        {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;

            return state % limit;
        };

        for (uint32_t i = 0; i < MESSAGES; i++)
        {
            Body body = Bytes(ROUTER, ROUTER);

            body = Body(body.view().first(8 + (8 * below(4))));

            for (uint32_t left = below(5); left > 0; left--)
            {
                const uint32_t length = below(6);

                body.append(static_cast<uint8_t>((below(2) == 0) ? 25 : below(6)));
                body.append(static_cast<uint8_t>(length));

                for (uint32_t byte = 2; byte < (length * 8) - ((below(8) == 0) ? 3 : 0); byte++)
                {
                    body.append(static_cast<uint8_t>(below(256)));
                }
            }

            const ip_datagram datagram = Message(static_cast<uint8_t>(134 + below(4)), ROUTER_TO_HOST, body, state);

            if (const neighbour_message::parse_result message = read_neighbour_message(datagram.bytes()))
            {
                const uint32_t kinds = (message->solicitation() ? 1 : 0) + (message->advertisement() ? 1 : 0) + (message->router() ? 1 : 0) + (message->redirect() ? 1 : 0);

                read++;
                CHECK_EQUAL(1U, kinds);

                if (const minstd::optional<router_advertisement> advertised = message->router())
                {
                    advertised->for_each_prefix([&](const advertised_prefix &prefix)
                                                {
                                                    options++;
                                                    CHECK_TRUE(prefix.prefix_.length_ <= ipv6_address::BITS);
                                                });
                    advertised->for_each_dns_server([&](const advertised_dns_server &)
                                                    { options++; });
                }
            }
        }

        CHECK_TRUE(read > MESSAGES / 20);
        CHECK_TRUE(options > MESSAGES / 100);
    }
} // namespace
