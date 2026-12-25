// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "frame_classifier.h"

#include <stddef.h>
#include <stdint.h>

#include <array>

#include "icmpv6.h"
#include "ip_reassembly.h"
#include "ipv6_builder.h"
#include "ipv6_configuration.h"
#include "mld_query_builder.h"
#include "neighbour_message_builder.h"
#include "neighbour_messages.h"

namespace
{
    using namespace minimaltcpip;

    using Counter = stack_counters;
    using ReplyKind = immediate_reply::reply_kind;

    constexpr uint32_t BINDING = 0;
    constexpr uint32_t OTHER_BINDING = 1;
    constexpr uint32_t MTU = 1500;
    constexpr uint32_t IPV4_MTU = 576;

    constexpr uint8_t ICMPV6 = ipv6_header::PROTOCOL_ICMPV6;
    constexpr uint8_t UDP = ipv4_header::PROTOCOL_UDP;

    const ipv6_address HOST(0x2001, 0xDB8, 0, 0, 0, 0, 0, 0x15);
    const ipv6_address LINK_LOCAL(0xFE80, 0, 0, 0, 0x0254, 0x4EFF, 0xFE00, 1);
    const ipv6_address TENTATIVE(0x2001, 0xDB8, 0, 0, 0, 0, 0xAB, 0xCDEF);
    const ipv6_address OTHER_HOST(0x2001, 0xDB8, 7, 0, 0, 0, 0, 9);        //  ours, on OTHER_BINDING
    const ipv6_address PEER(0x2001, 0xDB8, 0, 0, 0, 0, 0, 2);
    const ipv6_address STRANGER(0x2001, 0xDB8, 0, 0, 0, 0, 0, 0x77);
    const mac_address HOST_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x01);
    const mac_address PEER_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x02);

    const link_addresses TO_US = {.source_ = PEER_MAC, .destination_ = HOST_MAC};
    const ipv6_endpoints PEER_TO_HOST = {.source_ = PEER, .destination_ = HOST};
    const ipv6_endpoints HOST_TO_PEER = {.source_ = HOST, .destination_ = PEER};

    constexpr minstd::array<uint8_t, 12> DATA = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};

    ipv6_configurations Configurations()
    {
        ipv6_configurations configurations;

        configurations[BINDING].addresses_[0] = {.ip_address_ = LINK_LOCAL, .usable_ = true};
        configurations[BINDING].addresses_[1] = {.ip_address_ = TENTATIVE, .usable_ = false};
        configurations[BINDING].addresses_[2] = {.ip_address_ = HOST, .usable_ = true};
        configurations[OTHER_BINDING].addresses_[0] = {.ip_address_ = OTHER_HOST, .usable_ = true};

        return configurations;
    }

    const ipv6_configurations IPV6_ON = Configurations();

    classify_context Context(const ipv6_configurations &configurations = IPV6_ON, uint32_t mtu = MTU, uint32_t binding = BINDING)
    {
        return {.binding_ = binding, .hardware_ = HOST_MAC, .mtu_ = IPV4_MTU, .configurations_ = {}, .ipv6_configurations_ = configurations, .ipv6_mtu_ = mtu};
    }

    //  That exactly these counters are counted.  A failure names the counter.

    template <typename... COUNTERS>
    void CheckCounts(const counter_set &counts, COUNTERS... expected)
    {
        counter_set wanted;

        (wanted.add(expected), ...);

        for (uint32_t i = 0; i < stack_statistics::SIZE; i++)
        {
            const Counter which = static_cast<Counter>(i);

            CHECK_EQUAL_TEXT(wanted.contains(which), counts.contains(which), stack_statistics::describe(which).name_.data());
        }
    }

    void CheckDisposition(disposition expected, const classification &decided)
    {
        CHECK_EQUAL(static_cast<int>(expected), static_cast<int>(decided.action()));
    }

    void CheckError(const minstd::optional<immediate_reply> &reply, uint8_t type, uint8_t code, uint32_t parameter, byte_view quote)
    {
        CHECK_TRUE(reply.has_value());
        CHECK_EQUAL(static_cast<int>(ReplyKind::ICMP_ERROR), static_cast<int>(reply->kind()));
        CHECK_EQUAL(type, reply->error().type_);
        CHECK_EQUAL(code, reply->error().code_);
        CHECK_EQUAL(parameter, reply->error().parameter_);
        CHECK_TRUE(equal_bytes(reply->data(), quote));
    }

    ethernet_frame FrameOf(const ipv6_builder &packet, const mac_address &destination = HOST_MAC)
    {
        return ethernet_frame({.source_ = PEER_MAC, .destination_ = destination}, ethernet_header::ETHERTYPE_IPV6, packet.bytes());
    }

    ip_datagram UdpDatagram(const ipv6_endpoints &endpoints = PEER_TO_HOST)
    {
        return udp_datagram_for(endpoints, 0, {.source_ = udp_port(9000), .destination_ = udp_port(5000)}, byte_view(DATA));
    }

    ethernet_frame UdpFrame(const ipv6_endpoints &endpoints, const mac_address &destination = HOST_MAC)
    {
        return UdpDatagram(endpoints).to_frame({.source_ = PEER_MAC, .destination_ = destination});
    }

    ip_datagram Solicitation(const ipv6_endpoints &endpoints, const ipv6_address &target = HOST)
    {
        return neighbour_solicitation_datagram_for({.source_ = endpoints.source_, .target_ = target, .source_hardware_ = minstd::nullopt, .nonce_ = minstd::nullopt},
                                                   endpoints.destination_);
    }

    //  UDP from PEER to HOST, without its IPv6 header.

    byte_buffer<64> UdpBytes()
    {
        const ip_datagram datagram = UdpDatagram();

        return byte_buffer<64>(datagram.bytes().subview(ipv6_header::SIZE));
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(Ipv6ConfigurationTests)
    {};

    TEST_GROUP(FrameClassifierIpv6Tests)
    {
        const classify_context context = Context();
    };

    TEST_GROUP(FrameClassifierIcmpv6Tests)
    {
        const classify_context context = Context();
    };

    TEST_GROUP(FrameClassifierNeighbourTests)
    {
        const classify_context context = Context();
    };

    TEST_GROUP(FrameClassifierListenerQueryTests)
    {
        const classify_context context = Context();
        const ipv6_address router{0xFE80, 0, 0, 0, 0, 0, 0, 2};
    };

    TEST_GROUP(FrameClassifierIpv6FuzzTests)
    {
        const classify_context context = Context();
    };
#pragma GCC diagnostic pop

    TEST(Ipv6ConfigurationTests, EqualsOneWithTheSameAddressesAsUsable)
    {
        ipv6_configuration first;
        ipv6_configuration second;

        CHECK_TRUE(first == second);

        first.addresses_[1] = {.ip_address_ = HOST, .usable_ = false};
        CHECK_FALSE(first == second);

        second.addresses_[1] = {.ip_address_ = HOST, .usable_ = true};
        CHECK_FALSE(first == second);

        first.addresses_[1].usable_ = true;
        CHECK_TRUE(first == second);
    }

    TEST(Ipv6ConfigurationTests, IsOnWithAnyAddressAndHasOnlyUsableOnes)
    {
        const ipv6_configuration &ours = IPV6_ON[BINDING];

        CHECK_FALSE(ipv6_configuration().is_on());
        CHECK_FALSE(ipv6_configuration().has(ipv6_address()));
        CHECK_TRUE(ours.is_on());
        CHECK_TRUE(ours.has(HOST));
        CHECK_TRUE(ours.has(LINK_LOCAL));
        CHECK_FALSE(ours.has(TENTATIVE));
        CHECK_FALSE(ours.has(OTHER_HOST));
        CHECK_FALSE(ours.has(ipv6_address()));

        //  From the moment an address is being checked.

        ipv6_configuration starting;

        starting.addresses_[1].ip_address_ = LINK_LOCAL;
        CHECK_TRUE(starting.is_on());
        CHECK_FALSE(starting.receives(LINK_LOCAL));
        CHECK_TRUE(starting.receives(LINK_LOCAL.solicited_node()));
    }

    TEST(Ipv6ConfigurationTests, ReceivesItsAddressesAndTheirGroups)
    {
        const ipv6_configuration &ours = IPV6_ON[BINDING];

        for (const ipv6_address &destination : {HOST, LINK_LOCAL, ipv6_address::all_nodes(), HOST.solicited_node(), LINK_LOCAL.solicited_node(), TENTATIVE.solicited_node()})
        {
            CHECK_TRUE(ours.receives(destination));
        }

        for (const ipv6_address &destination : {TENTATIVE, OTHER_HOST, STRANGER, ipv6_address(), ipv6_address::all_routers(), STRANGER.solicited_node(), ipv6_address().solicited_node()})
        {
            CHECK_FALSE(ours.receives(destination));
        }

        CHECK_FALSE(ipv6_configuration().receives(ipv6_address::all_nodes()));
    }

    TEST(FrameClassifierIpv6Tests, WithIpv6OffEveryFrameIsDroppedAsBefore)
    {
        const ethernet_frame to_us = UdpFrame(PEER_TO_HOST);
        const ethernet_frame to_all = UdpFrame({.source_ = PEER, .destination_ = ipv6_address::all_nodes()}, ipv6_address::all_nodes().multicast_hardware());

        for (const classify_context &off : {Context(NO_IPV6), Context(IPV6_ON, MTU, network_stack_limits::MAX_NETWORK_INTERFACE_BINDINGS)})
        {
            const classification from_us = frame_classifier::classify(off, to_us);
            const classification from_all = frame_classifier::classify(off, to_all);

            CheckDisposition(disposition::DROP, from_us);
            CheckCounts(from_us.counts(), Counter::FRAMES_RECEIVED, Counter::UNKNOWN_ETHERTYPES);
            CheckDisposition(disposition::DROP, from_all);
            CheckCounts(from_all.counts(), Counter::FRAMES_RECEIVED, Counter::FRAMES_NOT_FOR_US);
        }
    }

    TEST(FrameClassifierIpv6Tests, AFrameToUsOrToAnIpv6GroupIsTaken)
    {
        const ipv6_endpoints to_all = {.source_ = PEER, .destination_ = ipv6_address::all_nodes()};

        for (const ethernet_frame &frame : {UdpFrame(PEER_TO_HOST), UdpFrame(to_all, ipv6_address::all_nodes().multicast_hardware()), UdpFrame(to_all)})
        {
            const classification decided = frame_classifier::classify(context, frame);

            CheckDisposition(disposition::DISPATCH, decided);
            CheckCounts(decided.counts(), Counter::FRAMES_RECEIVED, Counter::IP_RECEIVED, Counter::UDP_RECEIVED);
        }

        for (const mac_address &destination : {PEER_MAC, mac_address(0x33, 0x32, 0, 0, 0, 1), mac_address(0x01, 0, 0x5E, 0, 0, 1)})
        {
            CheckCounts(frame_classifier::classify(context, UdpFrame(to_all, destination)).counts(), Counter::FRAMES_RECEIVED, Counter::FRAMES_NOT_FOR_US);
        }

        //  Only for IPv6: another protocol has no business at these addresses.

        const ethernet_frame arp({.source_ = PEER_MAC, .destination_ = mac_address(0x33, 0x33, 0, 0, 0, 1)}, ethernet_header::ETHERTYPE_ARP, byte_view(DATA));

        CheckCounts(frame_classifier::classify(context, arp).counts(), Counter::FRAMES_RECEIVED, Counter::FRAMES_NOT_FOR_US);
    }

    TEST(FrameClassifierIpv6Tests, OnlyOurAddressesAndGroupsAreForUs)
    {
        for (const ipv6_address &destination : {STRANGER, TENTATIVE, OTHER_HOST, ipv6_address::all_routers()})
        {
            const classification decided = frame_classifier::classify_ipv6(context, UdpFrame({.source_ = PEER, .destination_ = destination}), false);

            CheckDisposition(disposition::DROP, decided);
            CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::IP_NOT_FOR_US);
        }

        //  Nor our own address in a frame to a whole link.

        const classification to_group = frame_classifier::classify(context, UdpFrame(PEER_TO_HOST, ipv6_address::all_nodes().multicast_hardware()));
        const classification to_every = frame_classifier::classify(context, UdpFrame(PEER_TO_HOST, ETHERNET_BROADCAST));

        CheckCounts(to_group.counts(), Counter::FRAMES_RECEIVED, Counter::IP_RECEIVED, Counter::IP_NOT_FOR_US);
        CheckCounts(to_every.counts(), Counter::FRAMES_RECEIVED, Counter::IP_RECEIVED, Counter::IP_NOT_FOR_US);
    }

    TEST(FrameClassifierIpv6Tests, ASourceThatCannotBeAnotherHostIsMalformed)
    {
        for (const ipv6_address &source : {HOST, LINK_LOCAL, OTHER_HOST, ipv6_address(), ipv6_address::loopback(), ipv6_address::all_nodes()})
        {
            CheckCounts(frame_classifier::classify_ipv6(context, UdpFrame({.source_ = source, .destination_ = HOST}), false).counts(), Counter::IP_RECEIVED, Counter::IP_MALFORMED);
        }

        //  Whoever answers for an address we are still checking has it.

        CheckDisposition(disposition::DISPATCH, frame_classifier::classify_ipv6(context, UdpFrame({.source_ = TENTATIVE, .destination_ = HOST}), false));

        const ethernet_frame not_ipv6(TO_US, ethernet_header::ETHERTYPE_IPV6, byte_view(DATA));

        CheckCounts(frame_classifier::classify_ipv6(context, not_ipv6, false).counts(), Counter::IP_RECEIVED, Counter::IP_MALFORMED);
    }

    TEST(FrameClassifierIpv6Tests, ADatagramIsDispatchedByItsPortAndRefusedIfUnclaimed)
    {
        const ip_datagram datagram = UdpDatagram();
        const ethernet_frame frame = datagram.to_frame(TO_US);
        const classification decided = frame_classifier::classify_ipv6(context, frame, false);

        CheckDisposition(disposition::DISPATCH, decided);
        CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::UDP_RECEIVED);
        CHECK_TRUE(decided.key() == dispatch_key::for_udp(udp_port(5000), interface_set::only(BINDING)));
        CHECK_TRUE(decided.parsed().ip_->source() == PEER);
        CHECK_TRUE(decided.parsed().ip_->destination() == HOST);
        CHECK_TRUE(equal_bytes(decided.parsed().udp_->payload(), byte_view(DATA)));
        CheckError(decided.reply_if_unclaimed(), icmpv6::DESTINATION_UNREACHABLE, icmpv6::CODE_PORT_UNREACHABLE, 0, datagram.bytes());
    }

    TEST(FrameClassifierIpv6Tests, ASegmentIsDispatchedByItsConnectionAndOneToAGroupDropped)
    {
        const auto segment = [](const ipv6_endpoints &endpoints)
        {
            return tcp_segment_for(endpoints, 0, {.ports_ = {.source_ = tcp_port(40000), .destination_ = tcp_port(80)}, .control_ = {.syn_ = true}}, {}).to_frame(TO_US);
        };
        const ethernet_frame frame = segment(PEER_TO_HOST);
        const classification decided = frame_classifier::classify_ipv6(context, frame, false);
        const tcp_endpoints connection = {.local_ = {.ip_address_ = HOST, .port_ = tcp_port(80)}, .remote_ = {.ip_address_ = PEER, .port_ = tcp_port(40000)}};

        CheckDisposition(disposition::DISPATCH, decided);
        CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::TCP_RECEIVED);
        CHECK_TRUE(decided.key() == dispatch_key::for_tcp(connection, interface_set::only(BINDING)));
        CHECK_EQUAL(static_cast<int>(ReplyKind::TCP_RESET), static_cast<int>(decided.reply_if_unclaimed()->kind()));
        CHECK_TRUE(decided.reply_if_unclaimed()->addresses() == HOST_TO_PEER);

        const classification to_group = frame_classifier::classify_ipv6(context, segment({.source_ = PEER, .destination_ = ipv6_address::all_nodes()}), true);

        CheckDisposition(disposition::DROP, to_group);
        CheckCounts(to_group.counts(), Counter::IP_RECEIVED, Counter::TCP_RECEIVED);
    }

    TEST(FrameClassifierIpv6Tests, AProblemWithAHeaderIsReportedWithWhereItIs)
    {
        const minstd::array<uint8_t, 1> unknown_option = {0x80};
        const ipv6_builder unknown_protocol = ipv6_builder(PEER, HOST).options(ipv6_builder::HOP_BY_HOP).payload(253, byte_view(DATA));
        const ipv6_builder bad_option = ipv6_builder(PEER, HOST).options(ipv6_builder::HOP_BY_HOP, byte_view(unknown_option)).payload(UDP, byte_view(DATA));
        const ethernet_frame first = FrameOf(unknown_protocol);
        const ethernet_frame second = FrameOf(bad_option);
        const classification by_protocol = frame_classifier::classify_ipv6(context, first, false);
        const classification by_option = frame_classifier::classify_ipv6(context, second, false);

        CheckDisposition(disposition::REPLY, by_protocol);
        CheckCounts(by_protocol.counts(), Counter::IP_RECEIVED, Counter::IP_UNKNOWN_PROTOCOLS);
        CheckError(by_protocol.reply_now(), icmpv6::PARAMETER_PROBLEM, 1, ipv6_header::SIZE, unknown_protocol.bytes());

        CheckDisposition(disposition::REPLY, by_option);
        CheckCounts(by_option.counts(), Counter::IP_RECEIVED, Counter::IP_MALFORMED);
        CheckError(by_option.reply_now(), icmpv6::PARAMETER_PROBLEM, 2, ipv6_header::SIZE + 2, bad_option.bytes());
    }

    TEST(FrameClassifierIpv6Tests, AnErrorIsGivenTheWholePacketItIsAbout)
    {
        byte_buffer<1400> data;

        data.append_zeros(1400);

        const ipv6_builder packet = ipv6_builder(PEER, HOST).payload(253, data.view());
        const ethernet_frame frame = FrameOf(packet);

        CheckError(frame_classifier::classify_ipv6(context, frame, false).reply_now(), icmpv6::PARAMETER_PROBLEM, 1, 6, packet.bytes());

        const ip_datagram datagram = udp_datagram_for(PEER_TO_HOST, 0, {.source_ = udp_port(9000), .destination_ = udp_port(5000)}, data.view());
        const ethernet_frame udp = datagram.to_frame(TO_US);

        CheckError(frame_classifier::classify_ipv6(context, udp, false).reply_if_unclaimed(), icmpv6::DESTINATION_UNREACHABLE, 4, 0, datagram.bytes());
    }

    TEST(FrameClassifierIpv6Tests, APacketNotToBeAnsweredIsDropped)
    {
        const minstd::array<uint8_t, 1> refusing_option = {0x40};
        const classification refused =
            frame_classifier::classify_ipv6(context, FrameOf(ipv6_builder(PEER, HOST).options(ipv6_builder::DESTINATION_OPTIONS, byte_view(refusing_option)).payload(UDP, byte_view(DATA))), false);
        const classification nothing = frame_classifier::classify_ipv6(context, FrameOf(ipv6_builder(PEER, HOST)), false);

        CheckDisposition(disposition::DROP, refused);
        CheckCounts(refused.counts(), Counter::IP_RECEIVED, Counter::IP_MALFORMED);
        CheckDisposition(disposition::DROP, nothing);
        CheckCounts(nothing.counts(), Counter::IP_RECEIVED);
    }

    TEST(FrameClassifierIpv6Tests, AFragmentIsReassembledAndThenClassifiedWithoutCountingItAgain)
    {
        const byte_buffer<64> udp = UdpBytes();
        const ethernet_frame frames[] = {FrameOf(ipv6_builder(PEER, HOST).fragment(0, true, 99).payload(UDP, udp.view().first(16))),
                                         FrameOf(ipv6_builder(PEER, HOST).fragment(16, false, 99).payload(UDP, udp.view().subview(16)))};
        ip_reassembler reassembler;
        ip_reassembler::add_result whole = minstd::unexpected(ip_reassembler::add_result_code::INCOMPLETE);

        for (const ethernet_frame &frame : frames)
        {
            const classification decided = frame_classifier::classify_ipv6(context, frame, false);

            CheckDisposition(disposition::REASSEMBLE, decided);
            CheckCounts(decided.counts(), Counter::IP_RECEIVED);
            CHECK_EQUAL(99, decided.parsed().fragment_->identification());

            whole = reassembler.add(BINDING, *decided.parsed().fragment_, At(0));
        }

        CHECK_TRUE(whole.has_value());

        const classification decided = frame_classifier::classify_ipv6_packet(context, ipv6_header::parse(*whole).value());

        CheckDisposition(disposition::DISPATCH, decided);
        CheckCounts(decided.counts(), Counter::UDP_RECEIVED);
        CHECK_TRUE(equal_bytes(decided.parsed().udp_->payload(), byte_view(DATA)));
    }

    TEST(FrameClassifierIcmpv6Tests, AnEchoRequestIsAnsweredWithAllItsData)
    {
        const ethernet_frame frame = icmpv6_echo_datagram_for(PEER_TO_HOST, {.type_ = icmpv6::ECHO_REQUEST, .identifier_ = 0x1234, .sequence_ = 9}, byte_view(DATA)).to_frame(TO_US);
        const classification decided = frame_classifier::classify_ipv6(context, frame, false);

        CheckDisposition(disposition::REPLY, decided);
        CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::ICMP_RECEIVED, Counter::ICMP_ECHOES_ANSWERED);

        const immediate_reply &reply = *decided.reply_now();

        CHECK_EQUAL(static_cast<int>(ReplyKind::ECHO_REPLY), static_cast<int>(reply.kind()));
        CHECK_TRUE(reply.addresses() == HOST_TO_PEER);
        CHECK_EQUAL(icmpv6::ECHO_REPLY, reply.echo().type_);
        CHECK_EQUAL(0x1234, reply.echo().identifier_);
        CHECK_EQUAL(9, reply.echo().sequence_);
        CHECK_TRUE(equal_bytes(reply.data(), byte_view(DATA)));
    }

    TEST(FrameClassifierIcmpv6Tests, AnEchoRequestToAGroupOrTooLongToAnswerIsNot)
    {
        const auto request = [](const ipv6_address &destination, size_t length)
        {
            byte_buffer<1500> data;

            data.append_zeros(length);

            return icmpv6_echo_datagram_for({.source_ = PEER, .destination_ = destination}, {.type_ = icmpv6::ECHO_REQUEST, .identifier_ = 1, .sequence_ = 1}, data.view()).to_frame(TO_US);
        };

        const classification to_group = frame_classifier::classify_ipv6(context, request(ipv6_address::all_nodes(), 8), true);

        CheckDisposition(disposition::DROP, to_group);
        CheckCounts(to_group.counts(), Counter::IP_RECEIVED, Counter::ICMP_RECEIVED);

        //  1280 bytes, the header and the message's 8 among them.

        const classify_context least = Context(IPV6_ON, ipv6_header::MINIMUM_MTU);

        CheckDisposition(disposition::REPLY, frame_classifier::classify_ipv6(least, request(HOST, 1232), false));

        const classification too_long = frame_classifier::classify_ipv6(least, request(HOST, 1233), false);

        CheckDisposition(disposition::DROP, too_long);
        CheckCounts(too_long.counts(), Counter::IP_RECEIVED, Counter::ICMP_RECEIVED, Counter::IP_OVER_MTU);

        //  One with options before it can hold no more than its answer can.

        CheckDisposition(disposition::REPLY, frame_classifier::classify_ipv6(Context(IPV6_ON, 9000), request(HOST, icmpv6::MAX_ECHO_DATA), false));
    }

    TEST(FrameClassifierIcmpv6Tests, AnEchoReplyIsDispatchedAsItsFamilys)
    {
        const ethernet_frame frame = icmpv6_echo_datagram_for(PEER_TO_HOST, {.type_ = icmpv6::ECHO_REPLY, .identifier_ = 0x1234, .sequence_ = 9}, byte_view(DATA)).to_frame(TO_US);
        const classification decided = frame_classifier::classify_ipv6(context, frame, false);

        CheckDisposition(disposition::DISPATCH, decided);
        CHECK_TRUE(decided.key() == dispatch_key::for_echo(0x1234, interface_set::only(BINDING), ip_family::IPV6));
        CHECK_FALSE(decided.key() == dispatch_key::for_echo(0x1234, interface_set::only(BINDING)));
        CHECK_EQUAL(9, decided.parsed().icmp_->sequence());
    }

    TEST(FrameClassifierIcmpv6Tests, AnErrorIsDispatchedByWhatItQuotes)
    {
        const ip_datagram udp = udp_datagram_for(HOST_TO_PEER, 0, {.source_ = udp_port(5000), .destination_ = udp_port(9000)}, byte_view(DATA));
        const ip_datagram echo = icmpv6_echo_datagram_for(HOST_TO_PEER, {.type_ = icmpv6::ECHO_REQUEST, .identifier_ = 0x4321, .sequence_ = 1}, byte_view(DATA));
        const ip_datagram tcp = tcp_segment_for(HOST_TO_PEER, 0, {.ports_ = {.source_ = tcp_port(80), .destination_ = tcp_port(40000)}}, {});
        const tcp_endpoints connection = {.local_ = {.ip_address_ = HOST, .port_ = tcp_port(80)}, .remote_ = {.ip_address_ = PEER, .port_ = tcp_port(40000)}};

        struct Case
        {
            byte_view quoted_;
            dispatch_key key_;
        };
        const interface_set here = interface_set::only(BINDING);
        const Case cases[] = {{udp.bytes(), dispatch_key::for_udp(udp_port(5000), here)},
                              {echo.bytes(), dispatch_key::for_echo(0x4321, here, ip_family::IPV6)},
                              {tcp.bytes(), dispatch_key::for_tcp(connection, here)}};

        for (const uint8_t type : {icmpv6::DESTINATION_UNREACHABLE, icmpv6::PACKET_TOO_BIG, icmpv6::TIME_EXCEEDED, icmpv6::PARAMETER_PROBLEM})
        {
            for (const Case &about : cases)
            {
                const ethernet_frame frame = icmpv6_error_datagram_for(PEER_TO_HOST, {.type_ = type, .code_ = 0, .parameter_ = 1400}, about.quoted_).to_frame(TO_US);
                const classification decided = frame_classifier::classify_ipv6(context, frame, false);

                CheckDisposition(disposition::DISPATCH, decided);
                CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::ICMP_RECEIVED, Counter::ICMP_ERRORS_RECEIVED);
                CHECK_EQUAL(static_cast<int>(dispatch_event::ERROR), static_cast<int>(decided.event()));
                CHECK_TRUE(decided.key() == about.key_);
                CHECK_EQUAL(1400, decided.parsed().icmp_->next_hop_mtu());
                CHECK_TRUE(decided.parsed().quote_->destination() == PEER);
            }
        }

        //  Not about a packet from an address that isn't this interface's.

        const ip_datagram strangers = UdpDatagram({.source_ = STRANGER, .destination_ = PEER});

        CheckDisposition(disposition::DROP, frame_classifier::classify_ipv6(
                                                context, icmpv6_error_datagram_for(PEER_TO_HOST, {.type_ = icmpv6::TIME_EXCEEDED, .code_ = 0}, strangers.bytes()).to_frame(TO_US), false));
    }

    TEST(FrameClassifierIcmpv6Tests, AMalformedMessageOrAnyOtherTypeIsDropped)
    {
        const ethernet_frame frame = icmpv6_echo_datagram_for(PEER_TO_HOST, {.type_ = icmpv6::ECHO_REQUEST, .identifier_ = 1, .sequence_ = 1}, byte_view(DATA)).to_frame(TO_US);
        frame_editor edited(frame);

        edited.flip(ethernet_header::SIZE + ipv6_header::SIZE + 2, 1);

        const classification malformed = frame_classifier::classify_ipv6(context, edited.frame(), false);

        CheckDisposition(disposition::DROP, malformed);
        CheckCounts(malformed.counts(), Counter::IP_RECEIVED, Counter::ICMP_RECEIVED, Counter::ICMP_MALFORMED);

        for (const uint8_t type : {0, 5, 127, 131, 132, 133, 138, 143, 255})
        {
            const classification other =
                frame_classifier::classify_ipv6(context, icmpv6_echo_datagram_for(PEER_TO_HOST, {.type_ = type, .identifier_ = 1, .sequence_ = 1}, byte_view(DATA)).to_frame(TO_US), false);

            CheckDisposition(disposition::DROP, other);
            CheckCounts(other.counts(), Counter::IP_RECEIVED, Counter::ICMP_RECEIVED);
        }
    }

    TEST(FrameClassifierNeighbourTests, EachMessageAHostActsOnIsPassedOn)
    {
        const ipv6_address router(0xFE80, 0, 0, 0, 0, 0, 0, 2);
        const ipv6_address remote(0x2001, 0xDB8, 9, 0, 0, 0, 0, 9);
        byte_buffer<32> redirected(router.bytes());

        redirected.append(remote.bytes());

        const ethernet_frame frames[] = {
            Solicitation({.source_ = PEER, .destination_ = HOST.solicited_node()}).to_frame(TO_US),
            neighbour_advertisement_datagram_for({.source_ = PEER, .target_ = PEER, .target_hardware_ = PEER_MAC, .solicited_ = true}, HOST).to_frame(TO_US),
            router_advertisement_builder(router).datagram().to_frame(TO_US),
            icmpv6_datagram_for({.source_ = router, .destination_ = HOST}, {.type_ = icmpv6::REDIRECT, .hop_limit_ = 255}, redirected.view()).to_frame(TO_US)};

        for (uint32_t i = 0; i < 4; i++)
        {
            const classification decided = frame_classifier::classify(context, frames[i]);

            CheckDisposition(disposition::OBSERVE_NEIGHBOUR, decided);
            CheckCounts(decided.counts(), Counter::FRAMES_RECEIVED, Counter::IP_RECEIVED, Counter::ICMP_RECEIVED);

            const neighbour_message &message = decided.parsed().neighbour_.value();

            CHECK_EQUAL(i == 0, message.solicitation().has_value());
            CHECK_EQUAL(i == 1, message.advertisement().has_value());
            CHECK_EQUAL(i == 2, message.router().has_value());
            CHECK_EQUAL(i == 3, message.redirect().has_value());
        }
    }

    //  It is how another host finds that an address is ours, or wants one we are checking too.

    TEST(FrameClassifierNeighbourTests, OnlyAnAddressCheckMayComeFromNoAddress)
    {
        for (const ipv6_address &target : {HOST, TENTATIVE})
        {
            const ethernet_frame frame = Solicitation({.source_ = ipv6_address(), .destination_ = target.solicited_node()}, target).to_frame(TO_US);
            const classification decided = frame_classifier::classify_ipv6(context, frame, true);

            CheckDisposition(disposition::OBSERVE_NEIGHBOUR, decided);
            CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::ICMP_RECEIVED);
            CHECK_TRUE(decided.parsed().neighbour_->solicitation()->target_ == target);
        }

        const ipv6_endpoints from_nowhere = {.source_ = ipv6_address(), .destination_ = HOST.solicited_node()};
        const ip_datagram check = Solicitation(from_nowhere);
        const ethernet_frame frames[] = {
            neighbour_advertisement_datagram_for({.source_ = ipv6_address(), .target_ = PEER}, HOST.solicited_node()).to_frame(TO_US),
            icmpv6_echo_datagram_for(from_nowhere, {.type_ = icmpv6::ECHO_REQUEST, .identifier_ = 1, .sequence_ = 1}, byte_view(DATA)).to_frame(TO_US),
            FrameOf(ipv6_builder(ipv6_address(), from_nowhere.destination_).fragment(0, false).payload(ICMPV6, check.bytes().subview(ipv6_header::SIZE))),
            FrameOf(ipv6_builder(ipv6_address(), from_nowhere.destination_).payload(UDP, check.bytes().subview(ipv6_header::SIZE)))};

        for (const ethernet_frame &frame : frames)
        {
            const classification decided = frame_classifier::classify_ipv6(context, frame, true);

            CheckDisposition(disposition::DROP, decided);
            CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::IP_MALFORMED);
        }
    }

    TEST(FrameClassifierNeighbourTests, OnlyAClaimToOurAddressMayComeFromIt)
    {
        const auto claim_from = [](const ipv6_address &source)
        { return neighbour_advertisement_datagram_for({.source_ = source, .target_ = HOST, .target_hardware_ = PEER_MAC, .override_ = true}, ipv6_address::all_nodes()); };

        const classification claim = frame_classifier::classify_ipv6(context, claim_from(HOST).to_frame(TO_US), true);

        CheckDisposition(disposition::OBSERVE_NEIGHBOUR, claim);
        CheckCounts(claim.counts(), Counter::IP_RECEIVED, Counter::ICMP_RECEIVED);

        for (const ip_datagram &datagram : {claim_from(ipv6_address::loopback()), claim_from(ipv6_address::all_nodes()),
                                            Solicitation({.source_ = HOST, .destination_ = HOST.solicited_node()}),
                                            UdpDatagram({.source_ = HOST, .destination_ = ipv6_address::all_nodes()})})
        {
            const classification decided = frame_classifier::classify_ipv6(context, datagram.to_frame(TO_US), true);

            CheckDisposition(disposition::DROP, decided);
            CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::IP_MALFORMED);
        }
    }

    //  Such as a report of the groups a host is in, which every new host sends to a group we aren't in.

    TEST(FrameClassifierNeighbourTests, WhatOthersSendFromNoAddressIsNotMalformed)
    {
        const ipv6_address reports(0xFF02, 0, 0, 0, 0, 0, 0, 0x16);

        for (const ipv6_address &destination : {reports, STRANGER.solicited_node()})
        {
            const classification decided =
                frame_classifier::classify_ipv6(context, icmpv6_datagram_for({.source_ = ipv6_address(), .destination_ = destination}, {.type_ = 143}, byte_view(DATA)).to_frame(TO_US), true);

            CheckDisposition(disposition::DROP, decided);
            CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::IP_NOT_FOR_US);
        }
    }

    TEST(FrameClassifierNeighbourTests, OneThatBreaksARuleIsMalformed)
    {
        const ip_datagram good = Solicitation(PEER_TO_HOST);
        const ipv6_builder forwarded = ipv6_builder(PEER, HOST).payload(ICMPV6, good.bytes().subview(ipv6_header::SIZE));

        for (const ethernet_frame &frame : {FrameOf(forwarded), icmpv6_datagram_for(PEER_TO_HOST, {.type_ = icmpv6::REDIRECT, .hop_limit_ = 255}, byte_view(DATA)).to_frame(TO_US)})
        {
            const classification decided = frame_classifier::classify_ipv6(context, frame, false);

            CheckDisposition(disposition::DROP, decided);
            CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::ICMP_RECEIVED, Counter::ICMP_MALFORMED);
        }
    }

    //  Nobody sends one in fragments but to slip it past a switch that watches for it (RFC 6980).

    TEST(FrameClassifierNeighbourTests, OneThatWasInFragmentsIsMalformed)
    {
        const ip_datagram solicitation = Solicitation(PEER_TO_HOST);
        const classification decided = frame_classifier::classify_ipv6_packet(context, ipv6_header::parse(solicitation.bytes()).value());

        CheckDisposition(disposition::DROP, decided);
        CheckCounts(decided.counts(), Counter::ICMP_RECEIVED, Counter::ICMP_MALFORMED);

        //  Other messages may be.

        for (const uint8_t type : {icmpv6::ECHO_REPLY, static_cast<uint8_t>(icmpv6::ROUTER_SOLICITATION - 1), static_cast<uint8_t>(icmpv6::REDIRECT + 1)})
        {
            const ip_datagram other = icmpv6_datagram_for(PEER_TO_HOST, {.type_ = type}, byte_view(DATA));

            CheckCounts(frame_classifier::classify_ipv6_packet(context, ipv6_header::parse(other.bytes()).value()).counts(), Counter::ICMP_RECEIVED);
        }
    }

    TEST(FrameClassifierListenerQueryTests, AQueryAboutEveryGroupOrOursIsPassedOn)
    {
        const ipv6_address group = HOST.solicited_node();

        for (const ipv6_address &asked : {ipv6_address(), group})
        {
            const classification decided = frame_classifier::classify(context, mld_query_datagram_for({.router_ = router, .group_ = asked}).to_frame(TO_US));

            CheckDisposition(disposition::OBSERVE_LISTENER_QUERY, decided);
            CheckCounts(decided.counts(), Counter::FRAMES_RECEIVED, Counter::IP_RECEIVED, Counter::ICMP_RECEIVED);
            CHECK_TRUE(decided.parsed().listener_query_->asks_about(group));
        }

        const classification of_others = frame_classifier::classify_ipv6(context, mld_query_datagram_for({.router_ = router, .group_ = STRANGER.solicited_node()}).to_frame(TO_US), true);

        CheckDisposition(disposition::DROP, of_others);
        CheckCounts(of_others.counts(), Counter::IP_RECEIVED, Counter::IP_NOT_FOR_US);
    }

    TEST(FrameClassifierListenerQueryTests, AQueryThatBreaksARuleIsMalformed)
    {
        const classification decided = frame_classifier::classify_ipv6(context, mld_query_datagram_for({.router_ = PEER}).to_frame(TO_US), true);

        CheckDisposition(disposition::DROP, decided);
        CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::ICMP_RECEIVED, Counter::ICMP_MALFORMED);
    }

    //  Chains of random headers, some cut or changed.  What must hold: nothing is read past the packet, which ASan
    //      sees; a whole packet is never a fragment again; and an error points into what it quotes.

    TEST(FrameClassifierIpv6FuzzTests, NoPacketBreaksTheClassifierOrTheReassembler)
    {
        constexpr uint32_t PACKETS = 100000;

        const byte_buffer<64> udp = UdpBytes();
        const ip_datagram solicitation = Solicitation(PEER_TO_HOST);
        const ipv6_address router(0xFE80, 0, 0, 0, 0, 0, 0, 2);
        const ip_datagram query = mld_query_datagram_for({.router_ = router});
        const uint8_t protocols[] = {UDP, UDP, UDP, ICMPV6, ipv4_header::PROTOCOL_TCP, 253};
        ip_reassembler reassembler;
        uint32_t state = 0x2545F491;
        uint32_t actions[static_cast<uint32_t>(disposition::DISPATCH) + 1] = {};
        uint32_t rebuilt = 0;

        const auto below = [&state](uint32_t limit)
        {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;

            return state % limit;
        };

        for (uint32_t i = 0; i < PACKETS; i++)
        {
            const bool is_query = (i % 16) == 0;
            ipv6_builder packet = is_query ? ipv6_builder(router, ipv6_address::all_nodes()) : ipv6_builder(PEER, HOST);

            for (uint32_t headers = below(5); headers > 0; headers--)
            {
                const uint8_t options[] = {static_cast<uint8_t>(below(4) == 0 ? below(256) : 1), static_cast<uint8_t>(below(6))};

                switch (below(6))
                {
                case 0:
                    packet.options(ipv6_builder::HOP_BY_HOP, byte_view(options));
                    break;

                case 1:
                    packet.options(ipv6_builder::DESTINATION_OPTIONS, byte_view(options));
                    break;

                case 2:
                    packet.routing(static_cast<uint8_t>(below(5)), below(8) == 0 ? 1 : 0);
                    break;

                default:
                    packet.fragment(below(3) * 8, below(2) == 0, below(3));
                    break;
                }
            }

            if (is_query)
            {
                packet.set(7, mld_query::HOP_LIMIT);
                packet.payload(ICMPV6, query.bytes().subview(ipv6_header::SIZE));
            }
            else if (below(8) == 0)
            {
                packet.set(7, 255);
                packet.payload(ICMPV6, solicitation.bytes().subview(ipv6_header::SIZE));
            }
            else
            {
                packet.payload(protocols[below(6)], udp.view().subview(below(3) * 8, 8 + (below(2) * 12)));
            }

            if (below(4) == 0)
            {
                packet.set(ipv6_header::SIZE + below(static_cast<uint32_t>(packet.length() - ipv6_header::SIZE)), static_cast<uint8_t>(below(256)));
            }

            if (below(8) == 0)
            {
                packet.cut(ipv6_header::SIZE + below(static_cast<uint32_t>(packet.length() - ipv6_header::SIZE)));
            }

            const ethernet_frame frame = FrameOf(packet);
            const classification decided = frame_classifier::classify(context, frame);

            actions[static_cast<uint32_t>(decided.action())]++;

            if (decided.reply_now() && (decided.reply_now()->kind() == ReplyKind::ICMP_ERROR))
            {
                CHECK_TRUE(decided.reply_now()->error().parameter_ < decided.reply_now()->data().length());
            }

            if (decided.action() == disposition::REASSEMBLE)
            {
                if (const ip_reassembler::add_result whole = reassembler.add(BINDING, *decided.parsed().fragment_, At(0)))
                {
                    const ipv6_header::parse_result header = ipv6_header::parse(*whole);

                    CHECK_TRUE(header.has_value());
                    CHECK_EQUAL(whole->length(), header->bytes().length());
                    CHECK_TRUE(frame_classifier::classify_ipv6_packet(context, *header).action() != disposition::REASSEMBLE);
                    rebuilt++;
                }
            }
        }

        //  And that the packets reached each outcome often.

        CHECK_TRUE(rebuilt > 100);

        for (const disposition reached : {disposition::DROP, disposition::REPLY, disposition::REASSEMBLE, disposition::OBSERVE_NEIGHBOUR, disposition::OBSERVE_LISTENER_QUERY, disposition::DISPATCH})
        {
            CHECK_TRUE(actions[static_cast<uint32_t>(reached)] > 1000);
        }
    }
} // namespace
