// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "arp_test_access.h"
#include "frame_editor.h"
#include "frame_classifier.h"

#include <array>
#include <stdint.h>

namespace
{
    using namespace minimaltcpip;

    using Counter = stack_counters;
    using ReplyKind = immediate_reply::reply_kind;

    constexpr uint32_t BINDING = 0;
    constexpr uint32_t OTHER_BINDING = 1;
    constexpr uint32_t MTU = 1500;

    const ipv4_address HOST(10, 0, 2, 15);
    const ipv4_address HOST_SUBNET_BROADCAST(10, 0, 2, 255);
    const ipv4_address PEER(10, 0, 2, 2);
    const ipv4_address OTHER_HOST(192, 168, 7, 9); //  ours, on OTHER_BINDING
    const ipv4_address STRANGER(10, 0, 2, 77);
    const mac_address HOST_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x01);
    const mac_address PEER_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x02);
    const mac_address ANOTHER_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x03);
    const mac_address GROUP_MAC(0x01, 0x00, 0x5E, 0x00, 0x00, 0x01);

    const link_addresses TO_US = {.source_ = PEER_MAC, .destination_ = HOST_MAC};
    const link_addresses TO_ALL = {.source_ = PEER_MAC, .destination_ = ETHERNET_BROADCAST};
    const ipv4_endpoints PEER_TO_HOST = {.source_ = PEER, .destination_ = HOST};

    constexpr minstd::array<uint8_t, 12> DATA = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};

    constexpr uint8_t UNKNOWN_PROTOCOL = 253;                   //  reserved for experiments (RFC 3692)

    interface_configurations Configurations()
    {
        interface_configurations configurations;

        configurations[BINDING] = {.ip_address_ = HOST, .prefix_length_ = 24, .gateway_ip_address_ = PEER, .dns_server_ip_address_ = PEER};
        configurations[OTHER_BINDING] = {.ip_address_ = OTHER_HOST, .prefix_length_ = 24};

        return configurations;
    }

    classify_context ContextWithMtu(uint32_t mtu)
    {
        return {.binding_ = BINDING, .hardware_ = HOST_MAC, .mtu_ = mtu, .configurations_ = Configurations()};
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

    //  And with nothing to send.

    void CheckDropped(const classification &decided)
    {
        CheckDisposition(disposition::DROP, decided);
        CHECK_FALSE(decided.reply_now().has_value());
        CHECK_FALSE(decided.reply_if_unclaimed().has_value());
    }

    ethernet_frame EchoFrame(uint8_t type, const ipv4_endpoints &endpoints = PEER_TO_HOST, byte_view data = byte_view(DATA))
    {
        return icmp_echo_datagram_for(endpoints, 7, {.type_ = type, .identifier_ = 0x1234, .sequence_ = 9}, data).to_frame(TO_US);
    }

    ethernet_frame UdpFrame(const ipv4_endpoints &endpoints = PEER_TO_HOST, const link_addresses &link = TO_US)
    {
        return udp_datagram_for(endpoints, 7, {.source_ = udp_port(9000), .destination_ = udp_port(5000)}, byte_view(DATA)).to_frame(link);
    }

    //  An ICMP message of any type over 'data', its checksum right.

    ethernet_frame IcmpFrame(uint8_t type, uint8_t code, byte_view data)
    {
        byte_buffer<icmp_message::HEADER_SIZE> header;

        header.append(type);
        header.append(code);
        header.append_zeros(icmp_message::HEADER_SIZE - 2);
        header.put_be16(2, checksum_finish(checksum_add(checksum_add(0, header.view()), data)));

        return ip_datagram(ipv4_header::PROTOCOL_ICMP, PEER_TO_HOST, 7, {.header_ = header.view(), .data_ = data}).to_frame(TO_US);
    }

    const tcp_ports TO_PORT_80 = {.source_ = tcp_port(40000), .destination_ = tcp_port(80)};

    ethernet_frame TcpFrame(const tcp_segment_fields &fields, byte_view data = {}, const ipv4_endpoints &endpoints = PEER_TO_HOST,
                            const link_addresses &link = TO_US)
    {
        return tcp_segment_for(endpoints, 7, fields, data).to_frame(link);
    }

    //  A copy of the RST a segment is answered with if nothing takes it, from HOST to PEER and from port 80 to port 40000.

    tcp_segment_fields CheckReset(const classification &decided)
    {
        CheckDisposition(disposition::DISPATCH, decided);
        CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::TCP_RECEIVED);
        CHECK_TRUE(decided.reply_if_unclaimed().has_value());
        CHECK_EQUAL(static_cast<int>(ReplyKind::TCP_RESET), static_cast<int>(decided.reply_if_unclaimed()->kind()));
        CHECK_TRUE(decided.reply_if_unclaimed()->addresses().source_ == HOST);
        CHECK_TRUE(decided.reply_if_unclaimed()->addresses().destination_ == PEER);

        const tcp_segment_fields &reset = decided.reply_if_unclaimed()->segment();

        CHECK_EQUAL(tcp_port(80), reset.ports_.source_);
        CHECK_EQUAL(tcp_port(40000), reset.ports_.destination_);
        CHECK_EQUAL(0, reset.window_);
        CHECK_FALSE(reset.mss_.has_value());

        return reset;
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(FrameClassifierLinkTests)
    {
        const classify_context context = ContextWithMtu(MTU);
    };

    TEST_GROUP(FrameClassifierArpTests)
    {
        const classify_context context = ContextWithMtu(MTU);

        arp_packet Packet(uint16_t operation, ipv4_address sender, ipv4_address target, const mac_address &hardware = PEER_MAC)
        {
            return arp_packet{operation, {.sender_mac_address_ = hardware, .sender_ip_address_ = sender, .target_mac_address_ = mac_address(), .target_ip_address_ = target}};
        }

        void CheckDecision(bool learn, bool for_us, bool reply, const arp_decision &decided)
        {
            CHECK_EQUAL(learn, decided.learn_);
            CHECK_EQUAL(for_us, decided.for_us_);
            CHECK_EQUAL(reply, decided.reply_.has_value());
        }
    };

    TEST_GROUP(FrameClassifierIpv4Tests)
    {
        const classify_context context = ContextWithMtu(MTU);
    };

    TEST_GROUP(FrameClassifierIcmpTests)
    {
        const classify_context context = ContextWithMtu(MTU);
    };

    TEST_GROUP(FrameClassifierUdpTests)
    {
        const classify_context context = ContextWithMtu(MTU);
    };

    TEST_GROUP(FrameClassifierTcpTests)
    {
        const classify_context context = ContextWithMtu(MTU);
    };

    TEST_GROUP(FrameClassifierPurityTests)
    {
        const classify_context context = ContextWithMtu(MTU);
    };
#pragma GCC diagnostic pop

    TEST(FrameClassifierLinkTests, FramesTooShortOrForAnotherHostAreNotForUs)
    {
        const ethernet_frame frames[] = {ethernet_frame{byte_view(DATA)},
                                         UdpFrame(PEER_TO_HOST, {.source_ = PEER_MAC, .destination_ = ANOTHER_MAC}),
                                         UdpFrame(PEER_TO_HOST, {.source_ = PEER_MAC, .destination_ = GROUP_MAC})};

        for (const ethernet_frame &frame : frames)
        {
            const classification decided = frame_classifier::classify(context, frame);

            CheckDropped(decided);
            CheckCounts(decided.counts(), Counter::FRAMES_RECEIVED, Counter::FRAMES_NOT_FOR_US);
        }
    }

    TEST(FrameClassifierLinkTests, AnUnknownEthertypeIsDropped)
    {
        const classification decided = frame_classifier::classify(context, ethernet_frame(TO_US, 0x86DD, byte_view(DATA)));

        CheckDropped(decided);
        CheckCounts(decided.counts(), Counter::FRAMES_RECEIVED, Counter::UNKNOWN_ETHERTYPES);
    }

    TEST(FrameClassifierLinkTests, EachKnownEthertypeGoesToItsProtocolAndCountsTheFrameOnce)
    {
        const ethernet_frame arp = arp_packet{arp_packet_test_access::REQUEST, {.sender_mac_address_ = PEER_MAC, .sender_ip_address_ = PEER, .target_mac_address_ = mac_address(), .target_ip_address_ = HOST}}.to_frame();

        const classification from_arp = frame_classifier::classify(context, arp);

        CheckDisposition(disposition::OBSERVE_ARP, from_arp);
        CheckCounts(from_arp.counts(), Counter::FRAMES_RECEIVED, Counter::ARP_RECEIVED);

        const classification from_ipv4 = frame_classifier::classify(context, UdpFrame());

        CheckDisposition(disposition::DISPATCH, from_ipv4);
        CheckCounts(from_ipv4.counts(), Counter::FRAMES_RECEIVED, Counter::IP_RECEIVED, Counter::UDP_RECEIVED);

        //  The protocols' own entry points leave FRAMES_RECEIVED out.

        CheckCounts(frame_classifier::classify_arp(arp).counts(), Counter::ARP_RECEIVED);
        CheckCounts(frame_classifier::classify_ipv4(context, UdpFrame(), false).counts(), Counter::IP_RECEIVED, Counter::UDP_RECEIVED);
    }

    TEST(FrameClassifierLinkTests, ABroadcastFrameIsTakenForTheLimitedBroadcastAddress)
    {
        const classification decided = frame_classifier::classify(context, UdpFrame({.source_ = PEER, .destination_ = ipv4_address::broadcast()}, TO_ALL));

        CheckDisposition(disposition::DISPATCH, decided);
    }

    TEST(FrameClassifierArpTests, AMalformedPacketIsDropped)
    {
        const classification decided = frame_classifier::classify_arp(ethernet_frame(TO_US, ethernet_header::ETHERTYPE_ARP, byte_view(DATA)));

        CheckDropped(decided);
        CheckCounts(decided.counts(), Counter::ARP_RECEIVED, Counter::ARP_MALFORMED);
        CHECK_FALSE(decided.parsed().arp_.has_value());
    }

    TEST(FrameClassifierArpTests, APacketIsObserved)
    {
        const classification decided = frame_classifier::classify_arp(Packet(arp_packet_test_access::REPLY, PEER, HOST).to_frame());

        CheckDisposition(disposition::OBSERVE_ARP, decided);
        CheckCounts(decided.counts(), Counter::ARP_RECEIVED);
        CHECK_TRUE(decided.parsed().arp_.has_value());
        CHECK_TRUE(decided.parsed().arp_->sender_address() == PEER);
        CHECK_FALSE(decided.reply_now().has_value());
    }

    TEST(FrameClassifierArpTests, ARequestForUsIsLearnedFromAndAnswered)
    {
        const arp_decision decided = frame_classifier::decide_arp(context.ours(), Packet(arp_packet_test_access::REQUEST, PEER, HOST));

        CheckDecision(true, true, true, decided);
        CHECK_EQUAL(static_cast<int>(ReplyKind::ARP_REPLY), static_cast<int>(decided.reply_->kind()));
        CHECK_TRUE(decided.reply_->target_hardware() == PEER_MAC);
        CHECK_TRUE(decided.reply_->target() == PEER);
    }

    TEST(FrameClassifierArpTests, OnlyARequestForUsIsAnswered)
    {
        CheckDecision(true, true, false, frame_classifier::decide_arp(context.ours(), Packet(arp_packet_test_access::REPLY, PEER, HOST)));
        CheckDecision(true, false, false, frame_classifier::decide_arp(context.ours(), Packet(arp_packet_test_access::REQUEST, PEER, STRANGER)));

        //  Another binding's address isn't this one's to answer for.

        CheckDecision(true, false, false, frame_classifier::decide_arp(context.ours(), Packet(arp_packet_test_access::REQUEST, PEER, OTHER_HOST)));
    }

    TEST(FrameClassifierArpTests, NothingIsLearnedFromAProbeAClaimOrAGroupAddress)
    {
        //  Both the probe and the claim are still answered: the sender is told the address is taken.

        CheckDecision(false, true, true, frame_classifier::decide_arp(context.ours(), Packet(arp_packet_test_access::REQUEST, ipv4_address(), HOST)));
        CheckDecision(false, true, true, frame_classifier::decide_arp(context.ours(), Packet(arp_packet_test_access::REQUEST, HOST, HOST)));

        CheckDecision(false, true, true, frame_classifier::decide_arp(context.ours(), Packet(arp_packet_test_access::REQUEST, ipv4_address::broadcast(), HOST)));
        CheckDecision(false, true, true, frame_classifier::decide_arp(context.ours(), Packet(arp_packet_test_access::REQUEST, ipv4_address(224, 0, 0, 1), HOST)));

        for (const mac_address &hardware : {GROUP_MAC, ETHERNET_BROADCAST})
        {
            CheckDecision(false, true, false, frame_classifier::decide_arp(context.ours(), Packet(arp_packet_test_access::REQUEST, PEER, HOST, hardware)));
        }
    }

    TEST(FrameClassifierArpTests, OnlyAHostWeCouldSendToDirectlyIsLearned)
    {
        const auto decide = [this](const interface_configuration &ours, ipv4_address sender)
        { return frame_classifier::decide_arp(ours, Packet(arp_packet_test_access::REQUEST, sender, HOST)); };

        //  Others are still answered: that needs only the request.

        CheckDecision(false, true, true, decide(context.ours(), ipv4_address(203, 0, 113, 1)));
        CheckDecision(false, true, true, decide(context.ours(), HOST_SUBNET_BROADCAST));

        //  A /32's gateway is off its subnet.

        const interface_configuration alone = {
            .ip_address_ = HOST, .prefix_length_ = 32, .gateway_ip_address_ = PEER, .dns_server_ip_address_ = ipv4_address()};

        CheckDecision(true, true, true, decide(alone, PEER));
        CheckDecision(false, true, true, decide(alone, STRANGER));
    }

    TEST(FrameClassifierArpTests, WithoutAnAddressNothingIsLearnedOrAnswered)
    {
        const interface_configuration none;

        CheckDecision(false, false, false, frame_classifier::decide_arp(none, Packet(arp_packet_test_access::REQUEST, PEER, HOST)));
        CheckDecision(false, false, false, frame_classifier::decide_arp(none, Packet(arp_packet_test_access::REQUEST, PEER, ipv4_address())));
    }

    TEST(FrameClassifierIpv4Tests, AMalformedHeaderIsDropped)
    {
        frame_editor edited(UdpFrame());

        edited.flip(frame_editor::IP + 10, 0xFF);

        const classification decided = frame_classifier::classify_ipv4(context, edited.frame(), false);

        CheckDropped(decided);
        CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::IP_MALFORMED);
    }

    TEST(FrameClassifierIpv4Tests, ASourceThatCannotBeAnotherHostIsMalformed)
    {
        const minstd::array<ipv4_address, 9> sources = {ipv4_address(), ipv4_address::broadcast(), ipv4_address(224, 0, 0, 1), ipv4_address(127, 0, 0, 1),
                                                        HOST, ipv4_address(10, 0, 2, 0), HOST_SUBNET_BROADCAST, OTHER_HOST, ipv4_address(192, 168, 7, 255)};

        for (const ipv4_address &source : sources)
        {
            const classification decided = frame_classifier::classify_ipv4(context, UdpFrame({.source_ = source, .destination_ = HOST}), false);

            CheckDropped(decided);
            CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::IP_MALFORMED);
        }

        //  Even with no addresses to compare it with.

        CHECK_TRUE(frame_classifier::is_valid_source({}, PEER));
        CHECK_FALSE(frame_classifier::is_valid_source({}, ipv4_address(127, 0, 0, 1)));
    }

    TEST(FrameClassifierIpv4Tests, OnlyOurAddressAndItsBroadcastsAreForUs)
    {
        for (const ipv4_address &destination : {HOST, HOST_SUBNET_BROADCAST, ipv4_address::broadcast()})
        {
            CheckDisposition(disposition::DISPATCH, frame_classifier::classify_ipv4(context, UdpFrame({.source_ = PEER, .destination_ = destination}), false));
        }

        //  Another binding's address is refused here, as today.

        for (const ipv4_address &destination : {STRANGER, OTHER_HOST, ipv4_address(224, 0, 0, 1)})
        {
            const classification decided = frame_classifier::classify_ipv4(context, UdpFrame({.source_ = PEER, .destination_ = destination}), false);

            CheckDropped(decided);
            CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::IP_NOT_FOR_US);
        }
    }

    TEST(FrameClassifierIpv4Tests, ALinkBroadcastMustCarryAnIpBroadcast)
    {
        const classification unicast = frame_classifier::classify(context, UdpFrame(PEER_TO_HOST, TO_ALL));

        CheckDropped(unicast);
        CheckCounts(unicast.counts(), Counter::FRAMES_RECEIVED, Counter::IP_RECEIVED, Counter::IP_NOT_FOR_US);

        CheckDisposition(disposition::DISPATCH, frame_classifier::classify(context, UdpFrame({.source_ = PEER, .destination_ = HOST_SUBNET_BROADCAST}, TO_ALL)));
    }

    TEST(FrameClassifierIpv4Tests, WithoutAnAddressOnlyTheLimitedBroadcastIsTaken)
    {
        interface_configurations configurations = Configurations();

        configurations[BINDING] = interface_configuration();

        const classify_context no_address{.binding_ = BINDING, .hardware_ = HOST_MAC, .mtu_ = MTU, .configurations_ = configurations};

        CheckDisposition(disposition::DISPATCH, frame_classifier::classify_ipv4(no_address, UdpFrame({.source_ = PEER, .destination_ = ipv4_address::broadcast()}), true));

        for (const ipv4_address &destination : {HOST, HOST_SUBNET_BROADCAST})
        {
            const classification decided = frame_classifier::classify_ipv4(no_address, UdpFrame({.source_ = PEER, .destination_ = destination}), false);

            CheckDropped(decided);
            CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::IP_NOT_FOR_US);
        }
    }

    TEST(FrameClassifierIpv4Tests, ABindingPastTheTableHasNoAddress)
    {
        const classify_context past{.binding_ = network_stack_limits::MAX_NETWORK_INTERFACE_BINDINGS, .hardware_ = HOST_MAC, .mtu_ = MTU,
                                    .configurations_ = Configurations()};

        CHECK_TRUE(past.ours().ip_address_.is_unspecified());
        CHECK_EQUAL(0U, past.ours().prefix_length_);
        CheckDropped(frame_classifier::classify_ipv4(past, UdpFrame(), false));
    }

    TEST(FrameClassifierIpv4Tests, AFragmentIsReassembledBeforeItsProtocolIsRead)
    {
        for (const uint16_t fragment : {uint16_t(0x2000), uint16_t(0x0001)})
        {
            frame_editor edited(UdpFrame());

            edited.set_be16(frame_editor::IP + 6, fragment);
            edited.reseal_ipv4();

            const ethernet_frame frame = edited.frame();
            const classification decided = frame_classifier::classify_ipv4(context, frame, false);

            CheckDisposition(disposition::REASSEMBLE, decided);
            CheckCounts(decided.counts(), Counter::IP_RECEIVED);
            CHECK_TRUE(decided.parsed().fragment_.has_value());
            CHECK_TRUE(decided.parsed().fragment_->more() || (decided.parsed().fragment_->offset() != 0));
            CHECK_FALSE(decided.parsed().ip_.has_value());
            CHECK_FALSE(decided.parsed().udp_.has_value());
        }
    }

    TEST(FrameClassifierIpv4Tests, AnAcceptedDatagramIsClassifiedByItsProtocolWithoutCountingItAgain)
    {
        const ethernet_frame frame = UdpFrame();
        const ipv4_header::parse_result header = ipv4_header::parse(frame);

        CHECK_TRUE(header.has_value());

        const classification decided = frame_classifier::classify_datagram(context, *header);

        CheckDisposition(disposition::DISPATCH, decided);
        CheckCounts(decided.counts(), Counter::UDP_RECEIVED);
        CHECK_TRUE(decided.parsed().ip_.has_value());
        CHECK_TRUE(decided.parsed().ip_->source() == PEER);
    }

    TEST(FrameClassifierIpv4Tests, AnUnknownProtocolIsAnsweredWithProtocolUnreachable)
    {
        for (const uint8_t protocol : {UNKNOWN_PROTOCOL, ipv6_header::PROTOCOL_ICMPV6})
        {
            const ip_datagram datagram(protocol, PEER_TO_HOST, 7, {.data_ = byte_view(DATA)});
            const ethernet_frame frame = datagram.to_frame(TO_US);
            const classification decided = frame_classifier::classify_ipv4(context, frame, false);

            CheckDisposition(disposition::REPLY, decided);
            CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::IP_UNKNOWN_PROTOCOLS);
            CHECK_TRUE(decided.reply_now().has_value());
            CHECK_EQUAL(static_cast<int>(ReplyKind::ICMP_ERROR), static_cast<int>(decided.reply_now()->kind()));
            CHECK_EQUAL(icmp_message::DESTINATION_UNREACHABLE, decided.reply_now()->error().type_);
            CHECK_EQUAL(icmp_message::CODE_PROTOCOL_UNREACHABLE, decided.reply_now()->error().code_);
            CHECK_TRUE(equal_bytes(decided.reply_now()->data(), datagram.bytes().first(ipv4_header::SIZE + 8)));
        }
    }

    TEST(FrameClassifierIcmpTests, AMalformedMessageIsDropped)
    {
        frame_editor edited(EchoFrame(icmp_message::ECHO_REQUEST));

        edited.flip(frame_editor::IP + ipv4_header::SIZE + 2, 0xFF);

        const classification decided = frame_classifier::classify_ipv4(context, edited.frame(), false);

        CheckDropped(decided);
        CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::ICMP_RECEIVED, Counter::ICMP_MALFORMED);
        CHECK_FALSE(decided.parsed().icmp_.has_value());
    }

    TEST(FrameClassifierIcmpTests, AnEchoRequestIsAnsweredWithAllItsData)
    {
        const ethernet_frame frame = EchoFrame(icmp_message::ECHO_REQUEST);
        const classification decided = frame_classifier::classify_ipv4(context, frame, false);

        CheckDisposition(disposition::REPLY, decided);
        CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::ICMP_RECEIVED, Counter::ICMP_ECHOES_ANSWERED);
        CHECK_TRUE(decided.reply_now().has_value());
        CHECK_EQUAL(static_cast<int>(ReplyKind::ECHO_REPLY), static_cast<int>(decided.reply_now()->kind()));
        CHECK_TRUE(decided.reply_now()->addresses().source_ == HOST);
        CHECK_TRUE(decided.reply_now()->addresses().destination_ == PEER);
        CHECK_EQUAL(icmp_message::ECHO_REPLY, decided.reply_now()->echo().type_);
        CHECK_EQUAL(0x1234, decided.reply_now()->echo().identifier_);
        CHECK_EQUAL(9, decided.reply_now()->echo().sequence_);
        CHECK_TRUE(equal_bytes(decided.reply_now()->data(), byte_view(DATA)));
    }

    TEST(FrameClassifierIcmpTests, AnEchoRequestToABroadcastIsDropped)
    {
        for (const ipv4_address &destination : {HOST_SUBNET_BROADCAST, ipv4_address::broadcast()})
        {
            const classification decided = frame_classifier::classify_ipv4(context, EchoFrame(icmp_message::ECHO_REQUEST, {.source_ = PEER, .destination_ = destination}), false);

            CheckDropped(decided);
            CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::ICMP_RECEIVED);
        }
    }

    TEST(FrameClassifierIcmpTests, AnEchoReplyMustFitTheMtu)
    {
        const ethernet_frame frame = EchoFrame(icmp_message::ECHO_REQUEST);

        const uint32_t reply_length = ipv4_header::SIZE + icmp_message::HEADER_SIZE + DATA.size();

        CheckDisposition(disposition::REPLY, frame_classifier::classify_ipv4(ContextWithMtu(reply_length), frame, false));

        const classification too_big = frame_classifier::classify_ipv4(ContextWithMtu(reply_length - 1), frame, false);

        CheckDropped(too_big);
        CheckCounts(too_big.counts(), Counter::IP_RECEIVED, Counter::ICMP_RECEIVED, Counter::IP_OVER_MTU);
    }

    TEST(FrameClassifierIcmpTests, AnEchoRequestTooLongToAnswerIsDropped)
    {
        //  Only a reassembled one can be: no frame holds it.

        minstd::array<uint8_t, ipv4_header::SIZE + icmp_message::HEADER_SIZE + icmp_message::MAX_ECHO_DATA + 1> bytes{};
        byte_editor<bytes.size()> packet{byte_view(bytes)};

        packet.set(0, 0x45);
        packet.set_be16(2, static_cast<uint16_t>(bytes.size()));
        packet.set(8, 64);
        packet.set(9, ipv4_header::PROTOCOL_ICMP);
        packet.set_be32(12, PEER.value());
        packet.set_be32(16, HOST.value());
        packet.set_be16(10, internet_checksum(packet.bytes().first(ipv4_header::SIZE)));
        packet.set(ipv4_header::SIZE, icmp_message::ECHO_REQUEST);
        packet.set_be16(ipv4_header::SIZE + 2, internet_checksum(packet.bytes().subview(ipv4_header::SIZE)));

        const ipv4_header::parse_result header = ipv4_header::parse(packet.bytes());

        CHECK_TRUE(header.has_value());

        const classification decided = frame_classifier::classify_datagram(ContextWithMtu(bytes.size()), *header);

        CheckDropped(decided);
        CheckCounts(decided.counts(), Counter::ICMP_RECEIVED);
    }

    TEST(FrameClassifierIcmpTests, AnEchoReplyIsDispatchedByItsIdentifier)
    {
        const ethernet_frame frame = EchoFrame(icmp_message::ECHO_REPLY);
        const classification decided = frame_classifier::classify_ipv4(context, frame, false);

        CheckDisposition(disposition::DISPATCH, decided);
        CHECK_EQUAL(static_cast<int>(dispatch_event::DATA), static_cast<int>(decided.event()));
        CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::ICMP_RECEIVED);
        CHECK_TRUE(decided.key() == dispatch_key::for_echo(0x1234, interface_set::only(BINDING)));
        CHECK_FALSE(decided.reply_if_unclaimed().has_value());
        CHECK_EQUAL(9, decided.parsed().icmp_->sequence());
        CHECK_TRUE(decided.parsed().ip_->source() == PEER);
    }

    TEST(FrameClassifierIcmpTests, ARedirectIsObserved)
    {
        const ethernet_frame frame = IcmpFrame(icmp_message::REDIRECT, 1, byte_view(DATA));
        const classification decided = frame_classifier::classify_ipv4(context, frame, false);

        CheckDisposition(disposition::OBSERVE_REDIRECT, decided);
        CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::ICMP_RECEIVED);
        CHECK_TRUE(decided.parsed().ip_.has_value());
        CHECK_TRUE(decided.parsed().icmp_.has_value());
    }

    TEST(FrameClassifierIcmpTests, AnErrorIsDispatchedByWhatItQuotes)
    {
        const ipv4_endpoints sent_to = {.source_ = HOST, .destination_ = STRANGER};
        const ip_datagram udp = udp_datagram_for(sent_to, 1, {.source_ = udp_port(5353), .destination_ = udp_port(53)}, byte_view());
        const ip_datagram echo = icmp_echo_datagram_for(sent_to, 1, {.type_ = icmp_message::ECHO_REQUEST, .identifier_ = 0x4321, .sequence_ = 2}, byte_view());
        const ip_datagram tcp = tcp_segment_for(sent_to, 1, {.ports_ = {.source_ = tcp_port(49152), .destination_ = tcp_port(80)},
                                                             .sequence_ = tcp_sequence(1000), .control_ = {.ack_ = true}}, byte_view());
        const tcp_endpoints connection = {.local_ = {.ip_address_ = HOST, .port_ = tcp_port(49152)}, .remote_ = {.ip_address_ = STRANGER, .port_ = tcp_port(80)}};

        for (const uint8_t type : {icmp_message::DESTINATION_UNREACHABLE, icmp_message::TIME_EXCEEDED, icmp_message::PARAMETER_PROBLEM})
        {
            const ethernet_frame about_udp = IcmpFrame(type, 1, udp.bytes());
            const classification from_udp = frame_classifier::classify_ipv4(context, about_udp, false);

            CheckDisposition(disposition::DISPATCH, from_udp);
            CHECK_EQUAL(static_cast<int>(dispatch_event::ERROR), static_cast<int>(from_udp.event()));
            CheckCounts(from_udp.counts(), Counter::IP_RECEIVED, Counter::ICMP_RECEIVED, Counter::ICMP_ERRORS_RECEIVED);
            CHECK_TRUE(from_udp.key() == dispatch_key::for_udp(udp_port(5353), interface_set::only(BINDING)));
            CHECK_FALSE(from_udp.reply_if_unclaimed().has_value());
            CHECK_TRUE(from_udp.parsed().quote_->destination() == STRANGER);
            CHECK_EQUAL(type, from_udp.parsed().icmp_->type());
            CHECK_TRUE(from_udp.parsed().ip_->source() == PEER);

            const ethernet_frame about_echo = IcmpFrame(type, 1, echo.bytes());
            const classification from_echo = frame_classifier::classify_ipv4(context, about_echo, false);

            CheckDisposition(disposition::DISPATCH, from_echo);
            CHECK_EQUAL(static_cast<int>(dispatch_event::ERROR), static_cast<int>(from_echo.event()));
            CheckCounts(from_echo.counts(), Counter::IP_RECEIVED, Counter::ICMP_RECEIVED, Counter::ICMP_ERRORS_RECEIVED);
            CHECK_TRUE(from_echo.key() == dispatch_key::for_echo(0x4321, interface_set::only(BINDING)));
            CHECK_EQUAL(2, from_echo.parsed().quote_->sequence());

            const ethernet_frame about_tcp = IcmpFrame(type, 1, tcp.bytes());
            const classification from_tcp = frame_classifier::classify_ipv4(context, about_tcp, false);

            CheckDisposition(disposition::DISPATCH, from_tcp);
            CHECK_EQUAL(static_cast<int>(dispatch_event::ERROR), static_cast<int>(from_tcp.event()));
            CheckCounts(from_tcp.counts(), Counter::IP_RECEIVED, Counter::ICMP_RECEIVED, Counter::ICMP_ERRORS_RECEIVED);
            CHECK_TRUE(from_tcp.key() == dispatch_key::for_tcp(connection, interface_set::only(BINDING)));
            CHECK_FALSE(from_tcp.reply_if_unclaimed().has_value());
            CHECK_EQUAL(1000U, from_tcp.parsed().quote_->tcp_sequence_number().value());
        }
    }

    TEST(FrameClassifierIcmpTests, AnErrorAboutNothingWeSentIsDropped)
    {
        const ip_datagram not_ours = udp_datagram_for({.source_ = STRANGER, .destination_ = PEER}, 1, {.source_ = udp_port(5353), .destination_ = udp_port(53)}, byte_view());
        const ip_datagram another_bindings = udp_datagram_for({.source_ = OTHER_HOST, .destination_ = PEER}, 1, {.source_ = udp_port(5353), .destination_ = udp_port(53)}, byte_view());
        const ip_datagram echo_reply = icmp_echo_datagram_for({.source_ = HOST, .destination_ = PEER}, 1, {.type_ = icmp_message::ECHO_REPLY, .identifier_ = 1, .sequence_ = 2}, byte_view());
        const ip_datagram other_protocol(47, {.source_ = HOST, .destination_ = PEER}, 1, {.data_ = byte_view(DATA)});

        for (const byte_view &quote : {byte_view(DATA), not_ours.bytes(), another_bindings.bytes(), echo_reply.bytes(), other_protocol.bytes()})
        {
            const classification decided = frame_classifier::classify_ipv4(context, IcmpFrame(icmp_message::DESTINATION_UNREACHABLE, 3, quote), false);

            CheckDropped(decided);
            CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::ICMP_RECEIVED, Counter::ICMP_ERRORS_RECEIVED);
        }
    }

    TEST(FrameClassifierIcmpTests, AnyOtherTypeIsDropped)
    {
        for (const uint8_t type : {icmp_message::SOURCE_QUENCH, uint8_t(13), uint8_t(255)})
        {
            const classification decided = frame_classifier::classify_ipv4(context, IcmpFrame(type, 0, byte_view(DATA)), false);

            CheckDropped(decided);
            CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::ICMP_RECEIVED);
        }
    }

    TEST(FrameClassifierUdpTests, AMalformedDatagramIsDropped)
    {
        frame_editor edited(UdpFrame());

        edited.flip(frame_editor::IP + ipv4_header::SIZE + 6, 0xFF);

        const classification decided = frame_classifier::classify_ipv4(context, edited.frame(), false);

        CheckDropped(decided);
        CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::UDP_RECEIVED, Counter::UDP_MALFORMED);
    }

    TEST(FrameClassifierUdpTests, ADatagramIsDispatchedByItsPortAndRefusedIfUnclaimed)
    {
        const ethernet_frame frame = UdpFrame();
        const ipv4_header::parse_result header = ipv4_header::parse(frame);

        CHECK_TRUE(header.has_value());

        const classification decided = frame_classifier::classify_ipv4(context, frame, false);

        CheckDisposition(disposition::DISPATCH, decided);
        CHECK_EQUAL(static_cast<int>(dispatch_event::DATA), static_cast<int>(decided.event()));
        CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::UDP_RECEIVED);
        CHECK_TRUE(decided.key() == dispatch_key::for_udp(udp_port(5000), interface_set::only(BINDING)));
        CHECK_EQUAL(udp_port(9000), decided.parsed().udp_->source_port());
        CHECK_TRUE(equal_bytes(decided.parsed().udp_->payload(), byte_view(DATA)));
        CHECK_FALSE(decided.reply_now().has_value());

        CHECK_TRUE(decided.reply_if_unclaimed().has_value());
        CHECK_EQUAL(static_cast<int>(ReplyKind::ICMP_ERROR), static_cast<int>(decided.reply_if_unclaimed()->kind()));
        CHECK_EQUAL(icmp_message::DESTINATION_UNREACHABLE, decided.reply_if_unclaimed()->error().type_);
        CHECK_EQUAL(icmp_message::CODE_PORT_UNREACHABLE, decided.reply_if_unclaimed()->error().code_);
        CHECK_TRUE(equal_bytes(decided.reply_if_unclaimed()->data(), header->bytes().first(ipv4_header::SIZE + 8)));
    }

    TEST(FrameClassifierUdpTests, TheKeyNamesTheInterfaceItArrivedOn)
    {
        const classify_context other{.binding_ = OTHER_BINDING, .hardware_ = HOST_MAC, .mtu_ = MTU, .configurations_ = Configurations()};
        const ethernet_frame frame = UdpFrame({.source_ = ipv4_address(192, 168, 7, 1), .destination_ = OTHER_HOST});
        const classification decided = frame_classifier::classify_ipv4(other, frame, false);

        CheckDisposition(disposition::DISPATCH, decided);
        CHECK_TRUE(decided.key() == dispatch_key::for_udp(udp_port(5000), interface_set::only(OTHER_BINDING)));
    }

    TEST(FrameClassifierTcpTests, AMalformedSegmentIsDropped)
    {
        frame_editor edited(TcpFrame({.ports_ = TO_PORT_80, .control_ = {.syn_ = true}}));

        edited.flip(frame_editor::IP + ipv4_header::SIZE + 4, 0x01);         //  the sequence number the checksum covers

        const classification decided = frame_classifier::classify_ipv4(context, edited.frame(), false);

        CheckDropped(decided);
        CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::TCP_RECEIVED, Counter::TCP_MALFORMED);
    }

    TEST(FrameClassifierTcpTests, ASegmentWithAnAckIsResetAtTheNumberItAcknowledged)
    {
        const ethernet_frame frame =
            TcpFrame({.ports_ = TO_PORT_80, .sequence_ = tcp_sequence(500), .acknowledgment_ = tcp_sequence(0xFFFFFFFF), .control_ = {.ack_ = true, .fin_ = true}},
                     byte_view(DATA));
        const tcp_segment_fields reset = CheckReset(frame_classifier::classify_ipv4(context, frame, false));

        CHECK_EQUAL(0xFFFFFFFFU, reset.sequence_.value());
        CHECK_TRUE(reset.control_ == tcp_control{.rst_ = true});
    }

    TEST(FrameClassifierTcpTests, ASegmentWithoutAnAckIsAcknowledgedWhole)
    {
        //  SEG.LEN counts the data, and one each for SYN and FIN, and the acknowledgment wraps.

        const struct
        {
            tcp_segment_fields fields_;
            byte_view data_;
            uint32_t acknowledged_;
        } cases[] = {
            {{.ports_ = TO_PORT_80, .sequence_ = tcp_sequence(1000), .control_ = {.syn_ = true}, .mss_ = 1460}, {}, 1001},
            {{.ports_ = TO_PORT_80, .sequence_ = tcp_sequence(5000)}, byte_view(DATA), 5000 + DATA.size()},
            {{.ports_ = TO_PORT_80, .sequence_ = tcp_sequence(5000), .control_ = {.fin_ = true}}, byte_view(DATA), 5000 + DATA.size() + 1},
            {{.ports_ = TO_PORT_80, .sequence_ = tcp_sequence(0xFFFFFFFF), .control_ = {.syn_ = true, .fin_ = true}}, {}, 1},
            {{.ports_ = TO_PORT_80, .sequence_ = tcp_sequence(77)}, {}, 77},
        };

        for (const auto &segment : cases)
        {
            const tcp_segment_fields reset = CheckReset(frame_classifier::classify_ipv4(context, TcpFrame(segment.fields_, segment.data_), false));

            CHECK_EQUAL(0U, reset.sequence_.value());
            CHECK_EQUAL(segment.acknowledged_, reset.acknowledgment_.value());
            CHECK_TRUE(reset.control_ == (tcp_control{.ack_ = true, .rst_ = true}));
        }
    }

    TEST(FrameClassifierTcpTests, ASegmentIsDispatchedByItsConnectionOnItsInterface)
    {
        const tcp_segment_fields fields = {.ports_ = TO_PORT_80, .sequence_ = tcp_sequence(500), .acknowledgment_ = tcp_sequence(9000),
                                           .control_ = {.ack_ = true}, .window_ = 4096};
        const ethernet_frame frame = TcpFrame(fields, byte_view(DATA));
        const classification decided = frame_classifier::classify_ipv4(context, frame, false);

        CheckDisposition(disposition::DISPATCH, decided);
        CHECK_TRUE(decided.key() == dispatch_key::for_tcp({.local_ = {.ip_address_ = HOST, .port_ = tcp_port(80)},
                                                           .remote_ = {.ip_address_ = PEER, .port_ = tcp_port(40000)}},
                                                          interface_set::only(BINDING)));
        CHECK_TRUE(decided.parsed().ip_.has_value());
        CHECK_TRUE(decided.parsed().tcp_.has_value());
        CHECK_EQUAL(500U, decided.parsed().tcp_->sequence().value());
        CHECK_EQUAL(9000U, decided.parsed().tcp_->acknowledgment().value());
        CHECK_EQUAL(4096, decided.parsed().tcp_->window());
        CHECK_TRUE(equal_bytes(decided.parsed().tcp_->payload(), byte_view(DATA)));

        const classify_context other{.binding_ = OTHER_BINDING, .hardware_ = HOST_MAC, .mtu_ = MTU, .configurations_ = Configurations()};
        const classification elsewhere = frame_classifier::classify_ipv4(other, TcpFrame(fields, {}, {.source_ = PEER, .destination_ = OTHER_HOST}), false);

        CHECK_TRUE(elsewhere.key() == dispatch_key::for_tcp({.local_ = {.ip_address_ = OTHER_HOST, .port_ = tcp_port(80)},
                                                             .remote_ = {.ip_address_ = PEER, .port_ = tcp_port(40000)}},
                                                            interface_set::only(OTHER_BINDING)));
    }

    TEST(FrameClassifierTcpTests, AResetIsNeverAnswered)
    {
        for (const tcp_control control : {tcp_control{.rst_ = true}, tcp_control{.ack_ = true, .rst_ = true}, tcp_control{.rst_ = true, .syn_ = true}})
        {
            const classification decided = frame_classifier::classify_ipv4(context, TcpFrame({.ports_ = TO_PORT_80, .control_ = control}), false);

            CheckDisposition(disposition::DISPATCH, decided);
            CHECK_FALSE(decided.reply_if_unclaimed().has_value());
            CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::TCP_RECEIVED);
        }
    }

    TEST(FrameClassifierTcpTests, ASegmentSentToABroadcastIsDropped)
    {
        const tcp_segment_fields syn = {.ports_ = TO_PORT_80, .control_ = {.syn_ = true}};

        for (const ipv4_address broadcast : {HOST_SUBNET_BROADCAST, ipv4_address::broadcast()})
        {
            const classification decided =
                frame_classifier::classify_ipv4(context, TcpFrame(syn, {}, {.source_ = PEER, .destination_ = broadcast}, TO_ALL), true);

            CheckDropped(decided);
            CheckCounts(decided.counts(), Counter::IP_RECEIVED, Counter::TCP_RECEIVED);
        }
    }

    TEST(FrameClassifierTcpTests, AnAcceptedDatagramIsClassifiedWithoutCountingItAgain)
    {
        const ethernet_frame frame = TcpFrame({.ports_ = TO_PORT_80, .control_ = {.syn_ = true}});
        const ipv4_header::parse_result header = ipv4_header::parse(frame);

        CHECK_TRUE(header.has_value());

        const classification decided = frame_classifier::classify_datagram(context, *header);

        CheckDisposition(disposition::DISPATCH, decided);
        CheckCounts(decided.counts(), Counter::TCP_RECEIVED);
    }

    TEST(FrameClassifierPurityTests, TheSameFrameIsAlwaysClassifiedTheSame)
    {
        const ethernet_frame frames[] = {UdpFrame(), EchoFrame(icmp_message::ECHO_REQUEST), EchoFrame(icmp_message::ECHO_REPLY)};

        for (const ethernet_frame &frame : frames)
        {
            const classification first = frame_classifier::classify(context, frame);

            frame_classifier::classify(context, frames[0]);

            const classification second = frame_classifier::classify(context, frame);

            CheckDisposition(first.action(), second);
            CHECK_TRUE(first.key() == second.key());
            CHECK_EQUAL(first.reply_now().has_value(), second.reply_now().has_value());
            CHECK_EQUAL(first.reply_if_unclaimed().has_value(), second.reply_if_unclaimed().has_value());

            for (uint32_t i = 0; i < stack_statistics::SIZE; i++)
            {
                CHECK_EQUAL(first.counts().contains(static_cast<Counter>(i)), second.counts().contains(static_cast<Counter>(i)));
            }
        }
    }
} // namespace
