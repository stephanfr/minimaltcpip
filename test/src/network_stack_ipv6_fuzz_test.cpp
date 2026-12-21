// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <inplace_vector>
#include <optional>

#include "arp.h"
#include "dhcpv6.h"
#include "dhcpv6_server_builder.h"
#include "dns.h"
#include "icmpv6.h"
#include "interface_group.h"
#include "ip_packet.h"
#include "ipv6.h"
#include "ipv6_builder.h"
#include "mld_messages.h"
#include "neighbour_message_builder.h"
#include "neighbour_messages.h"
#include "network_stack.h"
#include "network_stack_test_access.h"
#include "stack_test_support.h"
#include "tcp_fuzz_support.h"
#include "udp.h"

//  As network_stack_fuzz_test.cpp, for IPv6: damaged frames for a stack with a static address and one it makes, a socket
//      for any address and one pinned to the static one, a listener, connections, lookups, echoes and a DHCPv6 client.

namespace
{
    using namespace minimaltcpip;

    using Advertisement = router_advertisement_builder;
    using Counter = network_stack::counter;
    using State = network_stack::ipv6_state;
    using Dhcpv6State = dhcpv6_client::client_state;

    const mac_address HOST_MAC(0x02, 0, 0, 0, 0, 0x01);
    const mac_address PEER_MAC(0x02, 0, 0, 0, 0, 0x02);
    const mac_address ROUTER_MAC(0x02, 0, 0, 0, 0, 0x0A);

    const ipv6_prefix NETWORK = {.ip_address_ = ipv6_address(0x2001, 0xDB8, 1, 0, 0, 0, 0, 0), .length_ = 64};
    const ipv6_prefix HOST = {.ip_address_ = ipv6_address(0x2001, 0xDB8, 2, 0, 0, 0, 0, 0x15), .length_ = 64};
    const ipv6_address PEER(0x2001, 0xDB8, 2, 0, 0, 0, 0, 0x20);
    const ipv6_address LINK_PEER(0xFE80, 0, 0, 0, 0, 0, 0, 0x20);
    const ipv6_address ROUTER(0xFE80, 0, 0, 0, 0, 0, 0, 1);
    const ipv6_address REMOTE(0x2001, 0xDB8, 0xFF, 0, 0, 0, 0, 7);
    const ipv6_address UNSPECIFIED;

    constexpr udp_port SERVICE_PORT(5000);
    constexpr udp_port PINNED_PORT(5001);
    constexpr tcp_port LISTENING_PORT(80);
    constexpr udp_port DNS_PORT(53);

    constexpr uint8_t ICMPV6 = ipv6_header::PROTOCOL_ICMPV6;
    constexpr uint8_t UDP = ipv4_header::PROTOCOL_UDP;
    constexpr uint8_t TCP = ipv4_header::PROTOCOL_TCP;

    constexpr uint32_t ROUNDS = 100000;

    //  Each counter that shows something was reached, past its checksums, by what the fuzzer sends.

    constexpr Counter REACHED[] = {
        Counter::UNKNOWN_ETHERTYPES,      Counter::ND_SOLICITATIONS_SENT,   Counter::ND_ADVERTISEMENTS_SENT, Counter::ND_FAILURES,
        Counter::ROUTER_ADVERTISEMENTS,   Counter::IPV6_ADDRESS_CONFLICTS,  Counter::IPV6_ADDRESS_DISPUTES,  Counter::ADDRESS_RECHECKS,
        Counter::IP_MALFORMED,            Counter::IP_FRAGMENTS_DROPPED,    Counter::IP_REASSEMBLED,         Counter::IP_REASSEMBLY_TIMEOUTS,
        Counter::IP_REASSEMBLY_EVICTIONS, Counter::IP_NOT_FOR_US,           Counter::IP_UNKNOWN_PROTOCOLS,   Counter::IP_OVER_MTU,
        Counter::ICMP_MALFORMED,          Counter::ICMP_ECHOES_ANSWERED,    Counter::ICMP_ECHO_REPLIES,      Counter::ICMP_ERRORS_RECEIVED,
        Counter::ICMP_ERRORS_SENT,        Counter::ICMP_ERRORS_SUPPRESSED,  Counter::ICMP_REDIRECTS_ACCEPTED, Counter::ICMP_REDIRECTS_IGNORED,
        Counter::UDP_RECEIVED,            Counter::UDP_MALFORMED,           Counter::UDP_NO_PORT,            Counter::TCP_RECEIVED,
        Counter::TCP_MALFORMED,           Counter::TCP_SENT,                Counter::TCP_RETRANSMITTED,      Counter::TCP_FAST_RETRANSMITS,
        Counter::TCP_RESETS_SENT,         Counter::TCP_RESETS_RECEIVED,     Counter::TCP_CHALLENGE_ACKS,     Counter::TCP_OUT_OF_ORDER,
        Counter::TCP_TIMEOUTS,            Counter::TCP_CONNECTS,            Counter::TCP_ACCEPTS,            Counter::TCP_CONNECT_FAILURES,
        Counter::TCP_SYNS_DROPPED,        Counter::TCP_ICMP_IGNORED,        Counter::DNS_RESPONSES,          Counter::DNS_RESPONSES_IGNORED,
        Counter::DNS_CACHE_HITS,          Counter::DHCPV6_MALFORMED,        Counter::DHCPV6_LEASES,          Counter::DHCPV6_RENEWALS,
        Counter::DHCPV6_LEASES_LOST,
    };

    //  The latest of each thing the stack sent that a frame can answer or quote.

    struct LastSent
    {
        minstd::optional<ipv6_address> asked_for_;                                  //  a solicitation's target
        minstd::optional<byte_buffer<ip_datagram::CAPACITY>> packet_;
        minstd::optional<byte_buffer<ip_datagram::CAPACITY>> echo_request_;
        minstd::optional<byte_buffer<dns_query::MAX_SIZE>> dns_query_;
        ipv6_endpoints dns_endpoints_;                                          //  the query's
        udp_port dns_port_;
        minstd::optional<dhcpv6_message> dhcpv6_;
    };

    struct Reached
    {
        uint64_t datagrams_read_ = 0;
        uint64_t pinned_datagrams_read_ = 0;
        uint64_t replies_sent_ = 0;
        uint64_t socket_errors_ = 0;
        uint64_t path_mtus_ = 0;
        uint64_t echoes_replied_ = 0;
        uint64_t managed_ = 0;
        uint64_t advertised_dns_servers_ = 0;
        uint64_t lookups_resolved_ = 0;
        minstd::array<uint64_t, static_cast<size_t>(State::CONFLICT) + 1> states_{};
        minstd::array<uint64_t, static_cast<size_t>(Dhcpv6State::INFORMED) + 1> dhcpv6_states_{};
    };

    template <typename Result>
    auto Started(Result &&result)
    {
        CHECK_TRUE(result.has_value());
        return minstd::move(*result);
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP_BASE(NetworkStackIpv6FuzzTests, TcpFuzzFixture)
    {
        FuzzInterface lan_{HOST_MAC};
        minstd::optional<attached_interface> bound_;
        minstd::optional<udp_socket> socket_;
        minstd::optional<udp_socket> pinned_socket_;
        minstd::optional<tcp_listener> listener_;
        minstd::optional<echo> echo_;
        minstd::optional<lookup> lookup_;
        LastSent last_;
        Reached reached_;
        stack_time now_ = At(0);
        uint32_t round_ = 0;

        //  A datagram to the socket being sent in pieces, one at a time.

        byte_editor<1400> fragmented_;
        size_t next_fragment_ = 0;
        uint32_t fragment_id_ = 1;

        void setup() override
        {
            network_stack::attach_result attached = attach(stack_, lan_);

            CHECK_TRUE(attached.has_value());
            bound_.emplace(minstd::move(*attached));
            socket_.emplace(Started(stack_.interfaces().open_udp(SERVICE_PORT)));
            pinned_socket_.emplace(Started(stack_.group({{*bound_, HOST.ip_address_}})->open_udp(PINNED_PORT)));
            listener_.emplace(Started(stack_.interfaces().listen_tcp(LISTENING_PORT, {})));
            Start();
        }

        void teardown() override
        {
            CHECK_TRUE(network_stack_test_access::dispatcher_agrees(stack_));
        }

        void Start()
        {
            const minstd::optional<ipv6_address> dns_server = dice_.OneIn(4) ? minstd::optional<ipv6_address>() : minstd::optional<ipv6_address>(PEER);

            CHECK_TRUE(at(now_, *bound_).start_ipv6({.address_ = HOST, .dns_server_ = dns_server}).has_value());
        }

        ipv6_address Anywhere()
        {
            byte_editor<ipv6_address::LENGTH> bytes;

            FillRandom(bytes, 0, ipv6_address::LENGTH);
            bytes.set_length(ipv6_address::LENGTH);

            return ipv6_address(bytes.bytes());
        }

        //  One of ours, usable or not.

        ipv6_address Ours()
        {
            const ipv6_status status = *bound_->ipv6();

            return status.addresses_.empty() ? HOST.ip_address_ : status.addresses_[dice_.Below(status.addresses_.size())].prefix_.ip_address_;
        }

        //  One the stack answers at, so a flood reaches the listener.

        ipv6_address Usable()
        {
            const ipv6_status status = *bound_->ipv6();
            minstd::inplace_vector<ipv6_address, ipv6_addresses::ENTRIES> usable;

            for (const ipv6_addresses::entry &ours : status.addresses_)
            {
                if (ours.is_usable())
                {
                    usable.push_back(ours.prefix_.ip_address_);
                }
            }

            return usable.empty() ? HOST.ip_address_ : usable[dice_.Below(usable.size())];
        }

        ipv6_address Another()
        {
            const ipv6_address others[] = {PEER, PEER, LINK_PEER, ROUTER, REMOTE};

            return dice_.OneIn(16) ? Anywhere() : others[dice_.Below(5)];
        }

        ipv6_endpoints ToUs()
        {
            return {.source_ = Another(), .destination_ = dice_.OneIn(8) ? ipv6_address::all_nodes() : Ours()};
        }

        void Feed(byte_view packet, const ipv6_address &destination, const mac_address &source = PEER_MAC)
        {
            const mac_address hardware = destination.is_multicast() ? destination.multicast_hardware() : HOST_MAC;

            input(stack_, lan_, ethernet_frame({.source_ = source, .destination_ = hardware}, ethernet_header::ETHERTYPE_IPV6, packet), now_);
        }

        //  An extension header or two now and then, damaged or not, then the message.

        template <size_t CAPACITY>
        void FeedMessage(uint8_t protocol, const byte_editor<CAPACITY> &message, const ipv6_endpoints &endpoints, uint8_t hop_limit = 64)
        {
            ipv6_builder packet(endpoints.source_, endpoints.destination_);

            packet.set(7, hop_limit);

            while (dice_.OneIn(8))
            {
                Extend(packet);
            }

            packet.payload(protocol, message.bytes());
            Feed(packet.bytes(), endpoints.destination_);
        }

        void Extend(ipv6_builder &packet)
        {
            byte_editor<32> options;
            const size_t length = dice_.Below(32);

            switch (dice_.Below(3))
            {
            case 0:
                packet.routing(dice_.Byte(), static_cast<uint8_t>(dice_.Below(2)));
                break;
            default:
                FillRandom(options, 0, dice_.OneIn(2) ? length : 0);
                options.set_length(length);
                packet.options(dice_.OneIn(2) ? ipv6_builder::HOP_BY_HOP : ipv6_builder::DESTINATION_OPTIONS, options.bytes());
                break;
            }
        }

        //  Damages a message, makes its checksum right, and feeds it in.

        void SealIcmp(byte_editor<ip_datagram::MAX_CONTENTS> &message, const ipv6_endpoints &endpoints, uint8_t hop_limit)
        {
            Damage(message);
            message.set_be16(2, 0);
            message.set_be16(2, ip_transport_checksum(endpoints, ICMPV6, message.bytes(), byte_view()));
            FeedMessage(ICMPV6, message, endpoints, hop_limit);
        }

        //  A whole datagram's message, the same way.

        void SealIcmp(const ip_datagram &datagram)
        {
            const ipv6_header header = *ipv6_header::parse(datagram.bytes());
            byte_editor<ip_datagram::MAX_CONTENTS> message(datagram.bytes().subview(ipv6_header::SIZE));

            SealIcmp(message, {.source_ = header.source(), .destination_ = header.destination()}, dice_.OneIn(32) ? 64 : header.hop_limit());
        }

        //  A frame of each kind.

        void Udp()
        {
            byte_editor<ip_datagram::MAX_CONTENTS> datagram;
            const size_t payload = dice_.OneIn(4) ? dice_.Below(udp_datagram::max_payload(ip_family::IPV6) + 1) : dice_.Below(120);
            const size_t length = udp_datagram::HEADER_SIZE + payload;
            const ipv6_endpoints endpoints = ToUs();

            FillRandom(datagram, 0, length);
            datagram.set_length(length);
            datagram.set_be16(2, dice_.OneIn(2) ? (dice_.OneIn(4) ? PINNED_PORT : SERVICE_PORT).value() : static_cast<uint16_t>(dice_.Roll()));
            datagram.set_be16(4, static_cast<uint16_t>(length));
            Damage(datagram);
            datagram.set_be16(6, 0);
            datagram.set_be16(6, ip_transport_checksum(endpoints, UDP, datagram.bytes(), byte_view()));
            FeedMessage(UDP, datagram, endpoints);
        }

        //  The stack's latest query, answered with records of any kind.

        void DnsAnswer()
        {
            if (!last_.dns_query_)
            {
                Udp();
                return;
            }

            byte_editor<512> answer(last_.dns_query_->view());
            const uint64_t records = dice_.Below(6);
            size_t at = answer.length();

            answer.set_be16(2, dice_.OneIn(4) ? static_cast<uint16_t>(dice_.Roll()) : (dice_.OneIn(4) ? 0x8183 : 0x8180));
            answer.set_be16(dice_.OneIn(4) ? 8 : 6, dice_.OneIn(4) ? static_cast<uint16_t>(dice_.Roll()) : static_cast<uint16_t>(records));

            for (uint64_t i = 0; i < records; i++)
            {
                if (dice_.OneIn(6))
                {
                    const size_t label = dice_.Below(70);

                    answer.set(at++, static_cast<uint8_t>(label));
                    FillRandom(answer, at, label);
                    at += label;
                    answer.set(at++, 0);
                }
                else
                {
                    answer.set_be16(at, static_cast<uint16_t>(0xC000 | (dice_.OneIn(4) ? dice_.Below(200) : 12)));
                    at += 2;
                }

                const uint16_t types[] = {28, 28, 5, 6, 1};                         //  AAAA, CNAME, SOA or A
                const uint16_t data_length = dice_.OneIn(2) ? 16 : static_cast<uint16_t>(dice_.Below(40));

                answer.set_be16(at, types[dice_.Below(5)]);
                answer.set_be16(at + 2, 1);
                answer.set_be32(at + 4, static_cast<uint32_t>(dice_.Roll()));
                answer.set_be16(at + 8, data_length);
                at += 10;
                const ipv6_address address = dice_.OneIn(4) ? Anywhere() : REMOTE;

                answer.set_bytes(at, address.bytes());
                FillRandom(answer, at + ipv6_address::LENGTH, dice_.OneIn(2) ? 24 : 0);
                at += dice_.OneIn(8) ? dice_.Below(64) : data_length;
            }

            answer.set_length(at);
            Damage(answer);

            const ipv6_endpoints endpoints = {.source_ = last_.dns_endpoints_.destination_, .destination_ = last_.dns_endpoints_.source_};
            byte_editor<ip_datagram::MAX_CONTENTS> datagram;

            datagram.set_be16(0, DNS_PORT.value());
            datagram.set_be16(2, last_.dns_port_.value());
            datagram.set_be16(4, static_cast<uint16_t>(udp_datagram::HEADER_SIZE + answer.length()));
            datagram.set_bytes(udp_datagram::HEADER_SIZE, answer.bytes());
            datagram.set_length(udp_datagram::HEADER_SIZE + answer.length());
            datagram.set_be16(6, ip_transport_checksum(endpoints, UDP, datagram.bytes(), byte_view()));
            FeedMessage(UDP, datagram, endpoints);
        }

        ip_endpoints AnyEndpoints() override
        {
            return ToUs();
        }

        void FeedSegment(const segment_bytes &segment, const ip_endpoints &endpoints) override
        {
            FeedMessage(TCP, segment, *endpoints.as_ipv6());
        }

        //  An echo request, a reply to the stack's, an error quoting what it sent, or a message of any type.

        void Icmp()
        {
            byte_editor<ip_datagram::MAX_CONTENTS> message;
            ipv6_endpoints endpoints = ToUs();
            const size_t length = icmp_message::HEADER_SIZE + (dice_.OneIn(8) ? dice_.Below(icmpv6::MAX_ECHO_DATA + 1) : dice_.Below(200));

            FillRandom(message, 0, length);
            message.set_length(length);
            message.set(1, 0);

            switch (dice_.Below(4))
            {
            case 0:
                message.set(0, icmpv6::ECHO_REQUEST);
                break;
            case 1:
                if (last_.echo_request_)
                {
                    const ipv6_header asked = *ipv6_header::parse(last_.echo_request_->view());

                    message = byte_editor<ip_datagram::MAX_CONTENTS>(last_.echo_request_->view().subview(ipv6_header::SIZE));
                    endpoints = {.source_ = asked.destination(), .destination_ = asked.source()};
                }

                message.set(0, icmpv6::ECHO_REPLY);
                break;
            case 2:
                if (last_.packet_)
                {
                    const ipv6_header sent = *ipv6_header::parse(last_.packet_->view());

                    message.set_bytes(icmp_message::HEADER_SIZE, last_.packet_->view().first(icmpv6::MAX_QUOTE));
                    message.set_length(icmp_message::HEADER_SIZE + minstd::min(last_.packet_->length(), icmpv6::MAX_QUOTE));
                    endpoints.destination_ = sent.source();
                }

                message.set(0, static_cast<uint8_t>(1 + dice_.Below(4)));
                message.set(1, static_cast<uint8_t>(dice_.Below(6)));
                message.set_be32(4, dice_.OneIn(4) ? static_cast<uint32_t>(dice_.Roll()) : static_cast<uint32_t>(1000 + dice_.Below(600)));
                break;
            default:
                message.set(0, dice_.Byte());
                break;
            }

            SealIcmp(message, endpoints, 64);
        }

        //  Questions and claims about our addresses and others', and answers to what the stack asked.

        void Neighbour()
        {
            const ipv6_address target = dice_.OneIn(2) ? Ours() : Another();
            const ipv6_address source = Another();

            switch (dice_.Below(6))
            {
            case 0:
                SealIcmp(neighbour_solicitation_datagram_for({.source_ = UNSPECIFIED, .target_ = target, .source_hardware_ = minstd::nullopt, .nonce_ = dice_.Roll()},
                                                             target.solicited_node()));
                break;
            case 1:
            case 2:
                SealIcmp(neighbour_solicitation_datagram_for({.source_ = source, .target_ = target, .source_hardware_ = PEER_MAC},
                                                             dice_.OneIn(2) ? target : target.solicited_node()));
                break;
            case 3:

                //  Seldom, as each takes an address from the stack while it checks it.

                if (dice_.OneIn(4))
                {
                    SealIcmp(neighbour_advertisement_datagram_for({.source_ = target, .target_ = target, .target_hardware_ = PEER_MAC, .override_ = dice_.OneIn(2)},
                                                                  ipv6_address::all_nodes()));
                }
                break;
            default:
                if (last_.asked_for_)
                {
                    SealIcmp(neighbour_advertisement_datagram_for({.source_ = *last_.asked_for_, .target_ = *last_.asked_for_, .target_hardware_ = PEER_MAC,
                                                                   .router_ = *last_.asked_for_ == ROUTER, .solicited_ = true, .override_ = dice_.OneIn(2)},
                                                                  Ours()));
                }
                break;
            }
        }

        //  Another host has each address the stack tries, until it has none left to try.

        void ClaimAll()
        {
            lan_.Bounce();

            for (uint32_t tried = 0; tried <= ipv6_addresses::MAX_CONFLICTS; tried++)
            {
                poll(stack_, now_);

                const ipv6_status status = *bound_->ipv6();

                for (const ipv6_addresses::entry &entry : status.addresses_)
                {
                    const ip_datagram claim = neighbour_advertisement_datagram_for({.source_ = entry.prefix_.ip_address_, .target_ = entry.prefix_.ip_address_, .target_hardware_ = PEER_MAC},
                                                                                   ipv6_address::all_nodes());

                    Feed(claim.bytes(), ipv6_address::all_nodes());
                }
            }
        }

        //  The stack's latest DHCPv6 message answered: an address in the network or anywhere, or none and why, and any of
        //      the rest, with times short enough to run out.

        void Dhcpv6Answer()
        {
            if (!last_.dhcpv6_)
            {
                Router();
                return;
            }

            using Status = dhcpv6_message::status;

            dhcpv6_server_builder answer(dice_.OneIn(4) ? dhcpv6_message::message_type::ADVERTISE : dhcpv6_message::message_type::REPLY, *last_.dhcpv6_);
            const ipv6_address leasable(0x2001, 0xDB8, 1, 0, 0, 0, 0, static_cast<uint16_t>(0x100 + dice_.Below(4)));
            const uint32_t t1 = static_cast<uint32_t>(dice_.Below(300));
            const uint32_t preferred = static_cast<uint32_t>(dice_.Below(2000));

            if (dice_.OneIn(8))
            {
                answer.message_status(static_cast<Status>(dice_.Below(7)));
            }

            if (dice_.OneIn(4))
            {
                answer.ia_status(static_cast<Status>(dice_.Below(7)));
            }
            else if (dice_.OneIn(8))
            {
                answer.lease(Anywhere(), static_cast<uint32_t>(dice_.Roll()), static_cast<uint32_t>(dice_.Roll()), static_cast<uint32_t>(dice_.Roll()),
                             static_cast<uint32_t>(dice_.Roll()));
            }
            else
            {
                answer.lease(leasable, t1, t1 + static_cast<uint32_t>(dice_.Below(300)), preferred, preferred + static_cast<uint32_t>(dice_.Below(2000)));
            }

            if (dice_.OneIn(2))
            {
                answer.preference(dice_.OneIn(2) ? UINT8_MAX : dice_.Byte());
            }

            if (dice_.OneIn(4))
            {
                answer.dns_servers({REMOTE, Anywhere()});
            }

            if (dice_.OneIn(4))
            {
                answer.refresh(static_cast<uint32_t>(dice_.Below(2000)));
            }

            const ipv6_status status = *bound_->ipv6();
            const ipv6_address link_local = status.addresses_.empty() ? Ours() : status.addresses_[0].prefix_.ip_address_;
            const ipv6_endpoints endpoints = {.source_ = dice_.OneIn(2) ? LINK_PEER : ROUTER, .destination_ = link_local};
            byte_editor<ip_datagram::MAX_CONTENTS> datagram;

            datagram.set_be16(0, dice_.OneIn(16) ? static_cast<uint16_t>(dice_.Roll()) : DHCPV6_SERVER_PORT.value());
            datagram.set_be16(2, DHCPV6_CLIENT_PORT.value());
            datagram.set_be16(4, static_cast<uint16_t>(udp_datagram::HEADER_SIZE + answer.bytes().length()));
            datagram.set_bytes(udp_datagram::HEADER_SIZE, answer.bytes());
            datagram.set_length(udp_datagram::HEADER_SIZE + answer.bytes().length());

            if (dice_.OneIn(4))
            {
                Damage(datagram);
            }

            datagram.set_be16(6, 0);
            datagram.set_be16(6, ip_transport_checksum(endpoints, UDP, datagram.bytes(), byte_view()));
            FeedMessage(UDP, datagram, endpoints);
        }

        void Router()
        {
            const ipv6_address router = dice_.OneIn(8) ? LINK_PEER : ROUTER;
            Advertisement advertisement(router);

            advertisement.lifetime(dice_.OneIn(8) ? 0s : seconds(dice_.Below(1800)));
            advertisement.flags(dice_.OneIn(8) ? dice_.Byte() : 0);

            if (dice_.OneIn(2))
            {
                advertisement.hardware(ROUTER_MAC);
            }

            if (dice_.OneIn(2))
            {
                const seconds valid(dice_.Below(20000));

                advertisement.prefix(dice_.OneIn(16) ? ipv6_prefix{.ip_address_ = Anywhere(), .length_ = static_cast<uint32_t>(dice_.Below(256))} : NETWORK,
                                     {.valid_ = valid, .preferred_ = seconds(dice_.Below(static_cast<uint64_t>(valid.count()) + 2))},
                                     dice_.OneIn(8) ? dice_.Byte() : static_cast<uint8_t>(Advertisement::ON_LINK | Advertisement::AUTONOMOUS));
            }

            if (dice_.OneIn(4))
            {
                advertisement.mtu(static_cast<uint32_t>(dice_.OneIn(4) ? dice_.Roll() : 1280 + dice_.Below(300)));
            }

            if (dice_.OneIn(4))
            {
                advertisement.dns_servers({REMOTE, Anywhere()}, seconds(dice_.Below(1000)));
            }

            if (dice_.OneIn(4))
            {
                advertisement.timing(milliseconds(dice_.Below(60000)), milliseconds(dice_.Below(5000)));
            }

            SealIcmp(advertisement.datagram());
        }

        void Redirect()
        {
            const ipv6_address target = dice_.OneIn(2) ? LINK_PEER : Another();
            const ipv6_address destination = dice_.OneIn(8) ? Another() : REMOTE;
            byte_buffer<2 * ipv6_address::LENGTH> body(target.bytes());

            body.append(destination.bytes());
            SealIcmp(icmpv6_datagram_for({.source_ = dice_.OneIn(8) ? LINK_PEER : ROUTER, .destination_ = Ours()},
                                         {.type_ = icmpv6::REDIRECT, .hop_limit_ = neighbour_message::HOP_LIMIT}, body.view()));
        }

        void ListenerQuery()
        {
            const ipv6_address group = dice_.OneIn(2) ? UNSPECIFIED : Ours().solicited_node();
            byte_buffer<ipv6_address::LENGTH + 4> body(group.bytes());

            if (dice_.OneIn(2))
            {
                body.append_zeros(4);
            }

            SealIcmp(icmpv6_datagram_for({.source_ = ROUTER, .destination_ = ipv6_address::all_nodes()},
                                         {.type_ = icmpv6::LISTENER_QUERY, .rest_ = static_cast<uint32_t>(dice_.Roll()), .hop_limit_ = mld_query::HOP_LIMIT}, body.view()));
        }

        //  The next piece of a datagram, now and then out of place or damaged.

        void Fragment()
        {
            const ipv6_endpoints endpoints = {.source_ = PEER, .destination_ = HOST.ip_address_};

            if (next_fragment_ == 0)
            {
                const size_t length = udp_datagram::HEADER_SIZE + dice_.Below(1300);

                FillRandom(fragmented_, 0, length);
                fragmented_.set_length(length);
                fragmented_.set_be16(2, SERVICE_PORT.value());
                fragmented_.set_be16(4, static_cast<uint16_t>(length));
                fragmented_.set_be16(6, 0);
                fragmented_.set_be16(6, ip_transport_checksum(endpoints, UDP, fragmented_.bytes(), byte_view()));
                fragment_id_++;
            }

            const size_t whole = fragmented_.length();
            const size_t offset = dice_.OneIn(16) ? 8 * dice_.Below(200) : next_fragment_;
            const size_t wanted = 8 * (1 + dice_.Below(25));
            const size_t length = (offset + wanted < whole) ? wanted : ((offset < whole) ? whole - offset : 8);
            const bool more = offset + length < whole;
            ipv6_builder packet(endpoints.source_, endpoints.destination_);

            packet.fragment(offset, more, fragment_id_).payload(UDP, fragmented_.bytes().subview(offset, length));

            if (dice_.OneIn(8))
            {
                packet.set(ipv6_header::SIZE + dice_.Below(packet.length() - ipv6_header::SIZE), dice_.Byte());
            }

            next_fragment_ = (more && !dice_.OneIn(32)) ? offset + length : 0;
            Feed(packet.bytes(), endpoints.destination_);
        }

        //  Half of them with a header that parses, for whatever follows it.

        void Raw()
        {
            byte_editor<ip_datagram::CAPACITY> packet;
            const size_t length = dice_.OneIn(8) ? dice_.Below(1501) : dice_.Below(200);
            const ipv6_address source = Another();
            const ipv6_address destination = dice_.OneIn(4) ? Anywhere() : Ours();

            FillRandom(packet, 0, length);
            packet.set_length(length);

            if (dice_.OneIn(2) && (length > ipv6_header::SIZE))
            {
                constexpr uint8_t NEXT[] = {0, 6, 17, 43, 44, 58, 59, 60};

                packet.set(0, 0x60);
                packet.set_be16(ipv6_header::PAYLOAD_LENGTH_OFFSET, static_cast<uint16_t>(length - ipv6_header::SIZE));
                packet.set(ipv6_header::NEXT_HEADER_OFFSET, dice_.OneIn(4) ? dice_.Byte() : NEXT[dice_.Below(sizeof(NEXT))]);
                packet.set_bytes(8, source.bytes());
                packet.set_bytes(24, destination.bytes());
            }

            Feed(packet.bytes(), destination);
        }

        //  What a program on the stack does: echoes, datagrams and connections, and stopping and starting IPv6.

        void Use()
        {
            if (!lookup_ || (lookup_->status().state_ != network_stack::lookup_state::WAITING))
            {
                if (lookup_ && (lookup_->status().state_ == network_stack::lookup_state::RESOLVED))
                {
                    reached_.lookups_resolved_++;
                }

                lookup_.reset();
                Lookup();
            }

            if ((round_ % 50) == 0)
            {
                if (echo_ && (echo_->state() == network_stack::echo_state::REPLIED))
                {
                    reached_.echoes_replied_++;
                }

                echo_.reset();

                network_stack::start_echo_result started =
                    at(now_, stack_.interfaces()).start_echo(Another(), {.sequence_ = static_cast<uint16_t>(round_), .payload_length_ = dice_.Below(icmpv6::MAX_ECHO_DATA + 2)}, milliseconds(1 + dice_.Below(5000)));

                if (started)
                {
                    echo_.emplace(minstd::move(*started));
                }
            }

            if ((round_ % 31) == 0)
            {
                const minstd::array<uint8_t, udp_datagram::max_payload(ip_family::IPV6)> payload = {};

                udp_socket &sending = dice_.OneIn(4) ? *pinned_socket_ : *socket_;

                (void)at(now_, sending).send({.ip_address_ = Another(), .port_ = udp_port(9)}, byte_view(payload).first(dice_.Below(payload.size() + 1)));
            }

            UseTcp(*listener_, round_, now_, [this]() { return Another(); });

            if ((round_ % 997) == 0)
            {
                lan_.Bounce();
            }

            if ((round_ % 2003) == 0)
            {
                CHECK_TRUE(at(now_, *bound_).stop_ipv6().has_value());
            }

            if ((round_ % 4999) == 0)
            {
                ClaimAll();
            }

            const ipv6_status status = *bound_->ipv6();

            reached_.states_[static_cast<size_t>(status.state_)]++;
            reached_.managed_ += status.managed_ ? 1 : 0;
            reached_.dhcpv6_states_[static_cast<size_t>(status.dhcpv6_state_)]++;
            reached_.advertised_dns_servers_ += status.dns_server_ ? 1 : 0;

            if (((status.state_ == State::OFF) || (status.state_ == State::CONFLICT)) && dice_.OneIn(8))
            {
                Start();
            }
        }

        //  A new name most of the time, so the stack asks; else one it may have cached.

        void Lookup()
        {
            minstd::array<char, 16> name = {'n', '0', '0', '0', '0', '0', '.', 't', 'e', 's', 't'};
            uint32_t number = dice_.OneIn(8) ? 1 : round_;

            for (size_t digit = 5; digit >= 1; digit--)
            {
                name[digit] = static_cast<char>('0' + (number % 10));
                number /= 10;
            }

            network_stack::start_lookup_result started = at(now_, stack_.interfaces()).start_lookup(minstd::string_view(name.data(), 11));

            if (started)
            {
                lookup_.emplace(minstd::move(*started));
            }
        }

        //  As NetworkStackFuzzTests has it: never a loop.

        void Poll()
        {
            poll(stack_, now_);

            if (next_deadline(stack_) <= now_)
            {
                poll(stack_, now_);
            }

            CHECK_TEXT(next_deadline(stack_) > now_, "poll() leaves something due: its caller would spin");
        }

        //  Every frame the stack sent is well formed; remembers what a frame can answer or quote.

        void CheckSent(const ethernet_frame &frame)
        {
            const ethernet_header::parse_result link = ethernet_header::parse(frame);
            const ipv6_header::parse_result header = ipv6_header::parse(frame);

            CHECK_TRUE(link.has_value() && header.has_value());
            CHECK_TRUE(link->source() == HOST_MAC);
            CHECK_TRUE(header->source().is_unspecified() || header->source().is_assignable_host());
            CHECK_TRUE(header->destination().is_assignable_host() ||
                       (header->destination().is_multicast() && (link->destination() == header->destination().multicast_hardware())));

            const ipv6_packet::parse_result packet = ipv6_packet::parse(*header);

            CHECK_TRUE(packet.has_value());

            if (!header->destination().is_multicast())
            {
                last_.packet_.emplace(header->bytes());
            }

            if (packet->protocol() == UDP)
            {
                const udp_datagram::parse_result datagram = udp_datagram::parse(*packet);

                CHECK_TRUE(datagram.has_value());
                CHECK_TRUE((datagram->source_port() != PINNED_PORT) || (header->source() == HOST.ip_address_));

                if (datagram->destination_port() == DHCPV6_SERVER_PORT)
                {
                    CHECK_TRUE(header->source().is_link_local());
                    CHECK_TRUE(header->destination() == DHCPV6_SERVERS);
                    last_.dhcpv6_.emplace(dhcpv6_message::parse(datagram->payload()).value());
                    return;
                }

                if ((datagram->destination_port() == DNS_PORT) && (datagram->source_port() != SERVICE_PORT) && (datagram->source_port() != PINNED_PORT))
                {
                    last_.dns_query_.emplace(datagram->payload());
                    last_.dns_endpoints_ = {.source_ = header->source(), .destination_ = header->destination()};
                    last_.dns_port_ = datagram->source_port();
                }
                return;
            }

            if (packet->protocol() == TCP)
            {
                CheckSegment(*packet);
                return;
            }

            const icmp_message::parse_result message = icmp_message::parse(*packet);

            CHECK_TRUE(message.has_value());
            CHECK_FALSE(icmp_message::is_error(message->type()) && (header->bytes().length() > ipv6_header::MINIMUM_MTU));

            switch (message->type())
            {
            case icmpv6::NEIGHBOUR_SOLICITATION:
            {
                const neighbour_solicitation asked = *neighbour_message::parse(*packet, *message)->solicitation();

                if (!asked.source_.is_unspecified())
                {
                    last_.asked_for_ = asked.target_;
                }
                break;
            }
            case icmpv6::NEIGHBOUR_ADVERTISEMENT:
                CHECK_TRUE(neighbour_message::parse(*packet, *message)->advertisement()->target_hardware_ == HOST_MAC);
                break;
            case icmpv6::ECHO_REQUEST:
                last_.echo_request_.emplace(header->bytes());
                break;
            default:
                break;
            }
        }

        //  Reads the sockets as a program would: each datagram, some of them answered, and each error.

        void Collect()
        {
            for (udp_socket::receive_result received = socket_->receive(); received; received = socket_->receive())
            {
                reached_.datagrams_read_++;

                if (dice_.OneIn(4) && at(now_, *socket_).reply(*received, received->payload_.view().first(dice_.Below(64))))
                {
                    reached_.replies_sent_++;
                }
            }

            for (udp_socket::error_result error = socket_->take_error(); error; error = socket_->take_error())
            {
                reached_.socket_errors_++;
                reached_.path_mtus_ += error->path_mtu_ ? 1 : 0;
            }

            for (udp_socket::receive_result received = pinned_socket_->receive(); received; received = pinned_socket_->receive())
            {
                reached_.pinned_datagrams_read_++;
                CHECK_TRUE((received->destination_ == HOST.ip_address_) || received->destination_.is_multicast());
                (void)at(now_, *pinned_socket_).reply(*received, byte_view());
            }
        }

        void Round()
        {
            if ((round_ % FLOOD_INTERVAL) == (FLOOD_INTERVAL / 2))
            {
                SynFlood(LISTENING_PORT, ipv6_endpoints{.source_ = PEER, .destination_ = Usable()}, round_);
            }

            switch (dice_.Below(19))
            {
            case 0:
                Udp();
                break;
            case 1:
                Tcp(LISTENING_PORT);
                break;
            case 2:
            case 3:
            case 4:
                Icmp();
                break;
            case 5:
            case 6:
            case 7:
                Neighbour();
                break;
            case 8:
                Router();
                break;
            case 9:
                Redirect();
                break;
            case 10:
                ListenerQuery();
                break;
            case 11:
            case 12:
                Fragment();
                break;
            case 13:
            case 14:
            case 15:
                TcpAnswer(LISTENING_PORT);
                break;
            case 16:
                DnsAnswer();
                break;
            case 17:
                Dhcpv6Answer();
                break;
            default:
                Raw();
                break;
            }

            Use();
            Poll();
            lan_.TakeSent([this](const ethernet_frame &frame) { CheckSent(frame); });
            Collect();

            if ((round_ % 5000) == 0)
            {
                CHECK_TRUE(network_stack_test_access::dispatcher_agrees(stack_));
                CHECK_TRUE(network_stack_test_access::published_states_agree(stack_));
            }

            now_ += dice_.OneIn(8) ? milliseconds(dice_.Below(3000)) : milliseconds(dice_.Below(4));
        }
    };
#pragma GCC diagnostic pop

    TEST(NetworkStackIpv6FuzzTests, SurvivesDamagedFramesOfEveryProtocol)
    {
        for (round_ = 0; round_ < ROUNDS; round_++)
        {
            Round();
        }

        if (NETWORK_FUZZ_SEED != 1)
        {
            return;
        }

        for (const Counter counter : REACHED)
        {
            CHECK_TEXT(stack_.count(counter) > 0, network_stack::to_string(counter).data());
        }

        for (const State state : {State::OFF, State::CHECKING, State::LINK_LOCAL, State::GLOBAL, State::CONFLICT})
        {
            CHECK_TEXT(reached_.states_[static_cast<size_t>(state)] > 0, network_stack::to_string(state).data());
        }

        CHECK_TEXT(reached_.datagrams_read_ > 0, "no datagram reached the socket");
        CHECK_TEXT(reached_.pinned_datagrams_read_ > 0, "no datagram reached the pinned socket");
        CHECK_TEXT(reached_.replies_sent_ > 0, "no reply was sent");
        CHECK_TEXT(reached_.socket_errors_ > 0, "no ICMP error reached the socket");
        CHECK_TEXT(reached_.path_mtus_ > 0, "no path MTU was learned");
        CHECK_TEXT(reached_.echoes_replied_ > 0, "no echo was answered");
        CHECK_TEXT(tcp_bytes_read_ > 0, "no TCP text was read");
        CHECK_TEXT(tcp_errors_ > 0, "no TCP error was reported");
        CHECK_TEXT(reached_.managed_ > 0, "no router said that addresses are managed");
        CHECK_TEXT(reached_.advertised_dns_servers_ > 0, "no DNS server was learned");
        CHECK_TEXT(reached_.lookups_resolved_ > 0, "no lookup resolved");

        for (const Dhcpv6State state : {Dhcpv6State::SOLICITING, Dhcpv6State::REQUESTING, Dhcpv6State::BOUND, Dhcpv6State::RENEWING,
                                        Dhcpv6State::REBINDING, Dhcpv6State::CONFIRMING, Dhcpv6State::DECLINING, Dhcpv6State::INFORMING,
                                        Dhcpv6State::INFORMED})
        {
            CHECK_TEXT(reached_.dhcpv6_states_[static_cast<size_t>(state)] > 0, dhcpv6_client::to_string(state).data());
        }
    }
} // namespace
