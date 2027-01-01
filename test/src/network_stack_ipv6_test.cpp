// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "network_stack.h"

#include <stddef.h>
#include <stdint.h>

#include <algorithm>
#include <array>
#include <optional>
#include <utility>

#include "dhcp.h"
#include "dhcp_test_access.h"
#include "dhcpv6.h"
#include "dhcpv6_server_builder.h"
#include "dhcpv6_test_access.h"
#include "icmp.h"
#include "icmpv6.h"
#include "interface_group.h"
#include "ip_family_support.h"
#include "ip_packet.h"
#include "ip_reassembly.h"
#include "ipv6.h"
#include "ipv6_builder.h"
#include "mld_query_builder.h"
#include "neighbour_message_builder.h"
#include "network_stack_test_access.h"
#include "output_fakes.h"
#include "simulated_link.h"
#include "stack_successor.h"
#include "stack_test_support.h"
#include "tcp.h"
#include "udp.h"

namespace
{
    using namespace minimaltcpip;

    using Advertisement = router_advertisement_builder;
    using Counter = network_stack::counter;
    using Event = completion_event;
    using State = network_stack::ipv6_state;
    using StartCode = network_stack::start_ipv6_result_code;
    using ConnectCode = network_stack::connect_tcp_result_code;
    using AddressSource = ipv6_addresses::address_source;
    using AddressState = ipv6_addresses::address_state;
    using EchoState = network_stack::echo_state;
    using LookupState = network_stack::lookup_state;
    using EchoCode = network_stack::start_echo_result_code;
    using SendCode = network_stack::send_udp_result_code;

    const mac_address HOST_MAC(0x02, 0, 0, 0, 0, 0x01);
    const mac_address OTHER_HOST_MAC(0x02, 0, 0, 0, 0, 0x02);
    const mac_address PEER_MAC(0x02, 0, 0, 0, 0, 0x09);
    const mac_address ROUTER_MAC(0x02, 0, 0, 0, 0, 0x0A);

    const ipv6_prefix NETWORK = {.ip_address_ = ipv6_address(0x2001, 0xDB8, 1, 0, 0, 0, 0, 0), .length_ = 64};
    const ipv6_prefix HOST = {.ip_address_ = ipv6_address(0x2001, 0xDB8, 1, 0, 0, 0, 0, 0x15), .length_ = 64};
    const ipv6_address PEER(0x2001, 0xDB8, 1, 0, 0, 0, 0, 0x50);
    const ipv6_address NEXT_TO_PEER(0x2001, 0xDB8, 1, 0, 0, 0, 0, 0x51);
    const ipv6_address REMOTE(0x2001, 0xDB8, 0xFF, 0, 0, 0, 0, 7);
    const ipv6_address DNS_SERVER(0x2001, 0xDB8, 0xFF, 0, 0, 0, 0, 0x35);

    const ipv6_address LEASED(0x2001, 0xDB8, 1, 0, 0, 0, 0, 0x99);
    const ipv6_address OTHER_LEASED(0x2001, 0xDB8, 1, 0, 0, 0, 0, 0x98);

    const ipv6_address ROUTER(0xFE80, 0, 0, 0, 0, 0, 0, 1);
    const ipv6_address OTHER_ROUTER(0xFE80, 0, 0, 0, 0, 0, 0, 2);
    const ipv6_address LINK_PEER(0xFE80, 0, 0, 0, 0, 0, 0, 0x50);
    const ipv6_address UNSPECIFIED;

    const interface_configuration IPV4_HOST = {.ip_address_ = ipv4_address(10, 0, 2, 15),
                                               .prefix_length_ = 24,
                                               .gateway_ip_address_ = ipv4_address(10, 0, 2, 2),
                                               .dns_server_ip_address_ = ipv4_address()};

    const ipv4_address IPV4_PEER(10, 0, 2, 50);

    //  An address takes up to a second to ask for, and a second to wait for an answer.

    constexpr milliseconds SETTLING_TIME = ipv6_addresses::MAX_FIRST_WAIT + ipv6_addresses::CHECK_TIME;

    const ipv6_settings STATIC_HOST = {.autoconfigure_ = false, .address_ = HOST, .gateway_ = ROUTER, .dns_server_ = DNS_SERVER};

    constexpr udp_port PORT(5000);
    constexpr udp_port PEER_PORT(9000);

    constexpr tcp_port HTTP(80);
    constexpr tcp_port PEER_TCP_PORT(40000);
    constexpr tcp_sequence PEER_SEQUENCE(1000);

    constexpr uint8_t DATA[] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};

    const ipv6_endpoints PEER_TO_HOST = {.source_ = PEER, .destination_ = HOST.ip_address_};

    //  What a start or an open made; fails the test if it made nothing.

    template <typename Result>
    auto Started(Result &&result)
    {
        CHECK_TRUE(result.has_value());
        return minstd::move(*result);
    }

    ip_datagram UdpDatagram(const ipv6_endpoints &endpoints)
    {
        return udp_datagram_for(endpoints, 0, {.source_ = PEER_PORT, .destination_ = PORT}, byte_view(DATA));
    }

    ip_datagram EchoDatagram(const ipv6_endpoints &endpoints, uint8_t type, uint16_t identifier = 7, uint16_t sequence = 1)
    {
        return icmpv6_echo_datagram_for(endpoints, {.type_ = type, .identifier_ = identifier, .sequence_ = sequence}, byte_view(DATA));
    }

    //  Of one datagram, from its upper-layer bytes 'offset' on.

    ipv6_builder FragmentOf(const ip_datagram &whole, size_t offset, size_t length, bool more)
    {
        const ipv6_header header = *ipv6_header::parse(whole.bytes());

        return ipv6_builder(header.source(), header.destination())
            .fragment(offset, more)
            .payload(header.next_header(), whole.bytes().subview(ipv6_header::SIZE + offset, length));
    }

    ip_datagram RedirectDatagram(const ipv6_address &router, const ipv6_address &target, const ipv6_address &destination)
    {
        byte_buffer<2 * ipv6_address::LENGTH> body(target.bytes());

        body.append(destination.bytes());

        return icmpv6_datagram_for({.source_ = router, .destination_ = HOST.ip_address_},
                                   {.type_ = icmpv6::REDIRECT, .hop_limit_ = neighbour_message::HOP_LIMIT}, body.view());
    }

    ip_datagram CheckFor(const ipv6_address &target, uint64_t nonce = 1)
    {
        return neighbour_solicitation_datagram_for({.source_ = UNSPECIFIED, .target_ = target, .source_hardware_ = minstd::nullopt, .nonce_ = nonce},
                                                   target.solicited_node());
    }

    ip_datagram ClaimTo(const ipv6_address &target)
    {
        return neighbour_advertisement_datagram_for({.source_ = target, .target_ = target, .target_hardware_ = PEER_MAC, .override_ = true},
                                                    ipv6_address::all_nodes());
    }

    const ipv4_address IPV4_ANSWER(10, 0, 9, 7);
    const ipv6_address OTHER_DNS_SERVER(0x2001, 0xDB8, 0xFF, 0, 0, 0, 0, 0x53);

    //  A DNS query a link sent.

    struct DnsQuery
    {
        ip_address                          source_;
        ip_address                          server_;
        ip_family                           asked_ = ip_family::IPV4;
        udp_port                            port_;
        byte_buffer<dns_query::MAX_SIZE>    payload_;
    };

    using DnsQueries = minstd::inplace_vector<DnsQuery, 8>;

    //  The DNS queries the link sent, in order; it has then sent nothing.

    DnsQueries TakeQueries(RecordingInterface &link)
    {
        DnsQueries queries;

        for (uint32_t i = 0; i < link.count_; i++)
        {
            const minstd::optional<ip_packet> packet = packet_in(link.frames_[i]);

            if (!packet || (packet->protocol() != ipv4_header::PROTOCOL_UDP))
            {
                continue;
            }

            const udp_datagram::parse_result datagram = udp_datagram::parse(*packet);

            if (datagram && (datagram->destination_port() == DNS_SERVER_PORT))
            {
                const byte_view payload = datagram->payload();

                queries.push_back({.source_ = packet->source(),
                                   .server_ = packet->destination(),
                                   .asked_ = (payload.be16(payload.length() - 4) == 28) ? ip_family::IPV6 : ip_family::IPV4,
                                   .port_ = datagram->source_port(),
                                   .payload_ = byte_buffer<dns_query::MAX_SIZE>(payload)});
            }
        }

        link.count_ = 0;

        return queries;
    }

    //  The server's reply to 'query' with this RCODE: the address, if there is one, to keep for 'ttl' seconds, else an
    //      SOA that lets having none be remembered for a minute.

    ip_datagram DnsReply(const DnsQuery &query, const minstd::optional<ip_address> &address, uint16_t rcode = 0, uint32_t ttl = 60)
    {
        byte_buffer<512> reply(query.payload_.view());

        reply.put_be16(2, static_cast<uint16_t>(0x8180 | rcode));

        if (address)
        {
            const minstd::optional<ipv4_address> ipv4 = address->as_ipv4();
            const ipv6_address ipv6 = address->as_ipv6().value_or(ipv6_address());

            reply.put_be16(6, 1);
            reply.append_be16(0xC00C);
            reply.append_be16(ipv4 ? 1 : 28);
            reply.append_be16(1);
            reply.append_be32(ttl);
            reply.append_be16(ipv4 ? 4 : ipv6_address::LENGTH);

            if (ipv4)
            {
                reply.append_be32(ipv4->value());
            }
            else
            {
                reply.append(ipv6.bytes());
            }
        }
        else if ((rcode == 0) || (rcode == 3))
        {
            reply.put_be16(8, 1);
            reply.append(0);
            reply.append_be16(6);
            reply.append_be16(1);
            reply.append_be32(60);
            reply.append_be16(23);
            reply.append_be16(0xC00C);
            reply.append(0);

            for (uint32_t field = 0; field < 5; field++)
            {
                reply.append_be32(60);
            }
        }

        return udp_datagram_for({.source_ = query.server_, .destination_ = query.source_}, 0, {.source_ = DNS_SERVER_PORT, .destination_ = query.port_},
                                reply.view());
    }

    //  The address a test's server has for every name, of the query's family.

    ip_address Found(const DnsQuery &query)
    {
        return (query.asked_ == ip_family::IPV4) ? ip_address(IPV4_ANSWER) : ip_address(REMOTE);
    }

    //  A stack on one link, with a router and a peer there.  It starts attached, with neither family on.

    struct Ipv6StackFixture : public Utest
    {
        network_stack::create_result owner = create_test_stack();
        network_stack &stack = **owner;
        RecordingInterface nic{HOST_MAC};
        minstd::optional<attached_interface> bound;

        Ipv6StackFixture()
        {
            test_clock() = At(1000000);
            Attach();
        }

        void teardown() override
        {
            CHECK_TRUE(network_stack_test_access::dispatcher_agrees(stack));
            CHECK_TRUE(network_stack_test_access::published_states_agree(stack));
        }

        void Attach()
        {
            network_stack::attach_result attached = attach(stack, nic);

            CHECK_TRUE(attached.has_value());
            bound.emplace(minstd::move(*attached));
        }

        void Start(const ipv6_settings &settings = {})
        {
            CHECK_TRUE(bound->start_ipv6(settings).has_value());
        }

        //  Started, its addresses usable, and nothing it sent or completed left to see.

        void Settled(const ipv6_settings &settings = {})
        {
            Start(settings);
            Run(SETTLING_TIME);
            Forget();
        }

        void Forget()
        {
            nic.count_ = 0;
            (void)take_completions(stack);
        }

        //  The network task, for this long.

        void Run(milliseconds time)
        {
            const stack_time end = test_clock() + time;

            for (uint32_t polls = 0; next_deadline(stack) <= end; polls++)
            {
                CHECK_TRUE_TEXT(polls < 1000, "a timer never stops being due");
                poll(stack, minstd::max(test_clock(), next_deadline(stack)));
            }

            test_clock() = end;
        }

        void Receive(byte_view packet, const mac_address &source = PEER_MAC)
        {
            const ipv6_address destination = ipv6_header::parse(packet)->destination();

            input(stack, nic, ethernet_frame({.source_ = source, .destination_ = destination.is_multicast() ? destination.multicast_hardware() : HOST_MAC},
                                             ethernet_header::ETHERTYPE_IPV6, packet));
        }

        void Receive(const ip_datagram &datagram, const mac_address &source = PEER_MAC)
        {
            Receive(datagram.bytes(), source);
        }

        //  Its hardware address, as it asks for ours.

        void Learn(const ipv6_address &neighbour = PEER, const mac_address &hardware = PEER_MAC)
        {
            Receive(neighbour_solicitation_datagram_for({.source_ = neighbour, .target_ = HOST.ip_address_, .source_hardware_ = hardware}, HOST.ip_address_));
            nic.count_ = 0;
        }

        //  The one packet sent, to this hardware address.

        ip_packet Sent(const mac_address &hardware = PEER_MAC) const
        {
            CHECK_EQUAL(1, nic.count_);
            CHECK_TRUE(ethernet_header::parse(nic.frames_[0])->destination() == hardware);

            return ipv6_packet::parse(ipv6_header::parse(nic.frames_[0]).value()).value();
        }

        //  The one packet sent, checked to be this error about 'offending', to PEER.

        void CheckErrorSent(const icmp_error_fields &error, byte_view offending)
        {
            const ip_packet sent = Sent();
            const icmp_message message = icmp_message::parse(sent).value();

            CHECK_TRUE(sent.source() == HOST.ip_address_);
            CHECK_TRUE(sent.destination() == PEER);
            CHECK_EQUAL(error.type_, message.type());
            CHECK_EQUAL(error.code_, message.code());
            CHECK_EQUAL(error.parameter_, sent.payload().be32(4));
            CHECK_TRUE(equal_bytes(message.payload(), offending));
        }

        uint64_t Count(Counter which) const
        {
            return stack.statistics().value(which);
        }

        network_stack::start_echo_result Ping(const ip_address &destination, size_t payload_length = 8)
        {
            return stack.interfaces().start_echo(destination, {.sequence_ = 3, .payload_length_ = payload_length}, network_stack::MAX_ECHO_TIMEOUT);
        }

        void CheckEcho(EchoState expected, const echo &probe)
        {
            STRCMP_EQUAL(network_stack::to_string(expected).data(), network_stack::to_string(probe.state()).data());
        }

        void CheckCode(EchoCode expected, EchoCode result)
        {
            STRCMP_EQUAL(network_stack::to_string(expected).data(), network_stack::to_string(result).data());
        }

        void CheckCode(SendCode expected, SendCode result)
        {
            STRCMP_EQUAL(network_stack::to_string(expected).data(), network_stack::to_string(result).data());
        }

        void Advertise(const Advertisement &advertisement)
        {
            Receive(advertisement.datagram(), ROUTER_MAC);
        }

        //  visit(frame, packet) for each ICMPv6 message of this type sent.

        template <typename Visit>
        uint32_t ForEachSent(uint8_t type, Visit &&visit) const
        {
            uint32_t count = 0;

            for (uint32_t i = 0; i < nic.count_; i++)
            {
                const ipv6_header::parse_result header = ipv6_header::parse(nic.frames_[i]);

                if (!header)
                {
                    continue;
                }

                const ip_packet packet = ipv6_packet::parse(*header).value();

                if ((packet.protocol() == ipv6_header::PROTOCOL_ICMPV6) && (packet.payload()[0] == type))
                {
                    visit(nic.frames_[i], packet);
                    count++;
                }
            }

            return count;
        }

        uint32_t CountSent(uint8_t type) const
        {
            return ForEachSent(type, [](const ethernet_frame &, const ip_packet &) {});
        }

        ipv6_status Status() const
        {
            const attached_interface::ipv6_status_result status = bound->ipv6();

            CHECK_TRUE(status.has_value());
            CHECK_EQUAL(static_cast<int>(status->state_), static_cast<int>(bound->progress().ipv6_));

            return *status;
        }

        void CheckState(State expected) const
        {
            STRCMP_EQUAL(network_stack::to_string(expected).data(), network_stack::to_string(Status().state_).data());
        }

        //  The address it made, whether it can be used yet or not.

        ipv6_address Address(AddressSource source = AddressSource::LINK_LOCAL) const
        {
            for (const ipv6_addresses::entry &entry : Status().addresses_)
            {
                if (entry.source_ == source)
                {
                    return entry.prefix_.ip_address_;
                }
            }

            return UNSPECIFIED;
        }

        bool KnowsNeighbour(const ipv6_address &address) const
        {
            bool knows = false;

            bound->ipv6_neighbours()->for_each([&](const neighbour_cache::entry &entry)
                                               { knows = knows || (entry.ip_address_ == address); });

            return knows;
        }
    };

    //  The test speaks TCP for PEER and LINK_PEER.  The stack's first interface stays idle, so nothing works only for the
    //      first.

    struct Ipv6TcpFixture : public Ipv6StackFixture
    {
        RecordingInterface idle_nic{OTHER_HOST_MAC};
        minstd::optional<attached_interface> idle;

        Ipv6TcpFixture()
        {
            bound.reset();
            idle.emplace(Started(attach(stack, idle_nic)));
            Attach();
            (void)take_completions(stack);
        }

        tcp_segment SentSegment(const mac_address &hardware = PEER_MAC) const
        {
            return tcp_segment::parse(Sent(hardware)).value();
        }

        tcp_connection Connect(const ip_address &peer)
        {
            return Started(stack.interfaces().connect_tcp({.ip_address_ = peer, .port_ = HTTP}, {}));
        }

        //  Where 'peer' is, as it asks for this address of ours.

        void Introduce(const ipv6_address &peer, const ipv6_address &ours)
        {
            Receive(neighbour_solicitation_datagram_for({.source_ = peer, .target_ = ours, .source_hardware_ = PEER_MAC}, ours));
            Forget();
        }

        //  Opened by the stack, to a peer that offers more than the link carries.

        tcp_connection Connected(const ipv6_address &peer, const ipv6_address &ours)
        {
            Introduce(peer, ours);

            tcp_connection connection = Connect(peer);
            const tcp_segment syn = SentSegment();

            CHECK_TRUE(Sent().source() == ours);
            Receive(tcp_segment_for(ipv6_endpoints{.source_ = peer, .destination_ = ours}, 0,
                                    {.ports_ = {.source_ = HTTP, .destination_ = syn.source_port()},
                                     .sequence_ = PEER_SEQUENCE,
                                     .acknowledgment_ = syn.sequence() + 1,
                                     .control_ = {.ack_ = true, .syn_ = true},
                                     .window_ = 16384,
                                     .mss_ = 8940},
                                    byte_view()));
            CheckState(connection, tcp_state::ESTABLISHED);
            Forget();

            return connection;
        }

        using Ipv6StackFixture::CheckState;

        void CheckState(const tcp_connection &connection, tcp_state state, tcp_ending ending = tcp_ending::OPEN) const
        {
            STRCMP_EQUAL(network_stack::to_string(state).data(), network_stack::to_string(connection.status().state_).data());
            STRCMP_EQUAL(network_stack::to_string(ending).data(), network_stack::to_string(connection.status().ending_).data());
        }

        uint32_t CountSegments() const
        {
            uint32_t count = 0;

            for (uint32_t i = 0; i < nic.count_; i++)
            {
                count += holds_tcp(nic.frames_[i]) ? 1 : 0;
            }

            return count;
        }
    };

    //  Two links on which the stack has the same link-local address, and so has a peer: only the link tells them apart.

    struct Ipv6TwoLinksFixture : public Ipv6TcpFixture
    {
        RecordingInterface other_nic{HOST_MAC};
        minstd::optional<attached_interface> other_bound;

        void setup() override
        {
            const ipv6_settings settings = {.autoconfigure_ = false, .identifier_secret_ = stack_key::bytes_type{1}};
            network_stack::attach_result attached = attach(stack, other_nic);

            CHECK_TRUE(attached.has_value());
            other_bound.emplace(minstd::move(*attached));
            CHECK_TRUE(other_bound->start_ipv6(settings).has_value());
            Settled(settings);
            CHECK_TRUE(other_bound->ipv6()->addresses_[0].prefix_.ip_address_ == Address());

            for (RecordingInterface *link : {&nic, &other_nic})
            {
                FromPeer(*link, neighbour_solicitation_datagram_for({.source_ = LINK_PEER, .target_ = Address(), .source_hardware_ = PEER_MAC}, Address()));
                link->count_ = 0;
            }
        }

        void FromPeer(RecordingInterface &link, const ip_datagram &datagram)
        {
            input(stack, link, datagram.to_frame({.source_ = PEER_MAC, .destination_ = HOST_MAC}));
        }

        void FromPeer(RecordingInterface &link, const tcp_segment_fields &fields, byte_view payload = byte_view())
        {
            FromPeer(link, tcp_segment_for(ipv6_endpoints{.source_ = LINK_PEER, .destination_ = Address()}, 0, fields, payload));
        }

        //  The one segment sent by this link, which then has sent nothing.

        static tcp_segment Taken(RecordingInterface &link)
        {
            CHECK_EQUAL(1, link.count_);
            link.count_ = 0;

            return segment_in(link.frames_[0]).value();
        }

        //  Opened by the peer there, always from the same port; gives what the stack sends next.

        tcp_sequence Open(RecordingInterface &link)
        {
            const tcp_ports ports = {.source_ = PEER_TCP_PORT, .destination_ = HTTP};

            FromPeer(link, {.ports_ = ports, .sequence_ = PEER_SEQUENCE, .control_ = {.syn_ = true}, .window_ = 16384, .mss_ = 1440});

            const tcp_sequence next = Taken(link).sequence() + 1;

            FromPeer(link, {.ports_ = ports, .sequence_ = PEER_SEQUENCE + 1, .acknowledgment_ = next, .control_ = {.ack_ = true}, .window_ = 16384});

            return next;
        }
    };

    //  Two stacks on one link, and nobody else unless a test plays the router.

    struct Ipv6PairFixture : public Utest
    {
        struct Host
        {
            Host(uint8_t key, const mac_address &hardware)
                : owner_(create_test_stack(test_key(key))),
                  nic_(hardware)
            {
                network_stack::attach_result attached = attach(**owner_, nic_);

                CHECK_TRUE(attached.has_value());
                bound_.emplace(minstd::move(*attached));
            }

            network_stack &Stack()
            {
                return **owner_;
            }

            ipv6_address Address(AddressSource source = AddressSource::LINK_LOCAL) const
            {
                const attached_interface::ipv6_status_result status = bound_->ipv6();

                for (const ipv6_addresses::entry &entry : status->addresses_)
                {
                    if ((entry.source_ == source) && entry.is_usable())
                    {
                        return entry.prefix_.ip_address_;
                    }
                }

                return UNSPECIFIED;
            }

            State Reached() const
            {
                return bound_->progress().ipv6_;
            }

            network_stack::create_result owner_;
            queued_interface nic_;
            minstd::optional<attached_interface> bound_;
        };

        Host near{1, HOST_MAC};
        Host far{2, OTHER_HOST_MAC};

        //  As an access point does with what is sent to a group.

        bool sends_back = false;

        Ipv6PairFixture()
        {
            test_clock() = At(1000000);
        }

        void Start(const ipv6_settings &settings = {})
        {
            CHECK_TRUE(near.bound_->start_ipv6(settings).has_value());
            CHECK_TRUE(far.bound_->start_ipv6(settings).has_value());
        }

        //  Whether it carried anything.

        bool Carry(Host &from, Host &to)
        {
            bool carried = false;

            for (queued_interface::take_result taken = from.nic_.take(); taken; taken = from.nic_.take())
            {
                const ethernet_frame frame = *taken;

                input(to.Stack(), to.nic_, frame);

                if (sends_back && ((ethernet_header::parse(frame)->destination()[0] & 1) != 0))
                {
                    input(from.Stack(), from.nic_, frame);
                }

                carried = true;
            }

            return carried;
        }

        void Exchange()
        {
            while (Carry(near, far) || Carry(far, near))
            {
            }
        }

        void Run(milliseconds time)
        {
            const stack_time end = test_clock() + time;

            Exchange();

            for (;;)
            {
                const stack_time next = minstd::max(test_clock(), minstd::min(next_deadline(near.Stack()), next_deadline(far.Stack())));

                if (next > end)
                {
                    test_clock() = end;
                    return;
                }

                poll(near.Stack(), next);
                poll(far.Stack(), next);
                Exchange();
            }
        }

        void Advertise(const Advertisement &advertisement)
        {
            const ethernet_frame frame = advertisement.datagram().to_frame({.source_ = ROUTER_MAC, .destination_ = ipv6_address::all_nodes().multicast_hardware()});

            input(near.Stack(), near.nic_, frame);
            input(far.Stack(), far.nic_, frame);
        }

        void CheckPing(Host &from, const ipv6_address &to, size_t payload_length)
        {
            const echo probe = Started(from.Stack().interfaces().start_echo(to, {.sequence_ = 1, .payload_length_ = payload_length}, network_stack::MAX_ECHO_TIMEOUT));

            Run(1s);
            STRCMP_EQUAL(network_stack::to_string(EchoState::REPLIED).data(), network_stack::to_string(probe.state()).data());
        }
    };

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP_BASE(NetworkStackIpv6PairTests, Ipv6PairFixture)
    {};

    TEST_GROUP_BASE(NetworkStackIpv6StartTests, Ipv6StackFixture)
    {};

    TEST_GROUP_BASE(NetworkStackIpv6RouterTests, Ipv6StackFixture)
    {};

    TEST_GROUP_BASE(NetworkStackIpv6LinkTests, Ipv6StackFixture)
    {};

    TEST_GROUP_BASE(NetworkStackIpv6ConflictTests, Ipv6StackFixture)
    {};

    TEST_GROUP_BASE(NetworkStackIpv6NeighbourTests, Ipv6StackFixture)
    {};

    TEST_GROUP_BASE(NetworkStackIpv6EchoTests, Ipv6StackFixture)
    {
        void setup() override
        {
            Settled(STATIC_HOST);
        }
    };

    TEST_GROUP_BASE(NetworkStackIpv6UdpTests, Ipv6StackFixture)
    {
        void setup() override
        {
            Settled(STATIC_HOST);
        }
    };

    TEST_GROUP_BASE(NetworkStackIpv6TcpTests, Ipv6TcpFixture)
    {};

    TEST_GROUP_BASE(NetworkStackIpv6TwoLinksTests, Ipv6TwoLinksFixture)
    {};

    //  An interface with an address of each family, and its own link-local one.

    TEST_GROUP_BASE(NetworkStackIpv6PinTests, Ipv6TcpFixture)
    {
        void setup() override
        {
            CHECK_TRUE(bound->configure(IPV4_HOST).has_value());
            Start(STATIC_HOST);
            Run(10s);
            Learn();
            Learn(LINK_PEER);
            Forget();
        }

        interface_group Pinned(const ip_address &address)
        {
            return *stack.group({{*bound, address}});
        }

        static EchoCode EchoFrom(const interface_group &group, const ip_address &destination)
        {
            return group.start_echo(destination, {.sequence_ = 1, .payload_length_ = 0}, network_stack::MAX_ECHO_TIMEOUT).result_code();
        }

        ConnectCode ConnectFrom(const interface_group &group, const ip_address &peer)
        {
            return group.connect_tcp({.ip_address_ = peer, .port_ = HTTP}, {}).result_code();
        }

        //  Whether the socket takes a datagram sent to this address.

        bool Takes(udp_socket &socket, const ip_address &asked)
        {
            if (const minstd::optional<ipv6_address> ipv6 = asked.as_ipv6())
            {
                Receive(UdpDatagram({.source_ = PEER, .destination_ = *ipv6}));
            }
            else
            {
                const ipv4_endpoints endpoints = {.source_ = IPV4_PEER, .destination_ = *asked.as_ipv4()};

                input(stack, nic, udp_datagram_for(endpoints, 0, {.source_ = PEER_PORT, .destination_ = PORT}, byte_view(DATA))
                                      .to_frame({.source_ = PEER_MAC, .destination_ = (asked == IPV4_HOST.ip_address_) ? HOST_MAC : ETHERNET_BROADCAST}));
            }

            const udp_socket::receive_result received = socket.receive();

            return received && (received->destination_ == asked);
        }
    };

    //  IPv4 and IPv6 as each test turns them on, with a server for each that the stack knows where to find.

    TEST_GROUP_BASE(NetworkStackIpv6DnsTests, Ipv6StackFixture)
    {
        //  IPv4 with its static address, and IPV4_PEER as the server unless 'server' is unspecified.

        void UseIpv4(ipv4_address server = IPV4_PEER)
        {
            interface_configuration configuration = IPV4_HOST;

            configuration.dns_server_ip_address_ = server;
            CHECK_TRUE(bound->configure(configuration).has_value());
            Run(10s);
            input(stack, nic, question({.hardware_ = PEER_MAC, .address_ = IPV4_PEER}, {.hardware_ = HOST_MAC, .address_ = IPV4_HOST.ip_address_}));
            Forget();
        }

        //  IPv4 by a lease from IPV4_PEER, which is also the DNS server.

        void UseLease()
        {
            CHECK_TRUE(bound->start_dhcp().has_value());

            for (const dhcp_message::message_type type : {dhcp_message::message_type::OFFER, dhcp_message::message_type::ACK})
            {
                Run(10s);

                dhcp_message reply;

                reply.op_ = dhcp_message_test_access::BOOTREPLY;
                reply.xid_ = LastDhcpXid();
                reply.your_address_ = IPV4_HOST.ip_address_;
                reply.client_hardware_ = HOST_MAC;
                reply.type_ = type;
                reply.server_identifier_ = IPV4_PEER;
                reply.subnet_mask_ = ipv4_address(255, 255, 255, 0);
                reply.router_ip_address_ = IPV4_HOST.gateway_ip_address_;
                reply.dns_server_ip_address_ = IPV4_PEER;
                reply.lease_seconds_ = 3600;

                const dhcp_message::message_buffer bytes = reply.to_bytes();

                input(stack, nic, udp_datagram_for(ipv4_endpoints{.source_ = IPV4_PEER, .destination_ = ipv4_address::broadcast()}, 0,
                                                   {.source_ = DHCP_SERVER_PORT, .destination_ = DHCP_CLIENT_PORT}, bytes.view())
                                      .to_frame({.source_ = PEER_MAC, .destination_ = ETHERNET_BROADCAST}));
            }

            Run(10s);
            CHECK_TRUE(bound->configuration().has_value());
            input(stack, nic, question({.hardware_ = PEER_MAC, .address_ = IPV4_PEER}, {.hardware_ = HOST_MAC, .address_ = IPV4_HOST.ip_address_}));
            Forget();
        }

        //  The transaction of the latest DHCP message sent.

        uint32_t LastDhcpXid()
        {
            uint32_t xid = 0;

            for (uint32_t i = 0; i < nic.count_; i++)
            {
                const minstd::optional<ip_packet> packet = packet_in(nic.frames_[i]);

                if (!packet || (packet->protocol() != ipv4_header::PROTOCOL_UDP))
                {
                    continue;
                }

                const udp_datagram::parse_result datagram = udp_datagram::parse(*packet);

                if (datagram && (datagram->destination_port() == DHCP_SERVER_PORT))
                {
                    xid = dhcp_message::parse(datagram->payload())->xid_;
                }
            }

            CHECK_TRUE(xid != 0);

            return xid;
        }

        void UseIpv6(const ipv6_settings &settings = STATIC_HOST)
        {
            Settled(settings);
            Learn(ROUTER, ROUTER_MAC);
        }

        lookup Lookup(minstd::string_view name = "peer.tnic")
        {
            return Started(stack.interfaces().start_lookup(name));
        }

        void Reply(const DnsQuery &query, const minstd::optional<ip_address> &address, uint16_t rcode = 0, uint32_t ttl = 60)
        {
            input(stack, nic, DnsReply(query, address, rcode, ttl).to_frame({.source_ = PEER_MAC, .destination_ = HOST_MAC}));
        }

        void CheckLookup(LookupState expected, const lookup &name)
        {
            STRCMP_EQUAL(network_stack::to_string(expected).data(), network_stack::to_string(name.state()).data());
        }
    };

    //  A router that leaves addresses, or the rest, to DHCPv6, and a server on the link.

    TEST_GROUP_BASE(NetworkStackIpv6Dhcpv6Tests, Ipv6StackFixture)
    {
        using Type = dhcpv6_message::message_type;
        using DhcpState = dhcpv6_client::client_state;
        using Messages = minstd::inplace_vector<dhcpv6_message, 16>;

        //  What was sent to DHCPv6 servers, in order, each checked to go from the link-local address to their group.

        Messages Dhcpv6Sent() const
        {
            Messages sent;

            for (uint32_t i = 0; i < nic.count_; i++)
            {
                const minstd::optional<ip_packet> packet = packet_in(nic.frames_[i]);

                if (!packet || (packet->protocol() != ipv4_header::PROTOCOL_UDP))
                {
                    continue;
                }

                const udp_datagram::parse_result datagram = udp_datagram::parse(*packet);

                if (!datagram || (datagram->destination_port() != DHCPV6_SERVER_PORT))
                {
                    continue;
                }

                CHECK_TRUE(packet->source() == ip_address(Address()));
                CHECK_TRUE(packet->destination() == ip_address(DHCPV6_SERVERS));
                CHECK_TRUE(ethernet_header::parse(nic.frames_[i])->destination() == DHCPV6_SERVERS.multicast_hardware());
                CHECK_TRUE(datagram->source_port() == DHCPV6_CLIENT_PORT);
                sent.push_back(dhcpv6_message::parse(datagram->payload()).value());
            }

            return sent;
        }

        //  The last one sent, of this type.

        dhcpv6_message Last(Type type) const
        {
            const Messages sent = Dhcpv6Sent();

            CHECK_FALSE(sent.empty());

            const dhcpv6_message last = sent.empty() ? dhcpv6_message() : sent.back();

            CHECK_EQUAL(static_cast<int>(type), static_cast<int>(last.type_));
            return last;
        }

        void Answer(const dhcpv6_server_builder &answer)
        {
            Receive(answer.datagram(LINK_PEER, Address()));
        }

        void RouterAsks(uint8_t flags)
        {
            Advertise(Advertisement(ROUTER).flags(flags).prefix(NETWORK, {}, Advertisement::ON_LINK));
        }

        //  Settled, with a router that asks for 'flags': the first message to a server, all that was sent since forgotten.

        dhcpv6_message Asking(uint8_t flags)
        {
            Settled();
            RouterAsks(flags);
            Run(dhcpv6_client_test_access::MAX_FIRST_DELAY);

            const dhcpv6_message first = Last(((flags & Advertisement::MANAGED) != 0) ? Type::SOLICIT : Type::INFORMATION_REQUEST);

            Forget();
            return first;
        }

        void RunUntil(stack_time end)
        {
            Run(end - test_clock());
        }

        //  Asked for, then 'address' leased, checked and in use, with DNS_SERVER; nothing sent left to see.  When the
        //      lease was given.

        stack_time Leased(const ipv6_address &address = LEASED)
        {
            const dhcpv6_message solicit = Asking(Advertisement::MANAGED);

            Answer(dhcpv6_server_builder(Type::ADVERTISE, solicit).lease(address).preference(UINT8_MAX));

            const dhcpv6_message request = Last(Type::REQUEST);

            Forget();
            Answer(dhcpv6_server_builder(Type::REPLY, request).lease(address).dns_servers({DNS_SERVER}));

            const stack_time given = test_clock();

            Run(SETTLING_TIME);
            Forget();
            return given;
        }

        uint32_t Held(AddressSource source) const
        {
            uint32_t held = 0;

            for (const ipv6_addresses::entry &entry : Status().addresses_)
            {
                held += (entry.source_ == source) ? 1 : 0;
            }

            return held;
        }
    };

    TEST_GROUP_BASE(NetworkStackIpv6ErrorTests, Ipv6StackFixture)
    {
        void setup() override
        {
            Settled(STATIC_HOST);
        }
    };
#pragma GCC diagnostic pop

    //  Starting and stopping

    TEST(NetworkStackIpv6StartTests, WithIpv6OffNothingIsAnsweredOrLearned)
    {
        CHECK_TRUE(bound->configure(IPV4_HOST).has_value());
        Run(10s);
        Forget();

        const counter_values before = counter_snapshot(stack);

        Advertise(Advertisement(ROUTER).hardware(ROUTER_MAC).prefix(NETWORK));
        Receive(CheckFor(HOST.ip_address_));
        Receive(ClaimTo(PEER));
        Receive(mld_query_datagram_for({.router_ = ROUTER, .group_ = UNSPECIFIED}), ROUTER_MAC);
        Run(60s);

        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED, 4}, counter_change{Counter::FRAMES_NOT_FOR_US, 4});
        check_no_completions(stack);
        CHECK_EQUAL(0, nic.count_);
        CheckState(State::OFF);
        CHECK_EQUAL(0, Status().addresses_.size());
        CHECK_EQUAL(0, Status().routers_.size());
        CHECK_FALSE(KnowsNeighbour(ROUTER));
    }

    TEST(NetworkStackIpv6StartTests, ALinkLocalAddressIsCheckedThenUsed)
    {
        Start();
        CheckState(State::CHECKING);
        check_only_completion(stack, bound->id(), Event::ADDRESS_CHANGED);
        CHECK_TRUE(Address().is_link_local());

        Run(SETTLING_TIME);
        CheckState(State::LINK_LOCAL);
        check_only_completion(stack, bound->id(), Event::ADDRESS_CHANGED);

        CHECK_EQUAL(1, ForEachSent(icmpv6::NEIGHBOUR_SOLICITATION, [&](const ethernet_frame &frame, const ip_packet &packet)
                                   {
                                       const minstd::optional<neighbour_solicitation> asked = read_neighbour_message(frame.payload())->solicitation();

                                       CHECK_TRUE(asked->target_ == Address());
                                       CHECK_TRUE(asked->source_ == UNSPECIFIED);
                                       CHECK_TRUE(packet.destination() == Address().solicited_node());
                                   }));
        CHECK_TRUE(CountSent(icmpv6::ROUTER_SOLICITATION) >= 1);
        CHECK_TRUE(CountSent(icmpv6::LISTENER_REPORT_2) >= 1);
    }

    TEST(NetworkStackIpv6StartTests, AGroupIsReportedFromAnAddressAsSoonAsItIsUsable)
    {
        Start();

        while (Status().state_ == State::CHECKING)
        {
            nic.count_ = 0;
            poll(stack, next_deadline(stack));
        }

        CHECK_EQUAL(1, ForEachSent(icmpv6::LISTENER_REPORT_2, [&](const ethernet_frame &, const ip_packet &packet)
                                   { CHECK_TRUE(packet.source() == Address()); }));
        CHECK_TRUE(next_deadline(stack) > test_clock());
    }

    TEST(NetworkStackIpv6StartTests, AGroupIsReportedBeforeItsAddressIsChecked)
    {
        Start();
        poll(stack, test_clock() + SETTLING_TIME);      //  late enough for both to be due

        const auto type_of = [this](uint32_t sent)
        { return ipv6_packet::parse(ipv6_header::parse(nic.frames_[sent]).value())->payload()[0]; };

        CHECK_TRUE(nic.count_ >= 2);
        CHECK_EQUAL(icmpv6::LISTENER_REPORT_2, type_of(0));
        CHECK_EQUAL(icmpv6::NEIGHBOUR_SOLICITATION, type_of(1));
    }

    TEST(NetworkStackIpv6StartTests, EachStartSpreadsWhatItSendsAnew)
    {
        //  From the message before the 'count'th of this type, or from starting, to that one.

        const auto wait_before = [this](uint8_t type, uint32_t count)
        {
            stack_time previous = test_clock();
            stack_time latest = previous;

            Start();

            for (uint32_t sent = 0; sent < count; sent = CountSent(type))
            {
                poll(stack, minstd::max(test_clock(), next_deadline(stack)));

                if (CountSent(type) > sent)
                {
                    previous = latest;
                    latest = test_clock();
                }
            }

            CHECK_TRUE(bound->stop_ipv6().has_value());
            Forget();

            return latest - previous;
        };

        for (const auto &[type, count] : {minstd::pair<uint8_t, uint32_t>(icmpv6::NEIGHBOUR_SOLICITATION, 1),
                                          minstd::pair<uint8_t, uint32_t>(icmpv6::LISTENER_REPORT_2, 2),
                                          minstd::pair<uint8_t, uint32_t>(icmpv6::ROUTER_SOLICITATION, 2)})
        {
            CHECK_FALSE(wait_before(type, count) == wait_before(type, count));
        }
    }

    TEST(NetworkStackIpv6StartTests, AStaticConfigurationAsksNoRouterAndFollowsNone)
    {
        Start(STATIC_HOST);
        Run(SETTLING_TIME);
        CheckState(State::GLOBAL);
        CHECK_TRUE(Address(AddressSource::STATIC) == HOST.ip_address_);
        CHECK_TRUE(Address().is_link_local());
        CHECK_TRUE(Status().dns_server_ == DNS_SERVER);
        CHECK_EQUAL(0, CountSent(icmpv6::ROUTER_SOLICITATION));

        const counter_values before = counter_snapshot(stack);

        Advertise(Advertisement(OTHER_ROUTER).hardware(ROUTER_MAC).prefix(NETWORK));
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                              counter_change{Counter::ICMP_RECEIVED}, counter_change{Counter::ROUTER_ADVERTISEMENTS});
        CHECK_EQUAL(2, Status().addresses_.size());
        CHECK_EQUAL(1, Status().routers_.size());
        CHECK_TRUE(Status().routers_[0].ip_address_ == ROUTER);
    }

    TEST(NetworkStackIpv6StartTests, SettingsNoHostCanHaveAreRefusedAndChangeNothing)
    {
        struct Refused
        {
            StartCode code_;
            ipv6_settings settings_;
        };

        const auto with_length = [](uint32_t length)
        { return ipv6_prefix{.ip_address_ = HOST.ip_address_, .length_ = length}; };

        const Refused refused[] = {
            {StartCode::BAD_PREFIX, {.address_ = with_length(0)}},
            {StartCode::BAD_PREFIX, {.address_ = with_length(129)}},
            {StartCode::BAD_ADDRESS, {.address_ = ipv6_prefix{.ip_address_ = UNSPECIFIED, .length_ = 64}}},
            {StartCode::BAD_ADDRESS, {.address_ = ipv6_prefix{.ip_address_ = ipv6_address::loopback(), .length_ = 64}}},
            {StartCode::BAD_ADDRESS, {.address_ = ipv6_prefix{.ip_address_ = ipv6_address::all_nodes(), .length_ = 64}}},
            {StartCode::BAD_ADDRESS, {.address_ = ipv6_prefix{.ip_address_ = LINK_PEER, .length_ = 64}}},
            {StartCode::BAD_ADDRESS, {.address_ = NETWORK}},
            {StartCode::BAD_ADDRESS, {.address_ = ipv6_prefix{.ip_address_ = PEER, .length_ = 124}}},
            {StartCode::BAD_GATEWAY, {.gateway_ = PEER}},
            {StartCode::BAD_GATEWAY, {.address_ = HOST, .gateway_ = REMOTE}},
            {StartCode::BAD_GATEWAY, {.address_ = HOST, .gateway_ = HOST.ip_address_}},
            {StartCode::BAD_GATEWAY, {.address_ = HOST, .gateway_ = ipv6_address::all_routers()}},
            {StartCode::BAD_DNS_SERVER, {.address_ = HOST, .dns_server_ = HOST.ip_address_}},
            {StartCode::BAD_DNS_SERVER, {.dns_server_ = UNSPECIFIED}},
            {StartCode::BAD_DNS_SERVER, {.dns_server_ = ipv6_address::all_nodes()}},
        };

        Settled(STATIC_HOST);

        for (const Refused &each : refused)
        {
            STRCMP_EQUAL(network_stack::to_string(each.code_).data(), network_stack::to_string(bound->start_ipv6(each.settings_).result_code()).data());
        }

        CheckState(State::GLOBAL);
        check_no_completions(stack);

        //  The first of two, or the only one, is a host's.

        Start({.address_ = ipv6_prefix{.ip_address_ = PEER, .length_ = 127}, .gateway_ = NEXT_TO_PEER});
        Start({.address_ = with_length(128)});
        Start({.address_ = HOST, .gateway_ = PEER, .dns_server_ = LINK_PEER});
    }

    TEST(NetworkStackIpv6StartTests, ALinkMustCarryWhatIpv6Needs)
    {
        nic.mtu_ = ipv6_header::MINIMUM_MTU - 1;
        CHECK_EQUAL(static_cast<int>(StartCode::MTU_TOO_SMALL), static_cast<int>(bound->start_ipv6({}).result_code()));
        CheckState(State::OFF);

        nic.mtu_ = ipv6_header::MINIMUM_MTU;
        Start();

        //  It hasn't said.

        nic.mtu_.reset();
        Start();
    }

    TEST(NetworkStackIpv6StartTests, TheSameSecretMakesTheSameAddresses)
    {
        stack_key::bytes_type secret{};

        secret[0] = 1;

        Settled({.identifier_secret_ = secret});

        const ipv6_address made = Address();

        Settled({.identifier_secret_ = secret});
        CHECK_TRUE(Address() == made);

        Settled();

        const ipv6_address made_without = Address();

        CHECK_FALSE(made_without == made);
        Settled();
        CHECK_FALSE(Address() == made_without);
    }

    TEST(NetworkStackIpv6StartTests, StartingAgainKeepsNothingOfBefore)
    {
        Settled();
        Advertise(Advertisement(ROUTER).hardware(ROUTER_MAC).prefix(NETWORK).dns_servers({DNS_SERVER}));
        Run(SETTLING_TIME);
        CheckState(State::GLOBAL);

        Settled({.autoconfigure_ = false});
        CheckState(State::LINK_LOCAL);
        CHECK_EQUAL(1, Status().addresses_.size());
        CHECK_EQUAL(0, Status().routers_.size());
        CHECK_FALSE(Status().dns_server_.has_value());
        CHECK_FALSE(KnowsNeighbour(ROUTER));
    }

    TEST(NetworkStackIpv6StartTests, StoppingForgetsEverythingAndSendsNothing)
    {
        CHECK_TRUE(bound->configure(IPV4_HOST).has_value());
        Run(10s);
        Settled(STATIC_HOST);

        CHECK_TRUE(bound->stop_ipv6().has_value());
        CheckState(State::OFF);
        check_only_completion(stack, bound->id(), Event::ADDRESS_CHANGED);
        CHECK_EQUAL(0, Status().addresses_.size());
        CHECK_FALSE(Status().dns_server_.has_value());

        Receive(CheckFor(HOST.ip_address_));
        Run(60s);
        CHECK_EQUAL(0, nic.count_);
        CHECK_TRUE(bound->configuration().has_value());

        CHECK_TRUE(bound->stop_ipv6().has_value());
        check_no_completions(stack);
    }

    TEST(NetworkStackIpv6StartTests, GivingUpTheIpv4AddressLeavesIpv6)
    {
        CHECK_TRUE(bound->configure(IPV4_HOST).has_value());
        Run(10s);
        Settled(STATIC_HOST);

        CHECK_TRUE(bound->begin_release().has_value());
        Run(1s);
        CHECK_FALSE(bound->configuration().has_value());
        CheckState(State::GLOBAL);

        CHECK_TRUE(bound->start_dhcp().has_value());
        CheckState(State::GLOBAL);
    }

    TEST(NetworkStackIpv6StartTests, AClosedInterfaceLeavesNothingToTheNextInItsPlace)
    {
        Settled(STATIC_HOST);

        attached_interface moved = minstd::move(*bound);

        moved.close();
        CHECK_EQUAL(static_cast<int>(StartCode::DETACHED), static_cast<int>(moved.start_ipv6({}).result_code()));
        CHECK_FALSE(moved.stop_ipv6().has_value());
        CHECK_FALSE(moved.ipv6().has_value());
        CHECK_FALSE(moved.ipv6_neighbours().has_value());
        CHECK_EQUAL(static_cast<int>(State::OFF), static_cast<int>(moved.progress().ipv6_));

        Attach();
        CheckState(State::OFF);
        Receive(CheckFor(HOST.ip_address_));
        Run(60s);
        CHECK_EQUAL(0, nic.count_);
    }

    //  Routers

    TEST(NetworkStackIpv6RouterTests, AnAddressIsMadeFromWhatARouterAdvertises)
    {
        Settled();
        Advertise(Advertisement(ROUTER).hardware(ROUTER_MAC).prefix(NETWORK).dns_servers({DNS_SERVER}));

        //  The link-local address still serves.

        CheckState(State::LINK_LOCAL);
        check_only_completion(stack, bound->id(), Event::ADDRESS_CHANGED);

        Run(SETTLING_TIME);
        CheckState(State::GLOBAL);
        check_only_completion(stack, bound->id(), Event::ADDRESS_CHANGED);
        CHECK_TRUE(Address(AddressSource::SLAAC).in_prefix(NETWORK.ip_address_, NETWORK.length_));
        CHECK_EQUAL(1, Status().routers_.size());
        CHECK_TRUE(Status().routers_[0].ip_address_ == ROUTER);
        CHECK_TRUE(Status().dns_server_ == DNS_SERVER);
        CHECK_TRUE(KnowsNeighbour(ROUTER));
        CHECK_EQUAL(1, stack.statistics().value(Counter::ROUTER_ADVERTISEMENTS));
    }

    TEST(NetworkStackIpv6RouterTests, TheDnsServerWeWereGivenComesFirst)
    {
        Settled({.dns_server_ = LINK_PEER});
        Advertise(Advertisement(ROUTER).dns_servers({DNS_SERVER}));
        CHECK_TRUE(Status().dns_server_ == LINK_PEER);
    }

    TEST(NetworkStackIpv6RouterTests, ARouterThatLeavesAddressesToDhcpIsShown)
    {
        Settled();
        CHECK_FALSE(Status().managed_ || Status().other_configuration_);

        Advertise(Advertisement(ROUTER).flags(Advertisement::MANAGED).prefix(NETWORK, {}, Advertisement::ON_LINK));
        Run(60s);
        CheckState(State::LINK_LOCAL);
        CHECK_TRUE(Status().managed_);
        CHECK_FALSE(Status().other_configuration_);

        Advertise(Advertisement(ROUTER).flags(Advertisement::OTHER_CONFIGURATION));
        CHECK_FALSE(Status().managed_);
        CHECK_TRUE(Status().other_configuration_);
    }

    TEST(NetworkStackIpv6RouterTests, AnAddressGoesWhenItsLifetimeRunsOut)
    {
        Settled();
        Advertise(Advertisement(ROUTER).prefix(NETWORK, {.valid_ = 100s, .preferred_ = 50s}));
        Run(60s);
        CheckState(State::GLOBAL);
        CHECK_EQUAL(static_cast<int>(AddressState::DEPRECATED), static_cast<int>(Status().addresses_[1].state_));
        Forget();

        Run(60s);
        CheckState(State::LINK_LOCAL);
        check_only_completion(stack, bound->id(), Event::ADDRESS_CHANGED);
        CHECK_EQUAL(1, Status().addresses_.size());
    }

    TEST(NetworkStackIpv6RouterTests, ASilentLinkIsAskedAgainUntilARouterAnswers)
    {
        Settled();
        Run(30s);

        const uint32_t asked = CountSent(icmpv6::ROUTER_SOLICITATION);

        CHECK_TRUE(asked >= 2);

        Forget();
        Advertise(Advertisement(ROUTER));
        Run(60s);
        CHECK_EQUAL(0, CountSent(icmpv6::ROUTER_SOLICITATION));
    }

    //  A link that comes up again

    TEST(NetworkStackIpv6LinkTests, ALinkThatComesUpAgainStartsAgain)
    {
        Settled({.address_ = HOST});
        Advertise(Advertisement(ROUTER).hardware(ROUTER_MAC).prefix(NETWORK));
        Run(SETTLING_TIME);
        Forget();

        const ipv6_address link_local = Address();
        nic.link_ups_++;
        poll(stack);

        CheckState(State::CHECKING);
        check_only_completion(stack, bound->id(), Event::ADDRESS_CHANGED);
        CHECK_EQUAL(3, stack.statistics().value(Counter::ADDRESS_RECHECKS));
        CHECK_TRUE(Address() == link_local);
        CHECK_TRUE(Address(AddressSource::STATIC) == HOST.ip_address_);
        CHECK_TRUE(Address(AddressSource::SLAAC).is_unspecified());
        CHECK_EQUAL(0, Status().routers_.size());
        CHECK_FALSE(KnowsNeighbour(ROUTER));

        Run(SETTLING_TIME);
        CheckState(State::GLOBAL);
        CHECK_TRUE(CountSent(icmpv6::ROUTER_SOLICITATION) >= 1);
    }

    TEST(NetworkStackIpv6LinkTests, OnlyAnAddressThatWasInUseIsCountedAsCheckedAgain)
    {
        Start(STATIC_HOST);
        nic.link_ups_++;
        poll(stack);
        CheckState(State::CHECKING);
        CHECK_EQUAL(0, stack.statistics().value(Counter::ADDRESS_RECHECKS));
    }

    TEST(NetworkStackIpv6LinkTests, StartingOneFamilyHidesNoLinkUpFromTheOther)
    {
        CHECK_TRUE(bound->configure(IPV4_HOST).has_value());
        Run(10s);
        Settled(STATIC_HOST);

        nic.link_ups_++;
        Start(STATIC_HOST);
        poll(stack);
        CHECK_FALSE(bound->configuration().has_value());

        Run(10s);
        CHECK_TRUE(bound->configuration().has_value());
        CheckState(State::GLOBAL);

        nic.link_ups_++;
        CHECK_TRUE(bound->configure(IPV4_HOST).has_value());
        poll(stack);
        CheckState(State::CHECKING);
    }

    TEST(NetworkStackIpv6LinkTests, NothingIsCheckedWhileTheLinkIsDown)
    {
        nic.link_up_ = false;
        Start();
        Run(60s);
        CheckState(State::CHECKING);

        nic.link_up_ = true;
        nic.link_ups_++;
        poll(stack);
        Run(SETTLING_TIME);
        CheckState(State::LINK_LOCAL);
    }

    //  Other hosts with our addresses

    TEST(NetworkStackIpv6ConflictTests, AnAddressAnotherHostHasIsReplacedWhileWeCan)
    {
        Start();

        for (uint32_t tried = 0; tried < ipv6_addresses::MAX_CONFLICTS; tried++)
        {
            const ipv6_address taken = Address();

            (void)take_completions(stack);
            Receive((tried == 0) ? CheckFor(taken) : ClaimTo(taken));
            CHECK_FALSE(Address() == taken);
            CheckState(State::CHECKING);
            check_only_completion(stack, bound->id(), Event::ADDRESS_CHANGED);
        }

        Receive(ClaimTo(Address()));
        CheckState(State::CONFLICT);
        check_only_completion(stack, bound->id(), Event::ADDRESS_CHANGED);
        CHECK_EQUAL(ipv6_addresses::MAX_CONFLICTS + 1, stack.statistics().value(Counter::IPV6_ADDRESS_CONFLICTS));
    }

    TEST(NetworkStackIpv6ConflictTests, AStaticAddressAnotherHostHasIsNotUsed)
    {
        Start(STATIC_HOST);
        Receive(ClaimTo(HOST.ip_address_));
        Run(SETTLING_TIME);
        CheckState(State::LINK_LOCAL);
        CHECK_EQUAL(static_cast<int>(AddressState::DUPLICATE), static_cast<int>(Status().addresses_[1].state_));
        CHECK_EQUAL(1, stack.statistics().value(Counter::IPV6_ADDRESS_CONFLICTS));
    }

    TEST(NetworkStackIpv6ConflictTests, AnAddressInUseIsKeptWhateverAnotherHostSays)
    {
        Settled(STATIC_HOST);
        Receive(ClaimTo(HOST.ip_address_));
        CheckState(State::GLOBAL);
        check_no_completions(stack);
        CHECK_EQUAL(1, stack.statistics().value(Counter::IPV6_ADDRESS_DISPUTES));
        CHECK_EQUAL(0, stack.statistics().value(Counter::IPV6_ADDRESS_CONFLICTS));
    }

    //  What other hosts ask and say

    TEST(NetworkStackIpv6NeighbourTests, WhoeverAsksForOurAddressIsAnsweredAndRemembered)
    {
        Settled(STATIC_HOST);
        Receive(neighbour_solicitation_datagram_for({.source_ = PEER, .target_ = HOST.ip_address_, .source_hardware_ = PEER_MAC}, HOST.ip_address_.solicited_node()));

        CHECK_EQUAL(1, nic.count_);
        CHECK_EQUAL(1, ForEachSent(icmpv6::NEIGHBOUR_ADVERTISEMENT, [&](const ethernet_frame &frame, const ip_packet &packet)
                                   {
                                       const minstd::optional<neighbour_advertisement> answer = read_neighbour_message(frame.payload())->advertisement();

                                       CHECK_TRUE(ethernet_header::parse(frame)->destination() == PEER_MAC);
                                       CHECK_TRUE(packet.destination() == PEER);
                                       CHECK_TRUE(answer->target_ == HOST.ip_address_);
                                       CHECK_TRUE(answer->target_hardware_ == HOST_MAC);
                                       CHECK_TRUE(answer->solicited_);
                                   }));
        CHECK_TRUE(KnowsNeighbour(PEER));
    }

    TEST(NetworkStackIpv6NeighbourTests, WhoeverChecksForOurAddressIsToldByEveryone)
    {
        Settled(STATIC_HOST);
        Receive(CheckFor(HOST.ip_address_));

        CHECK_EQUAL(1, ForEachSent(icmpv6::NEIGHBOUR_ADVERTISEMENT, [&](const ethernet_frame &, const ip_packet &packet)
                                   { CHECK_TRUE(packet.destination() == ipv6_address::all_nodes()); }));
        CHECK_FALSE(KnowsNeighbour(UNSPECIFIED));
    }

    TEST(NetworkStackIpv6NeighbourTests, NobodyIsRememberedForAskingAboutAnother)
    {
        Settled(STATIC_HOST);

        Receive(neighbour_solicitation_datagram_for({.source_ = PEER, .target_ = LINK_PEER, .source_hardware_ = PEER_MAC}, HOST.ip_address_.solicited_node()));
        CHECK_EQUAL(0, nic.count_);
        CHECK_FALSE(KnowsNeighbour(PEER));
    }

    TEST(NetworkStackIpv6NeighbourTests, AQueryForOurGroupsIsAnswered)
    {
        Settled(STATIC_HOST);
        Run(60s);
        Forget();

        Receive(mld_query_datagram_for({.router_ = ROUTER, .group_ = UNSPECIFIED}), ROUTER_MAC);
        Run(2s);
        CHECK_EQUAL(1, CountSent(icmpv6::LISTENER_REPORT_2));
    }

    TEST(NetworkStackIpv6NeighbourTests, ARedirectIsTakenFromTheFirstHopAlone)
    {
        Settled(STATIC_HOST);

        const counter_values before = counter_snapshot(stack);

        Receive(RedirectDatagram(OTHER_ROUTER, LINK_PEER, REMOTE));
        Receive(RedirectDatagram(ROUTER, LINK_PEER, REMOTE));
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED, 2}, counter_change{Counter::IP_RECEIVED, 2},
                              counter_change{Counter::ICMP_RECEIVED, 2}, counter_change{Counter::ICMP_REDIRECTS_IGNORED},
                              counter_change{Counter::ICMP_REDIRECTS_ACCEPTED});
    }

    //  Echoes

    TEST(NetworkStackIpv6EchoTests, APingIsAnsweredFromTheAddressItWasSentTo)
    {
        Learn();
        Learn(LINK_PEER);

        for (const ipv6_endpoints &endpoints : {PEER_TO_HOST, ipv6_endpoints{.source_ = LINK_PEER, .destination_ = Address()}})
        {
            nic.count_ = 0;
            Receive(EchoDatagram(endpoints, icmpv6::ECHO_REQUEST));

            const ip_packet sent = Sent();
            const icmp_message reply = icmp_message::parse(sent).value();

            CHECK_TRUE(sent.source() == endpoints.destination_);
            CHECK_TRUE(sent.destination() == endpoints.source_);
            CHECK_EQUAL(icmpv6::ECHO_REPLY, reply.type());
            CHECK_EQUAL(7, reply.identifier());
            CHECK_EQUAL(1, reply.sequence());
            CHECK_TRUE(equal_bytes(reply.payload(), byte_view(DATA)));
        }
    }

    TEST(NetworkStackIpv6EchoTests, APingToAGroupIsNotAnswered)
    {
        Learn();
        Receive(EchoDatagram({.source_ = PEER, .destination_ = ipv6_address::all_nodes()}, icmpv6::ECHO_REQUEST));
        CHECK_EQUAL(0, nic.count_);
    }

    TEST(NetworkStackIpv6EchoTests, AnEchoWaitsForItsNeighbourAndSettlesWhenAnswered)
    {
        const echo probe = Started(Ping(PEER));

        CHECK_EQUAL(1, CountSent(icmpv6::NEIGHBOUR_SOLICITATION));
        nic.count_ = 0;
        Receive(neighbour_advertisement_datagram_for({.source_ = PEER, .target_ = PEER, .target_hardware_ = PEER_MAC, .solicited_ = true, .override_ = true},
                                                     HOST.ip_address_));

        const ip_packet sent = Sent();
        const icmp_message request = icmp_message::parse(sent).value();

        CHECK_TRUE(sent.source() == HOST.ip_address_);
        CHECK_TRUE(sent.destination() == PEER);
        CHECK_EQUAL(icmpv6::ECHO_REQUEST, request.type());
        CHECK_EQUAL(3, request.sequence());
        CHECK_EQUAL(8, request.payload().length());
        CHECK_EQUAL(7, request.payload()[7]);
        CheckEcho(EchoState::WAITING, probe);
        check_no_completions(stack);

        Receive(icmpv6_echo_datagram_for(PEER_TO_HOST, {.type_ = icmpv6::ECHO_REPLY, .identifier_ = request.identifier(), .sequence_ = 3}, request.payload()));
        CheckEcho(EchoState::REPLIED, probe);
        CHECK_TRUE(probe.status().responder_ == PEER);
        check_only_completion(stack, probe.id(), Event::SETTLED);
    }

    TEST(NetworkStackIpv6EchoTests, AnEchoTakesItsOwnFamilysReplyAlone)
    {
        CHECK_TRUE(bound->configure(IPV4_HOST).has_value());
        Run(10s);
        Learn();

        const echo probe = Started(Ping(PEER));
        const icmp_message request = icmp_message::parse(Sent()).value();
        const ip_datagram reply = icmp_echo_datagram_for({.source_ = IPV4_HOST.gateway_ip_address_, .destination_ = IPV4_HOST.ip_address_}, 1,
                                                         {.type_ = icmp_message::ECHO_REPLY, .identifier_ = request.identifier(), .sequence_ = 3}, request.payload());

        const counter_values before = counter_snapshot(stack);

        input(stack, nic, reply.to_frame({.source_ = PEER_MAC, .destination_ = HOST_MAC}));
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED}, counter_change{Counter::ICMP_RECEIVED});
        CheckEcho(EchoState::WAITING, probe);
    }

    TEST(NetworkStackIpv6EchoTests, AnEchoGoesByItsWayFromAnAddressThatFits)
    {
        Learn(ROUTER, ROUTER_MAC);
        Learn(LINK_PEER);

        const echo remote = Started(Ping(REMOTE));

        CHECK_TRUE(Sent(ROUTER_MAC).source() == HOST.ip_address_);
        nic.count_ = 0;

        const echo near = Started(Ping(LINK_PEER));

        CHECK_TRUE(Sent().source() == Address());
    }

    TEST(NetworkStackIpv6EchoTests, ARedirectChangesWhereItGoes)
    {
        Learn(ROUTER, ROUTER_MAC);
        Learn(LINK_PEER);
        Receive(RedirectDatagram(ROUTER, LINK_PEER, REMOTE), ROUTER_MAC);

        const echo probe = Started(Ping(REMOTE));

        CHECK_TRUE(Sent(PEER_MAC).destination() == REMOTE);
    }

    TEST(NetworkStackIpv6EchoTests, ANeighbourThatNeverAnswersFailsTheEcho)
    {
        const echo probe = Started(Ping(PEER));

        Run(10s);
        CheckEcho(EchoState::UNRESOLVED, probe);
        check_only_completion(stack, probe.id(), Event::SETTLED);
        CHECK_EQUAL(1, Count(Counter::ND_FAILURES));
    }

    TEST(NetworkStackIpv6EchoTests, AnErrorAboutItSettlesIt)
    {
        Learn(ROUTER, ROUTER_MAC);

        const echo refused = Started(Ping(REMOTE));
        const ipv6_endpoints from_router = {.source_ = ROUTER, .destination_ = HOST.ip_address_};

        Receive(icmpv6_error_datagram_for(from_router, {.type_ = icmpv6::DESTINATION_UNREACHABLE, .code_ = 1}, nic.frames_[0].payload()), ROUTER_MAC);
        CheckEcho(EchoState::UNREACHABLE, refused);
        CHECK_EQUAL(static_cast<int>(icmp_error_kind::OTHER_UNREACHABLE), static_cast<int>(refused.status().error_kind_));
        CHECK_TRUE(refused.status().responder_ == ROUTER);

        //  One too big for a link on the way teaches the stack what isn't.

        nic.count_ = 0;

        const echo too_big = Started(Ping(REMOTE, icmpv6::MAX_ECHO_DATA));

        Receive(icmpv6_error_datagram_for(from_router, {.type_ = icmpv6::PACKET_TOO_BIG, .parameter_ = 1400}, nic.frames_[0].payload()), ROUTER_MAC);
        CheckEcho(EchoState::UNREACHABLE, too_big);
        CheckCode(EchoCode::TOO_LONG, Ping(REMOTE, 1400 - ipv6_header::SIZE - icmp_message::HEADER_SIZE + 1).result_code());
        CHECK_TRUE(Ping(REMOTE, 1400 - ipv6_header::SIZE - icmp_message::HEADER_SIZE).has_value());
    }

    TEST(NetworkStackIpv6EchoTests, AnEchoThatCannotBeSentNeverStarts)
    {
        for (const ipv6_address &destination : {UNSPECIFIED, ipv6_address::loopback(), ipv6_address::all_nodes(), HOST.ip_address_})
        {
            CheckCode(EchoCode::BAD_DESTINATION, Ping(destination).result_code());
        }

        Settled({.address_ = HOST});
        CheckCode(EchoCode::NO_ROUTE, Ping(REMOTE).result_code());

        CHECK_TRUE(bound->stop_ipv6().has_value());
        CheckCode(EchoCode::NO_ROUTE, Ping(PEER).result_code());
    }

    TEST(NetworkStackIpv6EchoTests, EachFamilyHasItsOwnLongestEcho)
    {
        CHECK_TRUE(bound->configure(IPV4_HOST).has_value());
        Run(10s);
        Learn();

        CheckCode(EchoCode::TOO_LONG, Ping(PEER, icmpv6::MAX_ECHO_DATA + 1).result_code());
        CHECK_TRUE(Ping(PEER, icmpv6::MAX_ECHO_DATA).has_value());
        CHECK_EQUAL(ip_datagram::CAPACITY, nic.frames_[0].payload().length());

        CheckCode(EchoCode::TOO_LONG, Ping(IPV4_HOST.gateway_ip_address_, icmp_message::MAX_ECHO_DATA + 1).result_code());
        CHECK_TRUE(Ping(IPV4_HOST.gateway_ip_address_, icmp_message::MAX_ECHO_DATA).has_value());
    }

    TEST(NetworkStackIpv6EchoTests, ANeighbourIsTrustedForAnotherTimeAfterEachStart)
    {
        const auto trusted_for = [this]()
        {
            milliseconds time(0);

            Settled(STATIC_HOST);
            CHECK_TRUE(Ping(PEER).has_value());
            Receive(neighbour_advertisement_datagram_for({.source_ = PEER, .target_ = PEER, .target_hardware_ = PEER_MAC, .solicited_ = true, .override_ = true},
                                                         HOST.ip_address_));
            bound->ipv6_neighbours()->for_each([&](const neighbour_cache::entry &entry)
                                               { time = entry.deadline_ - test_clock(); });
            return time;
        };

        const milliseconds first = trusted_for();

        CHECK_TRUE(first > milliseconds(0));
        CHECK_FALSE(trusted_for() == first);
    }

    TEST(NetworkStackIpv6EchoTests, AnEchoWaitingForItsNeighbourFailsWhenIpv6Stops)
    {
        const echo probe = Started(Ping(PEER));

        CHECK_TRUE(bound->stop_ipv6().has_value());
        CheckEcho(EchoState::NOT_SENT, probe);
    }

    //  UDP

    TEST(NetworkStackIpv6UdpTests, ASocketExchangesDatagramsWithAHost)
    {
        udp_socket socket = Started(stack.interfaces().open_udp(PORT));

        Learn();
        CHECK_TRUE(socket.send({.ip_address_ = PEER, .port_ = PEER_PORT}, byte_view(DATA)).has_value());

        const ip_packet sent = Sent();
        const udp_datagram datagram = udp_datagram::parse(sent).value();

        CHECK_TRUE(sent.source() == HOST.ip_address_);
        CHECK_TRUE(sent.destination() == PEER);
        CHECK_TRUE(datagram.source_port() == PORT);
        CHECK_TRUE(datagram.destination_port() == PEER_PORT);
        CHECK_TRUE(equal_bytes(datagram.payload(), byte_view(DATA)));

        Receive(UdpDatagram(PEER_TO_HOST));
        check_only_completion(stack, socket.id(), Event::RECEIVED);

        const udp_socket::receive_result received = socket.receive();

        CHECK_TRUE(received->source_.ip_address_ == PEER);
        CHECK_TRUE(received->source_.port_ == PEER_PORT);
        CHECK_TRUE(received->destination_ == HOST.ip_address_);
        CHECK_TRUE(equal_bytes(received->payload_.view(), byte_view(DATA)));
    }

    TEST(NetworkStackIpv6UdpTests, AReplyComesFromTheAddressThatWasAsked)
    {
        struct Case
        {
            ipv6_endpoints asked_;
            ipv6_address answers_;
        };

        udp_socket socket = Started(stack.interfaces().open_udp(PORT));

        Learn();
        Learn(LINK_PEER);

        //  A group isn't an address to answer from, so there the one that fits the destination is.

        for (const Case &each : {Case{PEER_TO_HOST, HOST.ip_address_},
                                 Case{{.source_ = PEER, .destination_ = Address()}, Address()},
                                 Case{{.source_ = PEER, .destination_ = ipv6_address::all_nodes()}, HOST.ip_address_},
                                 Case{{.source_ = LINK_PEER, .destination_ = ipv6_address::all_nodes()}, Address()}})
        {
            Receive(UdpDatagram(each.asked_));

            const udp_socket::receive_result request = socket.receive();

            nic.count_ = 0;
            CHECK_TRUE(request->destination_ == each.asked_.destination_);
            CHECK_TRUE(socket.reply(*request, byte_view(DATA)).has_value());

            const ip_packet sent = Sent();

            CHECK_TRUE(sent.source() == each.answers_);
            CHECK_TRUE(sent.destination() == each.asked_.source_);
            CHECK_TRUE(udp_datagram::parse(sent)->destination_port() == PEER_PORT);
        }
    }

    TEST(NetworkStackIpv6UdpTests, NoReplyComesFromAnAddressThatIsGone)
    {
        udp_socket socket = Started(stack.interfaces().open_udp(PORT));

        Receive(UdpDatagram(PEER_TO_HOST));

        const udp_socket::receive_result request = socket.receive();

        Settled();
        CheckCode(SendCode::NO_ROUTE, socket.reply(*request, byte_view(DATA)).result_code());
        CHECK_EQUAL(1, Count(Counter::IP_NO_ROUTE));
    }

    TEST(NetworkStackIpv6UdpTests, EachFamilyAndLinkHasItsOwnLongestDatagram)
    {
        udp_socket socket = Started(stack.interfaces().open_udp(PORT));
        byte_buffer<network_stack::MAX_UDP_PAYLOAD + 1> payload;

        payload.append_zeros(network_stack::MAX_UDP_PAYLOAD + 1);

        const auto send = [&](const ip_address &destination, size_t length)
        { return socket.send({.ip_address_ = destination, .port_ = PEER_PORT}, payload.view().first(length)).result_code(); };

        CHECK_TRUE(bound->configure(IPV4_HOST).has_value());
        Run(10s);
        Learn();

        constexpr size_t LONGEST = udp_datagram::max_payload(ip_family::IPV6);

        CheckCode(SendCode::TOO_LONG, send(PEER, LONGEST + 1));
        CheckCode(SendCode::SUCCESS, send(PEER, LONGEST));
        CHECK_EQUAL(LONGEST, udp_datagram::parse(Sent())->payload().length());
        CheckCode(SendCode::SUCCESS, send(IPV4_HOST.gateway_ip_address_, network_stack::MAX_UDP_PAYLOAD));
        CHECK_EQUAL(0, Count(Counter::IP_OVER_MTU));
        CHECK_EQUAL(2, Count(Counter::UDP_SENT));

        //  A router's, for the link.

        Settled({.address_ = HOST});
        Advertise(Advertisement(ROUTER).mtu(1400));
        Learn();

        const size_t fits = 1400 - ipv6_header::SIZE - udp_datagram::HEADER_SIZE;

        CheckCode(SendCode::TOO_LONG, send(PEER, fits + 1));
        CHECK_EQUAL(1, Count(Counter::IP_OVER_MTU));
        CHECK_EQUAL(2, Count(Counter::UDP_SENT));
        CheckCode(SendCode::SUCCESS, send(PEER, fits));
    }

    TEST(NetworkStackIpv6UdpTests, NothingIsSentToAGroupOrToOurselves)
    {
        udp_socket socket = Started(stack.interfaces().open_udp(PORT));

        for (const ipv6_address &destination : {UNSPECIFIED, ipv6_address::all_nodes(), HOST.ip_address_})
        {
            CheckCode(SendCode::BAD_DESTINATION, socket.send({.ip_address_ = destination, .port_ = PEER_PORT}, byte_view(DATA)).result_code());
        }
    }

    TEST(NetworkStackIpv6UdpTests, ASocketIsToldOfAnErrorAboutWhatItSent)
    {
        udp_socket socket = Started(stack.interfaces().open_udp(PORT));

        Learn();
        CHECK_TRUE(socket.send({.ip_address_ = PEER, .port_ = PEER_PORT}, byte_view(DATA)).has_value());
        Receive(icmpv6_error_datagram_for(PEER_TO_HOST, {.type_ = icmpv6::DESTINATION_UNREACHABLE, .code_ = icmpv6::CODE_PORT_UNREACHABLE}, nic.frames_[0].payload()));

        const udp_socket::error_result error = socket.take_error();

        CHECK_TRUE(error.has_value());
        CHECK_EQUAL(static_cast<int>(icmp_error_kind::PORT_UNREACHABLE), static_cast<int>(error->kind_));
        CHECK_TRUE(error->reporter_ == PEER);
        CHECK_TRUE(error->destination_.ip_address_ == PEER);
        CHECK_TRUE(error->destination_.port_ == PEER_PORT);
    }

    //  TCP: what isn't the same as over IPv4, which network_stack_tcp_test.cpp runs for both

    TEST(NetworkStackIpv6TcpTests, AnAddressThatExpiresEndsItsConnectionsAlone)
    {
        Settled();
        Advertise(Advertisement(ROUTER).prefix(NETWORK, {.valid_ = 100s, .preferred_ = 50s}));
        Run(SETTLING_TIME);

        tcp_connection made_from_prefix = Connected(PEER, Address(AddressSource::SLAAC));
        const tcp_connection link_local = Connected(LINK_PEER, Address());

        Run(60s);
        CHECK_EQUAL(static_cast<int>(AddressState::DEPRECATED), static_cast<int>(Status().addresses_[1].state_));
        CheckState(made_from_prefix, tcp_state::ESTABLISHED);

        Introduce(PEER, Address(AddressSource::SLAAC));
        CHECK_EQUAL(sizeof(DATA), *made_from_prefix.send(byte_view(DATA)));
        poll(stack);
        CHECK_EQUAL(1, CountSegments());
        Forget();

        while (Status().addresses_.size() > 1)
        {
            nic.count_ = 0;
            poll(stack, next_deadline(stack));
        }

        const completion_log log = take_completions(stack);

        CheckState(made_from_prefix, tcp_state::CLOSED, tcp_ending::ADDRESS_LOST);
        CheckState(link_local, tcp_state::ESTABLISHED);
        CHECK_TRUE(log.contains(made_from_prefix.id(), Event::SETTLED));
        CHECK_FALSE(log.contains(link_local.id(), Event::SETTLED));
        CHECK_EQUAL(0, CountSegments());
    }

    TEST(NetworkStackIpv6TcpTests, StoppingOrStartingIpv6EndsItsConnectionsAndLeavesIpv4s)
    {
        CHECK_TRUE(bound->configure(IPV4_HOST).has_value());
        Run(10s);

        for (const bool restart : {false, true})
        {
            Settled(STATIC_HOST);

            const tcp_connection over_ipv4 = Connect(ipv4_address(10, 0, 2, 50));
            const tcp_connection over_ipv6 = Connected(PEER, HOST.ip_address_);

            if (restart)
            {
                Start(STATIC_HOST);
            }
            else
            {
                CHECK_TRUE(bound->stop_ipv6().has_value());
            }

            CheckState(over_ipv6, tcp_state::CLOSED, tcp_ending::ADDRESS_LOST);
            CheckState(over_ipv4, tcp_state::SYN_SENT);
            CHECK_EQUAL(0, CountSegments());
        }
    }

    TEST(NetworkStackIpv6TcpTests, AnMtuARouterLowersReachesConnectionsAtOnce)
    {
        Settled({.address_ = HOST});

        const tcp_connection before = Connected(PEER, HOST.ip_address_);

        CHECK_EQUAL(1440, before.status().send_mss_);
        Advertise(Advertisement(ROUTER).mtu(1300));
        CHECK_EQUAL(1240, before.status().send_mss_);

        const tcp_connection after = Connect(PEER);

        CHECK_EQUAL(1240, SentSegment().mss().value());
        Forget();
    }

    TEST(NetworkStackIpv6TcpTests, ASegmentLongerThanTheLinkCarriesIsNotSent)
    {
        Settled(STATIC_HOST);

        tcp_connection connection = Connected(PEER, HOST.ip_address_);
        const minstd::array<uint8_t, 1440> text = {};
        const uint64_t sent = Count(Counter::TCP_SENT);

        nic.mtu_ = 1499;
        CHECK_EQUAL(text.size(), *connection.send(byte_view(text)));
        poll(stack);
        CHECK_EQUAL(0, CountSegments());
        CHECK_EQUAL(1, Count(Counter::IP_OVER_MTU));
        CHECK_EQUAL(sent, Count(Counter::TCP_SENT));
    }

    TEST(NetworkStackIpv6TcpTests, ASegmentAFullInterfaceRefusesIsSentOnceThereIsRoom)
    {
        Settled(STATIC_HOST);

        tcp_connection connection = Connected(PEER, HOST.ip_address_);
        const uint64_t sent = Count(Counter::TCP_SENT);

        nic.count_ = RecordingInterface::CAPACITY;
        CHECK_EQUAL(sizeof(DATA), *connection.send(byte_view(DATA)));
        poll(stack);
        CHECK_EQUAL(sent, Count(Counter::TCP_SENT));

        nic.count_ = 0;
        poll(stack, next_deadline(stack));
        CHECK_EQUAL(1, CountSegments());
        CHECK_EQUAL(sent + 1, Count(Counter::TCP_SENT));
        CHECK_EQUAL(0, Count(Counter::TCP_RETRANSMITTED));
    }

    TEST(NetworkStackIpv6TcpTests, ASynOffersWhatItsLinkCarries)
    {
        for (const uint32_t mtu : {ipv6_header::MINIMUM_MTU, size_t(1500)})
        {
            nic.mtu_ = mtu;
            Settled(STATIC_HOST);
            Learn();

            const tcp_connection connecting = Connect(PEER);

            CHECK_EQUAL(mtu - 60, SentSegment().mss().value());
        }
    }

    //  TCP may not give up on a parameter problem, as an IPv6 host that has no TCP answers (RFC 9293 3.9.2.2).

    TEST(NetworkStackIpv6TcpTests, AClosedPortEndsAConnectAndAParameterProblemDoesNot)
    {
        struct Case
        {
            icmp_error_fields error_;
            tcp_state state_;
            tcp_ending ending_;
        };

        Settled(STATIC_HOST);
        Learn();

        for (const Case &each : {Case{{.type_ = icmpv6::DESTINATION_UNREACHABLE, .code_ = icmpv6::CODE_PORT_UNREACHABLE}, tcp_state::CLOSED, tcp_ending::UNREACHABLE},
                                 Case{{.type_ = icmpv6::PARAMETER_PROBLEM, .code_ = 1, .parameter_ = ipv6_header::NEXT_HEADER_OFFSET}, tcp_state::SYN_SENT, tcp_ending::OPEN}})
        {
            nic.count_ = 0;

            const tcp_connection connecting = Connect(PEER);

            Receive(icmpv6_error_datagram_for(PEER_TO_HOST, each.error_, Sent().bytes()));
            CheckState(connecting, each.state_, each.ending_);
        }
    }

    TEST(NetworkStackIpv6TcpTests, ASegmentIsAnsweredFromTheAddressItWasSentToAndOneToAGroupNotAtAll)
    {
        Settled(STATIC_HOST);
        Learn();

        const tcp_listener listener = Started(stack.interfaces().listen_tcp(HTTP, {}));
        const auto syn_to = [this](const ipv6_address &destination, tcp_port port)
        {
            nic.count_ = 0;
            Receive(tcp_segment_for(ipv6_endpoints{.source_ = PEER, .destination_ = destination}, 0,
                                    {.ports_ = {.source_ = PEER_TCP_PORT, .destination_ = port}, .sequence_ = PEER_SEQUENCE, .control_ = {.syn_ = true}}, byte_view()));
        };

        for (const ipv6_address &asked : {HOST.ip_address_, Address()})
        {
            syn_to(asked, HTTP);
            CHECK_TRUE(Sent().source() == asked);
            CHECK_TRUE(SentSegment().control() == (tcp_control{.ack_ = true, .syn_ = true}));

            syn_to(asked, tcp_port(81));
            CHECK_TRUE(Sent().source() == asked);
            CHECK_TRUE(SentSegment().control() == (tcp_control{.ack_ = true, .rst_ = true}));
        }

        for (const tcp_port port : {HTTP, tcp_port(81)})
        {
            syn_to(ipv6_address::all_nodes(), port);
            CHECK_EQUAL(0, nic.count_);
        }
    }

    TEST(NetworkStackIpv6TwoLinksTests, TheSameAddressesAndPortsAreAConnectionOnEachLink)
    {
        tcp_listener listener = Started(stack.interfaces().listen_tcp(HTTP, {}));
        const tcp_ports ports = {.source_ = PEER_TCP_PORT, .destination_ = HTTP};
        const minstd::array<uint8_t, 1400> text = {};

        (void)Open(nic);

        tcp_connection first = Started(listener.accept());
        const tcp_sequence second_next = Open(other_nic);
        tcp_connection second = Started(listener.accept());

        CHECK_TRUE(first.status().endpoints_ == second.status().endpoints_);

        //  What arrives on a link is for its connection, and what that sends goes out by it.

        FromPeer(other_nic, {.ports_ = ports, .sequence_ = PEER_SEQUENCE + 1, .acknowledgment_ = second_next, .control_ = {.ack_ = true}, .window_ = 16384}, byte_view(DATA));
        CHECK_EQUAL(0, first.status().readable_);
        CHECK_EQUAL(sizeof(DATA), second.status().readable_);

        CHECK_EQUAL(text.size(), *first.send(byte_view(text)));
        poll(stack);

        const ethernet_frame sent = nic.frames_[0];

        CHECK_EQUAL(text.size(), Taken(nic).payload().length());
        CHECK_EQUAL(0, other_nic.count_);

        //  So is an error, and losing one link's address.

        FromPeer(nic, error_about(sent, {.kind_ = icmp_error_kind::PACKET_TOO_BIG, .mtu_ = ipv6_header::MINIMUM_MTU}, LINK_PEER));
        CHECK_EQUAL(1220, first.status().send_mss_);
        CHECK_EQUAL(1440, second.status().send_mss_);

        CHECK_TRUE(bound->stop_ipv6().has_value());
        CheckState(first, tcp_state::CLOSED, tcp_ending::ADDRESS_LOST);
        CheckState(second, tcp_state::ESTABLISHED);
    }

    TEST(NetworkStackIpv6TwoLinksTests, AConnectionInTimeWaitIsInNobodysWayOnTheOtherLink)
    {
        tcp_listener listener = Started(stack.interfaces().listen_tcp(HTTP, {}));
        const tcp_ports ports = {.source_ = PEER_TCP_PORT, .destination_ = HTTP};
        const tcp_sequence next = Open(nic);

        Started(listener.accept()).close();
        poll(stack);
        CHECK_TRUE(Taken(nic).control().fin_);
        FromPeer(nic, {.ports_ = ports, .sequence_ = PEER_SEQUENCE + 1, .acknowledgment_ = next + 1, .control_ = {.ack_ = true, .fin_ = true}, .window_ = 16384});
        CHECK_EQUAL(1, network_stack_test_access::time_wait_size(stack));
        CHECK_TRUE(Taken(nic).acknowledgment() == PEER_SEQUENCE + 2);

        //  The same SYN there is an old one, and on the other link a new connection's.

        const tcp_segment_fields syn = {.ports_ = ports, .sequence_ = PEER_SEQUENCE, .control_ = {.syn_ = true}, .window_ = 16384};

        FromPeer(nic, syn);
        CHECK_TRUE(Taken(nic).control() == (tcp_control{.ack_ = true}));
        FromPeer(other_nic, syn);
        CHECK_TRUE(Taken(other_nic).control() == (tcp_control{.ack_ = true, .syn_ = true}));
        CHECK_EQUAL(1, network_stack_test_access::time_wait_size(stack));
    }

    //  Link-local addresses, which are another host's on each link

    TEST(NetworkStackIpv6TwoLinksTests, ALinkLocalAddressNeedsAGroupThatTellsItsLink)
    {
        const ip_address other_ipv4 = IPV4_HOST.ip_address_;

        struct Case
        {
            interface_group group_;
            uint32_t leave_by_first_;                   //  of the three sent; by neither, it is ambiguous
            uint32_t leave_by_other_;
        };

        const minstd::array<Case, 7> cases = {Case{stack.interfaces(), 0, 0},
                                              Case{*stack.group({*bound, *other_bound}), 0, 0},
                                              Case{*stack.group({{*bound, Address()}, {*other_bound, Address()}}), 0, 0},
                                              Case{*stack.group({*bound}), 3, 0},
                                              Case{*stack.group({*other_bound}), 0, 3},
                                              Case{*stack.group({*idle, *other_bound}), 0, 3},                            //  IPv6 is off there
                                              Case{*stack.group({{*bound, other_ipv4}, *other_bound}), 0, 3}};            //  and here it sends no IPv6

        for (const Case &each : cases)
        {
            const bool ambiguous = (each.leave_by_first_ + each.leave_by_other_) == 0;
            udp_socket socket = Started(each.group_.open_udp(PORT));

            nic.count_ = other_nic.count_ = 0;

            const network_stack::start_echo_result echoed = each.group_.start_echo(LINK_PEER, {.sequence_ = 1, .payload_length_ = 8}, network_stack::MAX_ECHO_TIMEOUT);
            const network_stack::connect_tcp_result connected = each.group_.connect_tcp({.ip_address_ = LINK_PEER, .port_ = HTTP}, {});

            CheckCode(ambiguous ? EchoCode::AMBIGUOUS_LINK : EchoCode::SUCCESS, echoed.result_code());
            CheckCode(ambiguous ? SendCode::AMBIGUOUS_LINK : SendCode::SUCCESS, socket.send({.ip_address_ = LINK_PEER, .port_ = PEER_PORT}, byte_view(DATA)).result_code());
            STRCMP_EQUAL(network_stack::to_string(ambiguous ? ConnectCode::AMBIGUOUS_LINK : ConnectCode::SUCCESS).data(), network_stack::to_string(connected.result_code()).data());
            CHECK_EQUAL(each.leave_by_first_, nic.count_);
            CHECK_EQUAL(each.leave_by_other_, other_nic.count_);
        }
    }

    TEST(NetworkStackIpv6TwoLinksTests, NoOtherAddressIsAmbiguous)
    {
        Settled(STATIC_HOST);
        Learn();

        CheckCode(EchoCode::SUCCESS, Ping(PEER).result_code());
        CHECK_TRUE(Sent().source() == HOST.ip_address_);
        CheckCode(EchoCode::NO_ROUTE, Ping(IPV4_PEER).result_code());
    }

    TEST(NetworkStackIpv6TwoLinksTests, ALinkThatIsDownStillMakesALinkLocalAddressAmbiguous)
    {
        other_nic.link_up_ = false;
        CheckCode(EchoCode::AMBIGUOUS_LINK, Ping(LINK_PEER).result_code());

        CHECK_TRUE(other_bound->stop_ipv6().has_value());
        CheckCode(EchoCode::SUCCESS, Ping(LINK_PEER).result_code());
    }

    TEST(NetworkStackIpv6TwoLinksTests, TwoPinsOnOneLinkAreNotAmbiguous)
    {
        const interface_group twice = *stack.group({{*bound, Address()}, {*bound, HOST.ip_address_}, *bound});

        CheckCode(EchoCode::SUCCESS, twice.start_echo(LINK_PEER, {.sequence_ = 1, .payload_length_ = 8}, network_stack::MAX_ECHO_TIMEOUT).result_code());
    }

    TEST(NetworkStackIpv6TwoLinksTests, OnlyItsOwnLinkAnswersAnEchoToALinkLocalAddress)
    {
        const echo probe = Started(stack.group({*other_bound})->start_echo(LINK_PEER, {.sequence_ = 3, .payload_length_ = 8}, network_stack::MAX_ECHO_TIMEOUT));
        const icmp_message request = icmp_message::parse(packet_in(other_nic.frames_[0]).value()).value();
        const ip_datagram reply = icmpv6_echo_datagram_for({.source_ = LINK_PEER, .destination_ = Address()},
                                                           {.type_ = icmpv6::ECHO_REPLY, .identifier_ = request.identifier(), .sequence_ = 3}, request.payload());

        FromPeer(nic, reply);
        CheckEcho(EchoState::WAITING, probe);
        FromPeer(other_nic, reply);
        CheckEcho(EchoState::REPLIED, probe);
    }

    TEST(NetworkStackIpv6TwoLinksTests, AReplyGoesOutOfTheLinkItsRequestCameInOn)
    {
        udp_socket socket = Started(stack.interfaces().open_udp(PORT));

        for (RecordingInterface *link : {&nic, &other_nic})
        {
            FromPeer(*link, UdpDatagram({.source_ = LINK_PEER, .destination_ = Address()}));

            const udp_socket::receive_result request = socket.receive();

            nic.count_ = other_nic.count_ = 0;
            CHECK_TRUE(socket.reply(*request, byte_view(DATA)).has_value());
            CHECK_EQUAL(1, link->count_);
            CHECK_EQUAL(1, nic.count_ + other_nic.count_);
        }
    }

    TEST(NetworkStackIpv6TwoLinksTests, SocketsAndListenersOnEachLinkShareAPort)
    {
        udp_socket first = Started(stack.group({*bound})->open_udp(PORT));
        udp_socket second = Started(stack.group({*other_bound})->open_udp(PORT));
        tcp_listener first_listener = Started(stack.group({*bound})->listen_tcp(HTTP, {}));
        tcp_listener second_listener = Started(stack.group({*other_bound})->listen_tcp(HTTP, {}));

        FromPeer(other_nic, UdpDatagram({.source_ = LINK_PEER, .destination_ = Address()}));
        CHECK_FALSE(first.receive().has_value());
        CHECK_TRUE(second.receive().has_value());

        (void)Open(other_nic);
        CHECK_FALSE(first_listener.accept().has_value());
        CHECK_TRUE(second_listener.accept().has_value());
    }

    //  Pins

    TEST(NetworkStackIpv6PinTests, APinnedMemberSendsFromItsAddressWhereThatCan)
    {
        const interface_group global = Pinned(HOST.ip_address_);
        const interface_group link_local = Pinned(Address());

        struct Case
        {
            const interface_group &group_;
            ipv6_address destination_;
            ipv6_address source_;
        };

        for (const Case &each : {Case{global, PEER, HOST.ip_address_}, Case{global, LINK_PEER, HOST.ip_address_}, Case{link_local, PEER, Address()}, Case{link_local, LINK_PEER, Address()}})
        {
            udp_socket socket = Started(each.group_.open_udp(PORT));

            nic.count_ = 0;
            CHECK_TRUE(EchoFrom(each.group_, each.destination_) == EchoCode::SUCCESS);
            CHECK_TRUE(Sent().source() == each.source_);

            nic.count_ = 0;
            CHECK_TRUE(socket.send({.ip_address_ = each.destination_, .port_ = PEER_PORT}, byte_view(DATA)).has_value());
            CHECK_TRUE(Sent().source() == each.source_);

            nic.count_ = 0;

            const tcp_connection connection = Started(each.group_.connect_tcp({.ip_address_ = each.destination_, .port_ = HTTP}, {}));

            CHECK_TRUE(Sent().source() == each.source_);
            CHECK_TRUE(connection.status().endpoints_.local_.ip_address_ == each.source_);
        }

        //  No router passes on what comes from a link-local address.

        CheckCode(EchoCode::SUCCESS, EchoFrom(global, REMOTE));
        CheckCode(EchoCode::NO_ROUTE, EchoFrom(link_local, REMOTE));
    }

    TEST(NetworkStackIpv6PinTests, APinnedMemberSendsOnlyToItsFamily)
    {
        const interface_group ipv4 = Pinned(IPV4_HOST.ip_address_);
        const interface_group ipv6 = Pinned(HOST.ip_address_);
        const interface_group both = *stack.group({{*bound, HOST.ip_address_}, {*bound, IPV4_HOST.ip_address_}});

        CheckCode(EchoCode::SUCCESS, EchoFrom(ipv4, IPV4_PEER));
        CheckCode(EchoCode::NO_ROUTE, EchoFrom(ipv4, PEER));
        CheckCode(EchoCode::SUCCESS, EchoFrom(ipv6, PEER));
        CheckCode(EchoCode::NO_ROUTE, EchoFrom(ipv6, IPV4_PEER));
        CheckCode(EchoCode::SUCCESS, EchoFrom(both, IPV4_PEER));
        CheckCode(EchoCode::SUCCESS, EchoFrom(both, PEER));

        CHECK_TRUE(ConnectFrom(ipv4, PEER) == ConnectCode::BAD_LOCAL_ADDRESS);
        CHECK_TRUE(ConnectFrom(ipv6, IPV4_PEER) == ConnectCode::BAD_LOCAL_ADDRESS);
        CHECK_TRUE(ConnectFrom(both, PEER) == ConnectCode::SUCCESS);
        CHECK_TRUE(ConnectFrom(both, IPV4_PEER) == ConnectCode::SUCCESS);
    }

    TEST(NetworkStackIpv6PinTests, APinnedSocketTakesWhatIsSentToItsAddressOrToEveryoneOfItsFamily)
    {
        const ip_address ipv4 = IPV4_HOST.ip_address_;
        const ip_address ipv4_broadcast = ipv4_address(10, 0, 2, 255);
        const ip_address global = HOST.ip_address_;
        const ip_address link_local = Address();
        const ip_address all_nodes = ipv6_address::all_nodes();

        struct Case
        {
            ip_address pin_;
            minstd::array<bool, 5> takes_;          //  ipv4, its broadcast, global, link_local, all_nodes
        };

        for (const Case &each : {Case{ipv4, {true, true, false, false, false}}, Case{global, {false, false, true, false, true}}, Case{link_local, {false, false, false, true, true}}})
        {
            udp_socket socket = Started(Pinned(each.pin_).open_udp(PORT));
            const minstd::array<ip_address, 5> asked = {ipv4, ipv4_broadcast, global, link_local, all_nodes};

            for (size_t i = 0; i < asked.size(); i++)
            {
                CHECK_EQUAL_TEXT(each.takes_[i], Takes(socket, asked[i]), asked[i].to_string().c_str());
            }
        }
    }

    TEST(NetworkStackIpv6PinTests, EachMembersPinIsItsOwn)
    {
        for (const interface_group &group : {*stack.group({{*bound, HOST.ip_address_}, *idle}), *stack.group({*idle, {*bound, HOST.ip_address_}})})
        {
            udp_socket socket = Started(group.open_udp(PORT));

            CHECK_TRUE(Takes(socket, HOST.ip_address_));
            CHECK_FALSE(Takes(socket, Address()));
        }
    }

    TEST(NetworkStackIpv6PinTests, APinToNoAddressIsNeverInUse)
    {
        for (const ip_address &peer : {ip_address(IPV4_PEER), ip_address(PEER)})
        {
            const ip_address none = peer.is_ipv4() ? ip_address(ipv4_address()) : ip_address(UNSPECIFIED);

            CHECK_TRUE(ConnectFrom(*stack.group({{*idle, none}}), peer) == ConnectCode::BAD_LOCAL_ADDRESS);
        }
    }

    TEST(NetworkStackIpv6PinTests, APinnedGroupLooksUpItsOwnFamilyFromItsOwnServer)
    {
        interface_configuration with_dns_server = IPV4_HOST;

        with_dns_server.dns_server_ip_address_ = IPV4_PEER;
        CHECK_TRUE(bound->configure(with_dns_server).has_value());
        Run(10s);
        input(stack, nic, question({.hardware_ = PEER_MAC, .address_ = IPV4_PEER}, {.hardware_ = HOST_MAC, .address_ = IPV4_HOST.ip_address_}));
        Learn(ROUTER, ROUTER_MAC);
        Forget();

        const lookup from_ipv4 = Started(Pinned(IPV4_HOST.ip_address_).start_lookup("example.com"));
        const DnsQueries ipv4 = TakeQueries(nic);
        const lookup from_ipv6 = Started(Pinned(HOST.ip_address_).start_lookup("example.com"));
        const DnsQueries ipv6 = TakeQueries(nic);

        CHECK_TRUE(from_ipv4.state() == network_stack::lookup_state::WAITING);
        CHECK_TRUE(from_ipv6.state() == network_stack::lookup_state::WAITING);
        CHECK_EQUAL(1, ipv4.size());
        CHECK_EQUAL(1, ipv6.size());
        CHECK_EQUAL(static_cast<int>(ip_family::IPV4), static_cast<int>(ipv4[0].asked_));
        CHECK_TRUE(ipv4[0].server_ == IPV4_PEER);
        CHECK_EQUAL(static_cast<int>(ip_family::IPV6), static_cast<int>(ipv6[0].asked_));
        CHECK_TRUE(ipv6[0].server_ == DNS_SERVER);
        CHECK_TRUE(ipv6[0].source_ == HOST.ip_address_);
    }

    TEST(NetworkStackIpv6PinTests, APinnedListenerTakesOnlyWhatIsSentToItsAddress)
    {
        const tcp_listener listener = Started(Pinned(HOST.ip_address_).listen_tcp(HTTP, {}));

        for (const ipv6_address &asked : {HOST.ip_address_, Address()})
        {
            nic.count_ = 0;
            Receive(tcp_segment_for(ipv6_endpoints{.source_ = PEER, .destination_ = asked}, 0,
                                    {.ports_ = {.source_ = PEER_TCP_PORT, .destination_ = HTTP}, .sequence_ = PEER_SEQUENCE, .control_ = {.syn_ = true}}, byte_view()));

            const bool accepted = !SentSegment().control().rst_;

            CHECK_EQUAL(asked == HOST.ip_address_, accepted);
            CHECK_TRUE(Sent().source() == asked);
        }
    }

    TEST(NetworkStackIpv6PinTests, AGroupIsAnsweredFromThePinnedAddress)
    {
        const ipv6_prefix elsewhere = {.ip_address_ = ipv6_address(0x2001, 0xDB8, 2, 0, 0, 0, 0, 1), .length_ = 64};

        CHECK_TRUE(idle->start_ipv6({.autoconfigure_ = false, .address_ = elsewhere}).has_value());
        Run(SETTLING_TIME);

        for (const ipv6_address &pin : {HOST.ip_address_, Address()})
        {
            udp_socket socket = Started(stack.group({{*idle, elsewhere.ip_address_}, {*bound, pin}})->open_udp(PORT));

            Receive(UdpDatagram({.source_ = PEER, .destination_ = ipv6_address::all_nodes()}));

            const udp_socket::receive_result request = socket.receive();

            nic.count_ = 0;
            CHECK_TRUE(socket.reply(*request, byte_view(DATA)).has_value());
            CHECK_TRUE(Sent().source() == pin);
        }
    }

    TEST(NetworkStackIpv6PinTests, APinnedMemberIsUsedOnlyWhileItsAddressIsInUse)
    {
        const interface_group pinned = Pinned(HOST.ip_address_);
        udp_socket socket = Started(pinned.open_udp(PORT));

        CHECK_TRUE(bound->start_ipv6({.autoconfigure_ = false}).has_value());
        Run(SETTLING_TIME);
        CheckState(State::LINK_LOCAL);

        CheckCode(EchoCode::NO_ROUTE, EchoFrom(pinned, LINK_PEER));
        CHECK_TRUE(ConnectFrom(pinned, LINK_PEER) == ConnectCode::BAD_LOCAL_ADDRESS);
        CHECK_FALSE(Takes(socket, ipv6_address::all_nodes()));

        Start(STATIC_HOST);
        CheckCode(EchoCode::NO_ROUTE, EchoFrom(pinned, PEER));
        Run(SETTLING_TIME);
        CheckCode(EchoCode::SUCCESS, EchoFrom(pinned, PEER));
        CHECK_TRUE(Takes(socket, HOST.ip_address_));
    }

    TEST(NetworkStackIpv6PinTests, APinnedSocketHearsOfErrorsAboutWhatItSent)
    {
        udp_socket socket = Started(Pinned(HOST.ip_address_).open_udp(PORT));

        CHECK_TRUE(socket.send({.ip_address_ = PEER, .port_ = PEER_PORT}, byte_view(DATA)).has_value());
        Receive(error_about(nic.frames_[0], {.kind_ = icmp_error_kind::PORT_UNREACHABLE}, PEER));
        CHECK_TRUE(socket.take_error()->kind_ == icmp_error_kind::PORT_UNREACHABLE);
    }

    TEST(NetworkStackIpv6PinTests, SocketsPinnedToAddressesOfOneInterfaceCannotShareAPort)
    {
        const udp_socket socket = Started(Pinned(HOST.ip_address_).open_udp(PORT));

        for (const ip_address &pin : {ip_address(Address()), ip_address(IPV4_HOST.ip_address_)})
        {
            CHECK_TRUE(Pinned(pin).open_udp(PORT).result_code() == network_stack::open_udp_result_code::PORT_IN_USE);
        }
    }

    //  Errors we send, and fragments

    TEST(NetworkStackIpv6ErrorTests, ADatagramForAClosedPortIsRefusedWithAllOfItQuoted)
    {
        const ip_datagram datagram = UdpDatagram(PEER_TO_HOST);

        Learn();
        Receive(datagram);
        CheckErrorSent({.type_ = icmpv6::DESTINATION_UNREACHABLE, .code_ = icmpv6::CODE_PORT_UNREACHABLE}, datagram.bytes());
        CHECK_EQUAL(1, Count(Counter::UDP_NO_PORT));
        CHECK_EQUAL(1, Count(Counter::ICMP_ERRORS_SENT));

        //  Not so soon after another.

        Receive(datagram);
        CHECK_EQUAL(1, nic.count_);
        CHECK_EQUAL(1, Count(Counter::ICMP_ERRORS_SUPPRESSED));
    }

    TEST(NetworkStackIpv6ErrorTests, ARefusalComesFromTheAddressThatWasAsked)
    {
        const ipv6_address link_local = Address();

        Learn();
        Receive(UdpDatagram({.source_ = PEER, .destination_ = link_local}));
        CHECK_TRUE(Sent().source() == link_local);
    }

    TEST(NetworkStackIpv6ErrorTests, AnErrorToAnUnknownNeighbourAsksForNone)
    {
        Receive(UdpDatagram(PEER_TO_HOST));
        CHECK_EQUAL(0, nic.count_);
        CHECK_EQUAL(1, Count(Counter::ICMP_ERRORS_SUPPRESSED));
    }

    TEST(NetworkStackIpv6ErrorTests, WhatWasSentToAGroupIsRefusedOnlyWhereTheRuleAllows)
    {
        constexpr uint8_t REFUSED_EVEN_IF_TO_A_GROUP[] = {0x80, 0};         //  RFC 8200 4.2: an option type with 10 at the top

        const ipv6_endpoints to_group = {.source_ = PEER, .destination_ = ipv6_address::all_nodes()};
        const ipv6_builder unknown_option = ipv6_builder(to_group.source_, to_group.destination_)
                                                .options(ipv6_builder::DESTINATION_OPTIONS, byte_view(REFUSED_EVEN_IF_TO_A_GROUP))
                                                .payload(ipv4_header::PROTOCOL_UDP, byte_view(DATA));

        Learn();
        Receive(UdpDatagram(to_group));
        CHECK_EQUAL(0, nic.count_);
        CHECK_EQUAL(1, Count(Counter::UDP_NO_PORT));

        Receive(unknown_option.bytes());
        CheckErrorSent({.type_ = icmpv6::PARAMETER_PROBLEM, .code_ = static_cast<uint8_t>(ipv6_problem_code::OPTION), .parameter_ = ipv6_header::SIZE + 2},
                       unknown_option.bytes());
    }

    TEST(NetworkStackIpv6ErrorTests, AnUnknownProtocolIsAParameterProblem)
    {
        constexpr uint8_t UNKNOWN_PROTOCOL = 253;

        const ipv6_builder packet = ipv6_builder(PEER, HOST.ip_address_).payload(UNKNOWN_PROTOCOL, byte_view(DATA));

        Learn();
        Receive(packet.bytes());
        CheckErrorSent({.type_ = icmpv6::PARAMETER_PROBLEM, .code_ = static_cast<uint8_t>(ipv6_problem_code::NEXT_HEADER), .parameter_ = ipv6_header::NEXT_HEADER_OFFSET},
                       packet.bytes());
    }

    TEST(NetworkStackIpv6ErrorTests, ADatagramInFragmentsIsPutTogether)
    {
        udp_socket socket = Started(stack.interfaces().open_udp(PORT));
        const ip_datagram whole = UdpDatagram(PEER_TO_HOST);

        Receive(FragmentOf(whole, 8, 10, false).bytes());
        CHECK_FALSE(socket.receive().has_value());

        Receive(FragmentOf(whole, 0, 8, true).bytes());

        const udp_socket::receive_result received = socket.receive();

        CHECK_TRUE(received.has_value());
        CHECK_TRUE(equal_bytes(received->payload_.view(), byte_view(DATA)));
        CHECK_EQUAL(1, Count(Counter::IP_REASSEMBLED));
    }

    TEST(NetworkStackIpv6ErrorTests, FragmentsNeverFollowedAreReported)
    {
        const ipv6_builder first = FragmentOf(UdpDatagram(PEER_TO_HOST), 0, 8, true);

        Receive(first.bytes());
        Run(ip_reassembler::TIMEOUT - 1s);
        Learn();
        Run(1s);
        CheckErrorSent({.type_ = icmpv6::TIME_EXCEEDED, .code_ = icmpv6::CODE_REASSEMBLY_TIME_EXCEEDED}, first.bytes());
        CHECK_EQUAL(1, Count(Counter::IP_REASSEMBLY_TIMEOUTS));
    }

    TEST(NetworkStackIpv6ErrorTests, NeighbourDiscoveryInFragmentsIsIgnored)
    {
        const ip_datagram asked = neighbour_solicitation_datagram_for({.source_ = PEER, .target_ = HOST.ip_address_, .source_hardware_ = PEER_MAC}, HOST.ip_address_);

        Receive(FragmentOf(asked, 0, 8, true).bytes());
        Receive(FragmentOf(asked, 8, asked.length() - ipv6_header::SIZE - 8, false).bytes());
        CHECK_EQUAL(1, Count(Counter::IP_REASSEMBLED));
        CHECK_EQUAL(1, Count(Counter::ICMP_MALFORMED));
        CHECK_EQUAL(0, nic.count_);
        CHECK_FALSE(KnowsNeighbour(PEER));
    }

    TEST(NetworkStackIpv6ErrorTests, StoppingForgetsTheFragmentsOfOneFamily)
    {
        udp_socket socket = Started(stack.interfaces().open_udp(PORT));
        const ip_datagram whole = UdpDatagram(PEER_TO_HOST);

        Receive(FragmentOf(whole, 0, 8, true).bytes());
        Settled(STATIC_HOST);
        Receive(FragmentOf(whole, 8, 10, false).bytes());
        CHECK_FALSE(socket.receive().has_value());
        CHECK_EQUAL(0, Count(Counter::IP_REASSEMBLED));
    }

    //  Two stacks

    TEST(NetworkStackIpv6PairTests, TwoHostsReachEachOtherWithNobodyElseThere)
    {
        Start();
        Run(SETTLING_TIME);
        CHECK_EQUAL(static_cast<int>(State::LINK_LOCAL), static_cast<int>(near.Reached()));
        CHECK_EQUAL(static_cast<int>(State::LINK_LOCAL), static_cast<int>(far.Reached()));
        CHECK_FALSE(near.Address() == far.Address());

        CheckPing(near, far.Address(), 56);
        CheckPing(far, near.Address(), icmpv6::MAX_ECHO_DATA);

        //  Their entries for each other outlive neither silence nor use.

        Run(120s);
        CheckPing(near, far.Address(), 56);
    }

    TEST(NetworkStackIpv6PairTests, TwoHostsReachEachOtherInTheNetworkARouterAdvertises)
    {
        Start();
        Run(SETTLING_TIME);
        Advertise(Advertisement(ROUTER).prefix(NETWORK));
        Run(SETTLING_TIME);

        const ipv6_address here = near.Address(AddressSource::SLAAC);
        const ipv6_address there = far.Address(AddressSource::SLAAC);

        CHECK_TRUE(here.in_prefix(NETWORK.ip_address_, NETWORK.length_) && there.in_prefix(NETWORK.ip_address_, NETWORK.length_));
        CHECK_FALSE(here == there);
        CheckPing(near, there, 56);

        udp_socket client = Started(near.Stack().interfaces().open_udp(udp_port()));
        udp_socket server = Started(far.Stack().interfaces().open_udp(PORT));

        CHECK_TRUE(client.send({.ip_address_ = there, .port_ = PORT}, byte_view(DATA)).has_value());
        Exchange();

        const udp_socket::receive_result request = server.receive();

        CHECK_TRUE(request.has_value());
        CHECK_TRUE(request->source_.ip_address_ == here);
        CHECK_TRUE(server.reply(*request, request->payload_.view()).has_value());
        Exchange();

        const udp_socket::receive_result answer = client.receive();

        CHECK_TRUE(answer.has_value());
        CHECK_TRUE(answer->source_.ip_address_ == there);
        CHECK_TRUE(equal_bytes(answer->payload_.view(), byte_view(DATA)));
    }

    TEST(NetworkStackIpv6PairTests, HostsGivenOneAddressNeverBothUseIt)
    {
        for (int64_t later : {0, 1, 500, 1000, 5000})
        {
            CHECK_TRUE(near.bound_->start_ipv6(STATIC_HOST).has_value());
            Run(milliseconds(later));
            CHECK_TRUE(far.bound_->start_ipv6(STATIC_HOST).has_value());
            Run(10s);

            CHECK_FALSE((near.Reached() == State::GLOBAL) && (far.Reached() == State::GLOBAL));

            //  Nor does one that came long after take it from the other.

            CHECK_TRUE((later < 5000) || (near.Reached() == State::GLOBAL));
            CHECK_FALSE(near.Address() == far.Address());

            CHECK_TRUE(near.bound_->stop_ipv6().has_value());
            CHECK_TRUE(far.bound_->stop_ipv6().has_value());
        }
    }

    TEST(NetworkStackIpv6PairTests, ALinkThatSendsBackWhatWeSendLooksLikeNoOtherHost)
    {
        sends_back = true;
        Start(STATIC_HOST);
        CHECK_TRUE(far.bound_->stop_ipv6().has_value());
        Run(SETTLING_TIME);
        CHECK_EQUAL(static_cast<int>(State::GLOBAL), static_cast<int>(near.Reached()));

        Run(60s);
        CHECK_EQUAL(0, near.Stack().statistics().value(Counter::IPV6_ADDRESS_CONFLICTS));
        CHECK_EQUAL(0, near.Stack().statistics().value(Counter::IPV6_ADDRESS_DISPUTES));
    }

    TEST(NetworkStackIpv6TwoLinksTests, ALinkLocalServerIsAskedOnItsOwnLink)
    {
        const ipv6_settings settings = {.autoconfigure_ = false, .dns_server_ = LINK_PEER, .identifier_secret_ = stack_key::bytes_type{1}};

        CHECK_TRUE(other_bound->stop_ipv6().has_value());
        CHECK_TRUE(other_bound->start_ipv6(settings).has_value());
        Run(SETTLING_TIME);
        FromPeer(other_nic, neighbour_solicitation_datagram_for({.source_ = LINK_PEER, .target_ = Address(), .source_hardware_ = PEER_MAC}, Address()));
        Forget();
        other_nic.count_ = 0;

        //  Neither link reaches past itself, and there is no IPv4: IPv6 is asked for all the same.

        const lookup name = Started(stack.interfaces().start_lookup("peer.tnic"));
        const DnsQueries queries = TakeQueries(other_nic);

        CHECK_EQUAL(0, nic.count_);
        CHECK_EQUAL(1, queries.size());
        CHECK_TRUE(queries[0].server_ == LINK_PEER);
        CHECK_TRUE(queries[0].source_ == Address());
        CHECK_EQUAL(static_cast<int>(ip_family::IPV6), static_cast<int>(queries[0].asked_));

        //  The same answer on the other link is another host's.

        FromPeer(nic, DnsReply(queries[0], ip_address(LINK_PEER)));
        CHECK_TRUE(name.state() == network_stack::lookup_state::WAITING);

        FromPeer(other_nic, DnsReply(queries[0], ip_address(LINK_PEER)));
        CHECK_TRUE(name.state() == network_stack::lookup_state::RESOLVED);
        CHECK_TRUE(name.status().ipv6() == LINK_PEER);
    }

    TEST(NetworkStackIpv6TwoLinksTests, AServerIsAskedOnlyThroughTheMemberThatHasIt)
    {
        const ipv6_settings on_link = {.autoconfigure_ = false, .address_ = HOST};

        //  PEER is on the other link's prefix, so only that link reaches it.

        CHECK_TRUE(bound->stop_ipv6().has_value());
        CHECK_TRUE(bound->start_ipv6({.autoconfigure_ = false, .dns_server_ = PEER}).has_value());
        CHECK_TRUE(other_bound->stop_ipv6().has_value());
        CHECK_TRUE(other_bound->start_ipv6(on_link).has_value());
        Run(SETTLING_TIME);
        CHECK_TRUE(Started(stack.interfaces().start_lookup("peer.tnic")).state() == network_stack::lookup_state::NO_SERVER);

        CHECK_TRUE(other_bound->stop_ipv6().has_value());
        CHECK_TRUE(other_bound->start_ipv6({.autoconfigure_ = false, .address_ = HOST, .dns_server_ = PEER}).has_value());
        Run(SETTLING_TIME);
        CHECK_TRUE(Started(stack.interfaces().start_lookup("peer.tnic")).state() == network_stack::lookup_state::WAITING);
    }

    TEST(NetworkStackIpv6TwoLinksTests, AMemberWhoseLinkIsDownReachesNowhere)
    {
        interface_configuration with_dns_server = IPV4_HOST;

        with_dns_server.dns_server_ip_address_ = IPV4_PEER;
        CHECK_TRUE(bound->configure(with_dns_server).has_value());
        CHECK_TRUE(other_bound->stop_ipv6().has_value());
        CHECK_TRUE(other_bound->start_ipv6({.autoconfigure_ = false, .address_ = HOST}).has_value());
        Run(10s);
        input(stack, nic, question({.hardware_ = PEER_MAC, .address_ = IPV4_PEER}, {.hardware_ = HOST_MAC, .address_ = IPV4_HOST.ip_address_}));

        for (const bool up : {true, false})
        {
            other_nic.link_up_ = up;
            nic.count_ = 0;
            (void)Started(stack.interfaces().start_lookup(up ? minstd::string_view("up.tnic") : minstd::string_view("down.tnic")));
            CHECK_EQUAL(up ? 2 : 1, TakeQueries(nic).size());
        }
    }

    TEST(NetworkStackIpv6DnsTests, BothFamiliesAreAskedOfOneServerFromOnePortAndAnsweredInEitherOrder)
    {
        UseIpv4();
        UseIpv6();

        for (const bool ipv4_first : {true, false})
        {
            const lookup name = Lookup(ipv4_first ? minstd::string_view("first.tnic") : minstd::string_view("second.tnic"));
            const DnsQueries queries = TakeQueries(nic);

            CHECK_EQUAL(2, queries.size());
            CHECK_EQUAL(static_cast<int>(ip_family::IPV4), static_cast<int>(queries[0].asked_));
            CHECK_EQUAL(static_cast<int>(ip_family::IPV6), static_cast<int>(queries[1].asked_));

            for (const DnsQuery &query : queries)
            {
                CHECK_TRUE(query.server_ == IPV4_PEER);
                CHECK_TRUE(query.source_ == IPV4_HOST.ip_address_);
                CHECK_EQUAL(queries[0].port_, query.port_);
            }

            Reply(queries[ipv4_first ? 0 : 1], Found(queries[ipv4_first ? 0 : 1]));
            CheckLookup(LookupState::WAITING, name);

            Reply(queries[ipv4_first ? 1 : 0], Found(queries[ipv4_first ? 1 : 0]));
            CheckLookup(LookupState::RESOLVED, name);
            CHECK_EQUAL(2, name.status().addresses_.size());
            CHECK_TRUE(name.status().addresses_[0] == REMOTE);
            CHECK_TRUE(name.status().addresses_[1] == IPV4_ANSWER);
            CHECK_EQUAL(2, name.status().queries_);
        }
    }

    TEST(NetworkStackIpv6DnsTests, OneFamilysAddressWaitsForTheOthersOnlyTheResolutionDelay)
    {
        UseIpv4();
        UseIpv6();

        const lookup name = Lookup();
        const DnsQueries queries = TakeQueries(nic);

        Reply(queries[0], Found(queries[0]));
        Run(network_stack_test_access::DNS_RESOLUTION_DELAY - 1ms);
        CheckLookup(LookupState::WAITING, name);

        Run(1ms);
        CheckLookup(LookupState::RESOLVED, name);
        CHECK_EQUAL(1, name.status().addresses_.size());
        CHECK_TRUE(name.status().ipv4() == IPV4_ANSWER);

        //  Only one family is known, so both are asked again.

        const lookup again = Lookup();

        CHECK_FALSE(again.status().cached_);
        CHECK_EQUAL(2, TakeQueries(nic).size());
    }

    TEST(NetworkStackIpv6DnsTests, ALostQueryIsAskedAgainAlone)
    {
        UseIpv4();
        UseIpv6();

        const lookup name = Lookup();
        const DnsQueries queries = TakeQueries(nic);

        Reply(queries[0], minstd::nullopt);
        Run(network_stack_test_access::DNS_RETRY_INTERVAL);

        const DnsQueries retried = TakeQueries(nic);

        CHECK_EQUAL(1, retried.size());
        CHECK_TRUE(equal_bytes(retried[0].payload_.view(), queries[1].payload_.view()));

        Reply(retried[0], Found(retried[0]));
        CheckLookup(LookupState::RESOLVED, name);
        CHECK_TRUE(name.status().ipv6() == REMOTE);
        CHECK_FALSE(name.status().ipv4().has_value());
        CHECK_EQUAL(3, name.status().queries_);
    }

    TEST(NetworkStackIpv6DnsTests, AQueryTheServerRefusesFailsTheLookupOnlyWithoutAnAddress)
    {
        constexpr uint16_t REFUSED = 5;

        UseIpv4();
        UseIpv6();

        const lookup one = Lookup("one.tnic");
        const DnsQueries one_queries = TakeQueries(nic);

        Reply(one_queries[0], minstd::nullopt, REFUSED);
        Reply(one_queries[1], Found(one_queries[1]));
        CheckLookup(LookupState::RESOLVED, one);
        CHECK_TRUE(one.status().ipv6() == REMOTE);

        const lookup both = Lookup("both.tnic");
        const DnsQueries both_queries = TakeQueries(nic);

        Reply(both_queries[1], minstd::nullopt, REFUSED);
        Reply(both_queries[0], minstd::nullopt, REFUSED);
        CheckLookup(LookupState::SERVER_FAILED, both);
    }

    TEST(NetworkStackIpv6DnsTests, ANameWithoutAnAddressOfAFamilyIsAskedForOnce)
    {
        UseIpv4();
        UseIpv6();

        lookup ipv4_only = Lookup("ipv4.tnic");
        const DnsQueries asked = TakeQueries(nic);

        Reply(asked[0], Found(asked[0]));
        Reply(asked[1], minstd::nullopt);
        CheckLookup(LookupState::RESOLVED, ipv4_only);
        ipv4_only.close();

        lookup nowhere = Lookup("nowhere.tnic");
        const DnsQueries missing = TakeQueries(nic);

        Reply(missing[0], minstd::nullopt, 3);
        Reply(missing[1], minstd::nullopt, 3);
        CheckLookup(LookupState::NOT_FOUND, nowhere);
        nowhere.close();

        const uint64_t hits = Count(Counter::DNS_CACHE_HITS);
        const lookup ipv4_again = Lookup("ipv4.tnic");
        const lookup nowhere_again = Lookup("nowhere.tnic");

        CHECK_EQUAL(0, nic.count_);
        CHECK_EQUAL(hits + 2, Count(Counter::DNS_CACHE_HITS));
        CheckLookup(LookupState::RESOLVED, ipv4_again);
        CHECK_TRUE(ipv4_again.status().cached_);
        CHECK_EQUAL(1, ipv4_again.status().addresses_.size());
        CHECK_TRUE(ipv4_again.status().ipv4() == IPV4_ANSWER);
        CheckLookup(LookupState::NOT_FOUND, nowhere_again);
        CHECK_TRUE(nowhere_again.status().cached_);

        //  Until the SOA's minute is up.

        Run(60s);

        const lookup later = Lookup("nowhere.tnic");

        CHECK_EQUAL(2, TakeQueries(nic).size());
    }

    TEST(NetworkStackIpv6DnsTests, AConfiguredServerGoesFirstThenIpv4s)
    {
        const ipv6_settings configured = {.address_ = HOST, .gateway_ = ROUTER, .dns_server_ = DNS_SERVER};
        const ipv6_settings learned = {.address_ = HOST, .gateway_ = ROUTER};

        //  An IPv4 server that is configured goes before IPv6's, configured or not.

        UseIpv4();
        UseIpv6(configured);
        Advertise(Advertisement(ROUTER).hardware(ROUTER_MAC).dns_servers({OTHER_DNS_SERVER}));
        (void)Lookup("a.tnic");
        CHECK_TRUE(TakeQueries(nic)[0].server_ == IPV4_PEER);

        //  Without it, a configured IPv6 server goes before the advertised one.

        UseIpv4(ipv4_address());
        Learn(ROUTER, ROUTER_MAC);
        (void)Lookup("b.tnic");
        CHECK_TRUE(TakeQueries(nic)[0].server_ == DNS_SERVER);

        CHECK_TRUE(bound->stop_ipv6().has_value());
        UseIpv6(learned);
        Advertise(Advertisement(ROUTER).hardware(ROUTER_MAC).dns_servers({OTHER_DNS_SERVER}));
        Forget();
        (void)Lookup("c.tnic");

        const DnsQueries advertised = TakeQueries(nic);

        CHECK_EQUAL(2, advertised.size());
        CHECK_TRUE(advertised[0].server_ == OTHER_DNS_SERVER);
        CHECK_TRUE(advertised[0].source_ == HOST.ip_address_);
    }

    TEST(NetworkStackIpv6DnsTests, AConfiguredIpv6ServerGoesBeforeALeasedIpv4One)
    {
        UseLease();
        UseIpv6();

        (void)Lookup();

        const DnsQueries queries = TakeQueries(nic);

        CHECK_EQUAL(2, queries.size());
        CHECK_TRUE(queries[0].server_ == DNS_SERVER);
    }

    TEST(NetworkStackIpv6DnsTests, AnIpv6ServersAnswersAreForgottenWhenItsLinkComesUpAgain)
    {
        UseIpv6();

        lookup first = Lookup();
        const DnsQueries queries = TakeQueries(nic);

        CHECK_EQUAL(1, queries.size());
        Reply(queries[0], Found(queries[0]));
        CheckLookup(LookupState::RESOLVED, first);
        first.close();
        CHECK_TRUE(Lookup().status().cached_);

        nic.link_ups_++;
        Run(SETTLING_TIME);
        Learn(ROUTER, ROUTER_MAC);

        const lookup again = Lookup();

        CHECK_FALSE(again.status().cached_);
        CHECK_EQUAL(1, TakeQueries(nic).size());
    }

    TEST(NetworkStackIpv6DnsTests, TheCacheAnswersOnlyForEveryFamilyAndInTheOrderToTry)
    {
        UseIpv4();
        UseIpv6();

        lookup first = Lookup();
        const DnsQueries queries = TakeQueries(nic);

        Reply(queries[0], Found(queries[0]), 0, 10);
        Reply(queries[1], Found(queries[1]), 0, 60);
        CheckLookup(LookupState::RESOLVED, first);
        first.close();

        const lookup cached = Lookup();

        CHECK_EQUAL(0, nic.count_);
        CHECK_TRUE(cached.status().cached_);
        CHECK_EQUAL(2, cached.status().addresses_.size());
        CHECK_TRUE(cached.status().addresses_[0] == REMOTE);
        CHECK_TRUE(cached.status().addresses_[1] == IPV4_ANSWER);

        //  Once the IPv4 answer has expired, both are asked again.

        Run(10s);

        const lookup expired = Lookup();

        CHECK_FALSE(expired.status().cached_);
        CHECK_EQUAL(2, TakeQueries(nic).size());
    }

    TEST(NetworkStackIpv6DnsTests, AMemberPinnedToALinkLocalAddressDoesntReachPastItsLink)
    {
        UseIpv4();
        UseIpv6();

        const interface_group group = *stack.group({{*bound, IPV4_HOST.ip_address_}, {*bound, ip_address(Address())}});
        const lookup name = Started(group.start_lookup("a.tnic"));
        const DnsQueries queries = TakeQueries(nic);

        CHECK_EQUAL(1, queries.size());
        CHECK_EQUAL(static_cast<int>(ip_family::IPV4), static_cast<int>(queries[0].asked_));
    }

    TEST(NetworkStackIpv6DnsTests, ALookupAsksOnlyForTheFamiliesItsGroupReachesPastTheLink)
    {
        UseIpv4();
        UseIpv6({.autoconfigure_ = false});

        (void)Lookup("a.tnic");

        const DnsQueries link_local = TakeQueries(nic);

        CHECK_EQUAL(1, link_local.size());
        CHECK_EQUAL(static_cast<int>(ip_family::IPV4), static_cast<int>(link_local[0].asked_));

        CHECK_TRUE(bound->stop_ipv6().has_value());
        UseIpv6();
        (void)Lookup("b.tnic");
        CHECK_EQUAL(2, TakeQueries(nic).size());

        //  A link that is down reaches nowhere.

        nic.link_up_ = false;
        (void)Lookup("c.tnic");
        CHECK_EQUAL(0, TakeQueries(nic).size());
    }

    //  DHCPv6

    TEST(NetworkStackIpv6Dhcpv6Tests, AManagedLinkLeasesAnAddressThatIsCheckedBeforeUse)
    {
        const dhcpv6_message solicit = Asking(Advertisement::MANAGED);

        CHECK_EQUAL(static_cast<int>(DhcpState::SOLICITING), static_cast<int>(Status().dhcpv6_state_));
        Answer(dhcpv6_server_builder(Type::ADVERTISE, solicit).lease(LEASED).preference(UINT8_MAX));

        const dhcpv6_message request = Last(Type::REQUEST);

        CHECK_TRUE(equal_bytes(request.server_id_.view(), byte_view(dhcpv6_server_builder::SERVER_DUID)));
        Forget();
        Answer(dhcpv6_server_builder(Type::REPLY, request).lease(LEASED).dns_servers({DNS_SERVER}));

        CHECK_TRUE(Address(AddressSource::DHCPV6) == LEASED);
        CHECK_EQUAL(static_cast<int>(AddressState::CHECKING), static_cast<int>(Status().addresses_[1].state_));
        CHECK_EQUAL(ipv6_address::BITS, Status().addresses_[1].prefix_.length_);
        CHECK_EQUAL(test_clock() + seconds(7200), Status().addresses_[1].preferred_until_);
        CHECK_EQUAL(test_clock() + seconds(10800), Status().addresses_[1].valid_until_);
        CHECK_EQUAL(static_cast<int>(DhcpState::BOUND), static_cast<int>(Status().dhcpv6_state_));
        const ipv6_status status = Status();

        CHECK_TRUE(status.lease_.ip_address_ == LEASED);
        CHECK_TRUE(equal_bytes(status.lease_.server_.view(), byte_view(dhcpv6_server_builder::SERVER_DUID)));
        CHECK_EQUAL(test_clock() + seconds(3600), status.lease_.renew_);
        CHECK_EQUAL(1, Count(Counter::DHCPV6_LEASES));
        CheckState(State::LINK_LOCAL);

        Run(SETTLING_TIME);
        CheckState(State::GLOBAL);
        CHECK_TRUE(Status().dns_server_ == DNS_SERVER);
    }

    TEST(NetworkStackIpv6Dhcpv6Tests, OtherConfigurationLearnsADnsServerThatGoesBeforeTheRouters)
    {
        const dhcpv6_message asked = Asking(Advertisement::OTHER_CONFIGURATION);

        CHECK_FALSE(asked.ia_.has_value());
        Advertise(Advertisement(ROUTER).flags(Advertisement::OTHER_CONFIGURATION).dns_servers({OTHER_DNS_SERVER}));
        CHECK_TRUE(Status().dns_server_ == OTHER_DNS_SERVER);

        Answer(dhcpv6_server_builder(Type::REPLY, asked).dns_servers({DNS_SERVER}));
        CHECK_EQUAL(static_cast<int>(DhcpState::INFORMED), static_cast<int>(Status().dhcpv6_state_));
        CHECK_TRUE(Status().dns_server_ == DNS_SERVER);
        CHECK_EQUAL(0, Held(AddressSource::DHCPV6));
        CHECK_EQUAL(0, Count(Counter::DHCPV6_LEASES));
    }

    TEST(NetworkStackIpv6Dhcpv6Tests, NothingIsAskedBeforeTheLinkLocalAddressIsUsable)
    {
        Start();
        RouterAsks(Advertisement::MANAGED);
        Run(ipv6_addresses::CHECK_TIME - milliseconds(1));

        CheckState(State::CHECKING);
        CHECK_EQUAL(0, Dhcpv6Sent().size());
        CHECK_EQUAL(static_cast<int>(DhcpState::IDLE), static_cast<int>(Status().dhcpv6_state_));

        Run(SETTLING_TIME + dhcpv6_client_test_access::MAX_FIRST_DELAY);
        CHECK_FALSE(Dhcpv6Sent().empty());
        CHECK_EQUAL(static_cast<int>(Type::SOLICIT), static_cast<int>(Dhcpv6Sent()[0].type_));
    }

    TEST(NetworkStackIpv6Dhcpv6Tests, AnInterfaceThatFollowsNoRouterAsksNoServer)
    {
        Settled(STATIC_HOST);
        RouterAsks(Advertisement::MANAGED | Advertisement::OTHER_CONFIGURATION);
        Run(10s);

        CHECK_EQUAL(0, Dhcpv6Sent().size());
        CHECK_EQUAL(static_cast<int>(DhcpState::STOPPED), static_cast<int>(Status().dhcpv6_state_));
        CHECK_EQUAL(0, Count(Counter::UDP_SENT));
    }

    TEST(NetworkStackIpv6Dhcpv6Tests, NoFlagAsksNothing)
    {
        Settled();
        RouterAsks(0);
        Run(10s);

        CHECK_EQUAL(0, Dhcpv6Sent().size());
        CHECK_EQUAL(static_cast<int>(DhcpState::IDLE), static_cast<int>(Status().dhcpv6_state_));
    }

    TEST(NetworkStackIpv6Dhcpv6Tests, ARouterThatAsksMoreIsFollowedAndOneThatAsksLessIsNot)
    {
        const dhcpv6_message asked = Asking(Advertisement::OTHER_CONFIGURATION);

        Answer(dhcpv6_server_builder(Type::REPLY, asked));
        RouterAsks(Advertisement::MANAGED);
        Run(dhcpv6_client_test_access::MAX_FIRST_DELAY);

        const dhcpv6_message solicit = Last(Type::SOLICIT);

        Forget();
        Answer(dhcpv6_server_builder(Type::ADVERTISE, solicit).lease(LEASED).preference(UINT8_MAX));
        Answer(dhcpv6_server_builder(Type::REPLY, Last(Type::REQUEST)).lease(LEASED));
        Forget();

        RouterAsks(0);
        Run(3599s);
        CHECK_EQUAL(0, Dhcpv6Sent().size());
        CHECK_TRUE(Address(AddressSource::DHCPV6) == LEASED);

        Run(1s);
        Last(Type::RENEW);
    }

    TEST(NetworkStackIpv6Dhcpv6Tests, EachLostMessageIsSentAgainInItsOwnTransaction)
    {
        const dhcpv6_message solicit = Asking(Advertisement::MANAGED);

        Run(1100ms);

        const dhcpv6_message again = Last(Type::SOLICIT);

        CHECK_EQUAL(solicit.transaction_id_, again.transaction_id_);
        CHECK(again.elapsed_ > 0);
        Forget();

        Answer(dhcpv6_server_builder(Type::ADVERTISE, again).lease(LEASED));
        CHECK_EQUAL(1, Dhcpv6Sent().size());
        Run(5s);

        const Messages requests = Dhcpv6Sent();

        CHECK(requests.size() >= 2);
        CHECK_EQUAL(static_cast<int>(Type::REQUEST), static_cast<int>(requests[0].type_));
        CHECK_EQUAL(requests[0].transaction_id_, requests[1].transaction_id_);
        CHECK(requests[0].transaction_id_ != solicit.transaction_id_);
        CHECK_EQUAL(0, requests[0].elapsed_);
    }

    TEST(NetworkStackIpv6Dhcpv6Tests, ALeaseIsRenewedAtT1AndGoesWhenItsLifetimeEnds)
    {
        const stack_time leased = Leased();

        RunUntil(leased + 3600s - 1ms);
        CHECK_EQUAL(0, Dhcpv6Sent().size());

        RunUntil(leased + 3600s);

        const dhcpv6_message renew = Last(Type::RENEW);
        const stack_time renewed = test_clock();

        Forget();
        Answer(dhcpv6_server_builder(Type::REPLY, renew).lease(LEASED, 3600, 5760, 4000, 4000));
        CHECK_EQUAL(1, Count(Counter::DHCPV6_RENEWALS));
        CheckState(State::GLOBAL);

        RunUntil(renewed + 4000s - 1ms);
        CHECK_TRUE(Address(AddressSource::DHCPV6) == LEASED);
        CHECK_EQUAL(0, Count(Counter::DHCPV6_LEASES_LOST));
        Forget();

        RunUntil(renewed + 4000s);
        CHECK_TRUE(Address(AddressSource::DHCPV6).is_unspecified());
        CHECK_EQUAL(1, Count(Counter::DHCPV6_LEASES_LOST));
        CheckState(State::LINK_LOCAL);
        check_only_completion(stack, bound->id(), Event::ADDRESS_CHANGED);
        CHECK_EQUAL(static_cast<int>(DhcpState::SOLICITING), static_cast<int>(Status().dhcpv6_state_));
        Run(1s);
        Last(Type::SOLICIT);
    }

    TEST(NetworkStackIpv6Dhcpv6Tests, ARenewalThatMovesTheAddressReplacesIt)
    {
        Leased();
        Run(3600s);
        Answer(dhcpv6_server_builder(Type::REPLY, Last(Type::RENEW)).lease(OTHER_LEASED));

        CHECK_EQUAL(1, Held(AddressSource::DHCPV6));
        CHECK_TRUE(Address(AddressSource::DHCPV6) == OTHER_LEASED);
        CHECK_EQUAL(2, Count(Counter::DHCPV6_LEASES));
        CHECK_EQUAL(0, Count(Counter::DHCPV6_RENEWALS));
    }

    TEST(NetworkStackIpv6Dhcpv6Tests, ALeaseAnotherHostHasIsDeclinedAndAnotherAskedFor)
    {
        const dhcpv6_message solicit = Asking(Advertisement::MANAGED);

        Answer(dhcpv6_server_builder(Type::ADVERTISE, solicit).lease(LEASED).preference(UINT8_MAX));
        Answer(dhcpv6_server_builder(Type::REPLY, Last(Type::REQUEST)).lease(LEASED));
        Forget();
        Receive(ClaimTo(LEASED));

        CHECK_TRUE(Address(AddressSource::DHCPV6).is_unspecified());
        CHECK_EQUAL(1, Count(Counter::IPV6_ADDRESS_CONFLICTS));
        CHECK_EQUAL(1, Count(Counter::DHCPV6_LEASES_LOST));
        CHECK_EQUAL(static_cast<int>(DhcpState::DECLINING), static_cast<int>(Status().dhcpv6_state_));

        Run(1ms);

        const dhcpv6_message decline = Last(Type::DECLINE);

        CHECK_TRUE(decline.ia_->address_->ip_address_ == LEASED);
        Forget();
        Answer(dhcpv6_server_builder(Type::REPLY, decline));
        Run(1ms);
        Last(Type::SOLICIT);
    }

    TEST(NetworkStackIpv6Dhcpv6Tests, AConflictOverAnotherAddressLeavesTheLease)
    {
        Leased();
        Advertise(Advertisement(ROUTER).flags(Advertisement::MANAGED).prefix(NETWORK, {}, Advertisement::ON_LINK | Advertisement::AUTONOMOUS));

        const ipv6_address formed = Address(AddressSource::SLAAC);

        CHECK_FALSE(formed.is_unspecified());
        Receive(ClaimTo(formed));

        CHECK_EQUAL(1, Count(Counter::IPV6_ADDRESS_CONFLICTS));
        CHECK_EQUAL(0, Count(Counter::DHCPV6_LEASES_LOST));
        CHECK_TRUE(Address(AddressSource::DHCPV6) == LEASED);
        CHECK_EQUAL(static_cast<int>(DhcpState::BOUND), static_cast<int>(Status().dhcpv6_state_));
    }

    TEST(NetworkStackIpv6Dhcpv6Tests, ALeaseIsConfirmedWhenTheLinkComesUpAgain)
    {
        Leased();
        nic.link_ups_++;
        poll(stack);

        CHECK_TRUE(Address(AddressSource::DHCPV6).is_unspecified());
        CHECK_EQUAL(static_cast<int>(DhcpState::CONFIRMING), static_cast<int>(Status().dhcpv6_state_));

        Run(SETTLING_TIME + 1s);

        const dhcpv6_message confirm = Last(Type::CONFIRM);

        //  Not tried before the link-local address could send it.

        CHECK_EQUAL(static_cast<int>(Type::CONFIRM), static_cast<int>(Dhcpv6Sent()[0].type_));
        CHECK_EQUAL(0, Dhcpv6Sent()[0].elapsed_);
        CHECK_TRUE(confirm.ia_->address_->ip_address_ == LEASED);
        Answer(dhcpv6_server_builder(Type::REPLY, confirm).message_status(dhcpv6_message::status::SUCCESS));
        CHECK_TRUE(Address(AddressSource::DHCPV6) == LEASED);
        CHECK_EQUAL(2, Count(Counter::DHCPV6_LEASES));

        Run(SETTLING_TIME);
        CheckState(State::GLOBAL);
    }

    TEST(NetworkStackIpv6Dhcpv6Tests, ALeaseNotForTheNetworkTheLinkMovedToIsGivenUp)
    {
        Leased();
        nic.link_ups_++;
        poll(stack);
        Run(SETTLING_TIME + 1s);
        Answer(dhcpv6_server_builder(Type::REPLY, Last(Type::CONFIRM)).message_status(dhcpv6_message::status::NOT_ON_LINK));

        CHECK_TRUE(Address(AddressSource::DHCPV6).is_unspecified());
        CHECK_EQUAL(1, Count(Counter::DHCPV6_LEASES_LOST));
        CHECK_EQUAL(static_cast<int>(DhcpState::SOLICITING), static_cast<int>(Status().dhcpv6_state_));
    }

    TEST(NetworkStackIpv6Dhcpv6Tests, ReconfiguringIpv4DuringALeaseLeavesDhcpv6Listening)
    {
        Leased();
        CHECK_TRUE(bound->configure(IPV4_HOST).has_value());
        Run(3600s);
        Answer(dhcpv6_server_builder(Type::REPLY, Last(Type::RENEW)).lease(LEASED));

        CHECK_EQUAL(1, Count(Counter::DHCPV6_RENEWALS));
    }

    TEST(NetworkStackIpv6Dhcpv6Tests, StoppingIpv6ReleasesTheLeaseOnce)
    {
        Leased();

        const uint64_t sent = Count(Counter::UDP_SENT);

        CHECK_TRUE(bound->stop_ipv6().has_value());

        CHECK_EQUAL(1, nic.count_);
        CHECK_EQUAL(sent + 1, Count(Counter::UDP_SENT));

        const minstd::optional<ip_packet> packet = packet_in(nic.frames_[0]);
        const dhcpv6_message release = dhcpv6_message::parse(udp_datagram::parse(*packet)->payload()).value();

        CHECK_EQUAL(static_cast<int>(Type::RELEASE), static_cast<int>(release.type_));
        CHECK_TRUE(release.ia_->address_->ip_address_ == LEASED);
        CHECK_TRUE(equal_bytes(release.server_id_.view(), byte_view(dhcpv6_server_builder::SERVER_DUID)));
        CHECK_EQUAL(static_cast<int>(DhcpState::STOPPED), static_cast<int>(Status().dhcpv6_state_));
        CHECK_FALSE(Status().lease_.ip_address_ == LEASED);
    }

    TEST(NetworkStackIpv6Dhcpv6Tests, ClosingTheInterfaceSendsNothingAndEndsTheClient)
    {
        Leased();
        bound.reset();
        poll(stack);

        CHECK_EQUAL(0, nic.count_);

        Attach();
        CHECK_EQUAL(static_cast<int>(DhcpState::STOPPED), static_cast<int>(Status().dhcpv6_state_));
        CHECK_FALSE(Status().lease_.ip_address_ == LEASED);
    }

    TEST(NetworkStackIpv6Dhcpv6Tests, AnIpv4DatagramFromTheServersPortIsNotForTheClient)
    {
        const dhcpv6_message solicit = Asking(Advertisement::MANAGED);

        CHECK_TRUE(bound->configure(IPV4_HOST).has_value());
        Run(10s);
        Forget();
        input(stack, nic,
              udp_datagram_for({.source_ = IPV4_PEER, .destination_ = IPV4_HOST.ip_address_}, 78, {.source_ = DHCPV6_SERVER_PORT, .destination_ = DHCPV6_CLIENT_PORT},
                               dhcpv6_server_builder(Type::ADVERTISE, solicit).lease(LEASED).preference(UINT8_MAX).bytes())
                  .to_frame({.source_ = PEER_MAC, .destination_ = HOST_MAC}));

        CHECK_EQUAL(1, Count(Counter::UDP_NO_PORT));
        CHECK_EQUAL(0, Dhcpv6Sent().size());
    }

    //  Each binding's two client ports, beside a port for every other control block.

    TEST(NetworkStackIpv6Dhcpv6Tests, EveryBindingKeepsBothClientPortsWhenEveryControlBlockHasOne)
    {
        RecordingInterface second{mac_address(0x02, 0, 0, 0, 1, 0x02)};
        RecordingInterface third{mac_address(0x02, 0, 0, 0, 1, 0x03)};
        RecordingInterface fourth{mac_address(0x02, 0, 0, 0, 1, 0x04)};
        const auto both = [&](RecordingInterface &device)
        {
            network_stack::attach_result attached = attach(stack, device);

            CHECK_TRUE(attached.has_value());
            CHECK_TRUE(attached->start_dhcp().has_value());
            CHECK_TRUE(attached->start_ipv6({}).has_value());
            return minstd::move(*attached);
        };

        CHECK_EQUAL(4U, network_stack::MAX_BINDINGS);
        Settled({.address_ = HOST, .gateway_ = ROUTER, .dns_server_ = DNS_SERVER});
        Learn(ROUTER, ROUTER_MAC);
        CHECK_TRUE(bound->start_dhcp().has_value());

        const attached_interface others[] = {both(second), both(third), both(fourth)};
        minstd::array<minstd::optional<echo>, network_stack_limits::MAX_ECHOES> echoes;
        minstd::array<minstd::optional<lookup>, network_stack_limits::MAX_LOOKUPS> lookups;
        minstd::array<minstd::optional<udp_socket>, network_stack_limits::MAX_UDP_SOCKETS> sockets;
        minstd::array<minstd::optional<tcp_listener>, network_stack_limits::MAX_TCP_LISTENERS> listeners;
        minstd::array<minstd::optional<tcp_connection>, network_stack_limits::MAX_TCP_CONNECTIONS> connections;
        const minstd::string_view names[] = {"a.tnic", "b.tnic", "c.tnic", "d.tnic"};

        static_assert(sizeof(names) / sizeof(names[0]) == network_stack_limits::MAX_LOOKUPS);

        for (minstd::optional<echo> &each : echoes)
        {
            each.emplace(Started(Ping(REMOTE)));
        }

        for (size_t i = 0; i < lookups.size(); i++)
        {
            lookups[i].emplace(Started(stack.interfaces().start_lookup(names[i])));
        }

        for (minstd::optional<udp_socket> &each : sockets)
        {
            each.emplace(Started(stack.interfaces().open_udp(udp_port(0))));
        }

        for (size_t i = 0; i < listeners.size(); i++)
        {
            listeners[i].emplace(Started(stack.interfaces().listen_tcp(tcp_port(static_cast<uint16_t>(8000 + i)), {})));
        }

        for (minstd::optional<tcp_connection> &each : connections)
        {
            each.emplace(Started(stack.interfaces().connect_tcp({.ip_address_ = REMOTE, .port_ = HTTP}, {})));
        }

        CHECK_TRUE(network_stack_test_access::dispatcher_agrees(stack));
    }

    TEST(NetworkStackIpv6Dhcpv6Tests, OnlyAServersMessageReachesTheClient)
    {
        const dhcpv6_message solicit = Asking(Advertisement::MANAGED);
        const uint8_t short_message[] = {2, 0, 0};
        dhcpv6_message other = solicit;

        other.transaction_id_ ^= 1;
        Receive(udp_datagram_for({.source_ = LINK_PEER, .destination_ = Address()}, 0, {.source_ = udp_port(548), .destination_ = DHCPV6_CLIENT_PORT},
                                 dhcpv6_server_builder(Type::ADVERTISE, solicit).lease(LEASED).preference(UINT8_MAX).bytes()));
        CHECK_EQUAL(1, Count(Counter::UDP_NO_PORT));

        Receive(udp_datagram_for({.source_ = LINK_PEER, .destination_ = Address()}, 0, {.source_ = DHCPV6_SERVER_PORT, .destination_ = DHCPV6_CLIENT_PORT},
                                 byte_view(short_message)));
        CHECK_EQUAL(1, Count(Counter::DHCPV6_MALFORMED));

        Answer(dhcpv6_server_builder(Type::ADVERTISE, other).lease(LEASED).preference(UINT8_MAX));
        CHECK_EQUAL(0, Dhcpv6Sent().size());
        CHECK_EQUAL(static_cast<int>(DhcpState::SOLICITING), static_cast<int>(Status().dhcpv6_state_));
    }

    //  Handed to another stack (network_stack_state_test.cpp has the rest).

    TEST(NetworkStackIpv6RouterTests, WhatARouterAdvertisedIsHandedOver)
    {
        Settled();
        Advertise(Advertisement(ROUTER).prefix(NETWORK, {}));
        Run(SETTLING_TIME);
        check_state_survives(stack, nic);
    }

    TEST(NetworkStackIpv6Dhcpv6Tests, ALeaseThatIsHandedOverIsRenewedInTime)
    {
        (void)Leased();
        check_state_survives(stack, nic);

        static state_pipe pipe;
        stack_successor next(nic);

        pipe.clear();
        stack.save(pipe);
        CHECK_TRUE(next.restore(pipe).has_value());
        CHECK_EQUAL(static_cast<int>(network_stack::ipv6_state::GLOBAL), static_cast<int>(next.bound_->progress().ipv6_));
        Forget();
        next.run(milliseconds(1000));
        CHECK_TRUE(Dhcpv6Sent().empty());

        for (uint32_t hour = 0; (hour < 24 * 30) && Dhcpv6Sent().empty(); hour++)
        {
            nic.count_ = 0;
            next.run(milliseconds(3600000));
        }

        CHECK_EQUAL(static_cast<int>(Type::RENEW), static_cast<int>(Dhcpv6Sent()[0].type_));
    }

    TEST(NetworkStackIpv6DnsTests, AnIpv4LeaseThatIsHandedOverIsRenewedInTime)
    {
        UseLease();
        check_state_survives(stack, nic);

        static state_pipe pipe;
        stack_successor next(nic);

        pipe.clear();
        stack.save(pipe);
        CHECK_TRUE(next.restore(pipe).has_value());
        CHECK_TRUE(next.bound_->configuration()->ip_address_ == IPV4_HOST.ip_address_);
        CHECK_TRUE(next.bound_->dhcp()->state_ == dhcp_client::client_state::BOUND);
        next.run(milliseconds(1700000));
        CHECK_TRUE(next.bound_->dhcp()->state_ == dhcp_client::client_state::BOUND);
        next.run(milliseconds(110000));
        CHECK_TRUE(next.bound_->dhcp()->state_ == dhcp_client::client_state::RENEWING);
    }
} // namespace
