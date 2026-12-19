// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "arp_test_access.h"
#include "frame_editor.h"
#include "minimaltcpip.h"
#include "network_stack_test_access.h"
#include "stack_test_support.h"

#include <array>
#include <optional>

//  Damaged frames for a stack with a static address and a DHCP lease, a socket, lookups and echoes, and a TCP listener
//      and connections.  Each frame answers what the stack sent, or quotes it, and is damaged before its checksums are
//      computed, so it gets past the first checks and into every protocol.  The stack must not crash, read out of bounds or hang, and what it sends
//      must stay well formed; the counters at the end show what was reached.
//
//      A seed decides the frames.  The counters are checked for the default one only, as another may not reach them
//      all in ROUNDS.

#ifndef NETWORK_FUZZ_SEED
#define NETWORK_FUZZ_SEED 1
#endif

namespace
{
    using namespace minimaltcpip;

    using Counter = network_stack::counter;

    const ipv4_address HOST(10, 0, 2, 15);
    const ipv4_address PEER(10, 0, 2, 2);                       //  the gateway and the DNS server
    const ipv4_address REMOTE(198, 51, 100, 7);                 //  through the gateway
    const ipv4_address DHCP_SERVER(172, 16, 0, 1);
    const ipv4_address LEASED(172, 16, 0, 9);
    const mac_address HOST_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x01);
    const mac_address PEER_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x02);
    const mac_address LEASING_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x03);
    const mac_address SERVER_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x04);

    constexpr udp_port SERVICE_PORT(5000);
    constexpr udp_port DNS_PORT(53);
    constexpr udp_port DHCP_SERVER_PORT(67);
    constexpr udp_port DHCP_CLIENT_PORT(68);
    constexpr tcp_port LISTENING_PORT(80);
    constexpr uint32_t FLOOD_INTERVAL = 10000;                  //  rounds between SYN floods
    constexpr uint32_t FLOOD_PORTS = 40000;                     //  the first source port a flood uses

    constexpr uint32_t ROUNDS = 100000;
    constexpr size_t QUOTE_LENGTH = ipv4_header::SIZE + 8;
    constexpr size_t CONNECTIONS = 4;                           //  the program's; the stack has room for more
    constexpr size_t RECENT_SEGMENTS = 8;

    //  Each counter that shows a protocol was reached, past its checksums, by what the fuzzer sends.

    constexpr minstd::array<Counter, 44> REACHED = {{
        Counter::UNKNOWN_ETHERTYPES,      Counter::ARP_RECEIVED,           Counter::ARP_MALFORMED,
        Counter::ARP_REPLIES_SENT,        Counter::ADDRESS_CONFLICTS,      Counter::ADDRESS_RECHECKS,
        Counter::IP_MALFORMED,            Counter::IP_FRAGMENTS_DROPPED,   Counter::IP_REASSEMBLED,
        Counter::IP_REASSEMBLY_TIMEOUTS,  Counter::IP_REASSEMBLY_EVICTIONS, Counter::IP_NOT_FOR_US,
        Counter::IP_UNKNOWN_PROTOCOLS,    Counter::ICMP_MALFORMED,         Counter::ICMP_ECHOES_ANSWERED,
        Counter::ICMP_ECHO_REPLIES,       Counter::ICMP_ERRORS_RECEIVED,   Counter::ICMP_ERRORS_SENT,
        Counter::ICMP_REDIRECTS_ACCEPTED, Counter::ICMP_REDIRECTS_IGNORED, Counter::UDP_RECEIVED,
        Counter::UDP_MALFORMED,           Counter::UDP_NO_PORT,            Counter::DHCP_MALFORMED,
        Counter::DHCP_LEASES,             Counter::DHCP_RENEWALS,          Counter::DNS_RESPONSES,
        Counter::DNS_RESPONSES_IGNORED,   Counter::DNS_CACHE_HITS,         Counter::TCP_RECEIVED,
        Counter::TCP_MALFORMED,           Counter::TCP_SENT,               Counter::TCP_RETRANSMITTED,
        Counter::TCP_FAST_RETRANSMITS,    Counter::TCP_RESETS_SENT,        Counter::TCP_RESETS_RECEIVED,
        Counter::TCP_CHALLENGE_ACKS,      Counter::TCP_OUT_OF_ORDER,       Counter::TCP_TIMEOUTS,
        Counter::TCP_CONNECTS,            Counter::TCP_ACCEPTS,            Counter::TCP_CONNECT_FAILURES,
        Counter::TCP_SYNS_DROPPED,        Counter::TCP_ICMP_IGNORED,
    }};

    //  xorshift64 from NETWORK_FUZZ_SEED: the same frames on every run.

    class Dice
    {
    public:
        uint64_t Roll()
        {
            state_ ^= state_ << 13;
            state_ ^= state_ >> 7;
            state_ ^= state_ << 17;

            return state_;
        }

        uint64_t Below(uint64_t limit)
        {
            return Roll() % limit;
        }

        bool OneIn(uint64_t odds)
        {
            return Below(odds) == 0;
        }

        uint8_t Byte()
        {
            return static_cast<uint8_t>(Roll());
        }

    private:
        static_assert(NETWORK_FUZZ_SEED != 0, "xorshift never leaves zero");

        uint64_t state_ = 0x9E3779B97F4A7C15ULL * NETWORK_FUZZ_SEED;
    };

    //  Keeps what the stack sends until the test takes it.  Always up.

    class FuzzInterface : public link_device
    {
    public:
        static constexpr uint32_t CAPACITY = 16;

        explicit FuzzInterface(const mac_address &address)
            : address_(address)
        {
        }

        mac_address address() const override
        {
            return address_;
        }

        minstd::optional<uint32_t> mtu() const override
        {
            return 1500U;
        }

        bool link_up() const override
        {
            return true;
        }

        uint32_t link_ups() const override
        {
            return link_ups_;
        }

        //  Down and up again, so the stack checks its address again.

        void Bounce()
        {
            link_ups_++;
        }

        transmit_result transmit(const ethernet_frame &frame) override
        {
            if (count_ >= CAPACITY)
            {
                return minstd::unexpected(transmit_result_code::FULL);
            }

            frames_[count_++] = frame;

            return {};
        }

        //  Each frame sent since the last call, oldest first.

        template <typename VISITOR>
        void TakeSent(VISITOR &&visit)
        {
            for (uint32_t i = 0; i < count_; i++)
            {
                visit(frames_[i]);
            }

            count_ = 0;
        }

    private:
        mac_address address_;
        uint32_t link_ups_ = 1;
        minstd::array<ethernet_frame, CAPACITY> frames_;
        uint32_t count_ = 0;
    };

    //  What a segment the stack sent says, for a segment that answers it.

    struct SentSegment
    {
        ipv4_endpoints endpoints_;
        tcp_ports ports_;
        tcp_sequence sequence_;
        tcp_sequence acknowledgment_;
        tcp_control control_;
        uint32_t length_ = 0;
    };

    //  The latest of each thing the stack sent that a frame can answer or quote.

    struct LastSent
    {
        minstd::optional<byte_buffer<dns_query::MAX_SIZE>> dns_query_;
        udp_port dns_port_;
        minstd::optional<dhcp_message> dhcp_;
        minstd::optional<byte_buffer<ipv4_datagram::MAX_CONTENTS>> echo_request_;     //  its ICMP message
        ipv4_address echo_destination_;
        minstd::optional<byte_buffer<QUOTE_LENGTH>> quote_;                          //  any datagram's
        minstd::optional<byte_buffer<QUOTE_LENGTH>> remote_quote_;                   //  one through the gateway
        minstd::array<SentSegment, RECENT_SEGMENTS> segments_;                      //  the latest, in a ring
        size_t segment_count_ = 0;
    };

    //  What the stack gave the test besides its counters.

    struct Reached
    {
        uint64_t datagrams_read_ = 0;
        uint64_t replies_sent_ = 0;
        uint64_t socket_errors_ = 0;
        uint64_t path_mtus_ = 0;
        uint64_t lookups_resolved_ = 0;
        uint64_t echoes_replied_ = 0;
        uint64_t tcp_bytes_read_ = 0;
        uint64_t tcp_errors_ = 0;
    };

    template <typename RESULT>
    auto Started(RESULT &&result)
    {
        CHECK_TRUE(result.has_value());
        return minstd::move(*result);
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(NetworkStackFuzzTests)
    {
        network_stack::create_result owner_ = create_test_stack();
        network_stack &stack_ = **owner_;
        FuzzInterface lan_{HOST_MAC};
        FuzzInterface leasing_{LEASING_MAC};
        const network_stack::configuration static_configuration_ = {.ip_address_ = HOST,
                                                                     .prefix_length_ = 24,
                                                                     .gateway_ip_address_ = PEER,
                                                                     .dns_server_ip_address_ = PEER};
        minstd::optional<attached_interface> static_interface_;
        minstd::optional<attached_interface> leased_interface_;
        minstd::optional<udp_socket> socket_;
        minstd::optional<lookup> lookup_;
        minstd::optional<echo> echo_;
        minstd::optional<tcp_listener> listener_;
        minstd::array<minstd::optional<tcp_connection>, CONNECTIONS> connections_;
        Dice dice_;
        LastSent last_;
        Reached reached_;
        stack_time now_ = At(0);
        uint32_t round_ = 0;

        //  Damaged datagrams being reassembled: one at a time, in pieces.

        ipv4_datagram fragmented_;
        size_t next_fragment_ = 0;
        uint16_t fragment_id_ = 1;

        void setup() override
        {
            static_interface_.emplace(attach_static(stack_, lan_, static_configuration_, now_));
            leased_interface_.emplace(attach_dhcp(stack_, leasing_, now_));
            socket_.emplace(Started(stack_.interfaces().open_udp(SERVICE_PORT)));
            listener_.emplace(Started(stack_.interfaces().listen_tcp(LISTENING_PORT, {})));
        }

        void teardown() override
        {
            CHECK_TRUE(network_stack_test_access::dispatcher_agrees(stack_));
        }

        //  Half the time nothing; else a few bytes changed, and perhaps cut short or run on.

        template <size_t CAPACITY>
        void Damage(byte_editor<CAPACITY> &bytes)
        {
            if (dice_.OneIn(2) || (bytes.length() == 0))
            {
                return;
            }

            for (uint64_t changes = 1 + dice_.Below(4); changes > 0; changes--)
            {
                bytes.set(dice_.Below(bytes.length()), dice_.Byte());
            }

            if (dice_.OneIn(4))
            {
                bytes.set_length(dice_.Below(bytes.length() + 1));
            }
            else if (dice_.OneIn(8))
            {
                bytes.set_length(bytes.length() + dice_.Below(64));
            }
        }

        template <size_t CAPACITY>
        void FillRandom(byte_editor<CAPACITY> &bytes, size_t offset, size_t length)
        {
            for (size_t i = 0; i < length; i++)
            {
                bytes.set(offset + i, dice_.Byte());
            }
        }

        ipv4_address OnTheLan()
        {
            return ipv4_address(10, 0, 2, static_cast<uint8_t>(16 + dice_.Below(200)));
        }

        ipv4_address Anywhere()
        {
            return ipv4_address(static_cast<uint32_t>(dice_.Roll()));
        }

        void FeedLan(const ethernet_frame &frame)
        {
            input(stack_, lan_, frame, now_);
        }

        void FeedLeasing(const ethernet_frame &frame)
        {
            input(stack_, leasing_, frame, now_);
        }

        //  A frame of each kind.

        void Udp()
        {
            byte_editor<udp_datagram::MAX_PAYLOAD> payload;
            const size_t length = dice_.OneIn(4) ? dice_.Below(udp_datagram::MAX_PAYLOAD + 1) : dice_.Below(120);
            const uint64_t aim = dice_.Below(8);
            const udp_port port = (aim < 4) ? SERVICE_PORT : ((aim == 4) ? last_.dns_port_ : udp_port(static_cast<uint16_t>(dice_.Roll())));
            const uint64_t to = dice_.Below(8);
            const ipv4_address destination = (to == 0) ? ipv4_address::broadcast() : ((to == 1) ? HOST.subnet_broadcast(24) : HOST);

            FillRandom(payload, 0, length);
            payload.set_length(length);

            const ipv4_endpoints endpoints = {.source_ = dice_.OneIn(8) ? Anywhere() : PEER, .destination_ = destination};
            const udp_ports ports = {.source_ = udp_port(static_cast<uint16_t>(dice_.Roll())), .destination_ = port};

            FeedLan(udp_datagram_for(endpoints, 1, ports, payload.bytes())
                        .to_frame({.source_ = PEER_MAC, .destination_ = destination == HOST ? HOST_MAC : ETHERNET_BROADCAST}));
        }

        //  A segment of any kind, sometimes from a forged source or to a broadcast, and a quarter of them to the listener.

        void Tcp()
        {
            byte_editor<ipv4_datagram::MAX_CONTENTS> segment;
            const size_t options = dice_.OneIn(4) ? 4 * (1 + dice_.Below(10)) : 0;
            const size_t header_length = tcp_segment::HEADER_SIZE + options;
            const size_t length = dice_.OneIn(8) ? dice_.Below(tcp_segment::MAX_PAYLOAD - options + 1) : dice_.Below(200);
            constexpr uint8_t CONTROLS[] = {0x02, 0x10, 0x04, 0x11, 0x12, 0x18};      //  SYN, ACK, RST, FIN+ACK, SYN+ACK, PSH+ACK

            FillRandom(segment, 0, header_length + length);
            segment.set(12, static_cast<uint8_t>((header_length / 4) << 4));
            segment.set(13, dice_.OneIn(4) ? dice_.Byte() : CONTROLS[dice_.Below(sizeof(CONTROLS))]);

            if (dice_.OneIn(4))
            {
                segment.set_be16(2, LISTENING_PORT.value());
            }

            //  Half the options are an MSS padded with no-operations; the rest are random.

            if ((options > 0) && dice_.OneIn(2))
            {
                segment.set(tcp_segment::HEADER_SIZE, 2);
                segment.set(tcp_segment::HEADER_SIZE + 1, 4);

                for (size_t at = tcp_segment::HEADER_SIZE + 4; at < header_length; at++)
                {
                    segment.set(at, 1);
                }
            }

            segment.set_length(header_length + length);

            const bool broadcast = dice_.OneIn(8);

            Seal(segment, {.source_ = dice_.OneIn(8) ? Anywhere() : PEER, .destination_ = broadcast ? HOST.subnet_broadcast(24) : HOST});
        }

        //  A segment that answers one the stack sent lately: a SYN-ACK, an ACK with or without text, a FIN, a RST, text
        //      past a gap, or the same ACK four times.  Some are a little off in sequence or acknowledgment.

        void TcpAnswer()
        {
            if (last_.segment_count_ == 0)
            {
                Tcp();
                return;
            }

            const SentSegment &sent = last_.segments_[dice_.Below((last_.segment_count_ < RECENT_SEGMENTS) ? last_.segment_count_ : RECENT_SEGMENTS)];
            const uint32_t occupies = sent.length_ + (sent.control_.syn_ ? 1 : 0) + (sent.control_.fin_ ? 1 : 0);
            tcp_sequence sequence = sent.control_.ack_ ? sent.acknowledgment_ : tcp_sequence(static_cast<uint32_t>(dice_.Roll()));
            tcp_sequence acknowledgment = sent.sequence_ + occupies;
            tcp_control control = {.ack_ = true};
            size_t length = 0;
            uint32_t copies = 1;

            switch (dice_.Below(8))
            {
            case 0:
                control.syn_ = true;
                sequence = sent.control_.ack_ ? tcp_sequence(sequence.value() - 1) : sequence;
                break;
            case 1:
            case 2:
                length = dice_.Below(1000);
                break;
            case 3:
                acknowledgment = sent.sequence_ + static_cast<uint32_t>(dice_.Below(occupies + 1));
                break;
            case 4:
                control.fin_ = true;
                length = dice_.OneIn(2) ? dice_.Below(200) : 0;
                break;
            case 5:
                control.rst_ = true;
                control.ack_ = dice_.OneIn(2);
                break;
            case 6:
                acknowledgment = sent.sequence_;
                copies = 4;
                break;
            default:
                sequence = sequence + static_cast<uint32_t>(1 + dice_.Below(3000));
                length = 1 + dice_.Below(500);
                break;
            }

            if (dice_.OneIn(8))
            {
                sequence = sequence + static_cast<uint32_t>(dice_.Below(64) - 32);
                acknowledgment = acknowledgment + static_cast<uint32_t>(dice_.Below(64) - 32);
            }

            const size_t header_length = tcp_segment::HEADER_SIZE + (control.syn_ ? 4 : 0);
            const uint16_t window = dice_.OneIn(16) ? 0 : (dice_.OneIn(4) ? static_cast<uint16_t>(dice_.Roll()) : 16384);
            byte_editor<ipv4_datagram::MAX_CONTENTS> segment;

            segment.set_be16(0, sent.ports_.destination_.value());
            segment.set_be16(2, sent.ports_.source_.value());
            segment.set_be32(4, sequence.value());
            segment.set_be32(8, control.ack_ ? acknowledgment.value() : 0);
            segment.set(12, static_cast<uint8_t>((header_length / 4) << 4));
            segment.set(13, static_cast<uint8_t>((control.ack_ ? 0x10 : 0) | (control.rst_ ? 0x04 : 0) | (control.syn_ ? 0x02 : 0) | (control.fin_ ? 0x01 : 0)));
            segment.set_be16(14, window);
            segment.set_be16(18, 0);

            if (control.syn_)
            {
                segment.set(tcp_segment::HEADER_SIZE, 2);
                segment.set(tcp_segment::HEADER_SIZE + 1, 4);
                segment.set_be16(tcp_segment::HEADER_SIZE + 2, static_cast<uint16_t>(dice_.OneIn(4) ? dice_.Roll() : 1460));
            }

            FillRandom(segment, header_length, length);
            segment.set_length(header_length + length);

            for (uint32_t copy = 0; copy < copies; copy++)
            {
                byte_editor<ipv4_datagram::MAX_CONTENTS> sending(segment.bytes());

                Seal(sending, {.source_ = sent.endpoints_.destination_, .destination_ = sent.endpoints_.source_});
            }
        }

        //  More SYNs to the listener than the stack has slots, from ports no other flood used, so some find no room.

        void SynFlood()
        {
            const ipv4_endpoints endpoints = {.source_ = PEER, .destination_ = HOST};

            for (uint32_t i = 0; i <= network_stack_limits::MAX_TCP_CONNECTIONS; i++)
            {
                byte_editor<ipv4_datagram::MAX_CONTENTS> segment;

                segment.set_be16(0, static_cast<uint16_t>(FLOOD_PORTS + (round_ / FLOOD_INTERVAL) * 64 + i));
                segment.set_be16(2, LISTENING_PORT.value());
                segment.set_be32(4, static_cast<uint32_t>(round_ + i));
                segment.set_be32(8, 0);
                segment.set(12, static_cast<uint8_t>((tcp_segment::HEADER_SIZE / 4) << 4));
                segment.set(13, 0x02);
                segment.set_be16(14, 16384);
                segment.set_be16(18, 0);
                segment.set_length(tcp_segment::HEADER_SIZE);
                segment.set_be16(16, checksum_finish(checksum_add(ipv4_pseudo_header_sum(endpoints, ipv4_header::PROTOCOL_TCP, segment.length()), segment.bytes())));

                FeedLan(ipv4_datagram(ipv4_header::PROTOCOL_TCP, endpoints, 5, {.header_ = segment.bytes()}).to_frame({.source_ = PEER_MAC, .destination_ = HOST_MAC}));
            }
        }

        //  Damages 'segment', computes its checksum, and feeds it in from the gateway's hardware address.

        void Seal(byte_editor<ipv4_datagram::MAX_CONTENTS> &segment, const ipv4_endpoints &endpoints)
        {
            Damage(segment);

            segment.set_be16(16, 0);
            segment.set_be16(16, checksum_finish(checksum_add(ipv4_pseudo_header_sum(endpoints, ipv4_header::PROTOCOL_TCP, segment.length()), segment.bytes())));

            FeedLan(ipv4_datagram(ipv4_header::PROTOCOL_TCP, endpoints, 5, {.header_ = segment.bytes()})
                        .to_frame({.source_ = PEER_MAC, .destination_ = (endpoints.destination_ == HOST) ? HOST_MAC : ETHERNET_BROADCAST}));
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

            answer.set_be16(2, dice_.OneIn(4) ? static_cast<uint16_t>(dice_.Roll()) : 0x8180);
            answer.set_be16(6, dice_.OneIn(4) ? static_cast<uint16_t>(dice_.Roll()) : static_cast<uint16_t>(records));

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

                const uint16_t data_length = dice_.OneIn(2) ? 4 : static_cast<uint16_t>(dice_.Below(40));

                answer.set_be16(at, dice_.OneIn(2) ? 1 : 5); //  A or CNAME
                answer.set_be16(at + 2, 1);
                answer.set_be32(at + 4, static_cast<uint32_t>(dice_.Roll()));
                answer.set_be16(at + 8, data_length);
                at += 10;
                answer.set_be32(at, dice_.OneIn(4) ? static_cast<uint32_t>(dice_.Roll()) : REMOTE.value());
                at += dice_.OneIn(8) ? dice_.Below(64) : data_length;
            }

            answer.set_length(at);
            Damage(answer);

            FeedLan(udp_datagram_for({.source_ = PEER, .destination_ = HOST}, 2, {.source_ = DNS_PORT, .destination_ = last_.dns_port_}, answer.bytes())
                        .to_frame({.source_ = PEER_MAC, .destination_ = HOST_MAC}));
        }

        //  The reply the stack's latest DHCP message asks for, mostly, with fields of any value.

        void DhcpReply()
        {
            if (!last_.dhcp_)
            {
                Udp();
                return;
            }

            const dhcp_message::message_type asked = last_.dhcp_->type_;
            dhcp_message reply;

            reply.op_ = 2;
            reply.xid_ = dice_.OneIn(16) ? static_cast<uint32_t>(dice_.Roll()) : last_.dhcp_->xid_;
            reply.client_hardware_ = LEASING_MAC;
            reply.your_address_ = dice_.OneIn(8) ? Anywhere() : LEASED;
            reply.server_identifier_ = DHCP_SERVER;
            reply.subnet_mask_ = dice_.OneIn(8) ? Anywhere() : ipv4_address::netmask(24);
            reply.router_ip_address_ = DHCP_SERVER;
            reply.dns_server_ip_address_ = DHCP_SERVER;
            reply.lease_seconds_ = dice_.OneIn(4) ? static_cast<uint32_t>(dice_.Roll()) : static_cast<uint32_t>(10 + dice_.Below(600));
            reply.renewal_seconds_ = dice_.OneIn(2) ? 0 : static_cast<uint32_t>(dice_.Below(400));
            reply.rebinding_seconds_ = dice_.OneIn(2) ? 0 : static_cast<uint32_t>(dice_.Below(500));

            if (dice_.OneIn(4))
            {
                reply.type_ = static_cast<dhcp_message::message_type>(1 + dice_.Below(8));
            }
            else
            {
                reply.type_ = (asked == dhcp_message::message_type::DISCOVER) ? dhcp_message::message_type::OFFER
                                                                              : dhcp_message::message_type::ACK;
            }

            const dhcp_message::message_buffer encoded = reply.to_bytes();
            byte_editor<dhcp_message::MAX_SIZE> bytes(encoded.view());

            Damage(bytes);

            FeedLeasing(udp_datagram_for({.source_ = DHCP_SERVER, .destination_ = ipv4_address::broadcast()}, 3,
                                         {.source_ = DHCP_SERVER_PORT, .destination_ = DHCP_CLIENT_PORT}, bytes.bytes())
                            .to_frame({.source_ = SERVER_MAC, .destination_ = ETHERNET_BROADCAST}));
        }

        //  The next piece of a datagram to the socket, now and then out of place or damaged.

        void Fragment()
        {
            if (next_fragment_ == 0)
            {
                byte_editor<1400> payload;
                const size_t length = 8 + dice_.Below(1392);

                FillRandom(payload, 0, length);
                payload.set_length(length);
                fragment_id_++;
                fragmented_ = udp_datagram_for({.source_ = PEER, .destination_ = HOST}, fragment_id_, {.source_ = udp_port(9000), .destination_ = SERVICE_PORT},
                                               payload.bytes());
            }

            const size_t contents = fragmented_.length() - ipv4_header::SIZE;
            const size_t offset = dice_.OneIn(16) ? 8 * dice_.Below(200) : next_fragment_;
            const size_t wanted = 8 * (1 + dice_.Below(25));
            const size_t length = (offset + wanted < contents) ? wanted : ((offset < contents) ? contents - offset : 8);
            const bool more = offset + length < contents;
            byte_editor<ipv4_datagram::CAPACITY> packet(fragmented_.bytes().first(ipv4_header::SIZE));

            packet.set_be16(2, static_cast<uint16_t>(ipv4_header::SIZE + length));
            packet.set_be16(6, static_cast<uint16_t>((more ? 0x2000 : 0) | ((offset / 8) & 0x1FFF)));
            packet.set_be16(10, 0);
            packet.set_be16(10, internet_checksum(packet.bytes()));
            packet.set_bytes(ipv4_header::SIZE, fragmented_.bytes().subview(ipv4_header::SIZE + offset, length));
            packet.set_length(ipv4_header::SIZE + length);

            if (dice_.OneIn(8))
            {
                packet.set(ipv4_header::SIZE + dice_.Below(length), dice_.Byte());
            }

            next_fragment_ = (more && !dice_.OneIn(32)) ? offset + length : 0;

            FeedLan(ethernet_frame({.source_ = PEER_MAC, .destination_ = HOST_MAC}, ethernet_header::ETHERTYPE_IPV4, packet.bytes()));
        }

        //  An echo request, a reply to the stack's echo, or an error or redirect quoting what it sent.

        void Icmp()
        {
            byte_editor<ipv4_datagram::MAX_CONTENTS> message;
            ipv4_address from = PEER;

            switch (dice_.Below(6))
            {
            case 0:
            {
                const size_t length = dice_.Below(200);

                message.set(0, icmp_message::ECHO_REQUEST);
                message.set_be32(4, static_cast<uint32_t>(dice_.Roll()));
                FillRandom(message, icmp_message::HEADER_SIZE, length);
                message.set_length(icmp_message::HEADER_SIZE + length);
                break;
            }
            case 1:
                if (last_.echo_request_)
                {
                    message = byte_editor<ipv4_datagram::MAX_CONTENTS>(last_.echo_request_->view());
                    from = last_.echo_destination_;
                }

                message.set(0, icmp_message::ECHO_REPLY);
                break;
            case 2:
            case 3:
            {
                const bool fragmentation = dice_.OneIn(2);

                message.set(0, icmp_message::DESTINATION_UNREACHABLE);
                message.set(1, fragmentation ? icmp_message::CODE_FRAGMENTATION_NEEDED : static_cast<uint8_t>(dice_.Below(6)));
                message.set_be16(6, static_cast<uint16_t>(dice_.OneIn(4) ? dice_.Roll() : 68 + dice_.Below(1433)));
                Quote(message, last_.quote_);
                break;
            }
            case 4:
                message.set(0, icmp_message::REDIRECT);
                message.set(1, static_cast<uint8_t>(dice_.Below(icmp_message::MAX_REDIRECT_CODE + 2)));
                message.set_be32(4, (dice_.OneIn(8) ? Anywhere() : OnTheLan()).value());
                Quote(message, last_.remote_quote_);
                break;
            default:
                message.set(0, dice_.OneIn(2) ? icmp_message::TIME_EXCEEDED : dice_.Byte());
                message.set(1, static_cast<uint8_t>(dice_.Below(4)));
                Quote(message, last_.quote_);
                break;
            }

            Damage(message);
            message.set_be16(2, 0);
            message.set_be16(2, internet_checksum(message.bytes()));

            const ipv4_endpoints endpoints = {.source_ = dice_.OneIn(16) ? Anywhere() : from, .destination_ = dice_.OneIn(16) ? ipv4_address::broadcast() : HOST};

            FeedLan(ipv4_datagram(ipv4_header::PROTOCOL_ICMP, endpoints, 4, {.header_ = message.bytes()})
                        .to_frame({.source_ = PEER_MAC, .destination_ = (endpoints.destination_ == HOST) ? HOST_MAC : ETHERNET_BROADCAST}));
        }

        //  A quote of what the stack sent, or of anything.

        template <size_t CAPACITY>
        void Quote(byte_editor<CAPACITY> &message, const minstd::optional<byte_buffer<QUOTE_LENGTH>> &sent)
        {
            const size_t length = dice_.OneIn(8) ? dice_.Below(40) : QUOTE_LENGTH;

            if (sent && !dice_.OneIn(8))
            {
                message.set_bytes(icmp_message::HEADER_SIZE, sent->view().first(length));
            }
            else
            {
                FillRandom(message, icmp_message::HEADER_SIZE, length);
            }

            message.set_length(icmp_message::HEADER_SIZE + length);
        }

        //  Requests and replies from other hosts, now and then for our own address.

        void Arp()
        {
            const bool leasing = dice_.OneIn(4);
            const uint64_t claim = dice_.Below(16);
            ipv4_address sender = leasing ? ipv4_address(172, 16, 0, static_cast<uint8_t>(1 + dice_.Below(8))) : OnTheLan();

            if (claim == 0)
            {
                sender = leasing ? LEASED : HOST;
            }
            else if (claim < 4)
            {
                sender = Anywhere();
            }

            const uint16_t operation = dice_.OneIn(8) ? static_cast<uint16_t>(dice_.Below(4)) : static_cast<uint16_t>(1 + dice_.Below(2));
            const arp_addresses addresses = {.sender_mac_address_ = dice_.OneIn(2) ? PEER_MAC : SERVER_MAC,
                                             .sender_ip_address_ = sender,
                                             .target_mac_address_ = mac_address(),
                                             .target_ip_address_ = leasing ? LEASED : (dice_.OneIn(2) ? HOST : PEER)};
            frame_editor frame(arp_packet{operation, addresses}.to_frame());

            if (dice_.OneIn(8))
            {
                frame.set(ethernet_header::SIZE + dice_.Below(8), dice_.Byte());
            }

            if (leasing)
            {
                FeedLeasing(frame.frame());
            }
            else
            {
                FeedLan(frame.frame());
            }
        }

        //  Any bytes, or an IPv4 header of random fields with a checksum that holds.

        void Raw()
        {
            frame_editor frame;
            const size_t length = dice_.Below(ETHERNET_MAX_FRAME + 1);

            frame.set_bytes(0, HOST_MAC.bytes());
            frame.set_bytes(mac_address::LENGTH, PEER_MAC.bytes());
            const uint64_t type = dice_.Below(8);

            frame.set_be16(ethernet_header::ETHERTYPE_OFFSET, (type == 0) ? static_cast<uint16_t>(dice_.Roll())
                                                              : ((type < 3) ? ethernet_header::ETHERTYPE_ARP : ethernet_header::ETHERTYPE_IPV4));
            FillRandom(frame, ethernet_header::SIZE, 64);

            if (dice_.OneIn(2))
            {
                const size_t header_length = 4 * (5 + (dice_.OneIn(4) ? dice_.Below(11) : 0));

                frame.set_be16(ethernet_header::ETHERTYPE_OFFSET, ethernet_header::ETHERTYPE_IPV4);
                frame.set(frame_editor::IP, static_cast<uint8_t>(0x40 | (header_length / 4)));
                frame.set_be16(frame_editor::IP + 6, dice_.OneIn(2) ? 0x4000 : static_cast<uint16_t>(dice_.Roll()));
                frame.set_be32(frame_editor::IP + 12, (dice_.OneIn(2) ? PEER : Anywhere()).value());
                frame.set_be32(frame_editor::IP + 16, (dice_.OneIn(2) ? HOST : Anywhere()).value());

                if (dice_.OneIn(2) && (length > ethernet_header::SIZE))
                {
                    frame.set_be16(frame_editor::IP + 2, static_cast<uint16_t>(length - ethernet_header::SIZE));
                }

                frame.set_length(length);
                frame.reseal_ipv4(header_length);
            }

            frame.set_length(length);
            FeedLan(frame.frame());
        }

        //  What a program on the stack does: lookups, echoes and datagrams, and configuring or attaching again after a conflict.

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
                const ipv4_address destination = dice_.OneIn(2) ? REMOTE : (dice_.OneIn(2) ? PEER : OnTheLan());
                const network_stack::echo_request request = {.sequence_ = static_cast<uint16_t>(round_), .payload_length_ = dice_.Below(1473)};

                if (echo_ && (echo_->status().state_ == network_stack::echo_state::REPLIED))
                {
                    reached_.echoes_replied_++;
                }

                echo_.reset();

                network_stack::start_echo_result started = at(now_, stack_.interfaces()).start_echo(destination, request, milliseconds(1 + dice_.Below(5000)));

                if (started)
                {
                    echo_.emplace(minstd::move(*started));
                }
            }

            if ((round_ % 31) == 0)
            {
                const minstd::array<uint8_t, 1472> payload = {};
                const udp_endpoint to = {.ip_address_ = dice_.OneIn(2) ? REMOTE : PEER, .port_ = udp_port(9)};

                (void)at(now_, *socket_).send(to, byte_view(payload).first(dice_.Below(payload.size() + 1)));
            }

            if ((round_ % 997) == 0)
            {
                (dice_.OneIn(2) ? lan_ : leasing_).Bounce();
            }

            if ((round_ % 7) == 0)
            {
                FeedLan(arp_packet{arp_packet_test_access::REQUEST,
                                   {.sender_mac_address_ = PEER_MAC, .sender_ip_address_ = PEER, .target_mac_address_ = mac_address(), .target_ip_address_ = HOST}}
                            .to_frame());
            }

            UseTcp();

            const attached_interface::address_status_result status = static_interface_->address_status();

            if (status && (*status == address_state::CONFLICT) && dice_.OneIn(2))
            {
                CHECK_TRUE(at(now_, *static_interface_).configure(static_configuration_).has_value());
            }
            else if (status && (*status == address_state::CONFLICT))
            {
                static_interface_.reset();
                static_interface_.emplace(attach_static(stack_, lan_, static_configuration_, now_));
            }
        }

        //  Opens connections to the gateway and through it, and accepts now and then, so SYNs sometimes find no room.  Each
        //      connection sends, reads, shuts down, aborts or is closed, and is let go once it has ended.

        void UseTcp()
        {
            for (minstd::optional<tcp_connection> &connection : connections_)
            {
                if (!connection)
                {
                    if ((round_ % 41) == 0)
                    {
                        const tcp_endpoint to = {.ip_address_ = dice_.OneIn(2) ? REMOTE : PEER, .port_ = dice_.OneIn(4) ? tcp_port(static_cast<uint16_t>(dice_.Roll())) : tcp_port(80)};
                        const network_stack::connect_options options = {.give_up_after_ = dice_.OneIn(2) ? minstd::optional<milliseconds>(milliseconds(1000 + dice_.Below(30000))) : minstd::nullopt,
                                                                        .no_delay_ = dice_.OneIn(2)};
                        network_stack::connect_tcp_result started = at(now_, stack_.interfaces()).connect_tcp(to, options);

                        if (started)
                        {
                            connection.emplace(minstd::move(*started));
                        }
                    }
                    else if ((round_ % 97) == 0)
                    {
                        tcp_listener::accept_result accepted = listener_->accept();

                        if (accepted)
                        {
                            connection.emplace(minstd::move(*accepted));
                        }
                    }

                    continue;
                }

                if (dice_.OneIn(4))
                {
                    Drive(*connection);
                }

                if (connection->status().state_ == tcp_state::CLOSED)
                {
                    connection.reset();
                }
            }
        }

        void Drive(tcp_connection &connection)
        {
            switch (dice_.Below(32))
            {
            case 0:
                (void)at(now_, connection).shutdown();
                break;
            case 1:
                at(now_, connection).abort();
                break;
            case 2:
                connection.close();
                break;
            case 3:
            case 4:
            {
                const tcp_connection::error_result error = connection.take_error();

                reached_.tcp_errors_ += error ? 1 : 0;
                break;
            }
            default:
                if (dice_.OneIn(2))
                {
                    const minstd::array<uint8_t, 3000> bytes = {};

                    (void)connection.send(byte_view(bytes).first(dice_.Below(bytes.size() + 1)));
                }
                else
                {
                    for (tcp_connection::receive_result read = connection.receive(); read; read = connection.receive())
                    {
                        reached_.tcp_bytes_read_ += read->length();
                    }
                }
                break;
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

        //  Polls until nothing is due.  One more poll may be needed when a lease's renewal time passes while its address is
        //      checked, but never a loop.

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

        void CheckSent(const ethernet_frame &frame, const mac_address &ours)
        {
            CHECK_TRUE((frame.length() >= ETHERNET_MIN_FRAME) && (frame.length() <= ETHERNET_MAX_FRAME));

            const ethernet_header::parse_result link = ethernet_header::parse(frame.bytes());

            CHECK_TRUE(link.has_value());
            CHECK_TRUE(link->source() == ours);

            if (link->ethertype() == ethernet_header::ETHERTYPE_ARP)
            {
                CHECK_TRUE(arp_packet::parse(frame).has_value());
                return;
            }

            CHECK_EQUAL(ethernet_header::ETHERTYPE_IPV4, link->ethertype());

            const ipv4_header::parse_result ip = ipv4_header::parse(frame);

            CHECK_TRUE(ip.has_value());

            byte_buffer<QUOTE_LENGTH> quote(ip->bytes().first(QUOTE_LENGTH));

            last_.quote_ = quote;

            if (ip->destination() == REMOTE)
            {
                last_.remote_quote_ = quote;
            }

            if (ip->protocol() == ipv4_header::PROTOCOL_ICMP)
            {
                const icmp_message::parse_result message = icmp_message::parse(*ip);

                CHECK_TRUE(message.has_value());

                if (message->type() == icmp_message::ECHO_REQUEST)
                {
                    last_.echo_request_.emplace(ip->payload());
                    last_.echo_destination_ = ip->destination();
                }

                return;
            }

            if (ip->protocol() == ipv4_header::PROTOCOL_TCP)
            {
                const tcp_segment::parse_result segment = tcp_segment::parse(*ip);

                CHECK_TRUE(segment.has_value());
                CHECK_TRUE(!segment->control().rst_ || segment->payload().empty());

                last_.segments_[last_.segment_count_++ % RECENT_SEGMENTS] = {.endpoints_ = {.source_ = ip->source(), .destination_ = ip->destination()},
                                                                            .ports_ = {.source_ = segment->source_port(), .destination_ = segment->destination_port()},
                                                                            .sequence_ = segment->sequence(),
                                                                            .acknowledgment_ = segment->acknowledgment(),
                                                                            .control_ = segment->control(),
                                                                            .length_ = static_cast<uint32_t>(segment->payload().length())};
                return;
            }

            CHECK_EQUAL(ipv4_header::PROTOCOL_UDP, ip->protocol());

            const udp_datagram::parse_result datagram = udp_datagram::parse(*ip);

            CHECK_TRUE(datagram.has_value());

            if (datagram->source_port() == SERVICE_PORT)            //  a reply, to whatever port asked: 53 and 67 among them
            {
                return;
            }

            if (datagram->destination_port() == DNS_PORT)
            {
                last_.dns_query_.emplace(datagram->payload());
                last_.dns_port_ = datagram->source_port();
            }
            else if (datagram->destination_port() == DHCP_SERVER_PORT)
            {
                const dhcp_message::parse_result message = dhcp_message::parse(datagram->payload());

                CHECK_TRUE(message.has_value());
                last_.dhcp_ = *message;
            }
        }

        //  Reads the socket as a program would: each datagram, a quarter of them answered, and each error.

        void Collect()
        {
            for (;;)
            {
                const udp_socket::receive_result received = socket_->receive();

                if (!received)
                {
                    break;
                }

                reached_.datagrams_read_++;

                if (dice_.OneIn(4) && at(now_, *socket_).reply(*received, received->payload_.view().first(dice_.Below(64))))
                {
                    reached_.replies_sent_++;
                }
            }

            for (;;)
            {
                const udp_socket::error_result error = socket_->take_error();

                if (!error)
                {
                    break;
                }

                reached_.socket_errors_++;
                reached_.path_mtus_ += error->path_mtu_ ? 1 : 0;
            }
        }

        void Round()
        {
            if ((round_ % FLOOD_INTERVAL) == (FLOOD_INTERVAL / 2))
            {
                SynFlood();
            }

            switch (dice_.Below(11))
            {
            case 0:
                Udp();
                break;
            case 1:
                DnsAnswer();
                break;
            case 2:
                DhcpReply();
                break;
            case 3:
                Fragment();
                break;
            case 4:
            case 5:
                Icmp();
                break;
            case 6:
                Arp();
                break;
            case 7:
                Tcp();
                break;
            case 8:
            case 9:
                TcpAnswer();
                break;
            default:
                Raw();
                break;
            }

            Use();
            Poll();

            lan_.TakeSent([this](const ethernet_frame &frame) { CheckSent(frame, HOST_MAC); });
            leasing_.TakeSent([this](const ethernet_frame &frame) { CheckSent(frame, LEASING_MAC); });

            Collect();

            if ((round_ % 5000) == 0)
            {
                CHECK_TRUE(network_stack_test_access::dispatcher_agrees(stack_));
            }

            now_ += dice_.OneIn(8) ? milliseconds(dice_.Below(3000)) : milliseconds(dice_.Below(4));
        }
    };
#pragma GCC diagnostic pop

    TEST(NetworkStackFuzzTests, SurvivesDamagedFramesOfEveryProtocol)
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

        CHECK_TEXT(reached_.datagrams_read_ > 0, "no datagram reached the socket");
        CHECK_TEXT(reached_.replies_sent_ > 0, "no reply was sent");
        CHECK_TEXT(reached_.socket_errors_ > 0, "no ICMP error reached the socket");
        CHECK_TEXT(reached_.path_mtus_ > 0, "no path MTU was learned");
        CHECK_TEXT(reached_.lookups_resolved_ > 0, "no lookup resolved");
        CHECK_TEXT(reached_.echoes_replied_ > 0, "no echo was answered");
        CHECK_TEXT(reached_.tcp_bytes_read_ > 0, "no TCP text was read");
        CHECK_TEXT(reached_.tcp_errors_ > 0, "no TCP error was reported");
    }
} // namespace
