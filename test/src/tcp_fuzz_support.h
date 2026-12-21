// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include "cpputest_support.h"

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <optional>
#include <utility>

#include "frame_editor.h"
#include "fuzz_support.h"
#include "interface_group.h"
#include "ip_datagram.h"
#include "ip_endpoints.h"
#include "ip_packet.h"
#include "ipv4.h"
#include "network_stack.h"
#include "network_stack_limits.h"
#include "stack_test_support.h"
#include "tcp.h"

namespace minimaltcpip
{
    //  TCP for a stack being fuzzed, over either family: segments of any kind, segments that answer what the stack sent, and
    //      a program that uses its connections.  The test says how a segment reaches the stack.

    struct TcpFuzzFixture : public FuzzFixture
    {
        static constexpr size_t CONNECTIONS = 4;                //  the program's; the stack has room for more
        static constexpr size_t RECENT_SEGMENTS = 8;
        static constexpr uint32_t FLOOD_INTERVAL = 10000;       //  rounds between SYN floods
        static constexpr uint32_t FLOOD_PORTS = 40000;          //  the first source port a flood uses

        using segment_bytes = byte_editor<ip_datagram::MAX_CONTENTS>;

        //  What a segment the stack sent says, for a segment that answers it.

        struct SentSegment
        {
            ip_endpoints endpoints_;
            tcp_ports ports_;
            tcp_sequence sequence_;
            tcp_sequence acknowledgment_;
            tcp_control control_;
            uint32_t length_ = 0;
        };

        network_stack::create_result owner_ = create_test_stack();                  //  before the connections, which it must outlive
        network_stack &stack_ = **owner_;
        minstd::array<minstd::optional<tcp_connection>, CONNECTIONS> connections_;
        minstd::array<SentSegment, RECENT_SEGMENTS> segments_;                      //  the latest, in a ring
        size_t segment_count_ = 0;
        uint64_t tcp_bytes_read_ = 0;
        uint64_t tcp_errors_ = 0;

        //  Anyone's to the stack, or to everyone on the link.

        virtual ip_endpoints AnyEndpoints() = 0;

        virtual void FeedSegment(const segment_bytes &segment, const ip_endpoints &endpoints) = 0;

        //  Damages 'segment', computes its checksum, and feeds it in.

        void Seal(segment_bytes &segment, const ip_endpoints &endpoints)
        {
            Damage(segment);
            SetChecksum(segment, endpoints);
            FeedSegment(segment, endpoints);
        }

        static void SetChecksum(segment_bytes &segment, const ip_endpoints &endpoints)
        {
            segment.set_be16(16, 0);
            segment.set_be16(16, ip_transport_checksum(endpoints, ipv4_header::PROTOCOL_TCP, segment.bytes()));
        }

        //  A segment of any kind, a quarter of them to 'listening'.

        void Tcp(tcp_port listening)
        {
            const ip_endpoints endpoints = AnyEndpoints();
            segment_bytes segment;
            const size_t options = dice_.OneIn(4) ? 4 * (1 + dice_.Below(10)) : 0;
            const size_t header_length = tcp_segment::HEADER_SIZE + options;
            const size_t length = dice_.OneIn(8) ? dice_.Below(ip_datagram::max_contents(endpoints.family()) - header_length + 1) : dice_.Below(200);
            constexpr uint8_t CONTROLS[] = {0x02, 0x10, 0x04, 0x11, 0x12, 0x18};      //  SYN, ACK, RST, FIN+ACK, SYN+ACK, PSH+ACK

            FillRandom(segment, 0, header_length + length);
            segment.set(12, static_cast<uint8_t>((header_length / 4) << 4));
            segment.set(13, dice_.OneIn(4) ? dice_.Byte() : CONTROLS[dice_.Below(sizeof(CONTROLS))]);

            if (dice_.OneIn(4))
            {
                segment.set_be16(2, listening.value());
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
            Seal(segment, endpoints);
        }

        //  A segment that answers one the stack sent lately: a SYN-ACK, an ACK with or without text, a FIN, a RST, text
        //      past a gap, or the same ACK four times.  Some are a little off in sequence or acknowledgment.

        void TcpAnswer(tcp_port listening)
        {
            if (segment_count_ == 0)
            {
                Tcp(listening);
                return;
            }

            const SentSegment &sent = segments_[dice_.Below((segment_count_ < RECENT_SEGMENTS) ? segment_count_ : RECENT_SEGMENTS)];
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
            segment_bytes segment;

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
                segment_bytes sending(segment.bytes());

                Seal(sending, {.source_ = sent.endpoints_.destination_, .destination_ = sent.endpoints_.source_});
            }
        }

        //  Twice the SYNs to 'listening' that the stack has slots, as some are lost on the way: the last find no room.  No two
        //      floods share a port.

        void SynFlood(tcp_port listening, const ip_endpoints &endpoints, uint32_t round)
        {
            for (uint32_t i = 0; i < 2 * network_stack_limits::MAX_TCP_CONNECTIONS; i++)
            {
                segment_bytes segment;

                segment.set_be16(0, static_cast<uint16_t>(FLOOD_PORTS + (round / FLOOD_INTERVAL) * 64 + i));
                segment.set_be16(2, listening.value());
                segment.set_be32(4, static_cast<uint32_t>(round + i));
                segment.set_be32(8, 0);
                segment.set(12, static_cast<uint8_t>((tcp_segment::HEADER_SIZE / 4) << 4));
                segment.set(13, 0x02);
                segment.set_be16(14, 16384);
                segment.set_be16(18, 0);
                segment.set_length(tcp_segment::HEADER_SIZE);
                SetChecksum(segment, endpoints);
                FeedSegment(segment, endpoints);
            }
        }

        //  A segment the stack sent: checked, and remembered to be answered.

        void CheckSegment(const ip_packet &packet)
        {
            const tcp_segment::parse_result segment = tcp_segment::parse(packet);

            CHECK_TRUE(segment.has_value());
            CHECK_TRUE(!segment->control().rst_ || segment->payload().empty());

            segments_[segment_count_++ % RECENT_SEGMENTS] = {.endpoints_ = packet.endpoints(),
                                                             .ports_ = {.source_ = segment->source_port(), .destination_ = segment->destination_port()},
                                                             .sequence_ = segment->sequence(),
                                                             .acknowledgment_ = segment->acknowledgment(),
                                                             .control_ = segment->control(),
                                                             .length_ = static_cast<uint32_t>(segment->payload().length())};
        }

        //  Opens connections to what 'destination()' names and accepts now and then, so SYNs sometimes find no room.  Each
        //      connection sends, reads, shuts down, aborts or is closed, and is let go once it has ended.

        template <typename DESTINATION>
        void UseTcp(tcp_listener &listener, uint32_t round, stack_time now, DESTINATION &&destination)
        {
            for (minstd::optional<tcp_connection> &connection : connections_)
            {
                if (!connection)
                {
                    if ((round % 41) == 0)
                    {
                        const tcp_endpoint to = {.ip_address_ = destination(), .port_ = dice_.OneIn(4) ? tcp_port(static_cast<uint16_t>(dice_.Roll())) : tcp_port(80)};
                        const network_stack::connect_options options = {.give_up_after_ = dice_.OneIn(2) ? minstd::optional<milliseconds>(milliseconds(1000 + dice_.Below(30000))) : minstd::nullopt,
                                                                        .no_delay_ = dice_.OneIn(2)};
                        network_stack::connect_tcp_result started = at(now, stack_.interfaces()).connect_tcp(to, options);

                        if (started)
                        {
                            connection.emplace(minstd::move(*started));
                        }
                    }
                    else if ((round % 97) == 0)
                    {
                        tcp_listener::accept_result accepted = listener.accept();

                        if (accepted)
                        {
                            connection.emplace(minstd::move(*accepted));
                        }
                    }

                    continue;
                }

                if (dice_.OneIn(4))
                {
                    Drive(*connection, now);
                }

                if (connection->status().state_ == tcp_state::CLOSED)
                {
                    connection.reset();
                }
            }
        }

        void Drive(tcp_connection &connection, stack_time now)
        {
            switch (dice_.Below(32))
            {
            case 0:
                (void)at(now, connection).shutdown();
                break;
            case 1:
                at(now, connection).abort();
                break;
            case 2:
                connection.close();
                break;
            case 3:
            case 4:
            {
                const tcp_connection::error_result error = connection.take_error();

                tcp_errors_ += error ? 1 : 0;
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
                        tcp_bytes_read_ += read->length();
                    }
                }
                break;
            }
        }
    };
} // namespace minimaltcpip
