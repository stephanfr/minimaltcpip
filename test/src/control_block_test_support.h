// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include "cpputest_support.h"

#include <stddef.h>
#include <stdint.h>

#include <array>

#include "control_block.h"
#include "control_block_sender.h"

namespace minimaltcpip
{
    //  Records what a control block sends, and answers each send with result_.  A segment refused as BUSY isn't recorded.

    class recording_sender : public control_block_sender
    {
    public:
        static constexpr size_t CAPACITY = 8;

        struct sent_datagram
        {
            udp_port                              source_port_;
            udp_endpoint                          destination_{};
            byte_buffer<udp_datagram::MAX_PAYLOAD> payload_;
        };

        struct sent_echo
        {
            ip_address                            destination_;
            icmp_echo_fields                      fields_{};
            size_t                                payload_length_ = 0;
        };

        static constexpr size_t SEGMENT_CAPACITY = 64;

        struct sent_segment
        {
            ip_endpoints                          addresses_;
            tcp_segment_fields                    fields_{};
            byte_buffer<tcp_segment::MAX_PAYLOAD> payload_;
        };

        send_result send_udp(udp_port source_port, const udp_endpoint &destination, byte_view payload) override
        {
            CHECK_TRUE(datagrams_sent_ < CAPACITY);

            sent_datagram &sent = datagrams_[datagrams_sent_++];

            sent.source_port_ = source_port;
            sent.destination_ = destination;
            sent.payload_.clear();
            append_pieces(sent.payload_, payload);

            return result();
        }

        send_result send_echo_request(const ip_address &destination, const icmp_echo_fields &fields, size_t payload_length) override
        {
            CHECK_TRUE(echoes_sent_ < CAPACITY);
            echoes_[echoes_sent_++] = {.destination_ = destination, .fields_ = fields, .payload_length_ = payload_length};

            return result();
        }

        send_result send_tcp(const ip_endpoints &addresses, const tcp_segment_fields &fields, const byte_pieces &payload) override
        {
            if (result_ == send_result_code::BUSY)
            {
                return result();
            }

            CHECK_TRUE(segments_sent_ < SEGMENT_CAPACITY);

            sent_segment &sent = segments_[segments_sent_++];

            sent.addresses_ = addresses;
            sent.fields_ = fields;
            sent.payload_.clear();
            append_pieces(sent.payload_, payload);

            return result();
        }

        send_result_code                           result_ = send_result_code::SUCCESS;
        minstd::array<sent_datagram, CAPACITY>     datagrams_;
        size_t                                     datagrams_sent_ = 0;
        minstd::array<sent_echo, CAPACITY>         echoes_;
        size_t                                     echoes_sent_ = 0;
        minstd::array<sent_segment, SEGMENT_CAPACITY> segments_;
        size_t                                     segments_sent_ = 0;

    private:
        send_result result() const
        {
            if (result_ != send_result_code::SUCCESS)
            {
                return minstd::unexpected(result_);
            }

            return {};
        }
    };

    //  That a step did exactly this.  A failure names the counter.

    template <typename... COUNTERS>
    void check_step( const step &taken, delivery expected, const minstd::optional<completion_event> &event, COUNTERS... counted )
    {
        counter_set wanted;

        (wanted.add(counted), ...);

        CHECK_EQUAL(static_cast<int>(expected), static_cast<int>(taken.delivery_));
        CHECK_EQUAL(event.has_value(), taken.event_.has_value());

        if (event && taken.event_)
        {
            CHECK_EQUAL(static_cast<int>(*event), static_cast<int>(*taken.event_));
        }

        for (size_t i = 0; i < stack_statistics::SIZE; i++)
        {
            const stack_counters which = static_cast<stack_counters>(i);

            //  CppUTest takes a C string: a descriptor's name is a literal, so its data() is null-terminated.
            CHECK_EQUAL_TEXT(wanted.contains(which), taken.counts_.contains(which), stack_statistics::describe(which).name_.data());
        }
    }
} // namespace minimaltcpip
