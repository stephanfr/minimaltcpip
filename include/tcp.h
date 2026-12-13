// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <optional>
#include <result>
#include <string_view>

#include "ipv4.h"
#include "net_bytes.h"
#include "port_number.h"

namespace minimaltcpip
{
    //  TCP (RFC 9293) over IPv4.

    //  A sequence or acknowledgment number.  They wrap, so they compare by the distance between them (RFC 9293 3.4):
    //      a < b when b is less than 2^31 after a.  Two numbers 2^31 apart are each before the other, so compare only
    //      numbers within a window of each other.

    class tcp_sequence
    {
    public:
        constexpr tcp_sequence() noexcept = default;

        constexpr explicit tcp_sequence(uint32_t value) noexcept
            : value_(value)
        {
        }

        constexpr uint32_t value() const noexcept
        {
            return value_;
        }

        constexpr tcp_sequence operator+(uint32_t length) const noexcept
        {
            return tcp_sequence(value_ + length);
        }

        //  How far this is after 'earlier', modulo 2^32.

        constexpr uint32_t operator-(tcp_sequence earlier) const noexcept
        {
            return value_ - earlier.value_;
        }

        constexpr bool operator==(const tcp_sequence &) const noexcept = default;

        friend constexpr bool operator<(tcp_sequence first, tcp_sequence second) noexcept
        {
            return static_cast<int32_t>(first.value_ - second.value_) < 0;
        }

        friend constexpr bool operator>(tcp_sequence first, tcp_sequence second) noexcept
        {
            return second < first;
        }

        friend constexpr bool operator<=(tcp_sequence first, tcp_sequence second) noexcept
        {
            return !(second < first);
        }

        friend constexpr bool operator>=(tcp_sequence first, tcp_sequence second) noexcept
        {
            return !(first < second);
        }

    private:
        uint32_t value_ = 0;
    };

    //  Sequence numbers from begin_ up to, but not including, end_.

    struct tcp_sequence_range
    {
        tcp_sequence begin_;
        tcp_sequence end_;

        constexpr bool operator==(const tcp_sequence_range &) const noexcept = default;
    };

    //  What an ACK reports was received past a gap (RFC 2018), the most recent first.  One more than fit is dropped.

    class tcp_sack_blocks
    {
    public:
        static constexpr size_t MAX_BLOCKS = 4;             //  that the option space of a header holds

        size_t size() const noexcept
        {
            return count_;
        }

        const tcp_sequence_range &operator[](size_t index) const noexcept
        {
            return blocks_[index];
        }

        void append(const tcp_sequence_range &block) noexcept
        {
            if (count_ < MAX_BLOCKS)
            {
                blocks_[count_++] = block;
            }
        }

    private:
        minstd::array<tcp_sequence_range, MAX_BLOCKS> blocks_;
        size_t count_ = 0;
    };

    //  The least that fits a window in the header's 16 bits (RFC 7323 2.2).

    constexpr uint8_t tcp_window_shift_for(size_t window) noexcept
    {
        uint8_t shift = 0;

        while ((window >> shift) > UINT16_MAX)
        {
            shift++;
        }

        return shift;
    }

    //  The control bits, in the order they are on the wire.  Name the ones set: {.ack_ = true, .rst_ = true}.

    struct tcp_control
    {
        bool urg_ = false;
        bool ack_ = false;
        bool psh_ = false;
        bool rst_ = false;
        bool syn_ = false;
        bool fin_ = false;

        bool operator==(const tcp_control &) const noexcept = default;
    };

    struct tcp_ports
    {
        tcp_port source_;
        tcp_port destination_;
    };

    struct tcp_endpoint
    {
        ipv4_address ip_address_;
        tcp_port port_;

        bool operator==(const tcp_endpoint &) const noexcept = default;
    };

    //  A connection's name: this end's endpoint, then the peer's.

    struct tcp_endpoints
    {
        tcp_endpoint local_;
        tcp_endpoint remote_;

        bool operator==(const tcp_endpoints &) const noexcept = default;
    };

    //  A received segment: its header's fields, and its payload where it lies in the received frame.  Valid while that
    //      frame is.

    class tcp_segment
    {
    public:
        static constexpr size_t HEADER_SIZE = 20;
        static constexpr size_t MAX_HEADER_SIZE = 60;
        static constexpr size_t MAX_PAYLOAD = ipv4_datagram::MAX_CONTENTS - HEADER_SIZE;

        enum class parse_result_code : uint32_t
        {
            SUCCESS = 0,
            NOT_TCP,           //  the packet's protocol isn't TCP
            TOO_SHORT,
            BAD_HEADER_LENGTH, //  the data offset is under 5 words, or runs past the packet
            BAD_CHECKSUM,
            BAD_OPTION,        //  an option's length is under 2, runs past the header, or isn't its kind's
        };

        using parse_result = minstd::value_result<parse_result_code, tcp_segment>;

        //  The segment an IPv4 packet carries; its checksum covers the packet's addresses.  Options it doesn't know
        //      are skipped (RFC 9293 3.1).

        static parse_result parse(const ipv4_header &packet) noexcept;

        static minstd::string_view to_string(parse_result_code code) noexcept;

        tcp_port source_port() const noexcept
        {
            return source_port_;
        }

        tcp_port destination_port() const noexcept
        {
            return destination_port_;
        }

        tcp_sequence sequence() const noexcept
        {
            return sequence_;
        }

        //  Meaningful only with control().ack_.

        tcp_sequence acknowledgment() const noexcept
        {
            return acknowledgment_;
        }

        const tcp_control &control() const noexcept
        {
            return control_;
        }

        uint16_t window() const noexcept
        {
            return window_;
        }

        uint16_t urgent_pointer() const noexcept
        {
            return urgent_pointer_;
        }

        //  Empty unless the segment carried an MSS option.

        const minstd::optional<uint16_t> &mss() const noexcept
        {
            return mss_;
        }

        //  Empty unless it carried a window scale option (RFC 7323 2.2), which means something only on a SYN.

        const minstd::optional<uint8_t> &window_shift() const noexcept
        {
            return window_shift_;
        }

        //  On a SYN, the peer can take selective acknowledgments.

        bool sack_permitted() const noexcept
        {
            return sack_permitted_;
        }

        tcp_sack_blocks sack() const noexcept;

        byte_view payload() const noexcept
        {
            return payload_;
        }

        //  The sequence numbers it takes, SEG.LEN: its payload, and one each for SYN and FIN.

        uint32_t length() const noexcept
        {
            return static_cast<uint32_t>(payload_.length()) + (control_.syn_ ? 1 : 0) + (control_.fin_ ? 1 : 0);
        }

    private:
        tcp_segment() noexcept = default;

        tcp_port source_port_;
        tcp_port destination_port_;
        tcp_sequence sequence_;
        tcp_sequence acknowledgment_;
        tcp_control control_;
        uint16_t window_ = 0;
        uint16_t urgent_pointer_ = 0;
        minstd::optional<uint16_t> mss_;
        minstd::optional<uint8_t> window_shift_;
        bool sack_permitted_ = false;
        byte_view sack_;                    //  the option's blocks, as they arrived
        byte_view payload_;
    };

    //  The header of a segment to send.

    struct tcp_segment_fields
    {
        tcp_ports ports_;
        tcp_sequence sequence_;
        tcp_sequence acknowledgment_;
        tcp_control control_;
        uint16_t window_ = 0;
        uint16_t urgent_pointer_ = 0;
        minstd::optional<uint16_t> mss_;    //  this and the next two are sent only on a SYN
        minstd::optional<uint8_t> window_shift_;
        bool sack_permitted_ = false;
        tcp_sack_blocks sack_;              //  never sent on a SYN

        //  The options take their room from the payload's (RFC 9293 3.7.1).

        size_t header_length() const noexcept;
    };

    //  A TCP segment in an IPv4 datagram, its checksum computed over 'endpoints'.  A payload past what fits is cut off.
    //
    //      const ipv4_datagram reset = tcp_segment_for({.source_ = our_address, .destination_ = peer}, identification,
    //                                                  {.ports_ = ports, .sequence_ = next, .control_ = {.rst_ = true}}, byte_view());

    ipv4_datagram tcp_segment_for(const ipv4_endpoints &endpoints, uint16_t identification, const tcp_segment_fields &fields,
                                  byte_pieces payload) noexcept;
} // namespace minimaltcpip
