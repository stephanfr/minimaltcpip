// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <result>
#include <string_view>

#include "ipv4.h"
#include "ipv4_address.h"
#include "net_bytes.h"
#include "network_stack_limits.h"

namespace minimaltcpip
{
    //  Puts fragmented IPv4 datagrams back together (RFC 791 3.2, RFC 1122 3.3.2), up to MAX_DATAGRAM bytes each.  A
    //      fragment that overlaps another discards its whole datagram, unless it repeats the same bytes exactly.  When
    //      every slot is in use, a new datagram takes the slot of the one that would time out first.  Single-threaded,
    //      with the time in milliseconds on a monotonic clock.
    //
    //      const ipv4_reassembler::add_result whole = reassembler.add(link, fragment, now);
    //      if (whole) { const ipv4_header::parse_result datagram = ipv4_header::parse(*whole); ... }

    class ipv4_reassembler
    {
    private:
        static constexpr size_t BLOCK_SIZE = 8;
        static constexpr size_t HEADER_ROOM = ipv4_header::MAX_SIZE;
        static constexpr size_t MAX_DATA = ipv4_datagram::MAX_CONTENTS;
        static constexpr size_t MAX_BLOCKS = (MAX_DATA + BLOCK_SIZE - 1) / BLOCK_SIZE;
        static constexpr size_t BITMAP_WORDS = (MAX_BLOCKS + 31) / 32;

        //  The data sits HEADER_ROOM into bytes_, with fragment zero's header right before it, so the whole datagram is
        //      contiguous once the header's length is known.

        struct datagram
        {
            bool used_ = false;
            uint32_t link_ = 0;
            ipv4_address source_;
            ipv4_address destination_;
            uint16_t identification_ = 0;
            uint8_t protocol_ = 0;
            uint64_t expires_ms_ = 0;
            uint32_t header_length_ = 0;        //  0 until fragment zero arrives
            uint32_t data_length_ = 0;          //  0 until the last fragment arrives
            uint32_t blocks_held_ = 0;
            minstd::array<uint32_t, BITMAP_WORDS> held_{};
            byte_buffer<HEADER_ROOM + MAX_DATA> bytes_;
        };

    public:
        static constexpr uint32_t MAX_DATAGRAMS = network_stack_limits::IPV4_REASSEMBLY_DATAGRAMS;
        static constexpr uint64_t TIMEOUT_MS = network_stack_limits::IPV4_REASSEMBLY_TIMEOUT_MS;
        static constexpr size_t MAX_DATAGRAM = ipv4_datagram::CAPACITY;
        static constexpr uint64_t NO_DEADLINE = ~0ULL;

        enum class add_result_code : uint32_t
        {
            SUCCESS = 0,
            INCOMPLETE,     //  kept, or a repeat of what is held
            MALFORMED,      //  empty, or not the last and not a multiple of 8 bytes
            OVERLAP,        //  contradicts what is held: the datagram is discarded
            TOO_LONG,       //  past MAX_DATAGRAM: the datagram is discarded
        };

        //  The whole packet, its header rewritten as unfragmented.  Valid until the next add().

        using add_result = minstd::value_result<add_result_code, byte_view>;

        //  'fragment' must be one (ipv4_header::is_fragment()).  'link' keeps those from different interfaces apart.

        add_result add(uint32_t link, const ipv4_header &fragment, uint64_t now_ms) noexcept;

        //  expired(link, quote) for each datagram timed out, which is then discarded.  The quote is fragment zero's header
        //      and first 8 bytes of data, for an ICMP Time Exceeded; empty if fragment zero never came.

        template <typename Expired>
        void poll(uint64_t now_ms, Expired &&expired)
        {
            for (datagram &held : datagrams_)
            {
                if (held.used_ && (now_ms >= held.expires_ms_))
                {
                    held.used_ = false;
                    expired(held.link_, first_fragment_quote(held));
                }
            }
        }

        void forget(uint32_t link) noexcept;

        uint64_t next_deadline() const noexcept;

        //  Datagrams discarded to make room for another.

        uint32_t evictions() const noexcept
        {
            return evictions_;
        }

        static minstd::string_view to_string(add_result_code code) noexcept;

    private:
        using find_result = minstd::reference_result<minstd::simple_success_or_failure, datagram>;

        minstd::array<datagram, MAX_DATAGRAMS> datagrams_;
        uint32_t evictions_ = 0;

        find_result find(uint32_t link, const ipv4_header &fragment) noexcept;
        datagram &start(uint32_t link, const ipv4_header &fragment, uint64_t now_ms) noexcept;
        add_result finish(datagram &held) noexcept;

        static bool is_held(const datagram &held, size_t block) noexcept;
        static bool holds_past(const datagram &held, size_t end) noexcept;
        static byte_view first_fragment_quote(const datagram &held) noexcept;
    };
} // namespace minimaltcpip
