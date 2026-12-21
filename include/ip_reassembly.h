// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <result>
#include <string_view>

#include "ip_datagram.h"
#include "ip_endpoints.h"
#include "ip_fragment.h"
#include "ipv4.h"
#include "ipv6.h"
#include "net_bytes.h"
#include "network_stack_limits.h"
#include "stack_time.h"

namespace minimaltcpip
{
    //  Puts fragmented datagrams of either family back together (RFC 791 3.2, RFC 1122 3.3.2, RFC 8200 4.5), up to
    //      MAX_DATAGRAM bytes each.  A fragment that overlaps another discards its whole datagram, unless it repeats
    //      the same bytes exactly.  When every slot is in use, a new datagram takes the slot of the one that would time
    //      out first.  Single-threaded.
    //
    //      const ip_reassembler::add_result whole = reassembler.add(link, fragment, now);
    //      if (whole) { const ipv4_header::parse_result datagram = ipv4_header::parse(*whole); ... }

    class ip_reassembler
    {
    private:
        static constexpr size_t BLOCK_SIZE = 8;
        static constexpr size_t IPV6_OPTIONS_ROOM = 64;         //  for extension headers before the Fragment header
        static constexpr size_t HEADER_ROOM = ipv6_header::SIZE + IPV6_OPTIONS_ROOM + ipv6_packet::FRAGMENT_HEADER_SIZE;
        static constexpr size_t MAX_DATA = ip_datagram::MAX_CONTENTS;
        static constexpr size_t MAX_BLOCKS = (MAX_DATA + BLOCK_SIZE - 1) / BLOCK_SIZE;
        static constexpr size_t BITMAP_WORDS = (MAX_BLOCKS + 31) / 32;

        static_assert(HEADER_ROOM >= ipv4_header::MAX_SIZE);

        //  The data sits HEADER_ROOM into bytes_, with the first fragment's header right before it, so the whole
        //      datagram is contiguous once the header's length is known.

        struct datagram
        {
            bool used_ = false;
            uint32_t link_ = 0;
            ip_endpoints endpoints_;
            uint32_t identification_ = 0;
            uint8_t protocol_ = 0;
            stack_time expires_;
            uint32_t header_length_ = 0;        //  0 until the first fragment arrives
            uint32_t quoted_data_ = 0;          //  how much of its data an error about it quotes
            uint32_t next_header_offset_ = 0;
            uint32_t data_length_ = 0;          //  0 until the last fragment arrives
            uint32_t blocks_held_ = 0;
            minstd::array<uint32_t, BITMAP_WORDS> held_{};
            byte_buffer<HEADER_ROOM + MAX_DATA> bytes_;
        };

    public:
        static constexpr uint32_t MAX_DATAGRAMS = network_stack_limits::IPV4_REASSEMBLY_DATAGRAMS;
        static constexpr milliseconds TIMEOUT = network_stack_limits::IPV4_REASSEMBLY_TIMEOUT;
        static constexpr milliseconds IPV6_TIMEOUT = minstd::chrono::seconds(60);                   //  RFC 8200 4.5
        static constexpr size_t MAX_DATAGRAM = ip_datagram::CAPACITY;

        enum class add_result_code : uint32_t
        {
            SUCCESS = 0,
            INCOMPLETE,     //  kept, or a repeat of what is held
            MALFORMED,      //  empty, or not the last and not a multiple of 8 bytes
            OVERLAP,        //  contradicts what is held: the datagram is discarded
            TOO_LONG,       //  past MAX_DATAGRAM, or the room for its headers: the datagram is discarded
        };

        //  The whole packet, with the first fragment's header rewritten as unfragmented.  Valid until the next add().

        using add_result = minstd::value_result<add_result_code, byte_view>;

        //  'link' keeps fragments from different interfaces apart.

        add_result add(uint32_t link, const ip_fragment &fragment, stack_time now) noexcept;

        //  expired(link, quote) for each datagram timed out, which is then discarded.  The quote is for an ICMP Time
        //      Exceeded: the first fragment, all of it for IPv6, and its header and 8 bytes of data for IPv4.  Empty if
        //      that one never came.

        template <typename Expired>
        void poll(stack_time now, Expired &&expired)
        {
            for (datagram &held : datagrams_)
            {
                if (held.used_ && (now >= held.expires_))
                {
                    held.used_ = false;
                    expired(held.link_, first_fragment_quote(held));
                }
            }
        }

        void forget(uint32_t link, ip_family family) noexcept;

        stack_time next_deadline() const noexcept;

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

        find_result find(uint32_t link, const ip_fragment &fragment) noexcept;
        datagram &start(uint32_t link, const ip_fragment &fragment, stack_time now) noexcept;
        add_result finish(datagram &held) noexcept;
        static byte_view finish_ipv4(datagram &held, size_t start, size_t length) noexcept;
        static byte_view finish_ipv6(datagram &held, size_t start, size_t length) noexcept;

        static bool is_held(const datagram &held, size_t block) noexcept;
        static bool holds_past(const datagram &held, size_t end) noexcept;
        static byte_view first_fragment_quote(const datagram &held) noexcept;
    };
} // namespace minimaltcpip
