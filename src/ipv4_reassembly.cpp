// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "ipv4_reassembly.h"

namespace minimaltcpip
{
    namespace
    {
        constexpr size_t TOTAL_LENGTH_OFFSET = 2;
        constexpr size_t FRAGMENT_OFFSET = 6;
        constexpr size_t CHECKSUM_OFFSET = 10;
        constexpr size_t QUOTED_DATA = 8;
    } // namespace

    bool ipv4_reassembler::is_held(const datagram &held, size_t block) noexcept
    {
        return (held.held_[block / 32] & (1U << (block % 32))) != 0;
    }

    bool ipv4_reassembler::holds_past(const datagram &held, size_t end) noexcept
    {
        for (size_t block = (end + BLOCK_SIZE - 1) / BLOCK_SIZE; block < MAX_BLOCKS; block++)
        {
            if (is_held(held, block))
            {
                return true;
            }
        }

        return false;
    }

    byte_view ipv4_reassembler::first_fragment_quote(const datagram &held) noexcept
    {
        if (held.header_length_ == 0)
        {
            return byte_view();
        }

        return held.bytes_.view().subview(HEADER_ROOM - held.header_length_, held.header_length_ + QUOTED_DATA);
    }

    ipv4_reassembler::find_result ipv4_reassembler::find(uint32_t link, const ipv4_header &fragment) noexcept
    {
        for (datagram &held : datagrams_)
        {
            if (held.used_ && (held.link_ == link) && (held.source_ == fragment.source()) && (held.destination_ == fragment.destination()) &&
                (held.identification_ == fragment.identification()) && (held.protocol_ == fragment.protocol()))
            {
                return held;
            }
        }

        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
    }

    ipv4_reassembler::datagram &ipv4_reassembler::start(uint32_t link, const ipv4_header &fragment, uint64_t now_ms) noexcept
    {
        uint32_t chosen = 0;

        for (uint32_t i = 0; i < MAX_DATAGRAMS; i++)
        {
            if (!datagrams_[i].used_)
            {
                chosen = i;
                break;
            }

            if (datagrams_[i].expires_ms_ < datagrams_[chosen].expires_ms_)
            {
                chosen = i;
            }
        }

        datagram &held = datagrams_[chosen];

        if (held.used_)
        {
            evictions_++;
        }

        held.used_ = true;
        held.link_ = link;
        held.source_ = fragment.source();
        held.destination_ = fragment.destination();
        held.identification_ = fragment.identification();
        held.protocol_ = fragment.protocol();
        held.expires_ms_ = now_ms + TIMEOUT_MS;
        held.header_length_ = 0;
        held.data_length_ = 0;
        held.blocks_held_ = 0;

        for (uint32_t &word : held.held_)
        {
            word = 0;
        }

        held.bytes_.clear();
        held.bytes_.append_zeros(HEADER_ROOM + MAX_DATA);

        return held;
    }

    ipv4_reassembler::add_result ipv4_reassembler::add(uint32_t link, const ipv4_header &fragment, uint64_t now_ms) noexcept
    {
        const byte_view data = fragment.payload();
        const size_t offset = fragment.fragment_offset();
        const size_t end = offset + data.length();
        const bool more = fragment.more_fragments();

        if (data.empty() || (more && ((data.length() % BLOCK_SIZE) != 0)))
        {
            return minstd::unexpected(add_result_code::MALFORMED);
        }

        const find_result found = find(link, fragment);

        if (end > MAX_DATA)
        {
            if (found)
            {
                found->used_ = false;
            }

            return minstd::unexpected(add_result_code::TOO_LONG);
        }

        datagram &held = found ? *found : start(link, fragment, now_ms);

        const bool contradicts_the_end = more ? ((held.data_length_ != 0) && (end > held.data_length_))
                                              : (((held.data_length_ != 0) && (held.data_length_ != end)) || holds_past(held, end));
        const size_t first_block = offset / BLOCK_SIZE;
        const size_t blocks = (data.length() + BLOCK_SIZE - 1) / BLOCK_SIZE;
        size_t already_held = 0;

        for (size_t block = first_block; block < first_block + blocks; block++)
        {
            already_held += is_held(held, block) ? 1 : 0;
        }

        const bool is_repeat = (already_held == blocks) && (held.bytes_.view().subview(HEADER_ROOM + offset, data.length()) == data);

        if (contradicts_the_end || ((already_held != 0) && !is_repeat))
        {
            held.used_ = false;
            return minstd::unexpected(add_result_code::OVERLAP);
        }

        if (is_repeat)
        {
            return minstd::unexpected(add_result_code::INCOMPLETE);
        }

        held.bytes_.put(HEADER_ROOM + offset, data);

        for (size_t block = first_block; block < first_block + blocks; block++)
        {
            held.held_[block / 32] |= 1U << (block % 32);
        }

        held.blocks_held_ += static_cast<uint32_t>(blocks);

        if (!more)
        {
            held.data_length_ = static_cast<uint32_t>(end);
        }

        if (offset == 0)
        {
            held.header_length_ = fragment.header_length();
            held.bytes_.put(HEADER_ROOM - held.header_length_, fragment.bytes().first(held.header_length_));
        }

        const bool complete = (held.header_length_ != 0) && (held.data_length_ != 0) &&
                              (held.blocks_held_ == (held.data_length_ + BLOCK_SIZE - 1) / BLOCK_SIZE);

        return complete ? finish(held) : add_result(minstd::unexpected(add_result_code::INCOMPLETE));
    }

    //  The slot is free from here, but its bytes stay until another datagram takes it.

    ipv4_reassembler::add_result ipv4_reassembler::finish(datagram &held) noexcept
    {
        const size_t total = held.header_length_ + held.data_length_;
        const size_t start = HEADER_ROOM - held.header_length_;

        held.used_ = false;

        if (total > MAX_DATAGRAM)
        {
            return minstd::unexpected(add_result_code::TOO_LONG);
        }

        held.bytes_.put_be16(start + TOTAL_LENGTH_OFFSET, static_cast<uint16_t>(total));
        held.bytes_.put_be16(start + FRAGMENT_OFFSET, 0);
        held.bytes_.put_be16(start + CHECKSUM_OFFSET, 0);
        held.bytes_.put_be16(start + CHECKSUM_OFFSET, internet_checksum(held.bytes_.view().subview(start, held.header_length_)));

        return held.bytes_.view().subview(start, total);
    }

    void ipv4_reassembler::forget(uint32_t link) noexcept
    {
        for (datagram &held : datagrams_)
        {
            if (held.link_ == link)
            {
                held.used_ = false;
            }
        }
    }

    uint64_t ipv4_reassembler::next_deadline() const noexcept
    {
        uint64_t next = NO_DEADLINE;

        for (const datagram &held : datagrams_)
        {
            if (held.used_ && (held.expires_ms_ < next))
            {
                next = held.expires_ms_;
            }
        }

        return next;
    }

    minstd::string_view ipv4_reassembler::to_string(add_result_code code) noexcept
    {
        switch (code)
        {
        case add_result_code::SUCCESS:
            return "success";
        case add_result_code::INCOMPLETE:
            return "incomplete";
        case add_result_code::MALFORMED:
            return "malformed";
        case add_result_code::OVERLAP:
            return "overlap";
        case add_result_code::TOO_LONG:
            return "too long";
        }

        return "unknown";
    }
} // namespace minimaltcpip
