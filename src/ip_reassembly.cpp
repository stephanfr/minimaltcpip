// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "ip_reassembly.h"

namespace minimaltcpip
{
    namespace
    {
        constexpr size_t TOTAL_LENGTH_OFFSET = 2;
        constexpr size_t FRAGMENT_OFFSET = 6;
        constexpr size_t CHECKSUM_OFFSET = 10;
        constexpr size_t IPV4_QUOTED_DATA = 8;
    } // namespace

    bool ip_reassembler::is_held(const datagram &held, size_t block) noexcept
    {
        return (held.held_[block / 32] & (1U << (block % 32))) != 0;
    }

    bool ip_reassembler::holds_past(const datagram &held, size_t end) noexcept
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

    byte_view ip_reassembler::first_fragment_quote(const datagram &held) noexcept
    {
        if (held.header_length_ == 0)
        {
            return byte_view();
        }

        return held.bytes_.view().subview(HEADER_ROOM - held.header_length_, held.header_length_ + held.quoted_data_);
    }

    ip_reassembler::find_result ip_reassembler::find(uint32_t link, const ip_fragment &fragment) noexcept
    {
        for (datagram &held : datagrams_)
        {
            //  IPv6's fragments may each name another protocol, and the first one's counts.

            const bool same_protocol = (held.protocol_ == fragment.protocol()) || (held.endpoints_.family() == ip_family::IPV6);

            if (held.used_ && (held.link_ == link) && (held.identification_ == fragment.identification()) && same_protocol &&
                (held.endpoints_ == fragment.endpoints()))
            {
                return held;
            }
        }

        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
    }

    ip_reassembler::datagram &ip_reassembler::start(uint32_t link, const ip_fragment &fragment, stack_time now) noexcept
    {
        uint32_t chosen = 0;

        for (uint32_t i = 0; i < MAX_DATAGRAMS; i++)
        {
            if (!datagrams_[i].used_)
            {
                chosen = i;
                break;
            }

            if (datagrams_[i].expires_ < datagrams_[chosen].expires_)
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
        held.endpoints_ = fragment.endpoints();
        held.identification_ = fragment.identification();
        held.protocol_ = fragment.protocol();
        held.expires_ = now + ((fragment.endpoints().family() == ip_family::IPV4) ? TIMEOUT : IPV6_TIMEOUT);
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

    ip_reassembler::add_result ip_reassembler::add(uint32_t link, const ip_fragment &fragment, stack_time now) noexcept
    {
        const byte_view data = fragment.data();
        const size_t offset = fragment.offset();
        const size_t end = offset + data.length();
        const bool more = fragment.more();
        const bool header_fits = (offset != 0) || (fragment.header().length() <= HEADER_ROOM);

        if (data.empty() || (more && ((data.length() % BLOCK_SIZE) != 0)))
        {
            return minstd::unexpected(add_result_code::MALFORMED);
        }

        const find_result found = find(link, fragment);

        if ((end > MAX_DATA) || !header_fits)
        {
            if (found)
            {
                found->used_ = false;
            }

            return minstd::unexpected(add_result_code::TOO_LONG);
        }

        datagram &held = found ? *found : start(link, fragment, now);

        const bool contradicts_the_end = more ? ((held.data_length_ != 0) && (end > held.data_length_))
                                              : (((held.data_length_ != 0) && (held.data_length_ != end)) || holds_past(held, end));
        const size_t first_block = offset / BLOCK_SIZE;
        const size_t blocks = (data.length() + BLOCK_SIZE - 1) / BLOCK_SIZE;
        size_t already_held = 0;

        for (size_t block = first_block; block < first_block + blocks; block++)
        {
            already_held += is_held(held, block) ? 1 : 0;
        }

        const bool is_repeat = (already_held == blocks) && equal_bytes(held.bytes_.view().subview(HEADER_ROOM + offset, data.length()), data);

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
            held.header_length_ = static_cast<uint32_t>(fragment.header().length());
            held.quoted_data_ = static_cast<uint32_t>((fragment.endpoints().family() == ip_family::IPV4) ? IPV4_QUOTED_DATA : data.length());
            held.next_header_offset_ = static_cast<uint32_t>(fragment.next_header_offset());
            held.bytes_.put(HEADER_ROOM - held.header_length_, fragment.header());
        }

        const bool complete = (held.header_length_ != 0) && (held.data_length_ != 0) &&
                              (held.blocks_held_ == (held.data_length_ + BLOCK_SIZE - 1) / BLOCK_SIZE);

        return complete ? finish(held) : add_result(minstd::unexpected(add_result_code::INCOMPLETE));
    }

    //  The slot is free from here, but its bytes stay until another datagram takes it.

    ip_reassembler::add_result ip_reassembler::finish(datagram &held) noexcept
    {
        const bool ipv6 = (held.endpoints_.family() == ip_family::IPV6);
        const size_t removed = ipv6 ? ipv6_packet::FRAGMENT_HEADER_SIZE : 0;
        const size_t start = HEADER_ROOM - held.header_length_;
        const size_t length = held.header_length_ - removed + held.data_length_;

        held.used_ = false;

        if (length > MAX_DATAGRAM)
        {
            return minstd::unexpected(add_result_code::TOO_LONG);
        }

        return ipv6 ? finish_ipv6(held, start, length) : finish_ipv4(held, start, length);
    }

    byte_view ip_reassembler::finish_ipv4(datagram &held, size_t start, size_t length) noexcept
    {
        held.bytes_.put_be16(start + TOTAL_LENGTH_OFFSET, static_cast<uint16_t>(length));
        held.bytes_.put_be16(start + FRAGMENT_OFFSET, 0);
        held.bytes_.put_be16(start + CHECKSUM_OFFSET, 0);
        held.bytes_.put_be16(start + CHECKSUM_OFFSET, internet_checksum(held.bytes_.view().subview(start, held.header_length_)));

        return held.bytes_.view().subview(start, length);
    }

    //  Takes the Fragment header out: the one before it names what came next instead, and all before it moves up.

    byte_view ip_reassembler::finish_ipv6(datagram &held, size_t start, size_t length) noexcept
    {
        constexpr size_t REMOVED = ipv6_packet::FRAGMENT_HEADER_SIZE;

        const size_t moved = start + REMOVED;

        held.bytes_.put(start + held.next_header_offset_, held.bytes_.view().subview(HEADER_ROOM - REMOVED, 1));
        held.bytes_.put(moved, held.bytes_.view().subview(start, held.header_length_ - REMOVED));
        held.bytes_.put_be16(moved + ipv6_header::PAYLOAD_LENGTH_OFFSET, static_cast<uint16_t>(length - ipv6_header::SIZE));

        return held.bytes_.view().subview(moved, length);
    }

    void ip_reassembler::forget(uint32_t link, ip_family family) noexcept
    {
        for (datagram &held : datagrams_)
        {
            if ((held.link_ == link) && (held.endpoints_.family() == family))
            {
                held.used_ = false;
            }
        }
    }

    stack_time ip_reassembler::next_deadline() const noexcept
    {
        stack_time next = NO_DEADLINE;

        for (const datagram &held : datagrams_)
        {
            if (held.used_ && (held.expires_ < next))
            {
                next = held.expires_;
            }
        }

        return next;
    }

    minstd::string_view ip_reassembler::to_string(add_result_code code) noexcept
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
