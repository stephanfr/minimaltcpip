// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "arp.h"

#include <algorithm>

#include "net_bytes.h"

namespace minimaltcpip
{
    namespace
    {
        constexpr uint16_t HARDWARE_ETHERNET = 1;
        constexpr uint8_t IPV4_ADDRESS_LENGTH = 4;
    } // namespace

    arp_packet::parse_result arp_packet::parse(const ethernet_frame &frame) noexcept
    {
        if (frame.length() < ethernet_header::SIZE + SIZE)
        {
            return minstd::unexpected(parse_result_code::TOO_SHORT);
        }

        if (frame.ethertype() != ethernet_header::ETHERTYPE_ARP)
        {
            return minstd::unexpected(parse_result_code::NOT_ARP);
        }

        const byte_view packet = frame.payload();

        if (packet.be16(0) != HARDWARE_ETHERNET)
        {
            return minstd::unexpected(parse_result_code::NOT_ETHERNET);
        }

        if (packet.be16(2) != ethernet_header::ETHERTYPE_IPV4)
        {
            return minstd::unexpected(parse_result_code::NOT_IPV4);
        }

        if ((packet[4] != mac_address::LENGTH) || (packet[5] != IPV4_ADDRESS_LENGTH))
        {
            return minstd::unexpected(parse_result_code::BAD_ADDRESS_LENGTHS);
        }

        return arp_packet(packet.be16(6), {.sender_mac_address_ = mac_address(packet.subview(8)),
                                           .sender_ip_address_ = ipv4_address(packet.be32(14)),
                                           .target_mac_address_ = mac_address(packet.subview(18)),
                                           .target_ip_address_ = ipv4_address(packet.be32(24))});
    }

    minstd::string_view arp_packet::to_string(parse_result_code code) noexcept
    {
        switch (code)
        {
        case parse_result_code::SUCCESS:
            return "success";
        case parse_result_code::TOO_SHORT:
            return "too short";
        case parse_result_code::NOT_ARP:
            return "not ARP";
        case parse_result_code::NOT_ETHERNET:
            return "not Ethernet";
        case parse_result_code::NOT_IPV4:
            return "not IPv4";
        case parse_result_code::BAD_ADDRESS_LENGTHS:
            return "bad address lengths";
        }

        return "unknown";
    }

    ethernet_frame arp_packet::to_frame() const noexcept
    {
        byte_buffer<SIZE> packet;

        packet.append_be16(HARDWARE_ETHERNET);
        packet.append_be16(ethernet_header::ETHERTYPE_IPV4);
        packet.append(mac_address::LENGTH);
        packet.append(IPV4_ADDRESS_LENGTH);
        packet.append_be16(operation_);
        packet.append(sender_mac_address_.bytes());
        packet.append_be32(sender_ip_address_.value());
        packet.append(target_mac_address_.bytes());
        packet.append_be32(target_ip_address_.value());

        const bool to_everyone = (operation_ == REQUEST) && (target_mac_address_ == mac_address());

        return ethernet_frame({.source_ = sender_mac_address_, .destination_ = to_everyone ? ETHERNET_BROADCAST : target_mac_address_},
                              ethernet_header::ETHERTYPE_ARP, packet.view());
    }

    void arp_cache::clear() noexcept
    {
        for (entry &slot : entries_)
        {
            slot = entry();
        }
    }

    void arp_cache::forget(ipv4_address ip_address) noexcept
    {
        if (const find_result found = find(ip_address); found && (found->state_ == entry_state::RESOLVED))
        {
            found->state_ = entry_state::FREE;
        }
    }

    arp_cache::find_result arp_cache::find(ipv4_address ip_address) noexcept
    {
        for (entry &slot : entries_)
        {
            if ((slot.state_ != entry_state::FREE) && (slot.ip_address_ == ip_address))
            {
                return slot;
            }
        }

        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
    }

    //  A free or expired entry, if there is one.  Else the one used longest ago, of other hosts' entries if they have more
    //      than their share, counting the new one, and of ours if not.

    arp_cache::entry &arp_cache::allocate(stack_time now, entry_use use) noexcept
    {
        uint32_t others = (use == entry_use::OTHERS) ? 1 : 0;

        for (entry &slot : entries_)
        {
            if ((slot.state_ == entry_state::FREE) || ((slot.state_ == entry_state::RESOLVED) && (now >= slot.deadline_)))
            {
                return slot;
            }

            others += (slot.use_ == entry_use::OTHERS) ? 1 : 0;
        }

        const entry_use from = (others > OTHERS_ENTRIES) ? entry_use::OTHERS : entry_use::OURS;

        uint32_t victim = 0;

        for (uint32_t i = 1; i < ENTRIES; i++)
        {
            const bool can_go = (entries_[i].use_ == from);
            const bool victim_can_go = (entries_[victim].use_ == from);

            if ((can_go && !victim_can_go) || ((can_go == victim_can_go) && (entries_[i].used_ < entries_[victim].used_)))
            {
                victim = i;
            }
        }

        return entries_[victim];
    }

    bool arp_cache::wants_refresh(const entry &slot) noexcept
    {
        const stack_time confirmed = slot.deadline_ - LIFETIME;

        return (slot.state_ == entry_state::RESOLVED) && (slot.use_ == entry_use::OURS) && (slot.used_ > confirmed) && (slot.requests_ < MAX_REQUESTS);
    }

    void arp_cache::mark_used(entry &slot, stack_time now, entry_use use) noexcept
    {
        slot.used_ = now;

        if (use == entry_use::OURS)
        {
            slot.use_ = entry_use::OURS;
        }
    }

    arp_cache::lookup_result arp_cache::lookup( ipv4_address            ip_address,
                                                stack_time              now,
                                                entry_use               use ) noexcept
    {
        const find_result found = find(ip_address);

        if (!found || (found->state_ != entry_state::RESOLVED) || (now >= found->deadline_))
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        mark_used(*found, now, use);

        return found->mac_address_;
    }

    bool arp_cache::update( ipv4_address            ip_address,
                            mac_address             mac_address,
                            stack_time              now,
                            bool                    create ) noexcept
    {
        const find_result found = find(ip_address);

        if (!found && !create)
        {
            return false;
        }

        entry &slot = found ? *found : allocate(now, entry_use::OTHERS);

        if (!found)
        {
            slot.use_ = entry_use::OTHERS;
            slot.used_ = now;
        }

        slot.state_ = entry_state::RESOLVED;
        slot.ip_address_ = ip_address;
        slot.mac_address_ = mac_address;
        slot.deadline_ = now + LIFETIME;
        slot.refresh_at_ = now + REFRESH_AFTER;
        slot.requests_ = 0;

        return true;
    }

    bool arp_cache::resolve(ipv4_address address, stack_time now, entry_use use) noexcept
    {
        const find_result found = find(address);

        if (found && ((found->state_ == entry_state::RESOLVING) || (now < found->deadline_)))
        {
            mark_used(*found, now, use);
            return false;
        }

        entry &slot = found ? *found : allocate(now, use);

        slot.state_ = entry_state::RESOLVING;
        slot.use_ = use;
        slot.ip_address_ = address;
        slot.mac_address_ = mac_address();
        slot.deadline_ = now + RETRY_INTERVAL;
        slot.used_ = now;
        slot.requests_ = 1;

        return true;
    }

    stack_time arp_cache::next_deadline() const noexcept
    {
        stack_time next = NO_DEADLINE;

        for (const entry &slot : entries_)
        {
            if (slot.state_ == entry_state::FREE)
            {
                continue;
            }

            const stack_time due = (wants_refresh(slot) && (slot.refresh_at_ < slot.deadline_)) ? slot.refresh_at_ : slot.deadline_;

            next = minstd::min(due, next);
        }

        return next;
    }
} // namespace minimaltcpip
