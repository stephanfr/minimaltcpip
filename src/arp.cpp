// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "arp.h"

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

        return ethernet_frame({.source_ = sender_mac_address_, .destination_ = (operation_ == REQUEST) ? ETHERNET_BROADCAST : target_mac_address_},
                              ethernet_header::ETHERTYPE_ARP, packet.view());
    }

    void arp_cache::clear() noexcept
    {
        for (entry &slot : entries_)
        {
            slot = entry();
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

    //  A free entry; else the least recently used resolved one; else the resolving one asked about longest ago.

    arp_cache::entry &arp_cache::allocate(uint64_t now_ms) noexcept
    {
        uint32_t victim = 0;

        for (uint32_t i = 0; i < ENTRIES; i++)
        {
            const entry &slot = entries_[i];
            const entry &chosen = entries_[victim];

            if ((slot.state_ == entry_state::FREE) || ((slot.state_ == entry_state::RESOLVED) && (now_ms >= slot.deadline_ms_)))
            {
                return entries_[i];
            }

            const bool older = slot.used_ms_ < chosen.used_ms_;

            if ((slot.state_ == entry_state::RESOLVED) ? ((chosen.state_ != entry_state::RESOLVED) || older)
                                                       : ((chosen.state_ == entry_state::RESOLVING) && older))
            {
                victim = i;
            }
        }

        return entries_[victim];
    }

    arp_cache::lookup_result arp_cache::lookup( ipv4_address            ip_address,
                                                uint64_t                now_ms ) noexcept
    {
        const find_result found = find(ip_address);

        if (!found || (found->state_ != entry_state::RESOLVED) || (now_ms >= found->deadline_ms_))
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        found->used_ms_ = now_ms;

        return found->mac_address_;
    }

    bool arp_cache::update( ipv4_address            ip_address,
                            mac_address             mac_address,
                            uint64_t                now_ms,
                            bool                    create ) noexcept
    {
        const find_result found = find(ip_address);

        if (!found && !create)
        {
            return false;
        }

        entry &slot = found ? *found : allocate(now_ms);

        if (!found)
        {
            slot.used_ms_ = now_ms;
        }

        const bool was_resolving = (slot.state_ == entry_state::RESOLVING);

        slot.state_ = entry_state::RESOLVED;
        slot.ip_address_ = ip_address;
        slot.mac_address_ = mac_address;
        slot.deadline_ms_ = now_ms + LIFETIME_MS;
        slot.requests_ = 0;

        return was_resolving;
    }

    bool arp_cache::resolve(ipv4_address address, uint64_t now_ms) noexcept
    {
        const find_result found = find(address);

        if (found && ((found->state_ == entry_state::RESOLVING) || (now_ms < found->deadline_ms_)))
        {
            return false;
        }

        entry &slot = found ? *found : allocate(now_ms);

        slot.state_ = entry_state::RESOLVING;
        slot.ip_address_ = address;
        slot.mac_address_ = mac_address();
        slot.deadline_ms_ = now_ms + RETRY_MS;
        slot.used_ms_ = now_ms;
        slot.requests_ = 1;

        return true;
    }

    uint64_t arp_cache::next_deadline() const noexcept
    {
        uint64_t next = NO_DEADLINE;

        for (const entry &slot : entries_)
        {
            if ((slot.state_ != entry_state::FREE) && (slot.deadline_ms_ < next))
            {
                next = slot.deadline_ms_;
            }
        }

        return next;
    }
} // namespace minimaltcpip
