// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <result>

#include "ethernet.h"
#include "ipv4_address.h"
#include "mac_address.h"
#include "network_stack_limits.h"
#include "stack_time.h"

namespace minimaltcpip
{
    struct arp_addresses
    {
        mac_address         sender_mac_address_;
        ipv4_address        sender_ip_address_;
        mac_address         target_mac_address_;
        ipv4_address        target_ip_address_;
    };

#ifdef INCLUDE_TEST_HELPERS
    class arp_packet_test_access;
    class arp_cache_test_access;
#endif

    //  An ARP packet for IPv4 over Ethernet (RFC 826).
    //
    //      arp_packet{arp_packet::REQUEST, {.sender_mac_address_ = our_mac, .sender_ip_address_ = our_address,
    //                                       .target_mac_address_ = mac_address(), .target_ip_address_ = next_hop}}.to_frame()

    class arp_packet
    {
    public:

        static constexpr uint16_t REQUEST = 1;
        static constexpr uint16_t REPLY = 2;

        enum class parse_result_code : uint32_t
        {
            SUCCESS = 0,
            TOO_SHORT,
            NOT_ARP,
            NOT_ETHERNET,
            NOT_IPV4,
            BAD_ADDRESS_LENGTHS,
        };

        using parse_result = minstd::value_result<parse_result_code, arp_packet>;

        arp_packet( uint16_t                operation,
                    const arp_addresses     &addresses ) noexcept
            : operation_(operation),
              sender_mac_address_(addresses.sender_mac_address_),
              sender_ip_address_(addresses.sender_ip_address_),
              target_mac_address_(addresses.target_mac_address_),
              target_ip_address_(addresses.target_ip_address_)
        {}

        //  The packet a frame carries.  Trailing padding is ignored.

        static parse_result parse(const ethernet_frame              &frame) noexcept;

        static minstd::string_view to_string(parse_result_code      code) noexcept;

        //  The frame that carries this packet: from the sender's mac_address ip_address, to the broadcast ip_address for a
        //      REQUEST that doesn't know the target's, and to the target's for anything else.

        ethernet_frame to_frame() const noexcept;

        uint16_t operation() const noexcept
        {
            return operation_;
        }

        const mac_address &sender_hardware() const noexcept
        {
            return sender_mac_address_;
        }

        ipv4_address sender_address() const noexcept
        {
            return sender_ip_address_;
        }

        const mac_address &target_hardware() const noexcept
        {
            return target_mac_address_;
        }

        ipv4_address target_address() const noexcept
        {
            return target_ip_address_;
        }

    private:

#ifdef INCLUDE_TEST_HELPERS
        friend class arp_packet_test_access;
#endif

        static constexpr size_t     SIZE = 28;

        //  Data members

        uint16_t        operation_ = 0;

        mac_address     sender_mac_address_;
        ipv4_address    sender_ip_address_;
        mac_address     target_mac_address_;
        ipv4_address    target_ip_address_;
    };

    //  One interface's neighbours.
    //
    //      Other hosts can make us keep entries, by asking for our address or by needing replies.  Those can fill free
    //      places, but take at most OTHERS_ENTRIES of the places that the hosts we send to need.

    class arp_cache
    {
    public:

        static constexpr uint32_t ENTRIES = network_stack_limits::ARP_CACHE_ENTRIES;
        static constexpr uint32_t OTHERS_ENTRIES = network_stack_limits::ARP_OTHERS_ENTRIES;
        static constexpr milliseconds RETRY_INTERVAL = network_stack_limits::ARP_RETRY_INTERVAL;
        static constexpr uint32_t MAX_REQUESTS = network_stack_limits::ARP_MAX_REQUESTS;

        enum class entry_state : uint32_t
        {
            FREE = 0,
            RESOLVING,
            RESOLVED,
        };

        enum class entry_use : uint32_t
        {
            OTHERS = 0,
            OURS,                                           //  used for something of our own, until it expires
        };

        struct entry
        {
            entry_state         state_ = entry_state::FREE;
            entry_use           use_ = entry_use::OTHERS;
            ipv4_address        ip_address_;
            mac_address         mac_address_;
            stack_time          deadline_;                  //  RESOLVED: when it expires; RESOLVING: when the next request is due
            stack_time          refresh_at_;                //  RESOLVED: when to ask the host itself again, if it is in use
            stack_time          used_;
            uint32_t            requests_ = 0;
        };

        void clear() noexcept;

        //  A resolved entry, so the next datagram to 'ip_address' asks for it again.  One being resolved is asking already.

        void forget(ipv4_address ip_address) noexcept;

        using lookup_result = minstd::value_result<minstd::simple_success_or_failure, mac_address>;

        //  The ip_address's mac_address ip_address if it is resolved and current, for sending to it now.

        lookup_result lookup(ipv4_address       ip_address,
                             stack_time         now,
                             entry_use          use ) noexcept;

        //  RFC 826's merge: an entry for 'ip_address' is refreshed; one is created only if 'create'.  True when it now has
        //      an entry, so the caller can send what it held for it, even if the entry it waited on was evicted meanwhile.

        bool update( ipv4_address               ip_address,
                     mac_address                mac_address,
                     stack_time                 now,
                     bool                       create ) noexcept;

        //  Begins resolving 'ip_address' if it isn't already; true when the caller should send the first request now.

        bool resolve( ipv4_address              ip_address,
                      stack_time                now,
                      entry_use                 use ) noexcept;

        //  request(ip_address) for each request due again; failed(ip_address) for each that ran out of requests, which is
        //      then forgotten.  Expired entries are freed.
        //
        //      refresh(ip_address, mac_address) for an entry of ours about to expire that was used since the host was last
        //      heard from: a request to the host itself, so sending never has to stop for ARP (RFC 1122 2.3.2.1).  The
        //      entry stays good meanwhile, and expires if none is answered.

        template <typename Request, typename Refresh, typename Failed>
        void poll( stack_time               now,
                   Request                  &&request,
                   Refresh                  &&refresh,
                   Failed                   &&failed )
        {
            for (entry &slot : entries_)
            {
                if ((slot.state_ == entry_state::RESOLVED) && (now >= slot.deadline_))
                {
                    slot.state_ = entry_state::FREE;
                }
                else if (wants_refresh(slot) && (now >= slot.refresh_at_))
                {
                    slot.requests_++;
                    slot.refresh_at_ = now + RETRY_INTERVAL;
                    refresh(slot.ip_address_, slot.mac_address_);
                }
                else if ((slot.state_ == entry_state::RESOLVING) && (now >= slot.deadline_))
                {
                    if (slot.requests_ >= MAX_REQUESTS)
                    {
                        slot.state_ = entry_state::FREE;
                        failed(slot.ip_address_);
                    }
                    else
                    {
                        slot.requests_++;
                        slot.deadline_ = now + RETRY_INTERVAL;
                        request(slot.ip_address_);
                    }
                }
            }
        }

        stack_time next_deadline() const noexcept;

        //  visit(entry) for each entry in use.

        template <typename Visit>
        void for_each( Visit       &&visit ) const
        {
            for (const entry &slot : entries_)
            {
                if (slot.state_ != entry_state::FREE)
                {
                    visit(slot);
                }
            }
        }

    private:

#ifdef INCLUDE_TEST_HELPERS
        friend class arp_cache_test_access;
#endif

        //  Constants

        static constexpr milliseconds LIFETIME = network_stack_limits::ARP_LIFETIME;
        static constexpr milliseconds REFRESH_AFTER = LIFETIME - MAX_REQUESTS * RETRY_INTERVAL;

        //  Data members

        minstd::array<entry, ENTRIES>       entries_;

        //  Methods

        using find_result = minstd::reference_result<minstd::simple_success_or_failure, entry>;

        find_result     find( ipv4_address          ip_address ) noexcept;

        entry           &allocate( stack_time       now,
                                   entry_use        use ) noexcept;

        static bool     wants_refresh( const entry  &slot ) noexcept;

        static void     mark_used( entry            &slot,
                                   stack_time       now,
                                   entry_use        use ) noexcept;
    };
} // namespace minimaltcpip
