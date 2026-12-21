// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include <array>
#include <random>
#include <result>

#include "ipv6_address.h"
#include "mac_address.h"
#include "neighbour_messages.h"
#include "neighbour_use.h"
#include "network_stack_limits.h"
#include "stack_time.h"

namespace minimaltcpip
{
    //  One interface's IPv6 neighbours, and whether each can be reached (RFC 4861 7.2 and 7.3).  An entry that isn't
    //      INCOMPLETE is always good to send to.  Using one that hasn't been confirmed lately has the neighbour asked,
    //      and one that doesn't answer is forgotten.  When full, least_needed() chooses what goes.  Single-threaded.
    //
    //      if (const neighbour_cache::lookup_result hardware = cache.lookup(next_hop, now, neighbour_use::OURS)) { send to it }
    //      else if (cache.resolve(next_hop, now, neighbour_use::OURS))                                          { solicit it }

    class neighbour_cache
    {
    public:
        static constexpr uint32_t ENTRIES = network_stack_limits::IPV6_NEIGHBOURS;
        static constexpr uint32_t OTHERS_ENTRIES = network_stack_limits::IPV6_OTHERS_NEIGHBOURS;

        //  RFC 4861 10's, and what an advertisement may make of the two that routers set: one forged with an extreme
        //      value can neither flood the link nor keep a dead neighbour.

        static constexpr uint32_t MAX_SOLICITATIONS = 3;                        //  to the group, then again to the neighbour itself
        static constexpr milliseconds DELAY_FIRST_PROBE_TIME{5000};
        static constexpr milliseconds REACHABLE_TIME{30000};
        static constexpr milliseconds MAX_REACHABLE_TIME{3600000};
        static constexpr milliseconds RETRANSMIT_INTERVAL{1000};
        static constexpr milliseconds MIN_RETRANSMIT_INTERVAL{100};
        static constexpr milliseconds MAX_RETRANSMIT_INTERVAL{10000};

        enum class entry_state : uint32_t
        {
            FREE = 0,
            INCOMPLETE,         //  asked for, its hardware address not yet known
            REACHABLE,
            STALE,              //  not confirmed lately, which matters only once it is used
            DELAY,              //  used since, and given a little time to be confirmed
            PROBE,              //  being asked itself
        };

        struct entry
        {
            entry_state         state_ = entry_state::FREE;
            neighbour_use       use_ = neighbour_use::OTHERS;
            ipv6_address        ip_address_;
            mac_address         mac_address_;
            stack_time          deadline_ = NO_DEADLINE;                        //  when the state's time is up
            stack_time          used_;
            uint32_t            solicitations_ = 0;
        };

        //  Empty, with the default timing.  'seed' spreads when neighbours are asked again.

        void start( uint64_t seed ) noexcept;

        //  The timing a router sets, for what starts from now on.

        void learn_timing( const router_advertisement &advertisement ) noexcept;

        using lookup_result = minstd::value_result<minstd::simple_success_or_failure, mac_address>;

        //  For sending to it now.

        lookup_result lookup( const ipv6_address    &ip_address,
                              stack_time            now,
                              neighbour_use         use ) noexcept;

        //  Whether lookup() would succeed, without using the entry.

        bool knows( const ipv6_address &ip_address ) const noexcept;

        //  Begins resolving 'ip_address' if nothing is known of it; true when the caller should solicit its group now.

        bool resolve( const ipv6_address    &ip_address,
                      stack_time            now,
                      neighbour_use         use ) noexcept;

        //  A neighbour's own hardware address, from any message but a neighbour advertisement.  An entry is made only if
        //      'create'.  True when there is one now, so the caller can send what it held for it, even if the entry it
        //      waited on was evicted meanwhile.

        bool update( const ipv6_address     &ip_address,
                     const mac_address      &mac_address,
                     stack_time             now,
                     bool                   create ) noexcept;

        //  RFC 4861 7.2.5.  True when its sender can now be sent what was held for it.  Never makes an entry.

        bool update( const neighbour_advertisement      &advertisement,
                     stack_time                         now ) noexcept;

        //  What we sent it seems not to arrive, so it is asked once it is next used.

        void doubt( const ipv6_address &ip_address ) noexcept;

        //  solicit(ip_address) for each solicitation due to its group, probe(ip_address, mac_address) for each to the
        //      neighbour itself, and failed(ip_address) for each neighbour that answered none, which is then forgotten.

        template <typename Solicit, typename Probe, typename Failed>
        void poll( stack_time       now,
                   Solicit          &&solicit,
                   Probe            &&probe,
                   Failed           &&failed )
        {
            for (entry &slot : entries_)
            {
                if (now < slot.deadline_)
                {
                    continue;
                }

                const ipv6_address ip_address = slot.ip_address_;       //  a call back can make an entry here

                if (slot.state_ == entry_state::REACHABLE)
                {
                    set_state(slot, entry_state::STALE, NO_DEADLINE);
                    continue;
                }

                if (slot.state_ == entry_state::DELAY)
                {
                    slot.state_ = entry_state::PROBE;
                    slot.solicitations_ = 0;
                }

                if (slot.solicitations_ >= MAX_SOLICITATIONS)
                {
                    set_state(slot, entry_state::FREE, NO_DEADLINE);
                    failed(ip_address);
                    continue;
                }

                slot.solicitations_++;
                slot.deadline_ = now + retransmit_interval_;

                if (slot.state_ == entry_state::PROBE)
                {
                    probe(ip_address, mac_address(slot.mac_address_));
                }
                else
                {
                    solicit(ip_address);
                }
            }
        }

        stack_time next_deadline() const noexcept;

        //  visit(entry) for each in use.

        template <typename Visit>
        void for_each( Visit &&visit ) const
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
        minstd::array<entry, ENTRIES>                       entries_;
        minstd::fast_single_threaded_low_quality_rng        random_;
        milliseconds                                        reachable_time_ = REACHABLE_TIME;
        milliseconds                                        retransmit_interval_ = RETRANSMIT_INTERVAL;

        using find_result = minstd::reference_result<minstd::simple_success_or_failure, entry>;

        find_result find( const ipv6_address &ip_address ) noexcept;

        entry &allocate( neighbour_use use ) noexcept;

        static void set_state( entry &slot, entry_state state, stack_time deadline ) noexcept;

        static void mark_used( entry &slot, stack_time now, neighbour_use use ) noexcept;

        //  Anything from half to one and a half times the router's, so hosts don't ask in step (RFC 4861 6.3.2).

        void confirm( entry &slot, stack_time now ) noexcept;
    };
} // namespace minimaltcpip
