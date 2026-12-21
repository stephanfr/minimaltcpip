// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "neighbour_cache.h"

#include <algorithm>

namespace minimaltcpip
{
    void neighbour_cache::start(uint64_t seed) noexcept
    {
        for (entry &slot : entries_)
        {
            slot = entry();
        }

        random_.seed(seed);
        reachable_time_ = REACHABLE_TIME;
        retransmit_interval_ = RETRANSMIT_INTERVAL;
    }

    void neighbour_cache::learn_timing(const router_advertisement &advertisement) noexcept
    {
        constexpr milliseconds NOT_SPECIFIED{0};

        if (advertisement.reachable_time() != NOT_SPECIFIED)
        {
            reachable_time_ = minstd::min(advertisement.reachable_time(), MAX_REACHABLE_TIME);
        }

        if (advertisement.retransmit_interval() != NOT_SPECIFIED)
        {
            retransmit_interval_ = minstd::max(MIN_RETRANSMIT_INTERVAL, minstd::min(advertisement.retransmit_interval(), MAX_RETRANSMIT_INTERVAL));
        }
    }

    neighbour_cache::find_result neighbour_cache::find(const ipv6_address &ip_address) noexcept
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

    neighbour_cache::entry &neighbour_cache::allocate(neighbour_use use) noexcept
    {
        for (entry &slot : entries_)
        {
            if (slot.state_ == entry_state::FREE)
            {
                return slot;
            }
        }

        return least_needed(entries_, use, OTHERS_ENTRIES);
    }

    void neighbour_cache::set_state(entry &slot, entry_state state, stack_time deadline) noexcept
    {
        slot.state_ = state;
        slot.deadline_ = deadline;
    }

    void neighbour_cache::mark_used(entry &slot, stack_time now, neighbour_use use) noexcept
    {
        slot.used_ = now;

        if (use == neighbour_use::OURS)
        {
            slot.use_ = neighbour_use::OURS;
        }
    }

    void neighbour_cache::confirm(entry &slot, stack_time now) noexcept
    {
        const uint64_t base = static_cast<uint64_t>(reachable_time_.count());

        set_state(slot, entry_state::REACHABLE, now + milliseconds(static_cast<int64_t>((base / 2) + (random_() % (base + 1)))));
    }

    neighbour_cache::lookup_result neighbour_cache::lookup(const ipv6_address &ip_address, stack_time now, neighbour_use use) noexcept
    {
        const find_result found = find(ip_address);

        if (!found || (found->state_ == entry_state::INCOMPLETE))
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        const bool stale = (found->state_ == entry_state::STALE) || ((found->state_ == entry_state::REACHABLE) && (now >= found->deadline_));

        if (stale)
        {
            set_state(*found, entry_state::DELAY, now + DELAY_FIRST_PROBE_TIME);
        }

        mark_used(*found, now, use);

        return found->mac_address_;
    }

    bool neighbour_cache::knows(const ipv6_address &ip_address) const noexcept
    {
        bool known = false;

        for_each([&](const entry &slot)
                 { known = known || ((slot.ip_address_ == ip_address) && (slot.state_ != entry_state::INCOMPLETE)); });

        return known;
    }

    bool neighbour_cache::resolve(const ipv6_address &ip_address, stack_time now, neighbour_use use) noexcept
    {
        if (const find_result found = find(ip_address))
        {
            mark_used(*found, now, use);
            return false;
        }

        allocate(use) = {.state_ = entry_state::INCOMPLETE,
                         .use_ = use,
                         .ip_address_ = ip_address,
                         .mac_address_ = mac_address(),
                         .deadline_ = now + retransmit_interval_,
                         .used_ = now,
                         .solicitations_ = 1};

        return true;
    }

    bool neighbour_cache::update(const ipv6_address &ip_address, const mac_address &mac_address, stack_time now, bool create) noexcept
    {
        const find_result found = find(ip_address);

        if (!found)
        {
            if (create)
            {
                allocate(neighbour_use::OTHERS) = {.state_ = entry_state::STALE,
                                                   .use_ = neighbour_use::OTHERS,
                                                   .ip_address_ = ip_address,
                                                   .mac_address_ = mac_address,
                                                   .deadline_ = NO_DEADLINE,
                                                   .used_ = now,
                                                   .solicitations_ = 0};
            }

            return create;
        }

        if ((found->state_ == entry_state::INCOMPLETE) || (found->mac_address_ != mac_address))
        {
            found->mac_address_ = mac_address;
            set_state(*found, entry_state::STALE, NO_DEADLINE);
        }

        return true;
    }

    bool neighbour_cache::update(const neighbour_advertisement &advertisement, stack_time now) noexcept
    {
        const find_result found = find(advertisement.target_);
        const minstd::optional<mac_address> &hardware = advertisement.target_hardware_;

        if (!found || ((found->state_ == entry_state::INCOMPLETE) && !hardware))
        {
            return false;
        }

        const bool other_hardware = (found->state_ == entry_state::INCOMPLETE) || (hardware && (*hardware != found->mac_address_));

        //  Not from the neighbour we knew, and not meant to replace it.

        if ((found->state_ != entry_state::INCOMPLETE) && other_hardware && !advertisement.override_)
        {
            if (found->state_ == entry_state::REACHABLE)
            {
                set_state(*found, entry_state::STALE, NO_DEADLINE);
            }

            return true;
        }

        if (other_hardware)
        {
            found->mac_address_ = *hardware;
        }

        if (advertisement.solicited_)
        {
            confirm(*found, now);
        }
        else if (other_hardware)
        {
            set_state(*found, entry_state::STALE, NO_DEADLINE);
        }

        return true;
    }

    void neighbour_cache::doubt(const ipv6_address &ip_address) noexcept
    {
        if (const find_result found = find(ip_address); found && (found->state_ == entry_state::REACHABLE))
        {
            set_state(*found, entry_state::STALE, NO_DEADLINE);
        }
    }

    stack_time neighbour_cache::next_deadline() const noexcept
    {
        stack_time next = NO_DEADLINE;

        for (const entry &slot : entries_)
        {
            next = minstd::min(slot.deadline_, next);
        }

        return next;
    }
} // namespace minimaltcpip
