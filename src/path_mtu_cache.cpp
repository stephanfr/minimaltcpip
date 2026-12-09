// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "path_mtu_cache.h"

#include <array>

namespace minimaltcpip
{
    namespace
    {
        //  RFC 1191 7's, highest first.

        constexpr minstd::array<uint32_t, 11> PLATEAUS = {65535, 32000, 17914, 8166, 4352, 2002, 1492, 1006, 508, 296, path_mtu_cache::MIN_MTU};

        uint32_t plateau_below(uint32_t length) noexcept
        {
            for (const uint32_t plateau : PLATEAUS)
            {
                if (plateau < length)
                {
                    return plateau;
                }
            }

            return path_mtu_cache::MIN_MTU;
        }
    } // namespace

    path_mtu_cache::mtu_result path_mtu_cache::mtu_for(uint32_t link, ipv4_address destination) const noexcept
    {
        for (const entry &path : entries_)
        {
            if (path.used_ && (path.link_ == link) && (path.destination_ == destination))
            {
                return path.mtu_;
            }
        }

        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
    }

    void path_mtu_cache::learn(uint32_t link, ipv4_address destination, const report &reported, stack_time now) noexcept
    {
        const bool believable = (reported.next_hop_mtu_ != 0) && (reported.next_hop_mtu_ < reported.refused_length_);
        const uint32_t proposed = believable ? reported.next_hop_mtu_ : plateau_below(reported.refused_length_);
        const uint32_t mtu = (proposed < MIN_MTU) ? MIN_MTU : proposed;

        uint32_t chosen = 0;

        for (uint32_t i = 0; i < ENTRIES; i++)
        {
            const entry &candidate = entries_[i];
            const entry &current = entries_[chosen];

            if (candidate.used_ && (candidate.link_ == link) && (candidate.destination_ == destination))
            {
                if (candidate.mtu_ <= mtu)
                {
                    return;
                }

                chosen = i;
                break;
            }

            if (current.used_ && (!candidate.used_ || (candidate.expires_ < current.expires_)))
            {
                chosen = i;
            }
        }

        entries_[chosen] = {.used_ = true, .link_ = link, .destination_ = destination, .mtu_ = mtu, .expires_ = now + LIFETIME};
    }

    void path_mtu_cache::forget(uint32_t link) noexcept
    {
        for (entry &path : entries_)
        {
            if (path.link_ == link)
            {
                path.used_ = false;
            }
        }
    }

    void path_mtu_cache::poll(stack_time now) noexcept
    {
        for (entry &path : entries_)
        {
            if (path.used_ && (now >= path.expires_))
            {
                path.used_ = false;
            }
        }
    }

    stack_time path_mtu_cache::next_deadline() const noexcept
    {
        stack_time next = NO_DEADLINE;

        for (const entry &path : entries_)
        {
            if (path.used_ && (path.expires_ < next))
            {
                next = path.expires_;
            }
        }

        return next;
    }
} // namespace minimaltcpip
