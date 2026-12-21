// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>

namespace minimaltcpip
{
    //  Who a neighbour's entry is kept for.

    enum class neighbour_use : uint32_t
    {
        OTHERS = 0,
        OURS,                       //  used for something of our own, until the entry goes
    };

    //  The entry of a full cache that a new one takes over.  Other hosts can make us keep entries, by asking for our
    //      address or by needing replies, but those take at most 'others_entries' of the places that the hosts we send to
    //      need.  So it is the one used longest ago, of other hosts' entries if they have more than their share, counting
    //      the new one, and of ours if not.  T has a 'use_' and a 'used_'.

    template <typename T, size_t ENTRIES>
    T &least_needed(minstd::array<T, ENTRIES> &entries, neighbour_use newcomer, uint32_t others_entries) noexcept
    {
        uint32_t others = (newcomer == neighbour_use::OTHERS) ? 1 : 0;

        for (const T &entry : entries)
        {
            others += (entry.use_ == neighbour_use::OTHERS) ? 1 : 0;
        }

        const neighbour_use from = (others > others_entries) ? neighbour_use::OTHERS : neighbour_use::OURS;

        size_t victim = 0;

        for (size_t i = 1; i < ENTRIES; i++)
        {
            const bool can_go = (entries[i].use_ == from);
            const bool victim_can_go = (entries[victim].use_ == from);

            if ((can_go && !victim_can_go) || ((can_go == victim_can_go) && (entries[i].used_ < entries[victim].used_)))
            {
                victim = i;
            }
        }

        return entries[victim];
    }
} // namespace minimaltcpip
