// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <algorithm>
#include <array>
#include <optional>
#include <result>

#include "stack_time.h"

namespace minimaltcpip
{
    //  A cache's entries, each used until its time runs out.  T has an 'expires_'.  An entry past its time is still found
    //      until the next poll().  Single-threaded.

    template <typename T, uint32_t ENTRIES>
    class expiring_entries
    {
        static_assert(ENTRIES >= 1);

    public:
        using find_result = minstd::reference_result<minstd::simple_success_or_failure, T>;
        using const_find_result = minstd::reference_result<minstd::simple_success_or_failure, const T>;

        template <typename MATCHES>
        find_result find(MATCHES matches) noexcept
        {
            for (minstd::optional<T> &entry : entries_)
            {
                if (entry && matches(*entry))
                {
                    return *entry;
                }
            }

            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        template <typename MATCHES>
        const_find_result find(MATCHES matches) const noexcept
        {
            for (const minstd::optional<T> &entry : entries_)
            {
                if (entry && matches(*entry))
                {
                    return *entry;
                }
            }

            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        //  Takes the place of the entry that matches if there is one; else a free one; else the one that expires first.

        template <typename MATCHES>
        void replace(MATCHES matches, const T &replacement) noexcept
        {
            uint32_t chosen = 0;

            for (uint32_t i = 0; i < ENTRIES; i++)
            {
                const minstd::optional<T> &candidate = entries_[i];
                const minstd::optional<T> &current = entries_[chosen];

                if (candidate && matches(*candidate))
                {
                    chosen = i;
                    break;
                }

                if (current && (!candidate || (candidate->expires_ < current->expires_)))
                {
                    chosen = i;
                }
            }

            entries_[chosen].emplace(replacement);
        }

        template <typename MATCHES>
        void forget(MATCHES matches) noexcept
        {
            for (minstd::optional<T> &entry : entries_)
            {
                if (entry && matches(*entry))
                {
                    entry.reset();
                }
            }
        }

        //  visit(entry)

        template <typename VISIT>
        void for_each(VISIT &&visit) const
        {
            for (const minstd::optional<T> &entry : entries_)
            {
                if (entry)
                {
                    visit(*entry);
                }
            }
        }

        void poll(stack_time now) noexcept
        {
            forget([now](const T &entry)
                   { return now >= entry.expires_; });
        }

        stack_time next_deadline() const noexcept
        {
            stack_time next = NO_DEADLINE;

            for (const minstd::optional<T> &entry : entries_)
            {
                if (entry)
                {
                    next = minstd::min(entry->expires_, next);
                }
            }

            return next;
        }

        size_t size() const noexcept
        {
            size_t held = 0;

            for (const minstd::optional<T> &entry : entries_)
            {
                held += entry ? 1 : 0;
            }

            return held;
        }

        template <typename Archive, typename Self>
        static void transfer(Archive &archive, Self &self)
        {
            archive(self.entries_);
        }

    private:
        minstd::array<minstd::optional<T>, ENTRIES> entries_;
    };
} // namespace minimaltcpip
