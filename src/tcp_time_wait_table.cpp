// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "tcp_time_wait_table.h"

namespace minimaltcpip
{
    void tcp_time_wait_table::add(const tcp_time_wait_entry &entry) noexcept
    {
        if (const slot_result same = slot_for(entry.endpoints_))
        {
            *same = entry;
            return;
        }

        size_t chosen = 0;

        for (size_t i = 0; i < ENTRIES; i++)
        {
            if (!entries_[i])
            {
                entries_[i] = entry;
                return;
            }

            chosen = (entries_[i]->ends_ < entries_[chosen]->ends_) ? i : chosen;
        }

        entries_[chosen] = entry;
    }

    void tcp_time_wait_table::remove(const tcp_endpoints &endpoints) noexcept
    {
        if (const slot_result slot = slot_for(endpoints))
        {
            slot->reset();
        }
    }

    tcp_time_wait_table::find_result tcp_time_wait_table::find(const tcp_endpoints &endpoints) const noexcept
    {
        for (const minstd::optional<tcp_time_wait_entry> &slot : entries_)
        {
            if (slot && (slot->endpoints_ == endpoints))
            {
                return *slot;
            }
        }

        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
    }

    tcp_time_wait_answer tcp_time_wait_table::input(const tcp_endpoints &endpoints, const tcp_segment &segment, stack_time now) noexcept
    {
        const slot_result slot = slot_for(endpoints);

        if (!slot)
        {
            return tcp_time_wait_answer::NOTHING;
        }

        tcp_time_wait_entry &entry = **slot;
        const tcp_control &control = segment.control();

        if (control.rst_)
        {
            if (segment.sequence() == entry.rcv_nxt_)
            {
                slot->reset();
            }

            return tcp_time_wait_answer::NOTHING;
        }

        if (control.syn_ && !control.ack_ && (segment.sequence() > entry.rcv_nxt_))
        {
            return tcp_time_wait_answer::REOPEN;
        }

        if (segment.length() == 0)
        {
            return tcp_time_wait_answer::NOTHING;
        }

        if (control.fin_)
        {
            entry.ends_ = now + DURATION;
        }

        return tcp_time_wait_answer::ACKNOWLEDGE;
    }

    void tcp_time_wait_table::poll(stack_time now) noexcept
    {
        for (minstd::optional<tcp_time_wait_entry> &slot : entries_)
        {
            if (slot && (now >= slot->ends_))
            {
                slot.reset();
            }
        }
    }

    stack_time tcp_time_wait_table::next_deadline() const noexcept
    {
        stack_time next = NO_DEADLINE;

        for (const minstd::optional<tcp_time_wait_entry> &slot : entries_)
        {
            next = (slot && (slot->ends_ < next)) ? slot->ends_ : next;
        }

        return next;
    }

    size_t tcp_time_wait_table::size() const noexcept
    {
        size_t held = 0;

        for (const minstd::optional<tcp_time_wait_entry> &slot : entries_)
        {
            held += slot ? 1 : 0;
        }

        return held;
    }

    tcp_time_wait_table::slot_result tcp_time_wait_table::slot_for(const tcp_endpoints &endpoints) noexcept
    {
        for (minstd::optional<tcp_time_wait_entry> &slot : entries_)
        {
            if (slot && (slot->endpoints_ == endpoints))
            {
                return slot;
            }
        }

        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
    }
} // namespace minimaltcpip
