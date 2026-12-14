// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "tcp_time_wait_table.h"

namespace minimaltcpip
{
    void tcp_time_wait_table::add(const tcp_time_wait_entry &entry) noexcept
    {
        entries_.replace([&](const tcp_time_wait_entry &held)
                         { return held.endpoints_ == entry.endpoints_; },
                         entry);
    }

    void tcp_time_wait_table::remove(const tcp_endpoints &endpoints) noexcept
    {
        entries_.forget([&](const tcp_time_wait_entry &held)
                        { return held.endpoints_ == endpoints; });
    }

    tcp_time_wait_table::find_result tcp_time_wait_table::find(const tcp_endpoints &endpoints) const noexcept
    {
        return entries_.find([&](const tcp_time_wait_entry &held)
                             { return held.endpoints_ == endpoints; });
    }

    tcp_time_wait_answer tcp_time_wait_table::input(const tcp_endpoints &endpoints, const tcp_segment &segment, stack_time now) noexcept
    {
        const auto entry = entries_.find([&](const tcp_time_wait_entry &held)
                                         { return held.endpoints_ == endpoints; });

        if (!entry)
        {
            return tcp_time_wait_answer::NOTHING;
        }

        const tcp_control &control = segment.control();

        if (control.rst_)
        {
            if (segment.sequence() == entry->rcv_nxt_)
            {
                remove(endpoints);
            }

            return tcp_time_wait_answer::NOTHING;
        }

        if (control.syn_ && !control.ack_ && (segment.sequence() > entry->rcv_nxt_))
        {
            return tcp_time_wait_answer::REOPEN;
        }

        if (segment.length() == 0)
        {
            return tcp_time_wait_answer::NOTHING;
        }

        if (control.fin_)
        {
            entry->expires_ = now + DURATION;
        }

        return tcp_time_wait_answer::ACKNOWLEDGE;
    }

    void tcp_time_wait_table::poll(stack_time now) noexcept
    {
        entries_.poll(now);
    }

    stack_time tcp_time_wait_table::next_deadline() const noexcept
    {
        return entries_.next_deadline();
    }

    size_t tcp_time_wait_table::size() const noexcept
    {
        return entries_.size();
    }
} // namespace minimaltcpip
