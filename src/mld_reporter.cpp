// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "mld_reporter.h"

#include <algorithm>

namespace minimaltcpip
{
    void mld_reporter::start(uint64_t seed) noexcept
    {
        *this = mld_reporter();
        random_.seed(seed);
    }

    milliseconds mld_reporter::up_to(milliseconds most) noexcept
    {
        return milliseconds(static_cast<int64_t>(random_() % static_cast<uint64_t>(most.count() + 1)));
    }

    void mld_reporter::report_change(entry &held, stack_time now) noexcept
    {
        held.changes_left_ = TRANSMISSIONS;
        held.due_at_ = now;
    }

    void mld_reporter::follow(const ipv6_configuration &configuration, const minstd::optional<ipv6_address> &link_local, stack_time now) noexcept
    {
        const ipv6_address source = link_local ? *link_local : ipv6_address();
        const bool source_changed = !(source == source_);

        source_ = source;

        for (entry &held : entries_)
        {
            const bool stays = configuration.receives(held.group_);

            if (held.listening_ && (!stays || source_changed))
            {
                held.listening_ = stays;
                report_change(held, now);
            }
        }

        for (const ipv6_configuration::own_address &ours : configuration.addresses_)
        {
            if (!ours.ip_address_.is_unspecified())
            {
                join(ours.ip_address_.solicited_node(), now);
            }
        }
    }

    //  Two addresses can share a group.  The place is the group's own, if it was just left; else one that is free, or that
    //      has the least left to say about a group we left.

    void mld_reporter::join(const ipv6_address &group, stack_time now) noexcept
    {
        uint32_t place = 0;

        for (uint32_t i = 0; i < ENTRIES; i++)
        {
            const entry &held = entries_[i];

            if (held.group_ == group)
            {
                place = i;
                break;
            }

            if (!held.listening_ && (entries_[place].listening_ || (held.changes_left_ < entries_[place].changes_left_)))
            {
                place = i;
            }
        }

        entry &chosen = entries_[place];

        if (!chosen.listening_)
        {
            chosen.group_ = group;
            chosen.listening_ = true;
            report_change(chosen, now);
        }
    }

    void mld_reporter::input(const mld_query &query, stack_time now) noexcept
    {
        const stack_time answer_at = now + up_to(query.max_delay());

        if (query.is_version_1())
        {
            version_1_until_ = now + VERSION_1_TIME;
        }

        for (entry &held : entries_)
        {
            if (held.listening_ && query.asks_about(held.group_))
            {
                held.due_at_ = minstd::min(held.due_at_, answer_at);
            }
        }
    }

    void mld_reporter::record_sent(entry &held, bool sent, stack_time again) noexcept
    {
        if (sent && (held.changes_left_ > 0))
        {
            held.changes_left_--;
        }

        held.due_at_ = (sent && (held.changes_left_ == 0)) ? NO_DEADLINE : again;
    }

    void mld_reporter::poll(stack_time now, mld_reporter_sender &sender)
    {
        const stack_time again = now + milliseconds(1) + up_to(REPORT_INTERVAL - milliseconds(1));
        mld_report report;

        for (entry &held : entries_)
        {
            if (now < held.due_at_)
            {
                continue;
            }

            if (now < version_1_until_)
            {
                const ip_datagram alone = mld_version_1_datagram_for({.source_ = source_, .group_ = held.group_, .listening_ = held.listening_});

                record_sent(held, sender.send_listener_report(alone).has_value(), again);
            }
            else if (held.changes_left_ == 0)
            {
                report.add(mld_record_type::MODE_IS_EXCLUDE, held.group_);
            }
            else
            {
                report.add(held.listening_ ? mld_record_type::CHANGE_TO_EXCLUDE : mld_record_type::CHANGE_TO_INCLUDE, held.group_);
            }
        }

        if (report.is_empty())
        {
            return;
        }

        const bool sent = sender.send_listener_report(report.to_datagram(source_)).has_value();

        for (entry &held : entries_)
        {
            if (now >= held.due_at_)
            {
                record_sent(held, sent, again);
            }
        }
    }

    stack_time mld_reporter::next_deadline() const noexcept
    {
        stack_time next = NO_DEADLINE;

        for (const entry &held : entries_)
        {
            next = minstd::min(held.due_at_, next);
        }

        return next;
    }
} // namespace minimaltcpip
