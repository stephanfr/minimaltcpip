// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "held_datagrams.h"

namespace minimaltcpip
{
    held_datagrams::held_datagrams(stack_statistics &statistics, send_failure_listener &listener) noexcept
        : statistics_(statistics),
          listener_(listener)
    {
    }

    bool held_datagrams::waits_for(const place &held, const ip_route &way) noexcept
    {
        return held.way_ && held.way_->same_hop_as(way);
    }

    held_datagrams::place_result held_datagrams::oldest_for(const ip_route &way) noexcept
    {
        place_result oldest = minstd::unexpected(minstd::simple_success_or_failure::FAILURE);

        for (place &held : places_)
        {
            if (waits_for(held, way) && (!oldest || (held.sequence_ < oldest->sequence_)))
            {
                oldest = place_result(held);
            }
        }

        return oldest;
    }

    //  With none free, the oldest datagram of the hop with the most waiting goes, counting the new one.  So one hop
    //      can't keep out the others, and each keeps its latest (RFC 1122 2.3.2.2) unless there are more hops than places.

    held_datagrams::place &held_datagrams::place_for(const ip_route &way) noexcept
    {
        uint32_t chosen = 0;
        uint32_t most = 0;

        for (uint32_t i = 0; i < MAX_HELD; i++)
        {
            if (!places_[i].way_)
            {
                return places_[i];
            }

            const ip_route &hop = *places_[i].way_;
            uint32_t waiting = hop.same_hop_as(way) ? 1 : 0;

            for (uint32_t j = 0; j < MAX_HELD; j++)
            {
                waiting += waits_for(places_[j], hop) ? 1 : 0;
            }

            if ((waiting > most) || ((waiting == most) && (places_[i].sequence_ < places_[chosen].sequence_)))
            {
                chosen = i;
                most = waiting;
            }
        }

        return places_[chosen];
    }

    void held_datagrams::hold(const ip_route &way, const ip_datagram &datagram, stack_time now, control_block_id owner)
    {
        place &chosen = (owner == NO_OWNER) ? places_[REPLY_PLACE] : place_for(way);
        failed_sends failed;

        if (chosen.way_)
        {
            statistics_.increment(stack_counters::HELD_FRAMES_DROPPED);

            if (chosen.owner_ != owner)
            {
                failed.add(chosen.owner_, send_failure::NOT_SENT);
            }
        }

        chosen.way_ = way;
        chosen.sequence_ = next_sequence_++;
        chosen.expires_ = now + HOLD_TIME;
        chosen.owner_ = owner;
        chosen.datagram_ = datagram;

        report(failed);
    }

    void held_datagrams::drop(place &held, send_failure failure, failed_sends &failed) noexcept
    {
        held.way_.reset();
        statistics_.increment(stack_counters::HELD_FRAMES_DROPPED);
        failed.add(held.owner_, failure);
    }

    void held_datagrams::drop(const ip_route &way, send_failure failure, failed_sends &failed) noexcept
    {
        for (place &held : places_)
        {
            if (waits_for(held, way))
            {
                drop(held, failure, failed);
            }
        }
    }

    void held_datagrams::report(const failed_sends &failed) const
    {
        for (const failed_sends::failed_send &each : failed.failed_)
        {
            listener_.on_send_failed(each.owner_, each.failure_);
        }
    }

    void held_datagrams::drop_link(uint32_t link, ip_family family)
    {
        failed_sends failed;

        for (place &held : places_)
        {
            if (held.way_ && (held.way_->link() == link) && (held.way_->next_hop().family() == family))
            {
                drop(held, send_failure::NOT_SENT, failed);
            }
        }

        report(failed);
    }

    void held_datagrams::poll(stack_time now)
    {
        failed_sends failed;

        for (place &held : places_)
        {
            if (held.way_ && (now >= held.expires_))
            {
                drop(held, send_failure::UNRESOLVED, failed);
            }
        }

        report(failed);
    }

    stack_time held_datagrams::next_deadline() const noexcept
    {
        stack_time next = NO_DEADLINE;

        for (const place &held : places_)
        {
            if (held.way_)
            {
                next = minstd::min(held.expires_, next);
            }
        }

        return next;
    }

    bool held_datagrams::is_empty() const noexcept
    {
        for (const place &held : places_)
        {
            if (held.way_)
            {
                return false;
            }
        }

        return true;
    }
} // namespace minimaltcpip
