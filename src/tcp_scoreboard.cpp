// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "tcp_scoreboard.h"

#include <algorithm>

namespace minimaltcpip
{
    bool tcp_scoreboard::add(const tcp_sequence_range &held) noexcept
    {
        for (const tcp_sequence_range &range : ranges_)
        {
            if ((range.begin_ <= held.begin_) && (held.end_ <= range.end_))
            {
                return false;
            }
        }

        minstd::inplace_vector<tcp_sequence_range, RANGES + 1> joined;
        tcp_sequence_range added = held;
        bool placed = false;

        for (const tcp_sequence_range &range : ranges_)
        {
            if (range.end_ < added.begin_)
            {
                joined.push_back(range);
            }
            else if (added.end_ < range.begin_)
            {
                if (!placed)
                {
                    joined.push_back(added);
                    placed = true;
                }

                joined.push_back(range);
            }
            else
            {
                added = {.begin_ = minstd::min(range.begin_, added.begin_),
                         .end_ = minstd::max(range.end_, added.end_)};
            }
        }

        if (!placed)
        {
            joined.push_back(added);
        }

        if (joined.size() > RANGES)
        {
            joined.pop_back();
        }

        ranges_ = joined;

        return true;
    }

    void tcp_scoreboard::acknowledge(tcp_sequence snd_una) noexcept
    {
        minstd::inplace_vector<tcp_sequence_range, RANGES + 1> left;

        for (const tcp_sequence_range &range : ranges_)
        {
            if (range.end_ > snd_una)
            {
                left.push_back({.begin_ = minstd::max(range.begin_, snd_una), .end_ = range.end_});
            }
        }

        ranges_ = left;
    }

    minstd::optional<tcp_sequence> tcp_scoreboard::held_to(tcp_sequence sequence) const noexcept
    {
        for (const tcp_sequence_range &range : ranges_)
        {
            if ((range.begin_ <= sequence) && (sequence < range.end_))
            {
                return range.end_;
            }
        }

        return minstd::nullopt;
    }

    uint32_t tcp_scoreboard::held_before(tcp_sequence sequence) const noexcept
    {
        uint32_t held = 0;

        for (size_t i = 0; (i < ranges_.size()) && (ranges_[i].begin_ < sequence); i++)
        {
            held += minstd::min(ranges_[i].end_, sequence) - ranges_[i].begin_;
        }

        return held;
    }

    minstd::optional<tcp_scoreboard::gap> tcp_scoreboard::first_gap(tcp_sequence snd_una, tcp_sequence from, uint32_t mss) const noexcept
    {
        tcp_sequence begin = snd_una;

        for (size_t i = 0; i < ranges_.size(); i++)
        {
            const tcp_sequence first = minstd::max(begin, from);

            if (first < ranges_[i].begin_)
            {
                return gap{.missing_ = {.begin_ = first, .end_ = ranges_[i].begin_}, .lost_ = lost_before(i, mss)};
            }

            begin = ranges_[i].end_;
        }

        return minstd::nullopt;
    }

    uint32_t tcp_scoreboard::pipe(const window &sent, uint32_t mss) const noexcept
    {
        tcp_sequence begin = sent.snd_una_;
        uint32_t in_network = 0;

        for (size_t i = 0; i < ranges_.size(); i++)
        {
            const tcp_sequence end = ranges_[i].begin_;

            if (begin < end)
            {
                const tcp_sequence resent_to = minstd::min(sent.resent_to_, end);

                in_network += lost_before(i, mss) ? 0 : (end - begin);
                in_network += (resent_to > begin) ? (resent_to - begin) : 0;
            }

            begin = ranges_[i].end_;
        }

        return in_network + ((begin < sent.snd_nxt_) ? (sent.snd_nxt_ - begin) : 0);
    }

    bool tcp_scoreboard::is_within(tcp_sequence snd_una, tcp_sequence snd_nxt) const noexcept
    {
        tcp_sequence from = snd_una;
        bool first = true;

        for (const tcp_sequence_range &range : ranges_)
        {
            const bool apart = first ? (range.begin_ >= from) : (range.begin_ > from);

            if (!apart || (range.begin_ >= range.end_) || (range.end_ > snd_nxt))
            {
                return false;
            }

            from = range.end_;
            first = false;
        }

        return true;
    }

    //  Of the gap before a range: lost if enough was held past it, in separate ranges or in bytes.

    bool tcp_scoreboard::lost_before(size_t index, uint32_t mss) const noexcept
    {
        uint32_t held = 0;

        for (size_t i = index; i < ranges_.size(); i++)
        {
            held += ranges_[i].end_ - ranges_[i].begin_;
        }

        return ((ranges_.size() - index) >= DUPLICATE_THRESHOLD) || (held > (DUPLICATE_THRESHOLD - 1) * mss);
    }
} // namespace minimaltcpip
