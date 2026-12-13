// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "tcp_scoreboard.h"

namespace minimaltcpip
{
    bool tcp_scoreboard::add(const tcp_sequence_range &held) noexcept
    {
        for (size_t i = 0; i < count_; i++)
        {
            if ((ranges_[i].begin_ <= held.begin_) && (held.end_ <= ranges_[i].end_))
            {
                return false;
            }
        }

        minstd::array<tcp_sequence_range, RANGES + 1> joined;
        tcp_sequence_range added = held;
        size_t count = 0;
        bool placed = false;

        for (size_t i = 0; i < count_; i++)
        {
            const tcp_sequence_range &range = ranges_[i];

            if (range.end_ < added.begin_)
            {
                joined[count++] = range;
            }
            else if (added.end_ < range.begin_)
            {
                if (!placed)
                {
                    joined[count++] = added;
                    placed = true;
                }

                joined[count++] = range;
            }
            else
            {
                added = {.begin_ = (range.begin_ < added.begin_) ? range.begin_ : added.begin_,
                         .end_ = (range.end_ > added.end_) ? range.end_ : added.end_};
            }
        }

        if (!placed)
        {
            joined[count++] = added;
        }

        ranges_ = joined;
        count_ = (count < RANGES) ? count : RANGES;

        return true;
    }

    void tcp_scoreboard::acknowledge(tcp_sequence snd_una) noexcept
    {
        size_t count = 0;

        for (size_t i = 0; i < count_; i++)
        {
            if (ranges_[i].end_ > snd_una)
            {
                ranges_[count++] = {.begin_ = (ranges_[i].begin_ > snd_una) ? ranges_[i].begin_ : snd_una, .end_ = ranges_[i].end_};
            }
        }

        count_ = count;
    }

    minstd::optional<tcp_sequence> tcp_scoreboard::held_to(tcp_sequence sequence) const noexcept
    {
        for (size_t i = 0; i < count_; i++)
        {
            if ((ranges_[i].begin_ <= sequence) && (sequence < ranges_[i].end_))
            {
                return ranges_[i].end_;
            }
        }

        return minstd::nullopt;
    }

    uint32_t tcp_scoreboard::held_before(tcp_sequence sequence) const noexcept
    {
        uint32_t held = 0;

        for (size_t i = 0; (i < count_) && (ranges_[i].begin_ < sequence); i++)
        {
            held += ((ranges_[i].end_ < sequence) ? ranges_[i].end_ : sequence) - ranges_[i].begin_;
        }

        return held;
    }

    minstd::optional<tcp_scoreboard::gap> tcp_scoreboard::first_gap(tcp_sequence snd_una, tcp_sequence from, uint32_t mss) const noexcept
    {
        tcp_sequence begin = snd_una;

        for (size_t i = 0; i < count_; i++)
        {
            const tcp_sequence first = (begin > from) ? begin : from;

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

        for (size_t i = 0; i < count_; i++)
        {
            const tcp_sequence end = ranges_[i].begin_;

            if (begin < end)
            {
                const tcp_sequence resent_to = (sent.resent_to_ < end) ? sent.resent_to_ : end;

                in_network += lost_before(i, mss) ? 0 : (end - begin);
                in_network += (resent_to > begin) ? (resent_to - begin) : 0;
            }

            begin = ranges_[i].end_;
        }

        return in_network + ((begin < sent.snd_nxt_) ? (sent.snd_nxt_ - begin) : 0);
    }

    //  Of the gap before a range: lost if enough was held past it, in separate ranges or in bytes.

    bool tcp_scoreboard::lost_before(size_t index, uint32_t mss) const noexcept
    {
        uint32_t held = 0;

        for (size_t i = index; i < count_; i++)
        {
            held += ranges_[i].end_ - ranges_[i].begin_;
        }

        return ((count_ - index) >= DUPLICATE_THRESHOLD) || (held > (DUPLICATE_THRESHOLD - 1) * mss);
    }
} // namespace minimaltcpip
