// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <inplace_vector>
#include <optional>

#include "network_stack_limits.h"
#include "tcp.h"

namespace minimaltcpip
{
    //  What the peer has selectively acknowledged past SND.UNA (RFC 2018), and what that says is missing (RFC 6675).
    //
    //      board.add(block);                                                         //  for each in an ACK
    //
    //      if (const minstd::optional<tcp_scoreboard::gap> missing = board.first_gap(snd_una, snd_una, mss);
    //          missing && missing->lost_)
    //      {
    //          ...  send missing->missing_ again
    //      }

    class tcp_scoreboard
    {
    public:
        static constexpr size_t RANGES = network_stack_limits::TCP_SACK_RANGES;

        struct gap
        {
            tcp_sequence_range      missing_;
            bool                    lost_ = false;          //  RFC 6675 4's IsLost(), the same all through a gap
        };

        bool empty() const noexcept
        {
            return ranges_.empty();
        }

        void clear() noexcept
        {
            ranges_.clear();
        }

        //  A range the peer holds, past SND.UNA and not past SND.NXT.  True if any of it is news.  When there are more
        //      than RANGES, the furthest is forgotten, so it counts as still on its way.

        bool add(const tcp_sequence_range &held) noexcept;

        //  SND.UNA moved on.

        void acknowledge(tcp_sequence snd_una) noexcept;

        //  The end of the range that holds 'sequence', if one does.

        minstd::optional<tcp_sequence> held_to(tcp_sequence sequence) const noexcept;

        //  How many bytes of the ranges held come before 'sequence'.

        uint32_t held_before(tcp_sequence sequence) const noexcept;

        //  The first missing bytes at or after 'from' that come before a range held.

        minstd::optional<gap> first_gap(tcp_sequence snd_una, tcp_sequence from, uint32_t mss) const noexcept;

        struct window
        {
            tcp_sequence            snd_una_;
            tcp_sequence            snd_nxt_;
            tcp_sequence            resent_to_;             //  HighRxt: what is missing before it has been sent again
        };

        //  RFC 6675 4's SetPipe(): how many bytes are in the network.

        uint32_t pipe(const window &sent, uint32_t mss) const noexcept;

        //  In order, apart, and all within what has been sent and not acknowledged.

        bool is_within(tcp_sequence snd_una, tcp_sequence snd_nxt) const noexcept;

        template <typename Archive, typename Self>
        static void transfer(Archive &archive, Self &self)
        {
            archive(self.ranges_);
            archive.require(self.ranges_.size() <= RANGES);
        }

    private:
        static constexpr size_t DUPLICATE_THRESHOLD = 3;

        minstd::inplace_vector<tcp_sequence_range, RANGES + 1>   ranges_;            //  in order, apart; one more while one is added

        bool lost_before(size_t index, uint32_t mss) const noexcept;
    };
} // namespace minimaltcpip
