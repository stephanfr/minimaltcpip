// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "tcp_scoreboard.h"

namespace
{
    using namespace minimaltcpip;

    constexpr uint32_t MSS = 100;

    //  Sequence numbers wrap among the segments below.

    const tcp_sequence FIRST(0xFFFFFF00);

    //  Segments 'begin' up to, but not including, 'end'.

    tcp_sequence_range Segments(uint32_t begin, uint32_t end)
    {
        return {.begin_ = FIRST + begin * MSS, .end_ = FIRST + end * MSS};
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(TcpScoreboardTests)
    {
        tcp_scoreboard board;

        void CheckGap(uint32_t from, uint32_t begin, uint32_t end, bool lost)
        {
            const minstd::optional<tcp_scoreboard::gap> gap = board.first_gap(FIRST, FIRST + from * MSS, MSS);

            CHECK_TRUE(gap.has_value());
            CHECK_TRUE(gap->missing_ == Segments(begin, end));
            CHECK_EQUAL(lost, gap->lost_);
        }

        void CheckNoGap(uint32_t from)
        {
            CHECK_FALSE(board.first_gap(FIRST, FIRST + from * MSS, MSS).has_value());
        }

        uint32_t Pipe(uint32_t sent, uint32_t resent_to)
        {
            return board.pipe({.snd_una_ = FIRST, .snd_nxt_ = FIRST + sent * MSS, .resent_to_ = FIRST + resent_to * MSS}, MSS) / MSS;
        }
    };
#pragma GCC diagnostic pop

    TEST(TcpScoreboardTests, AnEmptyBoardHasNoGaps)
    {
        CHECK_TRUE(board.empty());
        CheckNoGap(0);
        CHECK_FALSE(board.held_to(FIRST).has_value());
        CHECK_EQUAL(10U, Pipe(10, 0));
    }

    TEST(TcpScoreboardTests, CountsWhatIsHeldBeforeASequenceNumber)
    {
        board.add(Segments(2, 4));
        board.add(Segments(6, 7));

        const uint32_t held[] = {0, 0, 0, 1, 2, 2, 2, 3, 3};

        for (uint32_t segment = 0; segment < 9; segment++)
        {
            CHECK_EQUAL(held[segment] * MSS, board.held_before(FIRST + segment * MSS));
        }
    }

    TEST(TcpScoreboardTests, OnlyWhatWasNotHeldIsNews)
    {
        CHECK_TRUE(board.add(Segments(2, 4)));
        CHECK_FALSE(board.add(Segments(2, 4)));
        CHECK_FALSE(board.add(Segments(3, 4)));
        CHECK_TRUE(board.add(Segments(3, 5)));
        CHECK_TRUE(board.add(Segments(1, 2)));
        CHECK_FALSE(board.add(Segments(1, 5)));
    }

    TEST(TcpScoreboardTests, RangesJoinWhereTheyTouchOrOverlap)
    {
        board.add(Segments(5, 6));
        board.add(Segments(1, 2));
        board.add(Segments(3, 4));
        CheckGap(1, 2, 3, false);
        CheckGap(3, 4, 5, false);

        board.add(Segments(2, 3));
        CheckGap(0, 0, 1, true);
        CheckGap(1, 4, 5, false);

        board.add(Segments(0, 7));
        CheckNoGap(0);
        CHECK_TRUE(*board.held_to(FIRST + 2 * MSS) == FIRST + 7 * MSS);
        CHECK_FALSE(board.held_to(FIRST + 7 * MSS).has_value());
    }

    //  RFC 6675 4's IsLost(): three ranges held past it, or more than two segments' worth.

    TEST(TcpScoreboardTests, AGapIsLostOnceEnoughIsHeldPastIt)
    {
        board.add(Segments(1, 3));
        CheckGap(0, 0, 1, false);
        board.add({.begin_ = FIRST + 3 * MSS, .end_ = FIRST + 3 * MSS + 1});
        CheckGap(0, 0, 1, true);

        board.clear();
        CHECK_TRUE(board.empty());

        for (uint32_t i = 1; i <= 3; i++)
        {
            CHECK_TRUE(board.add({.begin_ = FIRST + i * MSS, .end_ = FIRST + i * MSS + 1}));
            CHECK_EQUAL(i == 3, board.first_gap(FIRST, FIRST, MSS)->lost_);
        }
    }

    TEST(TcpScoreboardTests, ThePipeLeavesOutWhatIsHeldOrLostAndCountsWhatWentAgain)
    {
        board.add(Segments(1, 3));
        CHECK_EQUAL(8U, Pipe(10, 0));       //  0 isn't lost yet

        board.add(Segments(4, 5));
        CHECK_EQUAL(6U, Pipe(10, 0));       //  0 is, 3 isn't
        CHECK_EQUAL(7U, Pipe(10, 1));

        board.add(Segments(6, 9));
        CHECK_EQUAL(1U, Pipe(10, 0));       //  only 9
        CHECK_EQUAL(3U, Pipe(10, 5));       //  and 0 and 3 again
        CHECK_EQUAL(4U, Pipe(10, 6));
    }

    TEST(TcpScoreboardTests, WhatIsAcknowledgedIsForgotten)
    {
        board.add(Segments(1, 3));
        board.add(Segments(4, 6));

        board.acknowledge(FIRST + 5 * MSS);
        CHECK_FALSE(board.held_to(FIRST + 2 * MSS).has_value());
        CHECK_TRUE(*board.held_to(FIRST + 5 * MSS) == FIRST + 6 * MSS);

        board.acknowledge(FIRST + 6 * MSS);
        CHECK_TRUE(board.empty());
    }

    TEST(TcpScoreboardTests, TheFurthestRangeIsForgottenWhenThereAreTooMany)
    {
        const uint32_t last = 2 * tcp_scoreboard::RANGES + 1;

        for (uint32_t i = 1; i <= last; i += 2)
        {
            CHECK_TRUE(board.add(Segments(last + 1 - i, last + 2 - i)));
        }

        CHECK_FALSE(board.held_to(FIRST + last * MSS).has_value());
        CHECK_TRUE(board.held_to(FIRST + (last - 2) * MSS).has_value());
        CHECK_TRUE(board.held_to(FIRST + MSS).has_value());
    }
} // namespace
