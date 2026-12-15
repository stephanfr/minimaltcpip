// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "net_bytes.h"
#include "network_stack_limits.h"
#include "tcp.h"
#include "tcp_buffers.h"

namespace
{
    using namespace minimaltcpip;

    constexpr size_t SMALL = 16;

    //  'length' bytes of a stream from 'position', each a function of where it is, so a byte out of place shows.

    template <size_t CAPACITY = 64>
    byte_buffer<CAPACITY> Stream(size_t position, size_t length)
    {
        byte_buffer<CAPACITY> bytes;

        for (size_t i = 0; i < length; i++)
        {
            bytes.append(static_cast<uint8_t>((position + i) % 251));
        }

        return bytes;
    }

    //  Writes the stream's bytes [begin, end) to a buffer whose in-order bytes end at 'in_order', and returns how far
    //      what is in order grew.

    template <size_t CAPACITY, size_t RANGES>
    size_t WriteAt(tcp_receive_buffer<CAPACITY, RANGES> &buffer, size_t in_order, size_t begin, size_t end)
    {
        const byte_buffer<4096> data = Stream<4096>(begin, end - begin);

        return buffer.write(data.view(), begin - in_order);
    }

    template <size_t CAPACITY>
    void CheckCopy(const tcp_send_buffer<CAPACITY> &buffer, size_t offset, size_t length, size_t position, size_t expected_length)
    {
        byte_buffer<tcp_segment::MAX_PAYLOAD> copied;

        copied.append(buffer.payload(offset, length));

        const byte_buffer<tcp_segment::MAX_PAYLOAD> expected = Stream<tcp_segment::MAX_PAYLOAD>(position, expected_length);

        CHECK_EQUAL(expected_length, copied.length());
        CHECK_TRUE(copied.view() == expected.view());
    }

    //  One read, or two where the ring wraps.  Returns how much is still being read: what the last one gave.

    template <size_t CAPACITY, size_t RANGES>
    size_t CheckRead(tcp_receive_buffer<CAPACITY, RANGES> &buffer, size_t position, size_t expected_length)
    {
        byte_buffer<network_stack_limits::MAX_TCP_READ> bytes;

        byte_view last = buffer.read();

        bytes.append(last);

        if (bytes.length() < expected_length)
        {
            last = buffer.read();
            bytes.append(last);
        }

        const byte_buffer<network_stack_limits::MAX_TCP_READ> expected = Stream<network_stack_limits::MAX_TCP_READ>(position, expected_length);

        CHECK_EQUAL(expected_length, bytes.length());
        CHECK_TRUE(bytes.view() == expected.view());

        return last.length();
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(TcpSendBufferTests)
    {};

    TEST_GROUP(TcpReceiveBufferTests)
    {};

    TEST_GROUP(TcpReceiveBufferGapTests)
    {};
#pragma GCC diagnostic pop

    TEST(TcpSendBufferTests, StartsEmpty)
    {
        const tcp_send_buffer<SMALL> buffer;

        CHECK_EQUAL(0U, buffer.length());
        CHECK_EQUAL(SMALL, buffer.remaining());
        CheckCopy(buffer, 0, SMALL, 0, 0);
    }

    TEST(TcpSendBufferTests, AppendTakesWhatFitsAndSaysHowMuch)
    {
        tcp_send_buffer<SMALL> buffer;
        const byte_buffer<64> first = Stream(0, 12);
        const byte_buffer<64> second = Stream(12, 12);

        CHECK_EQUAL(12U, buffer.append(first.view()));
        CHECK_EQUAL(4U, buffer.append(second.view()));
        CHECK_EQUAL(0U, buffer.append(second.view()));
        CHECK_EQUAL(0U, buffer.append(byte_view()));

        CHECK_EQUAL(SMALL, buffer.length());
        CHECK_EQUAL(0U, buffer.remaining());
        CheckCopy(buffer, 0, SMALL, 0, SMALL);
    }

    TEST(TcpSendBufferTests, ACopyLeavesItsBytesQueued)
    {
        tcp_send_buffer<SMALL> buffer;
        const byte_buffer<64> data = Stream(0, 6);

        buffer.append(data.view());

        CheckCopy(buffer, 0, 3, 0, 3);
        CheckCopy(buffer, 2, 100, 2, 4);
        CheckCopy(buffer, 5, 1, 5, 1);
        CheckCopy(buffer, 6, 1, 0, 0);
        CheckCopy(buffer, 100, 1, 0, 0);
        CheckCopy(buffer, 0, 0, 0, 0);
        CheckCopy(buffer, 0, 6, 0, 6);

        CHECK_EQUAL(6U, buffer.length());
    }

    TEST(TcpSendBufferTests, AcknowledgingFreesFromTheFront)
    {
        tcp_send_buffer<SMALL> buffer;
        const byte_buffer<64> data = Stream(0, 6);

        buffer.append(data.view());
        buffer.acknowledge(2);

        CHECK_EQUAL(4U, buffer.length());
        CHECK_EQUAL(SMALL - 4, buffer.remaining());
        CheckCopy(buffer, 0, SMALL, 2, 4);

        buffer.acknowledge(0);
        CHECK_EQUAL(4U, buffer.length());

        buffer.acknowledge(100);
        CHECK_EQUAL(0U, buffer.length());
        CHECK_EQUAL(SMALL, buffer.remaining());
        CheckCopy(buffer, 0, SMALL, 0, 0);
    }

    TEST(TcpSendBufferTests, EveryByteComesBackAcrossTheWrap)
    {
        //  Each round queues, then frees, a different amount, so the start passes every position and appends are cut off
        //      when the ring is full.

        tcp_send_buffer<SMALL> buffer;
        size_t acknowledged = 0;
        size_t queued = 0;

        for (size_t round = 0; round < 200; round++)
        {
            const byte_buffer<64> data = Stream(queued, 1 + round % 11);

            queued += buffer.append(data.view());

            CHECK_EQUAL(queued - acknowledged, buffer.length());
            CHECK_EQUAL(SMALL - buffer.length(), buffer.remaining());

            for (size_t offset = 0; offset <= buffer.length(); offset++)
            {
                CheckCopy(buffer, offset, SMALL, acknowledged + offset, buffer.length() - offset);
            }

            const size_t freed = (round % 7 < buffer.length()) ? round % 7 : buffer.length();

            buffer.acknowledge(round % 7);
            acknowledged += freed;
        }

        CHECK_TRUE(queued > 10 * SMALL);
    }

    TEST(TcpSendBufferTests, ACopyHoldsAtMostOneSegment)
    {
        tcp_send_buffer<4096> buffer;
        const byte_buffer<4096> data = Stream<4096>(0, 4096);

        CHECK_EQUAL(4096U, buffer.append(data.view()));

        CheckCopy(buffer, 0, 4096, 0, tcp_segment::MAX_PAYLOAD);
        CheckCopy(buffer, 3000, 4096, 3000, 1096);
    }

    TEST(TcpReceiveBufferTests, StartsEmptyWithTheWholeWindow)
    {
        tcp_receive_buffer<SMALL> buffer;

        CHECK_EQUAL(0U, buffer.length());
        CHECK_EQUAL(SMALL, buffer.window());
        CheckRead(buffer, 0, 0);
    }

    TEST(TcpReceiveBufferTests, WriteTakesWhatFitsAndTheWindowShrinks)
    {
        tcp_receive_buffer<SMALL> buffer;
        const byte_buffer<64> first = Stream(0, 12);
        const byte_buffer<64> second = Stream(12, 12);

        CHECK_EQUAL(12U, buffer.write(first.view()));
        CHECK_EQUAL(SMALL - 12, buffer.window());
        CHECK_EQUAL(4U, buffer.write(second.view()));
        CHECK_EQUAL(0U, buffer.window());
        CHECK_EQUAL(0U, buffer.write(second.view()));
        CHECK_EQUAL(SMALL, buffer.length());

        CheckRead(buffer, 0, SMALL);
        CHECK_EQUAL(0U, buffer.length());
        CHECK_EQUAL(0U, buffer.window());

        CheckRead(buffer, SMALL, 0);
        CHECK_EQUAL(SMALL, buffer.window());
    }

    TEST(TcpReceiveBufferTests, WhatAReadGaveStaysUntilTheNextRead)
    {
        tcp_receive_buffer<SMALL> buffer;
        const byte_buffer<64> first = Stream(0, 10);
        const byte_buffer<64> second = Stream(10, SMALL);

        CHECK_EQUAL(10U, buffer.write(first.view()));

        const byte_view held = buffer.read();

        //  More fills the free space, and none of what is held.

        CHECK_EQUAL(0U, buffer.length());
        CHECK_EQUAL(SMALL - 10, buffer.write(second.view()));
        CHECK_EQUAL(0U, buffer.window());
        CHECK_TRUE(held == first.view());

        CheckRead(buffer, 10, SMALL - 10);
        CHECK_EQUAL(10U, buffer.window());
    }

    TEST(TcpReceiveBufferTests, AReadTakesAtMostMaxReadInOrder)
    {
        tcp_receive_buffer<8192> buffer;
        const byte_buffer<8192> data = Stream<8192>(0, 5000);

        CHECK_EQUAL(5000U, buffer.write(data.view()));

        CheckRead(buffer, 0, 2048);
        CheckRead(buffer, 2048, 2048);
        CHECK_EQUAL(8192U - 904 - 2048, buffer.window());
        CheckRead(buffer, 4096, 904);
        CheckRead(buffer, 0, 0);
        CHECK_EQUAL(8192U, buffer.window());
    }

    TEST(TcpReceiveBufferTests, EveryByteComesBackInOrderAcrossTheWrap)
    {
        //  Larger than a read, so reads leave bytes behind.  Each round writes a different amount, and every third reads, so
        //      writes and reads both cross the end, and a write is cut off when the ring is full.

        constexpr size_t CAPACITY = 3000;

        tcp_receive_buffer<CAPACITY> buffer;
        size_t read = 0;
        size_t held = 0;
        size_t written = 0;

        for (size_t round = 0; round < 100; round++)
        {
            const byte_buffer<4096> data = Stream<4096>(written, 1 + (round * 337) % 1500);

            written += buffer.write(data.view());

            CHECK_EQUAL(written - read, buffer.length());
            CHECK_EQUAL(CAPACITY - buffer.length() - held, buffer.window());

            if (round % 3 == 0)
            {
                const size_t expected = (buffer.length() < 2048) ? buffer.length() : 2048;

                held = CheckRead(buffer, read, expected);
                read += expected;
            }
        }

        CHECK_TRUE(written > 10 * CAPACITY);
    }

    TEST(TcpReceiveBufferGapTests, TextPastAGapWaitsInTheWindowUntilTheGapFills)
    {
        tcp_receive_buffer<SMALL> buffer;

        CHECK_EQUAL(0U, WriteAt(buffer, 0, 4, 8));
        CHECK_EQUAL(0U, buffer.length());
        CHECK_EQUAL(SMALL, buffer.window());
        CHECK_EQUAL(1U, buffer.ranges_past_a_gap());
        CheckRead(buffer, 0, 0);

        CHECK_EQUAL(8U, WriteAt(buffer, 0, 0, 4));
        CHECK_EQUAL(8U, buffer.length());
        CHECK_EQUAL(SMALL - 8, buffer.window());
        CHECK_EQUAL(0U, buffer.ranges_past_a_gap());
        CheckRead(buffer, 0, 8);
    }

    TEST(TcpReceiveBufferGapTests, RangesThatOverlapOrTouchJoin)
    {
        tcp_receive_buffer<64> buffer;

        CHECK_EQUAL(0U, WriteAt(buffer, 0, 4, 6));
        CHECK_EQUAL(0U, WriteAt(buffer, 0, 6, 8));
        CHECK_EQUAL(1U, buffer.ranges_past_a_gap());
        CHECK_EQUAL(0U, WriteAt(buffer, 0, 10, 12));
        CHECK_EQUAL(0U, WriteAt(buffer, 0, 14, 16));
        CHECK_EQUAL(3U, buffer.ranges_past_a_gap());
        CHECK_EQUAL(0U, WriteAt(buffer, 0, 5, 11));
        CHECK_EQUAL(2U, buffer.ranges_past_a_gap());
        CHECK_EQUAL(0U, WriteAt(buffer, 0, 9, 10));
        CHECK_EQUAL(0U, WriteAt(buffer, 0, 12, 14));
        CHECK_EQUAL(1U, buffer.ranges_past_a_gap());

        CHECK_EQUAL(16U, WriteAt(buffer, 0, 0, 4));
        CHECK_EQUAL(0U, buffer.ranges_past_a_gap());
        CheckRead(buffer, 0, 16);
    }

    TEST(TcpReceiveBufferGapTests, PiecesInAnyOrderComeBackInOrder)
    {
        //  Four pieces past a gap, each order of them, and then the gap.

        constexpr size_t PIECES[][4] = {{0, 1, 2, 3}, {3, 2, 1, 0}, {1, 3, 0, 2}, {2, 0, 3, 1}, {3, 0, 2, 1}, {0, 2, 1, 3}};

        for (const auto &order : PIECES)
        {
            tcp_receive_buffer<64> buffer;

            for (const size_t piece : order)
            {
                CHECK_EQUAL(0U, WriteAt(buffer, 0, 3 + piece * 5, 8 + piece * 5));
            }

            CHECK_EQUAL(1U, buffer.ranges_past_a_gap());
            CHECK_EQUAL(23U, WriteAt(buffer, 0, 0, 3));
            CheckRead(buffer, 0, 23);
        }
    }

    TEST(TcpReceiveBufferGapTests, TextPastTheWindowIsCutOff)
    {
        tcp_receive_buffer<SMALL> buffer;

        CHECK_EQUAL(0U, WriteAt(buffer, 0, 12, 20));
        CHECK_EQUAL(0U, WriteAt(buffer, 0, 16, 20));
        CHECK_EQUAL(1U, buffer.ranges_past_a_gap());

        CHECK_EQUAL(SMALL, WriteAt(buffer, 0, 0, 12));
        CHECK_EQUAL(0U, buffer.window());
        CheckRead(buffer, 0, SMALL);
    }

    TEST(TcpReceiveBufferGapTests, TheFurthestRangeIsForgottenWhenThereAreTooMany)
    {
        tcp_receive_buffer<64, 4> buffer;

        CHECK_EQUAL(0U, WriteAt(buffer, 0, 18, 20));
        CHECK_EQUAL(0U, WriteAt(buffer, 0, 2, 4));
        CHECK_EQUAL(0U, WriteAt(buffer, 0, 6, 8));
        CHECK_EQUAL(0U, WriteAt(buffer, 0, 10, 12));
        CHECK_EQUAL(4U, buffer.ranges_past_a_gap());
        CHECK_EQUAL(0U, WriteAt(buffer, 0, 14, 16));
        CHECK_EQUAL(4U, buffer.ranges_past_a_gap());
        CHECK_EQUAL(0U, WriteAt(buffer, 0, 22, 24));
        CHECK_EQUAL(4U, buffer.ranges_past_a_gap());

        CHECK_EQUAL(4U, WriteAt(buffer, 0, 0, 2));
        CHECK_EQUAL(4U, WriteAt(buffer, 4, 4, 6));
        CHECK_EQUAL(4U, WriteAt(buffer, 8, 8, 10));
        CHECK_EQUAL(4U, WriteAt(buffer, 12, 12, 14));
        CHECK_EQUAL(2U, WriteAt(buffer, 16, 16, 18));
        CHECK_EQUAL(0U, buffer.ranges_past_a_gap());
        CheckRead(buffer, 0, 18);
    }

    TEST(TcpReceiveBufferGapTests, TheRangesWrittenToLastComeFirstUpToAsManyAsAnAckReports)
    {
        tcp_receive_buffer<200, 8> buffer;

        const auto CheckLatest = [&buffer](size_t count, const size_t(&ranges)[4][2])
        {
            const auto latest = buffer.latest_ranges();

            for (size_t i = 0; i < 4; i++)
            {
                CHECK_EQUAL(i < count, latest[i].has_value());

                if (latest[i])
                {
                    CHECK_EQUAL(ranges[i][0], latest[i]->begin_);
                    CHECK_EQUAL(ranges[i][1], latest[i]->end_);
                }
            }
        };

        CheckLatest(0, {});

        for (const size_t begin : {40, 20, 60, 100, 80})
        {
            CHECK_EQUAL(0U, WriteAt(buffer, 0, begin, begin + 10));
        }

        CheckLatest(4, {{80, 90}, {100, 110}, {60, 70}, {20, 30}});

        //  One that joins two is as recent as what joined them, and text that fills the first gap moves the rest.

        CHECK_EQUAL(0U, WriteAt(buffer, 0, 30, 40));
        CheckLatest(4, {{20, 50}, {80, 90}, {100, 110}, {60, 70}});
        CHECK_EQUAL(50U, WriteAt(buffer, 0, 0, 20));
        CheckLatest(3, {{30, 40}, {50, 60}, {10, 20}});
    }

    TEST(TcpReceiveBufferGapTests, FillingTheFirstGapLeavesTheRangesPastTheNext)
    {
        tcp_receive_buffer<64> buffer;

        CHECK_EQUAL(4U, WriteAt(buffer, 0, 0, 4));
        CHECK_EQUAL(0U, WriteAt(buffer, 4, 8, 12));
        CHECK_EQUAL(0U, WriteAt(buffer, 4, 16, 20));
        CheckRead(buffer, 0, 4);

        CHECK_EQUAL(8U, WriteAt(buffer, 4, 4, 9));
        CHECK_EQUAL(1U, buffer.ranges_past_a_gap());
        CHECK_EQUAL(8U, WriteAt(buffer, 12, 12, 16));
        CHECK_EQUAL(0U, buffer.ranges_past_a_gap());
        CheckRead(buffer, 4, 16);
    }

    TEST(TcpReceiveBufferGapTests, EveryByteComesBackInOrderAcrossTheWrapWhenPairsArriveSwapped)
    {
        //  Each round writes the second of two pieces before the first, and every third reads, so pieces past a gap cross
        //      the end of the ring and are cut off when it is full.

        constexpr size_t CAPACITY = 3000;

        tcp_receive_buffer<CAPACITY> buffer;
        size_t read = 0;
        size_t written = 0;

        for (size_t round = 0; round < 100; round++)
        {
            const size_t first = 1 + (round * 337) % 700;
            const size_t second = 1 + (round * 211) % 700;

            CHECK_EQUAL(0U, WriteAt(buffer, written, written + first, written + first + second));
            written += WriteAt(buffer, written, written, written + first);

            CHECK_EQUAL(written - read, buffer.length());
            CHECK_EQUAL(0U, buffer.ranges_past_a_gap());

            if (round % 3 == 0)
            {
                const size_t expected = (buffer.length() < 2048) ? buffer.length() : 2048;

                CheckRead(buffer, read, expected);
                read += expected;
            }
        }

        CHECK_TRUE(written > 10 * CAPACITY);
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(TcpBufferFlagTests)
    {};
#pragma GCC diagnostic pop

    TEST(TcpBufferFlagTests, AnAppendShortOfRoomIsToldOnceThereIsRoom)
    {
        tcp_send_buffer<SMALL> buffer;
        const byte_buffer<64> data = Stream(0, 20);

        CHECK_EQUAL(10U, buffer.append(data.view().first(10)));
        CHECK_FALSE(buffer.take_wants_room());

        CHECK_EQUAL(6U, buffer.append(data.view().subview(10, 10)));
        CHECK_FALSE(buffer.take_wants_room());          //  no room yet

        buffer.acknowledge(4);

        CHECK_TRUE(buffer.take_wants_room());
        CHECK_FALSE(buffer.take_wants_room());
    }

    TEST(TcpBufferFlagTests, ASealedSendBufferTakesNothingAndTellsAWriterThatWaitsOnce)
    {
        tcp_send_buffer<SMALL> buffer;
        const byte_buffer<64> data = Stream(0, 20);

        CHECK_EQUAL(SMALL, buffer.append(data.view()));
        CHECK_FALSE(buffer.take_wants_room());

        buffer.seal();
        CHECK_TRUE(buffer.take_wants_room());           //  still full, but there is something to hear
        buffer.acknowledge(4);

        CHECK_TRUE(buffer.sealed());
        CHECK_EQUAL(0U, buffer.append(data.view()));
        CHECK_FALSE(buffer.take_wants_room());
        CheckCopy(buffer, 0, SMALL, 4, SMALL - 4);
    }

    TEST(TcpBufferFlagTests, AReaderThatFindsNothingWaitsUntilTaken)
    {
        tcp_receive_buffer<SMALL, 2> buffer;

        CHECK_TRUE(buffer.take_reader_waiting());       //  before any read
        CHECK_FALSE(buffer.take_reader_waiting());

        CHECK_EQUAL(10U, WriteAt(buffer, 0, 0, 10));
        CheckRead(buffer, 0, 10);                       //  leaves nothing
        CHECK_TRUE(buffer.take_reader_waiting());

        CHECK_EQUAL(4U, WriteAt(buffer, 10, 10, 14));
        CHECK_FALSE(buffer.take_reader_waiting());

        CheckRead(buffer, 10, 4);
        CheckRead(buffer, 14, 0);
        CHECK_TRUE(buffer.take_reader_waiting());
    }

    TEST(TcpBufferFlagTests, AFinishedBufferSaysSo)
    {
        tcp_receive_buffer<SMALL, 2> buffer;

        CHECK_FALSE(buffer.finished());

        buffer.finish();

        CHECK_TRUE(buffer.finished());
    }

    TEST(TcpBufferFlagTests, AWindowUpdateIsDueOnceReadsFreeTheSpaceSet)
    {
        tcp_receive_buffer<SMALL, 2> buffer;

        CHECK_FALSE(buffer.window_update_due());        //  until the stack sets where

        CHECK_EQUAL(12U, WriteAt(buffer, 0, 0, 12));
        buffer.set_window_update_at(10);
        CHECK_FALSE(buffer.window_update_due());

        CHECK_EQUAL(12U, buffer.read().length());
        CHECK_FALSE(buffer.window_update_due());

        CHECK_TRUE(buffer.read().empty());

        CHECK_TRUE(buffer.window_update_due());

        buffer.set_window_update_at(SIZE_MAX);

        CHECK_FALSE(buffer.window_update_due());
    }
} // namespace
