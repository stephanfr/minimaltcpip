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

    template <size_t CAPACITY>
    void CheckCopy(const tcp_send_buffer<CAPACITY> &buffer, size_t offset, size_t length, size_t position, size_t expected_length)
    {
        const typename tcp_send_buffer<CAPACITY>::payload_type copied = buffer.copy(offset, length);
        const byte_buffer<tcp_segment::MAX_PAYLOAD> expected = Stream<tcp_segment::MAX_PAYLOAD>(position, expected_length);

        CHECK_EQUAL(expected_length, copied.length());
        CHECK_TRUE(copied.view() == expected.view());
    }

    template <size_t CAPACITY>
    void CheckRead(tcp_receive_buffer<CAPACITY> &buffer, size_t position, size_t expected_length)
    {
        const typename tcp_receive_buffer<CAPACITY>::read_type bytes = buffer.read();
        const byte_buffer<network_stack_limits::MAX_TCP_READ> expected = Stream<network_stack_limits::MAX_TCP_READ>(position, expected_length);

        CHECK_EQUAL(expected_length, bytes.length());
        CHECK_TRUE(bytes.view() == expected.view());
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(TcpSendBufferTests)
    {};

    TEST_GROUP(TcpReceiveBufferTests)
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
        CHECK_EQUAL(SMALL, buffer.window());
    }

    TEST(TcpReceiveBufferTests, AReadTakesAtMostMaxReadInOrder)
    {
        tcp_receive_buffer<8192> buffer;
        const byte_buffer<8192> data = Stream<8192>(0, 5000);

        CHECK_EQUAL(5000U, buffer.write(data.view()));

        CheckRead(buffer, 0, 2048);
        CheckRead(buffer, 2048, 2048);
        CHECK_EQUAL(8192U - 904, buffer.window());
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
        size_t written = 0;

        for (size_t round = 0; round < 100; round++)
        {
            const byte_buffer<4096> data = Stream<4096>(written, 1 + (round * 337) % 1500);

            written += buffer.write(data.view());

            CHECK_EQUAL(written - read, buffer.length());
            CHECK_EQUAL(CAPACITY - buffer.length(), buffer.window());

            if (round % 3 == 0)
            {
                const size_t expected = (buffer.length() < 2048) ? buffer.length() : 2048;

                CheckRead(buffer, read, expected);
                read += expected;
            }
        }

        CHECK_TRUE(written > 10 * CAPACITY);
    }
} // namespace
