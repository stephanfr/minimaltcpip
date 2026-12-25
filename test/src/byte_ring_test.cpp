// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "byte_ring.h"
#include "net_bytes.h"

#include "sized_buffers.h"

namespace
{
    using namespace minimaltcpip;

    constexpr size_t SMALL = 16;

    //  'length' bytes counting up from 'first', so a byte out of place shows.

    byte_buffer<SMALL> Bytes(uint8_t first, size_t length)
    {
        byte_buffer<SMALL> bytes;

        for (size_t i = 0; i < length; i++)
        {
            bytes.append(static_cast<uint8_t>(first + i));
        }

        return bytes;
    }

    void CheckHeld(const byte_ring &ring, uint8_t first, size_t length)
    {
        const byte_buffer<SMALL> expected = Bytes(first, length);
        byte_buffer<SMALL> held;

        append_pieces(held, ring.pieces(0, SMALL));

        CHECK_EQUAL(length, ring.length());
        CHECK_TRUE(equal_bytes(held.view(), expected.view()));
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(ByteRingPastTheEndTests)
    {};
#pragma GCC diagnostic pop

    TEST(ByteRingPastTheEndTests, BytesPutPastTheEndAreHeldOnlyOnceExtended)
    {
        SizedByteRing<SMALL> ring;
        const byte_buffer<SMALL> head = Bytes(0, 4);
        const byte_buffer<SMALL> tail = Bytes(8, 4);
        const byte_buffer<SMALL> middle = Bytes(4, 4);

        CHECK_EQUAL(4U, ring.append(head.view()));
        CHECK_EQUAL(4U, ring.put_past_end(4, tail.view()));
        CheckHeld(ring, 0, 4);
        CHECK_EQUAL(SMALL - 4, ring.remaining());

        CHECK_EQUAL(4U, ring.put_past_end(0, middle.view()));
        ring.extend(8);
        CheckHeld(ring, 0, 12);
    }

    TEST(ByteRingPastTheEndTests, NeitherGoesPastTheCapacity)
    {
        SizedByteRing<SMALL> ring;
        const byte_buffer<SMALL> head = Bytes(0, 4);
        const byte_buffer<SMALL> rest = Bytes(4, 12);
        const byte_buffer<SMALL> more = Bytes(100, 10);

        CHECK_EQUAL(4U, ring.append(head.view()));
        CHECK_EQUAL(2U, ring.put_past_end(10, more.view()));
        CHECK_EQUAL(0U, ring.put_past_end(12, more.view()));
        CHECK_EQUAL(0U, ring.put_past_end(20, more.view()));

        CHECK_EQUAL(12U, ring.put_past_end(0, rest.view()));
        ring.extend(SMALL);
        CheckHeld(ring, 0, SMALL);
        CHECK_EQUAL(0U, ring.remaining());
    }

    TEST(ByteRingPastTheEndTests, BytesPutPastTheEndWrapAround)
    {
        SizedByteRing<SMALL> ring;
        const byte_buffer<SMALL> filler = Bytes(200, 12);
        const byte_buffer<SMALL> first = Bytes(0, 2);
        const byte_buffer<SMALL> second = Bytes(2, 8);

        CHECK_EQUAL(12U, ring.append(filler.view()));
        ring.consume(12);

        CHECK_EQUAL(8U, ring.put_past_end(2, second.view()));
        CHECK_EQUAL(2U, ring.append(first.view()));
        ring.extend(8);
        CheckHeld(ring, 0, 10);
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(ByteRingSealTests)
    {};
#pragma GCC diagnostic pop

    TEST(ByteRingSealTests, ASealedRingAddsNothingAndStillGivesWhatItHolds)
    {
        SizedByteRing<SMALL> ring;
        const byte_buffer<SMALL> head = Bytes(0, 4);
        const byte_buffer<SMALL> more = Bytes(4, 4);

        CHECK_EQUAL(4U, ring.put_past_end(4, more.view()));
        CHECK_EQUAL(4U, ring.append(head.view()));
        CHECK_FALSE(ring.sealed());

        ring.seal();

        CHECK_TRUE(ring.sealed());
        CHECK_EQUAL(0U, ring.append(more.view()));
        CHECK_EQUAL(0U, ring.put_past_end(0, more.view()));
        CHECK_EQUAL(0U, ring.extend(4));
        CheckHeld(ring, 0, 4);

        ring.consume(4);

        CHECK_EQUAL(0U, ring.length());
        CHECK_EQUAL(SMALL, ring.remaining());
        CHECK_TRUE(ring.sealed());
    }

    //  The indices run to twice the capacity, which needn't be a power of two.

    TEST(ByteRingSealTests, AnOddCapacityWrapsWithoutLosingAByte)
    {
        constexpr size_t ODD = 7;
        SizedByteRing<ODD> ring;
        uint8_t next_in = 0;
        uint8_t next_out = 0;

        for (uint32_t round = 0; round < 100; round++)
        {
            byte_buffer<ODD> piece;

            for (size_t i = 0; i < 1 + (round % 5); i++)
            {
                piece.append(static_cast<uint8_t>(next_in + i));
            }

            next_in = static_cast<uint8_t>(next_in + ring.append(piece.view()));

            byte_buffer<ODD> out;

            append_pieces(out, ring.pieces(0, 1 + (round % 3)));

            for (size_t i = 0; i < out.length(); i++)
            {
                CHECK_EQUAL(static_cast<uint8_t>(next_out + i), out.view()[i]);
            }

            ring.consume(out.length());
            next_out = static_cast<uint8_t>(next_out + out.length());
            CHECK_EQUAL(static_cast<uint8_t>(next_in - next_out), ring.length());
        }
    }
} // namespace
