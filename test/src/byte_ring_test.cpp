// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "byte_ring.h"
#include "net_bytes.h"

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

    void CheckHeld(const byte_ring<SMALL> &ring, uint8_t first, size_t length)
    {
        const byte_buffer<SMALL> expected = Bytes(first, length);
        const byte_buffer<SMALL> held = ring.copy<SMALL>(0, SMALL);

        CHECK_EQUAL(length, ring.length());
        CHECK_TRUE(held.view() == expected.view());
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(ByteRingPastTheEndTests)
    {};
#pragma GCC diagnostic pop

    TEST(ByteRingPastTheEndTests, BytesPutPastTheEndAreHeldOnlyOnceExtended)
    {
        byte_ring<SMALL> ring;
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
        byte_ring<SMALL> ring;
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
        byte_ring<SMALL> ring;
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
} // namespace
