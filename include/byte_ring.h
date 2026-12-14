// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <algorithm>
#include <array>
#include <atomic>

#include "net_bytes.h"
#include "ring_indices.h"

namespace minimaltcpip
{
    //  Up to CAPACITY bytes held inline, first in, first out, and any of them can be read without taking them out.
    //      What doesn't fit is refused.  Bytes can also be written into the free space past the end, and added later,
    //      until the ring is sealed.
    //
    //      One producer and one consumer may each run on its own task or core, without a lock: the producer calls
    //      append(), put_past_end(), extend() and remaining(), the consumer the rest, and either may seal().  Each sees the other's side only grow, so what it reads of it is a safe underestimate.  The
    //      indices are 32-bit atomics, sequentially consistent, so a flag stored by one side after its index is seen by
    //      the other with the index.
    //
    //      byte_ring<16> ring;
    //
    //      const size_t taken = ring.append(data);                     //  the producer: as much of 'data' as fits
    //      const byte_pieces first = ring.pieces(0, 4);                //  the consumer: still in the ring
    //      ring.consume(first.length());
    //
    //      A consumer that only reads in order can use next() and unread() instead of pieces(), consume() and length().

    template <size_t CAPACITY>
    class byte_ring
    {
    private:
        using indices = ring_indices<CAPACITY>;

        static constexpr uint32_t SEALED = 1U << 31;            //  in end_, above every index

    public:
        //  The storage isn't cleared, as it can be large: only what was written is ever read.

        byte_ring() noexcept
        {
        }

        size_t length() const noexcept
        {
            return indices::between(start_.load(), end_.load() & ~SEALED);
        }

        size_t remaining() const noexcept
        {
            return CAPACITY - length();
        }

        bool sealed() const noexcept
        {
            return (end_.load() & SEALED) != 0;
        }

        //  Nothing more is added once this returns: an append() or extend() racing it either finished first or adds
        //      nothing.

        void seal() noexcept
        {
            end_.fetch_or(SEALED);
        }

        //  Adds as much of 'bytes' as fits, and returns how much that was.

        size_t append(byte_view bytes) noexcept
        {
            return extend(put_past_end(0, bytes));
        }

        //  Writes as much of 'bytes' as fits into the free space from 'offset' past the end, without adding it, and
        //      returns how much that was.  What was written there before is overwritten.

        size_t put_past_end(size_t offset, byte_view bytes) noexcept
        {
            const uint32_t end = end_.load();

            if ((end & SEALED) != 0)
            {
                return 0;
            }

            const size_t free = CAPACITY - indices::between(start_.load(), end);
            const size_t room = (offset < free) ? free - offset : 0;
            const size_t count = minstd::min(bytes.length(), room);
            const size_t position = indices::advanced(end, offset) % CAPACITY;
            const size_t before_wrap = minstd::min(count, CAPACITY - position);

            store(position, bytes.first(before_wrap));
            store(0, bytes.subview(before_wrap, count - before_wrap));

            return count;
        }

        //  Adds the first 'length' bytes past the end, as put_past_end() left them, or as many as fit, and returns how
        //      many that was.

        size_t extend(size_t length) noexcept
        {
            uint32_t end = end_.load();
            size_t count = 0;

            do
            {
                if ((end & SEALED) != 0)
                {
                    return 0;
                }

                const size_t free = CAPACITY - indices::between(start_.load(), end);

                count = minstd::min(length, free);
            } while (!end_.compare_exchange_strong(end, indices::advanced(end, count), minstd::memory_order_seq_cst, minstd::memory_order_seq_cst));

            return count;
        }

        //  At most 'length' bytes from 'offset', where they lie until consumed.

        byte_pieces pieces(size_t offset, size_t length) const noexcept
        {
            const uint32_t start = start_.load();
            const size_t held = indices::between(start, end_.load() & ~SEALED);

            if (offset >= held)
            {
                return byte_pieces();
            }

            const size_t available = held - offset;
            const size_t count = minstd::min(length, available);
            const size_t position = indices::advanced(start, offset) % CAPACITY;
            const byte_view before_wrap = byte_view(ring_).subview(position, count);

            return byte_pieces(before_wrap, byte_view(ring_).first(count - before_wrap.length()));
        }

        //  Takes out the first 'length' bytes, or all of them if there are fewer.

        void consume(size_t length) noexcept
        {
            const size_t held = this->length();

            start_.store(indices::advanced(start_.load(), minstd::min(length, held)));
        }

        //  What next() hasn't given.

        size_t unread() const noexcept
        {
            return indices::between(read_.load(), end_.load() & ~SEALED);
        }

        //  Takes out what the last next() gave, then gives the oldest bytes left, where they lie: up to 'most', and no
        //      further than the wrap.

        byte_view next(size_t most) noexcept
        {
            const uint32_t read = read_.load();

            start_.store(read);

            const size_t held = indices::between(read, end_.load() & ~SEALED);
            const byte_view bytes = byte_view(ring_).subview(read % CAPACITY, minstd::min(most, held));

            read_.store(indices::advanced(read, bytes.length()));

            return bytes;
        }

    private:
        minstd::atomic<uint32_t>            start_{0};          //  the consumer's
        minstd::atomic<uint32_t>            read_{0};           //  the consumer's: where next() goes on
        minstd::atomic<uint32_t>            end_{0};            //  the producer's, and SEALED
        minstd::array<uint8_t, CAPACITY>    ring_;

        //  Within the ring: put_past_end() has cut 'bytes' to fit.

        void store( size_t position, byte_view bytes ) noexcept
        {
            if (!bytes.empty())
            {
                memcpy(ring_.data() + position, bytes.data(), bytes.length());
            }
        }
    };
} // namespace minimaltcpip
