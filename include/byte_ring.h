// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include "net_bytes.h"

namespace minimaltcpip
{
    //  Up to CAPACITY bytes held inline, first in, first out, and any of them can be read without taking them out.
    //      What doesn't fit is refused, and every read and write goes through byte_buffer's checks.  Bytes can also be
    //      written into the free space past the end, and added later, until the ring is sealed.
    //
    //      One producer and one consumer may each run on its own task or core, without a lock: the producer calls
    //      append(), put_past_end(), extend() and remaining(), the consumer copy(), consume() and length(), and either
    //      may seal().  Each sees the other's side only grow, so what it reads of it is a safe underestimate.  The
    //      indices are 32-bit atomics, sequentially consistent, so a flag stored by one side after its index is seen by
    //      the other with the index.
    //
    //      byte_ring<16> ring;
    //
    //      const size_t taken = ring.append(data);                     //  the producer: as much of 'data' as fits
    //      const byte_buffer<4> first = ring.copy<4>(0, 4);            //  the consumer: still in the ring
    //      ring.consume(first.length());

    template <size_t CAPACITY>
    class byte_ring
    {
        static_assert((CAPACITY > 0) && (CAPACITY <= (1U << 30)), "indices run over twice the capacity in 32 bits");

    private:
        //  Indices run from 0 to twice the capacity, so a full ring and an empty one differ.

        static constexpr uint32_t SPAN = 2 * static_cast<uint32_t>(CAPACITY);
        static constexpr uint32_t SEALED = 1U << 31;            //  in end_, above every index

        static constexpr uint32_t advanced( uint32_t index, size_t count ) noexcept
        {
            return static_cast<uint32_t>((index + count) % SPAN);
        }

        static constexpr size_t between( uint32_t from, uint32_t to ) noexcept
        {
            return (to + SPAN - from) % SPAN;
        }

    public:
        byte_ring() noexcept
        {
            ring_.append_zeros(CAPACITY);
        }

        size_t length() const noexcept
        {
            return between(load(start_), load(end_) & ~SEALED);
        }

        size_t remaining() const noexcept
        {
            return CAPACITY - length();
        }

        bool sealed() const noexcept
        {
            return (load(end_) & SEALED) != 0;
        }

        //  Nothing more is added once this returns: an append() or extend() racing it either finished first or adds
        //      nothing.

        void seal() noexcept
        {
            __atomic_fetch_or(&end_, SEALED, __ATOMIC_SEQ_CST);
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
            const uint32_t end = load(end_);

            if ((end & SEALED) != 0)
            {
                return 0;
            }

            const size_t free = CAPACITY - between(load(start_), end);
            const size_t room = (offset < free) ? free - offset : 0;
            const size_t count = (bytes.length() < room) ? bytes.length() : room;
            const size_t position = advanced(end, offset) % CAPACITY;
            const size_t before_wrap = (count < CAPACITY - position) ? count : CAPACITY - position;

            ring_.put(position, bytes.first(before_wrap));
            ring_.put(0, bytes.subview(before_wrap, count - before_wrap));

            return count;
        }

        //  Adds the first 'length' bytes past the end, as put_past_end() left them, or as many as fit, and returns how
        //      many that was.

        size_t extend(size_t length) noexcept
        {
            uint32_t end = load(end_);
            size_t count = 0;

            do
            {
                if ((end & SEALED) != 0)
                {
                    return 0;
                }

                const size_t free = CAPACITY - between(load(start_), end);

                count = (length < free) ? length : free;
            } while (!__atomic_compare_exchange_n(&end_, &end, advanced(end, count), false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST));

            return count;
        }

        //  At most 'length' bytes from 'offset', cut off at LENGTH.  They stay in the ring.

        template <size_t LENGTH>
        byte_buffer<LENGTH> copy(size_t offset, size_t length) const noexcept
        {
            byte_buffer<LENGTH> bytes;
            const uint32_t start = load(start_);
            const size_t held = between(start, load(end_) & ~SEALED);

            if (offset < held)
            {
                const size_t available = held - offset;
                const size_t count = (length < available) ? length : available;
                const size_t position = advanced(start, offset) % CAPACITY;
                const size_t before_wrap = (count < CAPACITY - position) ? count : CAPACITY - position;
                const byte_view stored = ring_.view();

                bytes.append(stored.subview(position, before_wrap));
                bytes.append(stored.subview(0, count - before_wrap));
            }

            return bytes;
        }

        //  Takes out the first 'length' bytes, or all of them if there are fewer.

        void consume(size_t length) noexcept
        {
            const size_t held = this->length();

            __atomic_store_n(&start_, advanced(load(start_), (length < held) ? length : held), __ATOMIC_SEQ_CST);
        }

    private:
        byte_buffer<CAPACITY>   ring_;
        uint32_t                start_ = 0;         //  the consumer's
        uint32_t                end_ = 0;           //  the producer's, and SEALED

        static uint32_t load( const uint32_t &index ) noexcept
        {
            return __atomic_load_n(&index, __ATOMIC_SEQ_CST);
        }
    };
} // namespace minimaltcpip
