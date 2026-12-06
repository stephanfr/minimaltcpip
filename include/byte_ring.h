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
    //      What doesn't fit is refused, and every read and write goes through byte_buffer's checks.  Single-threaded.
    //
    //      byte_ring<16> ring;
    //
    //      const size_t taken = ring.append(data);                     //  as much of 'data' as fits
    //      const byte_buffer<4> first = ring.copy<4>(0, 4);            //  still in the ring
    //      ring.consume(first.length());

    template <size_t CAPACITY>
    class byte_ring
    {
        static_assert(CAPACITY > 0);

    public:
        byte_ring() noexcept
        {
            ring_.append_zeros(CAPACITY);
        }

        size_t length() const noexcept
        {
            return length_;
        }

        size_t remaining() const noexcept
        {
            return CAPACITY - length_;
        }

        //  Adds as much of 'bytes' as fits, and returns how much that was.

        size_t append(byte_view bytes) noexcept
        {
            const size_t count = (bytes.length() < remaining()) ? bytes.length() : remaining();
            const size_t end = (start_ + length_) % CAPACITY;
            const size_t before_wrap = (count < CAPACITY - end) ? count : CAPACITY - end;

            ring_.put(end, bytes.first(before_wrap));
            ring_.put(0, bytes.subview(before_wrap, count - before_wrap));
            length_ += count;

            return count;
        }

        //  At most 'length' bytes from 'offset', cut off at LENGTH.  They stay in the ring.

        template <size_t LENGTH>
        byte_buffer<LENGTH> copy(size_t offset, size_t length) const noexcept
        {
            byte_buffer<LENGTH> bytes;

            if (offset < length_)
            {
                const size_t available = length_ - offset;
                const size_t count = (length < available) ? length : available;
                const size_t position = (start_ + offset) % CAPACITY;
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
            const size_t count = (length < length_) ? length : length_;

            start_ = (start_ + count) % CAPACITY;
            length_ -= count;
        }

    private:
        byte_buffer<CAPACITY>   ring_;
        size_t                  start_ = 0;
        size_t                  length_ = 0;
    };
} // namespace minimaltcpip
