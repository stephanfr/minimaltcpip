// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

namespace minimaltcpip
{
    //  The indices of a ring of 'capacity' places.  They run from 0 to twice the capacity, so a full ring and an empty
    //      one differ; the place an index names is its remainder by the capacity.

    class ring_indices
    {
    public:
        static constexpr size_t MAX_CAPACITY = size_t{1} << 30;    //  indices run over twice the capacity in 31 bits

        //  A capacity past MAX_CAPACITY counts as MAX_CAPACITY, and 0 as 1.

        explicit constexpr ring_indices( size_t capacity ) noexcept
            : span_(2 * static_cast<uint32_t>((capacity == 0) ? 1 : (capacity < MAX_CAPACITY) ? capacity : MAX_CAPACITY))
        {
        }

        constexpr size_t capacity() const noexcept
        {
            return span_ / 2;
        }

        constexpr uint32_t advanced( uint32_t index, size_t count ) const noexcept
        {
            return static_cast<uint32_t>((index + count) % span_);
        }

        //  How far 'to', the later, is ahead.

        constexpr uint32_t between( uint32_t from, uint32_t to ) const noexcept
        {
            return (to + span_ - from) % span_;
        }

    private:
        uint32_t            span_;
    };
} // namespace minimaltcpip
