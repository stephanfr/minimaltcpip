// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

namespace minimaltcpip
{
    //  The indices of a ring of CAPACITY places.  They run from 0 to twice the capacity, so a full ring and an empty one
    //      differ; the place an index names is its remainder by CAPACITY.

    template <size_t CAPACITY>
    struct ring_indices
    {
        static_assert((CAPACITY > 0) && (CAPACITY <= (1U << 30)), "indices run over twice the capacity in 31 bits");

        static constexpr uint32_t SPAN = 2 * static_cast<uint32_t>(CAPACITY);

        static constexpr uint32_t advanced( uint32_t index, size_t count ) noexcept
        {
            return static_cast<uint32_t>((index + count) % SPAN);
        }

        //  How far 'to', the later, is ahead.

        static constexpr uint32_t between( uint32_t from, uint32_t to ) noexcept
        {
            return (to + SPAN - from) % SPAN;
        }
    };
} // namespace minimaltcpip
