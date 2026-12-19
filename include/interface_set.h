// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include "network_stack_limits.h"

namespace minimaltcpip
{
    //  Attached interfaces by their place in the stack's table.  every() also holds those attached later.

    class interface_set
    {
    public:
        static_assert(network_stack_limits::MAX_NETWORK_INTERFACES <= 32, "a bit for each interface");

        constexpr interface_set() noexcept = default;

        static constexpr interface_set every() noexcept
        {
            interface_set all;

            all.every_ = true;

            return all;
        }

        static constexpr interface_set only( uint32_t index ) noexcept
        {
            return interface_set().with(index);
        }

        constexpr interface_set with( uint32_t index ) const noexcept
        {
            interface_set more = *this;

            more.bits_ |= every_ ? 0 : (1U << index);

            return more;
        }

        //  every() stays every().

        constexpr interface_set without( uint32_t index ) const noexcept
        {
            interface_set fewer = *this;

            fewer.bits_ &= ~(1U << index);

            return fewer;
        }

        constexpr bool contains( uint32_t index ) const noexcept
        {
            return every_ || ((bits_ & (1U << index)) != 0);
        }

        constexpr bool intersects( const interface_set &other ) const noexcept
        {
            return (every_ && (other.every_ || (other.bits_ != 0))) || (other.every_ && (bits_ != 0)) || ((bits_ & other.bits_) != 0);
        }

        constexpr bool is_every() const noexcept
        {
            return every_;
        }

        //  How many it holds, every() more than any other.

        constexpr uint32_t breadth() const noexcept
        {
            return every_ ? 33 : static_cast<uint32_t>(__builtin_popcount(bits_));
        }

        constexpr bool operator==( const interface_set & ) const noexcept = default;

    private:
        uint32_t        bits_ = 0;
        bool            every_ = false;
    };
} // namespace minimaltcpip
