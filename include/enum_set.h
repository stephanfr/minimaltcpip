// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

namespace minimaltcpip
{
    //  A set of the values of E, each a bit of one WORD.  The enum's values count up from 0.
    //
    //      events.add(completion_event::RECEIVED).contains(completion_event::RECEIVED)

    template <typename E, typename WORD>
    class enum_set
    {
    public:
        constexpr enum_set() noexcept = default;

        constexpr explicit enum_set( WORD bits ) noexcept
            : bits_(bits)
        {
        }

        static constexpr WORD bit( E value ) noexcept
        {
            return static_cast<WORD>(1) << static_cast<uint32_t>(value);
        }

        constexpr enum_set &add( E value ) noexcept
        {
            bits_ |= bit(value);
            return *this;
        }

        constexpr bool contains( E value ) const noexcept
        {
            return (bits_ & bit(value)) != 0;
        }

        constexpr bool empty() const noexcept
        {
            return bits_ == 0;
        }

        //  f(E), in the enum's order.

        template <typename F>
        void for_each( F &&f ) const
        {
            uint32_t value = 0;

            for (WORD left = bits_; left != 0; left >>= 1, value++)
            {
                if ((left & 1) != 0)
                {
                    f(static_cast<E>(value));
                }
            }
        }

        constexpr bool operator==( const enum_set & ) const noexcept = default;

    private:
        WORD        bits_ = 0;
    };
} // namespace minimaltcpip
