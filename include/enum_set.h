// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>

namespace minimaltcpip
{
    //  A set of the values of E, each a bit of one of its WORDS.  The enum's values count up from 0, to below CAPACITY.
    //
    //      events.add(completion_event::RECEIVED).contains(completion_event::RECEIVED)

    template <typename E, typename WORD, size_t WORDS = 1>
    class enum_set
    {
    private:
        static constexpr uint32_t WORD_BITS = sizeof(WORD) * 8;

    public:
        static constexpr uint32_t CAPACITY = WORD_BITS * WORDS;

        constexpr enum_set() noexcept = default;

        //  A set of one word can be made of its bits, and taken as them, to be kept in an atomic.

        constexpr explicit enum_set( WORD bits ) noexcept
            requires (WORDS == 1)
            : words_{bits}
        {
        }

        static constexpr WORD bit( E value ) noexcept
            requires (WORDS == 1)
        {
            return bit_in_word(value);
        }

        constexpr enum_set &add( E value ) noexcept
        {
            words_[word_of(value)] |= bit_in_word(value);
            return *this;
        }

        constexpr bool contains( E value ) const noexcept
        {
            return (words_[word_of(value)] & bit_in_word(value)) != 0;
        }

        constexpr bool empty() const noexcept
        {
            return *this == enum_set();
        }

        //  f(E), in the enum's order.

        template <typename F>
        void for_each( F &&f ) const
        {
            for (size_t word = 0; word < WORDS; word++)
            {
                uint32_t value = static_cast<uint32_t>(word) * WORD_BITS;

                for (WORD left = words_[word]; left != 0; left >>= 1, value++)
                {
                    if ((left & 1) != 0)
                    {
                        f(static_cast<E>(value));
                    }
                }
            }
        }

        constexpr bool operator==( const enum_set &other ) const noexcept
        {
            for (size_t word = 0; word < WORDS; word++)
            {
                if (words_[word] != other.words_[word])
                {
                    return false;
                }
            }

            return true;
        }

    private:
        minstd::array<WORD, WORDS>        words_{};

        static constexpr size_t word_of( E value ) noexcept
        {
            return static_cast<uint32_t>(value) / WORD_BITS;
        }

        static constexpr WORD bit_in_word( E value ) noexcept
        {
            return static_cast<WORD>(1) << (static_cast<uint32_t>(value) % WORD_BITS);
        }
    };
} // namespace minimaltcpip
