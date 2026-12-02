// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "chacha20.h"

namespace minimaltcpip
{
    namespace
    {
        constexpr size_t STATE_WORDS = 16;
        constexpr size_t KEY_WORDS = 8;
        constexpr size_t NONCE_WORDS = 3;
        constexpr uint32_t DOUBLE_ROUNDS = 10;

        using state_type = minstd::array<uint32_t, STATE_WORDS>;

        //  The words of a quarter round: a column of the state, or a diagonal.

        struct quarter
        {
            size_t a_;
            size_t b_;
            size_t c_;
            size_t d_;
        };

        constexpr minstd::array<quarter, 8> QUARTERS = {{{0, 4, 8, 12}, {1, 5, 9, 13}, {2, 6, 10, 14}, {3, 7, 11, 15},
                                                         {0, 5, 10, 15}, {1, 6, 11, 12}, {2, 7, 8, 13}, {3, 4, 9, 14}}};

        constexpr uint32_t rotate_left(uint32_t value, uint32_t bits)
        {
            return (value << bits) | (value >> (32 - bits));
        }

        void quarter_round(state_type &state, const quarter &words)
        {
            uint32_t &a = state[words.a_];
            uint32_t &b = state[words.b_];
            uint32_t &c = state[words.c_];
            uint32_t &d = state[words.d_];

            a += b;
            d = rotate_left(d ^ a, 16);
            c += d;
            b = rotate_left(b ^ c, 12);
            a += b;
            d = rotate_left(d ^ a, 8);
            c += d;
            b = rotate_left(b ^ c, 7);
        }

        template <size_t SIZE>
        uint32_t little_endian_word(const minstd::array<uint8_t, SIZE> &bytes, size_t word)
        {
            const size_t at = word * 4;

            return static_cast<uint32_t>(bytes[at]) | (static_cast<uint32_t>(bytes[at + 1]) << 8) |
                   (static_cast<uint32_t>(bytes[at + 2]) << 16) | (static_cast<uint32_t>(bytes[at + 3]) << 24);
        }
    } // namespace

    chacha20_output chacha20_block(const chacha20_input &input) noexcept
    {
        state_type initial = {0x61707865U, 0x3320646EU, 0x79622D32U, 0x6B206574U};      //  "expand 32-byte k"

        for (size_t i = 0; i < KEY_WORDS; i++)
        {
            initial[4 + i] = little_endian_word(input.key_, i);
        }

        initial[12] = input.counter_;

        for (size_t i = 0; i < NONCE_WORDS; i++)
        {
            initial[13 + i] = little_endian_word(input.nonce_, i);
        }

        state_type state = initial;

        for (uint32_t round = 0; round < DOUBLE_ROUNDS; round++)
        {
            for (const quarter &words : QUARTERS)
            {
                quarter_round(state, words);
            }
        }

        chacha20_output output{};

        for (size_t i = 0; i < STATE_WORDS; i++)
        {
            const uint32_t word = state[i] + initial[i];

            for (size_t byte = 0; byte < 4; byte++)
            {
                output[i * 4 + byte] = static_cast<uint8_t>(word >> (8 * byte));
            }
        }

        return output;
    }
} // namespace minimaltcpip
