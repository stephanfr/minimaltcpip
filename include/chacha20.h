// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>

namespace minimaltcpip
{
    struct chacha20_input
    {
        minstd::array<uint8_t, 32>          key_{};
        uint32_t                            counter_ = 0;
        minstd::array<uint8_t, 12>          nonce_{};
    };

    using chacha20_output = minstd::array<uint8_t, 64>;

    //  The ChaCha20 block function (RFC 8439 2.3).

    chacha20_output chacha20_block( const chacha20_input &input ) noexcept;
} // namespace minimaltcpip
