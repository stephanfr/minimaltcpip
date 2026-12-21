// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include <array>

#include "net_bytes.h"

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

    //  A keyed hash of up to 16 bytes, which take the place of the counter and the nonce.  A shorter one is as if filled up
    //      with zeros.

    using chacha20_data = byte_buffer<16>;

    chacha20_output chacha20_block( const minstd::array<uint8_t, 32> &key, const chacha20_data &data ) noexcept;
} // namespace minimaltcpip
