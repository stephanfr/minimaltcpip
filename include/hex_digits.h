// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

namespace minimaltcpip
{
    //  -1 for a character that isn't a hex digit.

    constexpr int hex_digit_value(char c) noexcept
    {
        if ((c >= '0') && (c <= '9'))
        {
            return c - '0';
        }

        if ((c >= 'a') && (c <= 'f'))
        {
            return c - 'a' + 10;
        }

        if ((c >= 'A') && (c <= 'F'))
        {
            return c - 'A' + 10;
        }

        return -1;
    }

    //  Lower case, of the low four bits.

    constexpr char hex_digit_for(uint32_t value) noexcept
    {
        const uint32_t digit = value & 0x0F;

        return static_cast<char>((digit < 10) ? ('0' + digit) : ('a' + digit - 10));
    }
} // namespace minimaltcpip
