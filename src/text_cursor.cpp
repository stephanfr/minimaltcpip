// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "text_cursor.h"

#include "hex_digits.h"

namespace minimaltcpip
{
    text_cursor::number_result text_cursor::decimal(uint32_t maximum) noexcept
    {
        const bool starts_with_zero = (peek() == '0');
        uint32_t value = 0;
        uint32_t digits = 0;

        while ((peek() >= '0') && (peek() <= '9'))
        {
            if (++digits > 3)
            {
                return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
            }

            value = value * 10 + static_cast<uint32_t>(peek() - '0');
            position_++;
        }

        if ((digits == 0) || (starts_with_zero && (digits > 1)) || (value > maximum))
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        return value;
    }

    text_cursor::number_result text_cursor::hexadecimal(uint32_t most_digits) noexcept
    {
        uint32_t value = 0;
        uint32_t digits = 0;

        for (int digit = hex_digit_value(peek()); digit >= 0; digit = hex_digit_value(peek()))
        {
            if (++digits > most_digits)
            {
                return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
            }

            value = (value << 4) | static_cast<uint32_t>(digit);
            position_++;
        }

        if (digits == 0)
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        return value;
    }

    ipv4_address::parse_result text_cursor::dotted() noexcept
    {
        uint32_t value = 0;

        for (uint32_t part = 0; part < 4; part++)
        {
            if ((part > 0) && !take('.'))
            {
                return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
            }

            const number_result byte = decimal(255);

            if (!byte)
            {
                return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
            }

            value = (value << 8) | *byte;
        }

        return ipv4_address(value);
    }
} // namespace minimaltcpip
