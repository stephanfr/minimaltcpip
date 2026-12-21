// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "ipv4_address.h"

#include "text_cursor.h"

namespace minimaltcpip
{
    namespace
    {
        void append_decimal(ipv4_address::string_type &text, uint32_t value)
        {
            if (value >= 100)
            {
                text += static_cast<char>('0' + value / 100);
            }

            if (value >= 10)
            {
                text += static_cast<char>('0' + (value / 10) % 10);
            }

            text += static_cast<char>('0' + value % 10);
        }
    } // namespace

    ipv4_address::parse_result ipv4_address::from_string(minstd::string_view text) noexcept
    {
        text_cursor cursor(text);
        const parse_result parsed = cursor.dotted();

        if (!parsed || !cursor.at_end())
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        return parsed;
    }

    ipv4_address::prefix_parse_result ipv4_address::from_prefix_string(minstd::string_view text) noexcept
    {
        text_cursor cursor(text);
        const parse_result parsed = cursor.dotted();

        if (!parsed || !cursor.take('/'))
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        const auto length = cursor.decimal(32);

        if (!length || !cursor.at_end())
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        return ipv4_prefix{*parsed, *length};
    }

    ipv4_address::string_type ipv4_address::to_string() const noexcept
    {
        string_type text;

        for (int shift = 24; shift >= 0; shift -= 8)
        {
            append_decimal(text, (value_ >> shift) & 0xFF);

            if (shift > 0)
            {
                text += '.';
            }
        }

        return string_type(text);
    }
} // namespace minimaltcpip
