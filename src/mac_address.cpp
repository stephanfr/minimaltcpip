// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "mac_address.h"

namespace minimaltcpip
{
    namespace
    {
        int hex_digit_value(char c)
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
    } // namespace

    constinit const mac_address mac_address::NULL_ADDRESS;

    mac_address::parse_result mac_address::from_string(minstd::string_view text) noexcept
    {
        //  "xx:" five times, then "xx".

        if (text.length() != STRING_LENGTH)
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        minstd::array<uint8_t, LENGTH> parsed{};

        for (size_t i = 0; i < LENGTH; i++)
        {
            const size_t at = i * 3;
            const int high = hex_digit_value(text[at]);
            const int low = hex_digit_value(text[at + 1]);

            if ((high < 0) || (low < 0) || ((i < LENGTH - 1) && (text[at + 2] != ':')))
            {
                return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
            }

            parsed[i] = static_cast<uint8_t>((high << 4) | low);
        }

        return mac_address(parsed);
    }

    mac_address::string_type mac_address::to_string() const noexcept
    {
        static constexpr minstd::array<char, 16> HEX_DIGITS = {'0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'};

        string_type text;

        for (size_t i = 0; i < LENGTH; i++)
        {
            if (i > 0)
            {
                text += ':';
            }

            text += HEX_DIGITS[ip_address_[i] >> 4];
            text += HEX_DIGITS[ip_address_[i] & 0x0F];
        }

        return string_type(text);
    }
} // namespace minimaltcpip

namespace FMT_FORMATTERS_NAMESPACE
{
    template <>
    void fmt_arg_base<const minimaltcpip::mac_address &>::AppendInternal(minstd::string &buffer, const ::MINIMAL_STD_NAMESPACE::arg_format_options &format_options) const
    {
        const minimaltcpip::mac_address::string_type text = value_.to_string();

        FormattedStringAppend(buffer, text.data(), text.length(), format_options);
    }
}
