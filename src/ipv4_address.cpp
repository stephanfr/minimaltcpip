// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "ipv4_address.h"

namespace minimaltcpip
{
    namespace
    {
        //  Reads text left to right; past the end it sees NULs.

        class text_cursor
        {
        public:
            explicit text_cursor(minstd::string_view text) noexcept
                : text_(text)
            {
            }

            char peek() const noexcept
            {
                return text_[position_];
            }

            bool take(char expected) noexcept
            {
                if ((position_ < text_.length()) && (text_[position_] == expected))
                {
                    position_++;
                    return true;
                }

                return false;
            }

            bool at_end() const noexcept
            {
                return position_ >= text_.length();
            }

            //  A decimal of 0-'maximum', at most three digits, with no leading zero.

            minstd::value_result<minstd::simple_success_or_failure, uint32_t> decimal(uint32_t maximum) noexcept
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

            ipv4_address::parse_result dotted() noexcept
            {
                uint32_t value = 0;

                for (uint32_t part = 0; part < 4; part++)
                {
                    if ((part > 0) && !take('.'))
                    {
                        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
                    }

                    const auto byte = decimal(255);

                    if (!byte)
                    {
                        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
                    }

                    value = (value << 8) | *byte;
                }

                return ipv4_address(value);
            }

        private:
            minstd::string_view text_;
            size_t position_ = 0;
        };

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
