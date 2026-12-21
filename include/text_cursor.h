// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <result>
#include <string_view>

#include "ipv4_address.h"

namespace minimaltcpip
{
    //  Reads an address's text left to right; past the end it sees NULs.  A read that fails may have moved it: to try
    //      one, read with a copy.

    class text_cursor
    {
    public:
        using number_result = minstd::value_result<minstd::simple_success_or_failure, uint32_t>;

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

        number_result decimal(uint32_t maximum) noexcept;

        //  One to 'most_digits' hex digits of either case, at most eight; leading zeros count.

        number_result hexadecimal(uint32_t most_digits) noexcept;

        //  An IPv4 address's four decimals.  What follows them is left.

        ipv4_address::parse_result dotted() noexcept;

    private:
        minstd::string_view text_;
        size_t position_ = 0;
    };
} // namespace minimaltcpip
