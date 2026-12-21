// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "ipv6_address.h"

#include <optional>

#include "hex_digits.h"
#include "ipv4_address.h"
#include "text_cursor.h"

namespace minimaltcpip
{
    namespace
    {
        //  The address at the cursor.  What follows it is left.

        ipv6_address::parse_result address_at(text_cursor &cursor) noexcept
        {
            constexpr size_t GROUPS = ipv6_address::GROUPS;
            const ipv6_address::parse_result malformed = minstd::unexpected(minstd::simple_success_or_failure::FAILURE);

            minstd::array<uint16_t, GROUPS> groups{};
            size_t count = 0;
            minstd::optional<size_t> gap;       //  how many groups come before the "::"
            bool group_expected = true;

            if (cursor.take(':'))
            {
                if (!cursor.take(':'))
                {
                    return malformed;
                }

                gap = 0;
                group_expected = false;
            }

            while ((count < GROUPS) && (hex_digit_value(cursor.peek()) >= 0))
            {
                //  A dotted decimal is the last two groups.

                if (count + 2 <= GROUPS)
                {
                    text_cursor ahead = cursor;

                    if (const ipv4_address::parse_result dotted = ahead.dotted())
                    {
                        cursor = ahead;
                        groups[count++] = static_cast<uint16_t>(dotted->value() >> 16);
                        groups[count++] = static_cast<uint16_t>(dotted->value());
                        group_expected = false;
                        break;
                    }
                }

                const text_cursor::number_result group = cursor.hexadecimal(4);

                if (!group)
                {
                    return malformed;
                }

                groups[count++] = static_cast<uint16_t>(*group);
                group_expected = false;

                if (!cursor.take(':'))
                {
                    break;
                }

                if (!cursor.take(':'))
                {
                    group_expected = true;
                }
                else if (gap)
                {
                    return malformed;
                }
                else
                {
                    gap = count;
                }
            }

            //  A "::" stands for at least one group.

            if (group_expected || (gap ? (count == GROUPS) : (count != GROUPS)))
            {
                return malformed;
            }

            if (gap)
            {
                const size_t after = count - *gap;

                for (size_t i = 1; i <= after; i++)
                {
                    groups[GROUPS - i] = groups[count - i];
                }

                for (size_t i = *gap; i < GROUPS - after; i++)
                {
                    groups[i] = 0;
                }
            }

            return ipv6_address(groups[0], groups[1], groups[2], groups[3], groups[4], groups[5], groups[6], groups[7]);
        }

        struct group_run
        {
            size_t begin_ = 0;
            size_t length_ = 0;
        };

        //  The first of the longest runs of zero groups.

        group_run longest_zero_run(const ipv6_address &address) noexcept
        {
            group_run longest;
            group_run current;

            for (size_t i = 0; i < ipv6_address::GROUPS; i++)
            {
                if (address.group(i) != 0)
                {
                    current = {.begin_ = i + 1, .length_ = 0};
                    continue;
                }

                current.length_++;

                if (current.length_ > longest.length_)
                {
                    longest = current;
                }
            }

            return longest;
        }

        void append_group(ipv6_address::string_type &text, uint32_t group)
        {
            for (uint32_t shift = 12; shift > 0; shift -= 4)
            {
                if ((group >> shift) != 0)
                {
                    text += hex_digit_for(group >> shift);
                }
            }

            text += hex_digit_for(group);
        }
    } // namespace

    ipv6_address::parse_result ipv6_address::from_string(minstd::string_view text) noexcept
    {
        text_cursor cursor(text);
        const parse_result parsed = address_at(cursor);

        if (!parsed || !cursor.at_end())
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        return parsed;
    }

    ipv6_address::prefix_parse_result ipv6_address::from_prefix_string(minstd::string_view text) noexcept
    {
        text_cursor cursor(text);
        const parse_result parsed = address_at(cursor);

        if (!parsed || !cursor.take('/'))
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        const text_cursor::number_result length = cursor.decimal(BITS);

        if (!length || !cursor.at_end())
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        return ipv6_prefix{*parsed, *length};
    }

    ipv6_address::string_type ipv6_address::to_string() const noexcept
    {
        string_type text;

        if (is_ipv4_mapped())
        {
            const ipv4_address mapped(bytes_[12], bytes_[13], bytes_[14], bytes_[15]);

            text = "::ffff:";
            text += mapped.to_string();

            return string_type(text);
        }

        const group_run zeros = longest_zero_run(*this);
        const bool shortened = zeros.length_ >= 2;

        for (size_t i = 0; i < GROUPS; i++)
        {
            if (shortened && (i == zeros.begin_))
            {
                text += "::";
                i += zeros.length_ - 1;
                continue;
            }

            if ((i > 0) && !(shortened && (i == zeros.begin_ + zeros.length_)))
            {
                text += ':';
            }

            append_group(text, group(i));
        }

        return string_type(text);
    }
} // namespace minimaltcpip
