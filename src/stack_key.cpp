// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "stack_key.h"

namespace minimaltcpip
{
    stack_key::parse_result stack_key::from_bytes(byte_view bytes) noexcept
    {
        if (bytes.length() != LENGTH)
        {
            return minstd::unexpected(parse_result_code::WRONG_LENGTH);
        }

        stack_key key;
        uint8_t any_set = 0;

        for (size_t i = 0; i < LENGTH; i++)
        {
            key.bytes_[i] = bytes[i];
            any_set |= bytes[i];
        }

        if (any_set == 0)
        {
            return minstd::unexpected(parse_result_code::ALL_ZERO);
        }

        return key;
    }

    minstd::string_view stack_key::to_string(parse_result_code code) noexcept
    {
        switch (code)
        {
        case parse_result_code::SUCCESS:
            return "success";
        case parse_result_code::WRONG_LENGTH:
            return "wrong length";
        case parse_result_code::ALL_ZERO:
            return "all zero";
        }

        return "unknown";
    }
} // namespace minimaltcpip
