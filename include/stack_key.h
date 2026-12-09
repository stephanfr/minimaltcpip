// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <result>
#include <string_view>

#include "net_bytes.h"

namespace minimaltcpip
{
    //  The random value a network_stack is created with.  Everything it must keep hard to guess comes from this, so it
    //      is only as good as where its bytes come from: use a secure source, and new bytes at every start.

    class stack_key
    {
    public:
        static constexpr size_t LENGTH = 32;

        using bytes_type = minstd::array<uint8_t, LENGTH>;

        enum class parse_result_code : uint32_t
        {
            SUCCESS = 0,
            WRONG_LENGTH,
            ALL_ZERO,           //  as from a source that failed
        };

        using parse_result = minstd::value_result<parse_result_code, stack_key>;

        static parse_result from_bytes( byte_view bytes ) noexcept;

        static minstd::string_view to_string( parse_result_code code ) noexcept;

        const bytes_type &bytes() const noexcept
        {
            return bytes_;
        }

    private:
        stack_key() noexcept = default;

        bytes_type          bytes_{};
    };
} // namespace minimaltcpip
