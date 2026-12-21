// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "ip_address.h"

namespace minimaltcpip
{
    ip_address::parse_result ip_address::from_string(minstd::string_view text) noexcept
    {
        if (const ipv4_address::parse_result ipv4 = ipv4_address::from_string(text))
        {
            return ip_address(*ipv4);
        }

        if (const ipv6_address::parse_result ipv6 = ipv6_address::from_string(text))
        {
            return ip_address(*ipv6);
        }

        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
    }

    ip_address::string_type ip_address::to_string() const noexcept
    {
        return is_ipv4() ? string_type(ipv4_.to_string()) : string_type(ipv6_.to_string());
    }
} // namespace minimaltcpip
