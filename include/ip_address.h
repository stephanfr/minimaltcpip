// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <optional>
#include <result>
#include <string_view>

#include "ipv4_address.h"
#include "ipv6_address.h"

namespace minimaltcpip
{
    enum class ip_family : uint8_t
    {
        IPV4 = 0,
        IPV6,
    };

    //  An IPv4 or an IPv6 address.  Either becomes one by itself, and it becomes neither by itself.  Addresses of
    //      different families are never equal, an IPv4-mapped one included.
    //
    //      const ip_address server = ipv4_address(10, 0, 2, 2);
    //
    //      if (const minstd::optional<ipv4_address> address = server.as_ipv4())
    //      {
    //          ...  *address
    //      }

    class ip_address
    {
    public:
        static constexpr size_t STRING_LENGTH = ipv6_address::STRING_LENGTH;

        using string_type = minstd::fixed_string<STRING_LENGTH>;

        using parse_result = minstd::value_result<minstd::simple_success_or_failure, ip_address>;

        //  IPv4's unspecified address.

        constexpr ip_address() noexcept
            : ip_address(ipv4_address())
        {
        }

        constexpr ip_address(const ipv4_address &address) noexcept
            : ipv4_(address),
              family_(ip_family::IPV4)
        {
        }

        constexpr ip_address(const ipv6_address &address) noexcept
            : ipv6_(address),
              family_(ip_family::IPV6)
        {
        }

        //  What either family's from_string() accepts.

        static parse_result from_string(minstd::string_view text) noexcept;

        constexpr ip_family family() const noexcept
        {
            return family_;
        }

        constexpr bool is_ipv4() const noexcept
        {
            return family_ == ip_family::IPV4;
        }

        constexpr bool is_ipv6() const noexcept
        {
            return family_ == ip_family::IPV6;
        }

        constexpr minstd::optional<ipv4_address> as_ipv4() const noexcept
        {
            return is_ipv4() ? minstd::optional<ipv4_address>(ipv4_) : minstd::optional<ipv4_address>();
        }

        constexpr minstd::optional<ipv6_address> as_ipv6() const noexcept
        {
            return is_ipv6() ? minstd::optional<ipv6_address>(ipv6_) : minstd::optional<ipv6_address>();
        }

        constexpr bool is_unspecified() const noexcept
        {
            return is_ipv4() ? ipv4_.is_unspecified() : ipv6_.is_unspecified();
        }

        constexpr bool is_multicast() const noexcept
        {
            return is_ipv4() ? ipv4_.is_multicast() : ipv6_.is_multicast();
        }

        //  One a single host can have, as its family says.

        constexpr bool is_assignable_host() const noexcept
        {
            return is_ipv4() ? ipv4_.is_assignable_host() : ipv6_.is_assignable_host();
        }

        constexpr bool operator==(const ip_address &other) const noexcept
        {
            return (family_ == other.family_) && (is_ipv4() ? (ipv4_ == other.ipv4_) : (ipv6_ == other.ipv6_));
        }

        string_type to_string() const noexcept;

    private:
        //  family_ says which.

        union
        {
            ipv4_address ipv4_;
            ipv6_address ipv6_;
        };

        ip_family family_;
    };

    static_assert(sizeof(ip_address) == 20);
} // namespace minimaltcpip
