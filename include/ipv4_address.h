// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <fixed_string>
#include <result>
#include <string_view>

namespace minimaltcpip
{
    struct ipv4_prefix;

    //  An IPv4 address, held in host order: 10.0.2.15 is 0x0A00020F.

    class ipv4_address
    {
    public:

        static constexpr size_t STRING_LENGTH = 15; //  "255.255.255.255"
        static constexpr uint32_t MAX_BROADCAST_PREFIX = 30; //  the longest whose subnet has its own address and a broadcast

        using string_type = minstd::fixed_string<STRING_LENGTH>;

        using parse_result = minstd::value_result<minstd::simple_success_or_failure, ipv4_address>;
        using prefix_parse_result = minstd::value_result<minstd::simple_success_or_failure, ipv4_prefix>;

        constexpr ipv4_address() noexcept
            : value_(0)
        {}

        constexpr explicit ipv4_address(uint32_t value) noexcept
            : value_(value)
        {}

        constexpr ipv4_address(uint8_t a, uint8_t b, uint8_t c, uint8_t d) noexcept
            : value_((static_cast<uint32_t>(a) << 24) | (static_cast<uint32_t>(b) << 16) | (static_cast<uint32_t>(c) << 8) | d)
        {}

        static constexpr ipv4_address broadcast() noexcept
        {
            return ipv4_address(0xFFFFFFFFU);
        }

        static constexpr ipv4_address loopback() noexcept
        {
            return ipv4_address(127, 0, 0, 1);
        }

        static constexpr ipv4_address netmask(uint32_t prefix_length) noexcept
        {
            return ipv4_address((prefix_length == 0) ? 0 : (prefix_length >= 32) ? 0xFFFFFFFFU : ~((1U << (32 - prefix_length)) - 1));
        }

        //  Dotted decimal, exactly four parts of 0-255 with nothing after them, and no leading zeros, which some parsers
        //      read as octal.

        static parse_result from_string(minstd::string_view text) noexcept;

        //  "a.b.c.d/n" with n of 0-32, and no leading zeros.

        static prefix_parse_result from_prefix_string(minstd::string_view text) noexcept;

        constexpr uint32_t value() const noexcept
        {
            return value_;
        }

        constexpr bool is_unspecified() const noexcept
        {
            return value_ == 0;
        }

        constexpr bool is_broadcast() const noexcept
        {
            return value_ == 0xFFFFFFFFU;
        }

        constexpr bool is_multicast() const noexcept
        {
            return (value_ >> 28) == 0xE;
        }

        //  One a single host can have (RFC 1122 3.2.1.3 and 3.2.2): not in 0.0.0.0/8, loopback or multicast, nor in class
        //      E, which the limited broadcast is in.  Whether it is a subnet's own address or broadcast depends on the
        //      prefix: is_network_or_broadcast_of() tells.

        constexpr bool is_assignable_host() const noexcept
        {
            const uint32_t first = value_ >> 24;

            return (first != 0) && (first != 127) && (first < 224);
        }

        constexpr bool in_subnet(ipv4_address network, uint32_t prefix_length) const noexcept
        {
            return ((value_ ^ network.value_) & netmask(prefix_length).value_) == 0;
        }

        constexpr ipv4_address network(uint32_t prefix_length) const noexcept
        {
            return ipv4_address(value_ & netmask(prefix_length).value_);
        }

        constexpr ipv4_address subnet_broadcast(uint32_t prefix_length) const noexcept
        {
            return ipv4_address(value_ | ~netmask(prefix_length).value_);
        }

        //  The directed broadcast of the subnet 'host' is on.  A /31 has none, both its addresses being hosts (RFC 3021),
        //      and nor has a /32.

        constexpr bool is_subnet_broadcast_of(ipv4_address host, uint32_t prefix_length) const noexcept
        {
            return (prefix_length <= MAX_BROADCAST_PREFIX) && (*this == host.subnet_broadcast(prefix_length));
        }

        //  The subnet's own address or its directed broadcast, which no host on it may have; neither exists in a /31 or
        //      a /32.

        constexpr bool is_network_or_broadcast_of(ipv4_address host, uint32_t prefix_length) const noexcept
        {
            return is_subnet_broadcast_of(host, prefix_length) || ((prefix_length <= MAX_BROADCAST_PREFIX) && (*this == host.network(prefix_length)));
        }

        //  A host other than 'host', on its subnet or off it.

        constexpr bool is_another_host_from(ipv4_address host, uint32_t prefix_length) const noexcept
        {
            return is_assignable_host() && (*this != host) && !is_network_or_broadcast_of(host, prefix_length);
        }

        //  A next hop 'host' can use: another host on its subnet, or for a /32, whose one address is the host's own, any
        //      other host, reached as a neighbour though off the subnet.

        constexpr bool is_gateway_for(ipv4_address host, uint32_t prefix_length) const noexcept
        {
            return is_another_host_from(host, prefix_length) && ((prefix_length == 32) || in_subnet(host, prefix_length));
        }

        constexpr bool operator==(const ipv4_address &other) const noexcept
        {
            return value_ == other.value_;
        }

        string_type to_string() const noexcept;

    private:
        uint32_t value_;
    };

    struct ipv4_prefix
    {
        ipv4_address ip_address_;
        uint32_t length_;
    };
} // namespace minimaltcpip
