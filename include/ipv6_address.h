// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <fixed_string>
#include <result>
#include <string_view>

#include "mac_address.h"
#include "net_bytes.h"

namespace minimaltcpip
{
    struct ipv6_prefix;

    //  An IPv6 address (RFC 4291), held as on the wire.  A link-local one means a different host on each link, and
    //      doesn't say which link.

    class ipv6_address
    {
    public:
        static constexpr size_t LENGTH = 16;
        static constexpr size_t GROUPS = LENGTH / 2;
        static constexpr uint32_t BITS = LENGTH * 8;
        static constexpr size_t STRING_LENGTH = 39; //  eight groups of four digits, and seven colons

        using string_type = minstd::fixed_string<STRING_LENGTH>;

        using parse_result = minstd::value_result<minstd::simple_success_or_failure, ipv6_address>;
        using prefix_parse_result = minstd::value_result<minstd::simple_success_or_failure, ipv6_prefix>;

        constexpr ipv6_address() noexcept = default;

        //  The groups as they are written: 2001:db8::1 is (0x2001, 0xDB8, 0, 0, 0, 0, 0, 1).

        constexpr ipv6_address(uint16_t a, uint16_t b, uint16_t c, uint16_t d, uint16_t e, uint16_t f, uint16_t g, uint16_t h) noexcept
            : bytes_{high(a), low(a), high(b), low(b), high(c), low(c), high(d), low(d), high(e), low(e), high(f), low(f), high(g), low(g), high(h), low(h)}
        {
        }

        //  The first LENGTH bytes, zero-filled if there are fewer.

        explicit ipv6_address(byte_view bytes) noexcept
        {
            for (size_t i = 0; i < LENGTH; i++)
            {
                bytes_[i] = bytes[i];
            }
        }

        static constexpr ipv6_address loopback() noexcept
        {
            return ipv6_address(0, 0, 0, 0, 0, 0, 0, 1);
        }

        //  Every node, and every router, on a link (RFC 4291 2.7.1).

        static constexpr ipv6_address all_nodes() noexcept
        {
            return ipv6_address(0xFF02, 0, 0, 0, 0, 0, 0, 1);
        }

        static constexpr ipv6_address all_routers() noexcept
        {
            return ipv6_address(0xFF02, 0, 0, 0, 0, 0, 0, 2);
        }

        //  Any form RFC 4291 2.2 allows, "::" and a dotted decimal end included, with nothing after it.  Neither a zone,
        //      "%eth0", nor brackets.

        static parse_result from_string(minstd::string_view text) noexcept;

        //  An address, then "/n" with n of 0-128 and no leading zeros.

        static prefix_parse_result from_prefix_string(minstd::string_view text) noexcept;

        //  0 past the end.

        constexpr uint8_t operator[](size_t index) const noexcept
        {
            return (index < LENGTH) ? bytes_[index] : 0;
        }

        constexpr uint16_t group(size_t index) const noexcept
        {
            return (index < GROUPS) ? static_cast<uint16_t>((bytes_[2 * index] << 8) | bytes_[2 * index + 1]) : 0;
        }

        byte_view bytes() const & noexcept
        {
            return byte_view(bytes_);
        }

        byte_view bytes() const && = delete;

        constexpr bool is_unspecified() const noexcept
        {
            return *this == ipv6_address();
        }

        constexpr bool is_loopback() const noexcept
        {
            return *this == loopback();
        }

        constexpr bool is_multicast() const noexcept
        {
            return bytes_[0] == 0xFF;
        }

        constexpr bool is_link_local() const noexcept
        {
            return (group(0) & 0xFFC0) == 0xFE80;
        }

        //  RFC 4193: not routed on the internet.

        constexpr bool is_unique_local() const noexcept
        {
            return (bytes_[0] & 0xFE) == 0xFC;
        }

        //  ::ffff:a.b.c.d, which stands for an IPv4 address inside a program and never belongs on the wire.

        constexpr bool is_ipv4_mapped() const noexcept
        {
            return in_prefix(ipv6_address(0, 0, 0, 0, 0, 0xFFFF, 0, 0), 96);
        }

        //  One a single host can have on a link: not multicast, IPv4-mapped, or in ::/96, which holds the unspecified
        //      address, the loopback, and the IPv4-compatible addresses RFC 4291 2.5.5.1 withdrew.

        constexpr bool is_assignable_host() const noexcept
        {
            return !is_multicast() && !is_ipv4_mapped() && !in_prefix(ipv6_address(), 96);
        }

        constexpr bool in_prefix(const ipv6_address &network, uint32_t prefix_length) const noexcept
        {
            for (size_t i = 0; i < LENGTH; i++)
            {
                if (((bytes_[i] ^ network.bytes_[i]) & mask(i, prefix_length)) != 0)
                {
                    return false;
                }
            }

            return true;
        }

        constexpr ipv6_address network(uint32_t prefix_length) const noexcept
        {
            ipv6_address network;

            for (size_t i = 0; i < LENGTH; i++)
            {
                network.bytes_[i] = bytes_[i] & mask(i, prefix_length);
            }

            return network;
        }

        //  The multicast group whose members answer for this address (RFC 4291 2.7.1).

        constexpr ipv6_address solicited_node() const noexcept
        {
            return ipv6_address(0xFF02, 0, 0, 0, 0, 1, static_cast<uint16_t>(0xFF00 | bytes_[13]), group(7));
        }

        //  The Ethernet address a multicast address is sent to (RFC 2464 7).  Only for a multicast address.

        constexpr mac_address multicast_hardware() const noexcept
        {
            return mac_address(0x33, 0x33, bytes_[12], bytes_[13], bytes_[14], bytes_[15]);
        }

        constexpr bool operator==(const ipv6_address &other) const noexcept
        {
            uint8_t different = 0;

            for (size_t i = 0; i < LENGTH; i++)
            {
                different |= bytes_[i] ^ other.bytes_[i];
            }

            return different == 0;
        }

        //  RFC 5952's one form: lower case, no leading zeros, "::" for the longest run of two or more zero groups, and an
        //      IPv4-mapped address's end in dotted decimal.

        string_type to_string() const noexcept;

    private:
        minstd::array<uint8_t, LENGTH> bytes_{};

        static constexpr uint8_t high(uint16_t group) noexcept
        {
            return static_cast<uint8_t>(group >> 8);
        }

        static constexpr uint8_t low(uint16_t group) noexcept
        {
            return static_cast<uint8_t>(group);
        }

        //  The bits of byte 'index' that a prefix covers.

        static constexpr uint8_t mask(size_t index, uint32_t prefix_length) noexcept
        {
            const uint32_t before = static_cast<uint32_t>(index) * 8;

            if (prefix_length <= before)
            {
                return 0;
            }

            return (prefix_length - before >= 8) ? 0xFF : static_cast<uint8_t>(0xFF00U >> (prefix_length - before));
        }
    };

    static_assert((sizeof(ipv6_address) == ipv6_address::LENGTH) && (alignof(ipv6_address) == 1));

    struct ipv6_prefix
    {
        ipv6_address ip_address_;
        uint32_t length_;

        template <typename Archive, typename Self>
        static void transfer(Archive &archive, Self &self)
        {
            archive(self.ip_address_, self.length_);
            archive.require(self.length_ <= ipv6_address::BITS);
        }
    };
} // namespace minimaltcpip
