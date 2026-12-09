// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>
#include <string.h>

#include <array>
#include <fixed_string>
#include <format_formatters>
#include <result>
#include <string_view>

#include "net_bytes.h"

namespace minimaltcpip
{
    //
    //  A MAC (IEEE 802) address - six bytes held in wire order, byte zero first.
    //

    class mac_address
    {
    public:
        static constexpr size_t LENGTH = 6;
        static constexpr size_t STRING_LENGTH = 17; //  "xx:xx:xx:xx:xx:xx"

        using string_type = minstd::fixed_string<STRING_LENGTH>;

        constexpr mac_address() noexcept
            : ip_address_{0, 0, 0, 0, 0, 0}
        {
        }

        explicit mac_address(const uint8_t (&bytes)[LENGTH]) noexcept
        {
            memcpy(ip_address_.data(), bytes, LENGTH);
        }

        //  The first LENGTH bytes, zero-filled if there are fewer.

        explicit mac_address(byte_view bytes) noexcept
        {
            for (size_t i = 0; i < LENGTH; i++)
            {
                ip_address_[i] = bytes[i];
            }
        }

        explicit mac_address(const minstd::array<uint8_t, LENGTH> &bytes) noexcept
        {
            memcpy(ip_address_.data(), bytes.data(), LENGTH);
        }

        constexpr mac_address(uint8_t byte0, uint8_t byte1, uint8_t byte2, uint8_t byte3, uint8_t byte4, uint8_t byte5) noexcept
            : ip_address_{byte0, byte1, byte2, byte3, byte4, byte5}
        {
        }

        mac_address(const mac_address &address_to_copy) = default;
        mac_address &operator=(const mac_address &address_to_copy) = default;

        static const mac_address NULL_ADDRESS;

        using parse_result = minstd::value_result<minstd::simple_success_or_failure, mac_address>;

        //  Six pairs of hex digits joined by colons, with nothing after them.

        static parse_result from_string(minstd::string_view text) noexcept;

        uint8_t operator[](size_t index) const noexcept
        {
            return (index < LENGTH) ? ip_address_[index] : 0;
        }

        byte_view bytes() const & noexcept
        {
            return byte_view(ip_address_);
        }

        byte_view bytes() const && = delete;

        //  C++20 synthesizes operator!= from operator==

        bool operator==(const mac_address &address) const noexcept
        {
            return memcmp(ip_address_.data(), address.ip_address_.data(), LENGTH) == 0;
        }

        //  Lower-case hex.

        string_type to_string() const noexcept;

    private:
        minstd::array<uint8_t, LENGTH> ip_address_;
    };

    static_assert(sizeof(mac_address) == mac_address::LENGTH, "mac_address must be exactly six bytes with no padding");
} // namespace minimaltcpip

namespace FMT_FORMATTERS_NAMESPACE
{
    DECLARE_TYPE_FORMATTER(const minimaltcpip::mac_address&, mac_address_formatter, DEFAULT_STRING_FORMAT)
}
