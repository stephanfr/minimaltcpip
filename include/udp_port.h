// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include <concepts>
#include <result>
#include <string_view>

namespace minimaltcpip
{
    //  A UDP port number.  A constant is checked when the program is compiled, and a uint16_t always fits; any other
    //      number goes through from(), which refuses one past 65535.  Nothing is cut to 16 bits unseen.
    //
    //      stack->open_udp(udp_port(53));
    //      const udp_port::from_result port = udp_port::from(setting);

    class udp_port
    {
    public:
        enum class from_result_code : uint32_t
        {
            SUCCESS = 0,
            OUT_OF_RANGE,
        };

        using from_result = minstd::value_result<from_result_code, udp_port>;

        static constexpr uint16_t MAX_VALUE = 65535;

        //  Port 0: none, or for open_udp() any ephemeral port.

        constexpr udp_port() noexcept = default;

        constexpr explicit udp_port(uint16_t value) noexcept
            : value_(value)
        {
        }

        consteval explicit udp_port(int constant)
            : value_(checked(constant))
        {
        }

        template <minstd::integral Number>
            requires(!minstd::same_as<Number, uint16_t> && !minstd::same_as<Number, int>)
        udp_port(Number) = delete;

        static constexpr from_result from(uint64_t value) noexcept
        {
            if (value > MAX_VALUE)
            {
                return minstd::unexpected(from_result_code::OUT_OF_RANGE);
            }

            return udp_port(static_cast<uint16_t>(value));
        }

        static minstd::string_view to_string(from_result_code code) noexcept
        {
            if (code == from_result_code::SUCCESS)
            {
                return "SUCCESS";
            }

            return "OUT_OF_RANGE";
        }

        constexpr uint16_t value() const noexcept
        {
            return value_;
        }

        constexpr bool operator==(const udp_port &) const noexcept = default;

    private:
        uint16_t value_ = 0;

        //  Not constexpr, so a constant out of range stops the compile where it is used.

        static void port_out_of_range();

        static consteval uint16_t checked(int constant)
        {
            if ((constant < 0) || (constant > MAX_VALUE))
            {
                port_out_of_range();
            }

            return static_cast<uint16_t>(constant);
        }
    };
} // namespace minimaltcpip
