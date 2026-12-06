// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include <stdint.h>

#include <concepts>

#include "network_stack.h"
#include "port_number.h"
#include "stack_time.h"

namespace
{
    using namespace minimaltcpip;

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(UdpPortTests)
    {};

    TEST_GROUP(StackTimeTests)
    {};
#pragma GCC diagnostic pop

    //  A port is made from a uint16_t or a constant, on purpose; a wider number goes through from().  A constant out of
    //      range doesn't compile (test/compile_checks/port_constants.cpp).

    static_assert(minstd::constructible_from<udp_port, uint16_t> && !minstd::convertible_to<uint16_t, udp_port>);
    static_assert(!minstd::constructible_from<udp_port, uint32_t> && !minstd::constructible_from<udp_port, uint64_t>);
    static_assert(!minstd::constructible_from<udp_port, int64_t> && !minstd::constructible_from<udp_port, size_t>);
    static_assert(!minstd::constructible_from<udp_port, char> && !minstd::constructible_from<udp_port, bool>);
    static_assert(!minstd::convertible_to<int, udp_port>);
    static_assert(udp_port(65535).value() == 65535);
    static_assert(udp_port().value() == 0);

    //  A UDP port and a TCP port are different types, so one can't be given for the other.

    static_assert(!minstd::same_as<udp_port, tcp_port>);
    static_assert(!minstd::convertible_to<udp_port, tcp_port> && !minstd::convertible_to<tcp_port, udp_port>);
    static_assert(!minstd::constructible_from<tcp_port, udp_port>);

    //  A time is made from a duration on purpose; a number, an interval or a finer duration doesn't become one.

    static_assert(!minstd::convertible_to<int, stack_time> && !minstd::convertible_to<uint64_t, stack_time>);
    static_assert(!minstd::convertible_to<milliseconds, stack_time>);
    static_assert(!minstd::convertible_to<minstd::chrono::microseconds, milliseconds>);
    static_assert(minstd::convertible_to<seconds, milliseconds>);

    //  An echo's sequence and length come in an echo_request, with their names, not as two loose numbers.

    template <typename Stack>
    concept takes_loose_echo_numbers = requires(Stack &stack, uint16_t sequence, size_t length, milliseconds timeout, stack_time now) {
        stack.start_echo(ipv4_address(), sequence, length, timeout, now);
    };

    static_assert(!takes_loose_echo_numbers<network_stack>);

    TEST(UdpPortTests, FromRefusesNumbersPastTheLastPort)
    {
        for (const uint64_t number : {uint64_t(0), uint64_t(1), uint64_t(53), uint64_t(65535)})
        {
            const udp_port::from_result port = udp_port::from(number);

            CHECK_TRUE(port.has_value());
            CHECK_EQUAL(number, port->value());
        }

        for (const uint64_t number : {uint64_t(65536), uint64_t(70000), uint64_t(0xFFFFFFFF), ~uint64_t(0)})
        {
            CHECK_EQUAL(static_cast<int>(udp_port::from_result_code::OUT_OF_RANGE), static_cast<int>(udp_port::from(number).result_code()));
        }

        STRCMP_EQUAL("OUT_OF_RANGE", udp_port::to_string(udp_port::from_result_code::OUT_OF_RANGE).data());
        STRCMP_EQUAL("SUCCESS", udp_port::to_string(udp_port::from_result_code::SUCCESS).data());
    }

    TEST(UdpPortTests, PortsCompareByNumber)
    {
        CHECK_TRUE(udp_port(53) == DNS_SERVER_PORT);
        CHECK_FALSE(udp_port(54) == DNS_SERVER_PORT);
        CHECK_TRUE(udp_port(static_cast<uint16_t>(68)) == DHCP_CLIENT_PORT);
    }

    TEST(StackTimeTests, NoDeadlineIsLaterThanAnyTime)
    {
        CHECK_TRUE(At(0) < NO_DEADLINE);
        CHECK_TRUE(At(INT64_MAX - 1) < NO_DEADLINE);
        CHECK_EQUAL(At(INT64_MAX), NO_DEADLINE);
    }

    TEST(StackTimeTests, IntervalsAddToTimes)
    {
        CHECK_EQUAL(At(1500), At(1000) + 500ms);
        CHECK_EQUAL(At(3000), At(1000) + seconds(2));
        CHECK_EQUAL(250ms, At(1250) - At(1000));
    }
} // namespace
