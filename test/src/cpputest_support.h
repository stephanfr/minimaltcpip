// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <CppUTest/TestHarness.h>

#include <stdint.h>

#include "port_number.h"
#include "stack_time.h"

//  Times and ports compare with CHECK_EQUAL, and a failure shows them.

inline SimpleString StringFrom(const minimaltcpip::milliseconds &interval)
{
    return StringFrom(static_cast<long long>(interval.count())) + " ms";
}

inline SimpleString StringFrom(const minimaltcpip::stack_time &time)
{
    return StringFrom(time.time_since_epoch());
}

template <uint8_t PROTOCOL>
inline SimpleString StringFrom(const minimaltcpip::port_number<PROTOCOL> &port)
{
    return StringFrom(static_cast<unsigned>(port.value()));
}

namespace minimaltcpip
{
    using namespace minstd::literals::chrono_literals;

    //  A test's clock counts milliseconds from 0.

    constexpr stack_time At(int64_t milliseconds_since_start)
    {
        return stack_time(milliseconds(milliseconds_since_start));
    }

    //  'now', which moves a millisecond on: one time after another.

    inline stack_time Tick(stack_time &now)
    {
        const stack_time was = now;

        now += milliseconds(1);

        return was;
    }
} // namespace minimaltcpip

//  A parse that fails, and with which error.  A macro, so a failure reports the caller's line.

#define CHECK_PARSE_ERROR(expected, result)                                                   \
    do                                                                                        \
    {                                                                                         \
        const auto parsed_ = (result);                                                        \
                                                                                              \
        CHECK_FALSE(parsed_.has_value());                                                     \
                                                                                              \
        if (!parsed_.has_value())                                                             \
        {                                                                                     \
            CHECK_EQUAL(static_cast<int>(expected), static_cast<int>(parsed_.error()));       \
        }                                                                                     \
    } while (0)
