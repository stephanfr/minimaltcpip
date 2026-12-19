// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <chrono>

namespace minimaltcpip
{
    using milliseconds = minstd::chrono::milliseconds;
    using seconds = minstd::chrono::seconds;

    //  Milliseconds on any monotonic clock from any start: the stack_platform's now().  Intervals are durations, so a
    //      time and an interval can't be swapped, and microseconds don't convert.
    //
    //      stack_time now() const override { return stack_time(milliseconds(clock_ms)); }
    //      const stack_time retry = now + milliseconds(250);

    struct stack_clock
    {
        using duration = milliseconds;
        using rep = duration::rep;
        using period = duration::period;
        using time_point = minstd::chrono::time_point<stack_clock>;

        static constexpr bool is_steady = true;
    };

    using stack_time = stack_clock::time_point;

    //  Later than any time the stack is given: the deadline of what has none.

    inline constexpr stack_time NO_DEADLINE = stack_time::max();
} // namespace minimaltcpip
