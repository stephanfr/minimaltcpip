// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include "cpputest_support.h"

#include <stdint.h>

#include <array>
#include <optional>
#include <utility>

#include "network_stack.h"

namespace minimaltcpip
{
    //  The clock every test_platform reads, so stacks talking to each other share it.  A test sets it, or at() does.

    inline stack_time &test_clock()
    {
        static stack_time now{milliseconds(1000000)};

        return now;
    }

    //  'receiver', once the test clock reads 'now': at(now, socket).send(server, payload.view()).

    template <typename RECEIVER>
    RECEIVER &&at( stack_time now, RECEIVER &&receiver )
    {
        test_clock() = now;

        return minstd::forward<RECEIVER>(receiver);
    }

    //  One task's platform, recording what the stack asks of it.  Its lock fails the test if taken twice, so every test
    //      also checks the stack never takes its own lock again.  Nothing ever wakes a wait, so a wait whose condition
    //      doesn't hold lasts its whole timeout, which the clock then skips.

    struct test_platform final : public stack_platform
    {
        void lock() override
        {
            CHECK_FALSE_TEXT(held_, "the stack took its lock twice");
            held_ = true;
            locks_++;
        }

        void unlock() override
        {
            CHECK_TRUE_TEXT(held_, "the stack let go of a lock it didn't hold");
            held_ = false;
        }

        void wait( uint32_t queue, const wait_condition &condition, milliseconds timeout ) override
        {
            waits_[queue]++;
            last_wait_ = timeout;

            if (!condition.ready())
            {
                test_clock() += timeout;
            }
        }

        void wake_all( uint32_t queue ) override
        {
            wakes_[queue]++;
        }

        void ring() override
        {
            rings_++;
        }

        void sleep( milliseconds timeout ) override
        {
            slept_ = timeout;
        }

        stack_time now() const override
        {
            return test_clock();
        }

        bool held_ = false;
        uint32_t locks_ = 0;
        uint32_t rings_ = 0;
        minstd::array<uint32_t, network_stack::WAIT_QUEUES> waits_{};
        minstd::array<uint32_t, network_stack::WAIT_QUEUES> wakes_{};
        minstd::optional<milliseconds> last_wait_;
        minstd::optional<milliseconds> slept_;
    };
} // namespace minimaltcpip
