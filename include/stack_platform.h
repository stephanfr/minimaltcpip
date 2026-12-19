// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include "stack_time.h"

namespace minimaltcpip
{
    //  What a task waits for: checked under the wait queue's own lock, so a wake_all() after it comes to hold is never
    //      missed.

    class wait_condition
    {
    public:
        virtual bool ready() const = 0;

    protected:
        ~wait_condition() = default;
    };

    //  A callable as a wait_condition.  'ready' must outlive it.

    template <typename Ready>
    class callable_condition final : public wait_condition
    {
    public:
        explicit callable_condition( Ready &ready ) noexcept
            : ready_(ready)
        {
        }

        bool ready() const override
        {
            return ready_();
        }

    private:
        Ready &ready_;
    };

    //  What a network_stack needs from an OS, implemented once and given to create().  The stack takes its lock itself,
    //      so no caller ever does.
    //
    //      lock(), unlock()                    a mutex a task blocks on.  The stack never takes it twice.
    //      wait(queue, condition, timeout)     returns once the condition holds, at a wake_all() of the queue, or after
    //                                              'timeout'.  Waking for nothing is harmless.
    //      wake_all(queue)
    //      ring()                              from any task, or an interrupt: wakes the network task's sleep()
    //      sleep(timeout)                      returns at a ring, one since the last sleep included, or after 'timeout'
    //      now()                               a monotonic clock
    //
    //      Queues are numbered from 0 to network_stack::WAIT_QUEUES - 1, and the OS keeps that many.  No timeout passed
    //      is longer than an hour.  The platform must outlive the stack.

    class stack_platform
    {
    public:
        virtual void lock() = 0;

        virtual void unlock() = 0;

        virtual void wait( uint32_t queue, const wait_condition &condition, milliseconds timeout ) = 0;

        virtual void wake_all( uint32_t queue ) = 0;

        virtual void ring() = 0;

        virtual void sleep( milliseconds timeout ) = 0;

        virtual stack_time now() const = 0;

    protected:
        ~stack_platform() = default;
    };
} // namespace minimaltcpip
