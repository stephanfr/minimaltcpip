// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <errno.h>
#include <pthread.h>
#include <time.h>

#include <array>

#include "network_stack.h"

namespace minimaltcpip
{
    //  A stack_platform over POSIX threads, as a hosted OS would supply it.  The clock is the monotonic one plus an offset
    //      a test may advance, to skip a wait such as an address check.

    class pthread_platform final : public stack_platform
    {
    private:
        class condition;

        class mutex
        {
        public:
            mutex()
            {
                pthread_mutex_init(&mutex_, nullptr);
            }

            ~mutex()
            {
                pthread_mutex_destroy(&mutex_);
            }

            mutex( const mutex & ) = delete;
            mutex &operator=( const mutex & ) = delete;

            void lock()
            {
                pthread_mutex_lock(&mutex_);
            }

            void unlock()
            {
                pthread_mutex_unlock(&mutex_);
            }

        private:
            friend class condition;

            pthread_mutex_t mutex_;
        };

        //  A condition variable on the monotonic clock.  Wait with 'lock' held.

        class condition
        {
        public:
            condition()
            {
                pthread_condattr_t attributes;

                pthread_condattr_init(&attributes);
                pthread_condattr_setclock(&attributes, CLOCK_MONOTONIC);
                pthread_cond_init(&condition_, &attributes);
                pthread_condattr_destroy(&attributes);
            }

            ~condition()
            {
                pthread_cond_destroy(&condition_);
            }

            condition( const condition & ) = delete;
            condition &operator=( const condition & ) = delete;

            //  False once 'deadline' passed.

            bool wait( mutex &lock, const timespec &deadline )
            {
                return pthread_cond_timedwait(&condition_, &lock.mutex_, &deadline) != ETIMEDOUT;
            }

            void broadcast()
            {
                pthread_cond_broadcast(&condition_);
            }

        private:
            pthread_cond_t condition_;
        };

        struct wait_queue
        {
            mutex lock_;
            condition ready_;
        };

    public:
        pthread_platform() = default;

        pthread_platform( const pthread_platform & ) = delete;
        pthread_platform &operator=( const pthread_platform & ) = delete;

        void lock() override
        {
            mutex_.lock();
        }

        void unlock() override
        {
            mutex_.unlock();
        }

        void wait( uint32_t queue, const wait_condition &ready, milliseconds timeout ) override
        {
            wait_queue &waited = queues_[queue];
            const timespec deadline = deadline_after(timeout);

            waited.lock_.lock();

            while (!ready.ready() && waited.ready_.wait(waited.lock_, deadline))
            {
            }

            waited.lock_.unlock();
        }

        void wake_all( uint32_t queue ) override
        {
            wait_queue &woken = queues_[queue];

            woken.lock_.lock();
            woken.ready_.broadcast();
            woken.lock_.unlock();
        }

        void ring() override
        {
            doorbell_lock_.lock();
            rung_ = true;
            rang_.broadcast();
            doorbell_lock_.unlock();
        }

        void sleep( milliseconds timeout ) override
        {
            const timespec deadline = deadline_after(timeout);

            doorbell_lock_.lock();

            while (!rung_ && rang_.wait(doorbell_lock_, deadline))
            {
            }

            rung_ = false;

            doorbell_lock_.unlock();
        }

        stack_time now() const override
        {
            return clock();
        }

        static stack_time clock()
        {
            const timespec time = monotonic();

            return stack_time(milliseconds(static_cast<int64_t>(time.tv_sec) * 1000 + time.tv_nsec / 1000000 +
                                           __atomic_load_n(&offset_ms_, __ATOMIC_RELAXED)));
        }

        static void advance( milliseconds by )
        {
            __atomic_fetch_add(&offset_ms_, by.count(), __ATOMIC_RELAXED);
        }

    private:
        static inline int64_t offset_ms_ = 0;

        mutex mutex_;
        minstd::array<wait_queue, network_stack::WAIT_QUEUES> queues_;
        mutex doorbell_lock_;
        condition rang_;
        bool rung_ = false;

        static timespec monotonic()
        {
            timespec time;

            clock_gettime(CLOCK_MONOTONIC, &time);

            return time;
        }

        static timespec deadline_after( milliseconds timeout )
        {
            timespec deadline = monotonic();
            const int64_t ms = timeout.count();

            deadline.tv_sec += static_cast<time_t>(ms / 1000);
            deadline.tv_nsec += static_cast<long>(ms % 1000) * 1000000;

            if (deadline.tv_nsec >= 1000000000)
            {
                deadline.tv_sec++;
                deadline.tv_nsec -= 1000000000;
            }

            return deadline;
        }
    };
} // namespace minimaltcpip
