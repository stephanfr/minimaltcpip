// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <errno.h>
#include <pthread.h>
#include <time.h>

#include "shared_stack.h"

namespace minimaltcpip
{
    //  shared_stack's primitives over POSIX threads, as a hosted OS would supply them.  The clock is the monotonic one
    //      plus an offset a test may advance, to skip a wait such as an address check.

    struct pthread_primitives
    {
        class condition;

        class mutex_type
        {
        public:
            mutex_type()
            {
                pthread_mutex_init(&mutex_, nullptr);
            }

            ~mutex_type()
            {
                pthread_mutex_destroy(&mutex_);
            }

            mutex_type( const mutex_type & ) = delete;
            mutex_type &operator=( const mutex_type & ) = delete;

            void lock()
            {
                pthread_mutex_lock(&mutex_);
                __atomic_store_n(&holder_, pthread_self(), __ATOMIC_RELAXED);
            }

            void unlock()
            {
                __atomic_store_n(&holder_, NO_HOLDER, __ATOMIC_RELAXED);
                pthread_mutex_unlock(&mutex_);
            }

            //  Exact for the calling thread, which alone writes its own id.  Not for a mutex a condition waits with.

            bool held() const
            {
                return pthread_equal(__atomic_load_n(&holder_, __ATOMIC_RELAXED), pthread_self()) != 0;
            }

        private:
            friend class condition;

            static constexpr pthread_t NO_HOLDER = 0;        //  glibc's pthread_t is an address, never 0

            pthread_mutex_t mutex_;
            pthread_t holder_ = NO_HOLDER;
        };

        //  A condition variable on the monotonic clock.  Wait with 'mutex' held.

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

            bool wait( mutex_type &mutex, const timespec &deadline )
            {
                return pthread_cond_timedwait(&condition_, &mutex.mutex_, &deadline) != ETIMEDOUT;
            }

            void broadcast()
            {
                pthread_cond_broadcast(&condition_);
            }

        private:
            pthread_cond_t condition_;
        };

        class wait_queue_type
        {
        public:
            template <typename Ready>
            void wait( Ready &&ready, milliseconds timeout )
            {
                const timespec deadline = deadline_after(timeout);

                lock_.lock();

                while (!ready() && ready_.wait(lock_, deadline))
                {
                }

                lock_.unlock();
            }

            void wake_all()
            {
                lock_.lock();
                ready_.broadcast();
                lock_.unlock();
            }

        private:
            mutex_type lock_;
            condition ready_;
        };

        class doorbell_type
        {
        public:
            void ring()
            {
                lock_.lock();
                rung_ = true;
                rang_.broadcast();
                lock_.unlock();
            }

            void sleep( milliseconds timeout )
            {
                const timespec deadline = deadline_after(timeout);

                lock_.lock();

                while (!rung_ && rang_.wait(lock_, deadline))
                {
                }

                rung_ = false;

                lock_.unlock();
            }

        private:
            mutex_type lock_;
            condition rang_;
            bool rung_ = false;
        };

        static void lock( mutex_type &mutex )
        {
            mutex.lock();
        }

        static void unlock( mutex_type &mutex )
        {
            mutex.unlock();
        }

        static bool held( const mutex_type &mutex )
        {
            return mutex.held();
        }

        template <typename Ready>
        static void wait( wait_queue_type &queue, Ready &&ready, milliseconds timeout )
        {
            queue.wait(ready, timeout);
        }

        static void wake_all( wait_queue_type &queue )
        {
            queue.wake_all();
        }

        static void ring( doorbell_type &doorbell )
        {
            doorbell.ring();
        }

        static void sleep( doorbell_type &doorbell, milliseconds timeout )
        {
            doorbell.sleep(timeout);
        }

        static stack_time now()
        {
            const timespec clock = monotonic();

            return stack_time(milliseconds(static_cast<int64_t>(clock.tv_sec) * 1000 + clock.tv_nsec / 1000000 +
                                           __atomic_load_n(&offset_ms_, __ATOMIC_RELAXED)));
        }

        static void advance( milliseconds by )
        {
            __atomic_fetch_add(&offset_ms_, by.count(), __ATOMIC_RELAXED);
        }

    private:
        static inline int64_t offset_ms_ = 0;

        static timespec monotonic()
        {
            timespec clock;

            clock_gettime(CLOCK_MONOTONIC, &clock);

            return clock;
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

    static_assert(stack_primitives<pthread_primitives>);
} // namespace minimaltcpip
