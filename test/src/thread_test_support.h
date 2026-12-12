// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include "cpputest_support.h"

#include <pthread.h>
#include <stdint.h>

//  What the threaded tests share.

namespace minimaltcpip
{
    //  What threads other than the test's found wrong: CppUTest's checks are for the test's own thread.

    class Failures
    {
    public:
        void Add()
        {
            __atomic_fetch_add(&count_, 1, __ATOMIC_RELAXED);
        }

        uint32_t Count() const
        {
            return __atomic_load_n(&count_, __ATOMIC_RELAXED);
        }

    private:
        uint32_t count_ = 0;
    };

    class Flag
    {
    public:
        void Set()
        {
            __atomic_store_n(&set_, true, __ATOMIC_RELEASE);
        }

        bool IsSet() const
        {
            return __atomic_load_n(&set_, __ATOMIC_ACQUIRE);
        }

    private:
        bool set_ = false;
    };

    //  Runs 'body' on a thread of its own.  'body' must outlive Join().

    class Thread
    {
    public:
        template <typename BODY>
        explicit Thread(BODY &body)
        {
            CHECK_EQUAL(0, pthread_create(&thread_, nullptr, &Run<BODY>, &body));
        }

        Thread(const Thread &) = delete;
        Thread &operator=(const Thread &) = delete;

        void Join()
        {
            CHECK_EQUAL(0, pthread_join(thread_, nullptr));
        }

    private:
        template <typename BODY>
        static void *Run(void *body)
        {
            (*static_cast<BODY *>(body))();
            return nullptr;
        }

        pthread_t thread_;
    };

    //  xorshift32: the same sequence on every run.

    class Random
    {
    public:
        explicit Random(uint32_t seed)
            : state_(seed)
        {
        }

        uint32_t Next()
        {
            state_ ^= state_ << 13;
            state_ ^= state_ >> 17;
            state_ ^= state_ << 5;
            return state_;
        }

    private:
        uint32_t state_;
    };
} // namespace minimaltcpip
