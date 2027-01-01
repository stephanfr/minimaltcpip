// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include <atomic>

namespace minimaltcpip
{
    //  Set by one task that found nothing to do, and taken once by another that has something for it.  Both are sequentially
    //      consistent: a task that sets the flag and then looks again, against one that adds its work and then takes
    //      the flag, can't both miss the other.

    class wake_flag
    {
    public:
        constexpr explicit wake_flag( bool set = false ) noexcept
            : set_(set ? 1 : 0)
        {
        }

        void set() noexcept
        {
            set_.store(1);
        }

        //  Whether it was set, clearing it.

        bool take() noexcept
        {
            return (set_.load() != 0) && (set_.exchange(0) != 0);
        }

        bool is_set() const noexcept
        {
            return set_.load() != 0;
        }

    private:
        minstd::atomic<uint32_t>        set_;
    };
} // namespace minimaltcpip
