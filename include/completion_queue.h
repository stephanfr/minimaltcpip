// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <result>
#include <string_view>

#include "control_block.h"
#include "ring_queue.h"

namespace minimaltcpip
{
    //  What changed in the stack, oldest first.  When it is full, new completions are dropped and the next take() says so.
    //      Not thread-safe: the caller serialises every call.
    //
    //      completion_queue<40> queue;
    //
    //      queue.push({.which_ = echo.id(), .event_ = completion_event::SETTLED});
    //
    //      const completion_queue<40>::take_result done = queue.take();

    template <size_t CAPACITY>
    class completion_queue
    {
    public:
        enum class take_result_code : uint32_t
        {
            SUCCESS = 0,
            EMPTY,
            OVERFLOWED,             //  some were lost since the last take: re-check everything waited on
        };

        using take_result = minstd::value_result<take_result_code, completion>;

        static minstd::string_view to_string( take_result_code code ) noexcept
        {
            switch (code)
            {
            case take_result_code::SUCCESS:
                return "success";
            case take_result_code::EMPTY:
                return "empty";
            case take_result_code::OVERFLOWED:
                return "overflowed";
            }

            return "unknown";
        }

        void push( const completion &done ) noexcept
        {
            if (!waiting_.push_back(done))
            {
                overflowed_ = true;
            }
        }

        //  OVERFLOWED once, ahead of what is left.
        take_result take() noexcept
        {
            if (overflowed_)
            {
                overflowed_ = false;
                return minstd::unexpected(take_result_code::OVERFLOWED);
            }

            const typename ring_queue<completion, CAPACITY>::front_result oldest = waiting_.front();

            if (!oldest)
            {
                return minstd::unexpected(take_result_code::EMPTY);
            }

            const take_result taken = *oldest;

            (void)waiting_.pop_front();         //  can't fail: front() found it

            return taken;
        }

        //  False while an overflow is still to be reported.
        bool empty() const noexcept
        {
            return waiting_.empty() && !overflowed_;
        }

    private:
        ring_queue<completion, CAPACITY>           waiting_;
        bool                                       overflowed_ = false;
    };
} // namespace minimaltcpip
