// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <result>
#include <string_view>

namespace minimaltcpip
{
    enum class ring_queue_result_code : uint32_t
    {
        SUCCESS = 0,
        FULL,
        EMPTY,
    };

    constexpr minstd::string_view to_string( ring_queue_result_code code ) noexcept
    {
        switch (code)
        {
        case ring_queue_result_code::SUCCESS:
            return "success";
        case ring_queue_result_code::FULL:
            return "full";
        case ring_queue_result_code::EMPTY:
            return "empty";
        }

        return "unknown";
    }

    //  A first-in, first-out queue of up to CAPACITY elements, held inline.  A call that fails changes nothing.
    //      Not thread-safe: the caller serialises every call, and the use of any reference one returns.
    //
    //      Elements are reused, not destroyed: a popped one keeps its value until its slot is filled again.
    //
    //      ring_queue<uint32_t, 4> queue;
    //
    //      queue.push_back(7);
    //
    //      if (const ring_queue<uint32_t, 4>::front_result oldest = queue.front())
    //      {
    //          use(*oldest);
    //          queue.pop_front();
    //      }

    template <typename T, size_t CAPACITY>
    class ring_queue
    {
        static_assert(CAPACITY > 0);

    public:
        using status_result = minstd::status_result<ring_queue_result_code>;
        using claim_result = minstd::reference_result<ring_queue_result_code, T>;
        using front_result = minstd::reference_result<ring_queue_result_code, const T>;

        bool empty() const noexcept
        {
            return count_ == 0;
        }

        status_result push_back( const T &value )
        {
            const claim_result added = claim_back();

            if (!added)
            {
                return minstd::unexpected(added.result_code());
            }

            *added = value;

            return {};
        }

        //  Adds an element for the caller to fill in place, which saves a copy.  Until then it holds an old value.
        claim_result claim_back() noexcept
        {
            if (count_ == CAPACITY)
            {
                return minstd::unexpected(ring_queue_result_code::FULL);
            }

            T &added = elements_[(head_ + count_) % CAPACITY];

            count_++;

            return added;
        }

        //  The oldest element, to be used before it is popped.
        front_result front() const noexcept
        {
            if (count_ == 0)
            {
                return minstd::unexpected(ring_queue_result_code::EMPTY);
            }

            return elements_[head_];
        }

        status_result pop_front() noexcept
        {
            if (count_ == 0)
            {
                return minstd::unexpected(ring_queue_result_code::EMPTY);
            }

            head_ = (head_ + 1) % CAPACITY;
            count_--;

            return {};
        }

        void clear() noexcept
        {
            head_ = 0;
            count_ = 0;
        }

    private:
        size_t                           head_ = 0;
        size_t                           count_ = 0;
        minstd::array<T, CAPACITY>       elements_;
    };
} // namespace minimaltcpip
