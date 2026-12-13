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
    //
    //      One producer and one consumer may each run on its own task or core, without a lock: the producer calls
    //      claim_back(), commit_back() and push_back(), the consumer front() and pop_front(), and either may call
    //      empty() or size().  A claimed element is the producer's until committed, and the front element the consumer's until
    //      popped, so neither is touched by the other side meanwhile.  The indices are 32-bit atomics, sequentially
    //      consistent, so a flag stored by one side after its index is seen by the other with the index.
    //
    //      Elements are reused, not destroyed: a popped one keeps its value until its slot is filled again.
    //
    //      ring_queue<uint32_t, 4> queue;
    //
    //      queue.push_back(7);                                             //  the producer
    //
    //      if (const ring_queue<uint32_t, 4>::front_result oldest = queue.front())      //  the consumer
    //      {
    //          use(*oldest);
    //          queue.pop_front();
    //      }

    template <typename T, size_t CAPACITY>
    class ring_queue
    {
        static_assert((CAPACITY > 0) && (CAPACITY < (1U << 30)), "indices run over twice the capacity in 32 bits");

    private:
        //  Indices run from 0 to twice the capacity, so a full queue and an empty one differ.

        static constexpr uint32_t SPAN = 2 * static_cast<uint32_t>(CAPACITY);

        static constexpr uint32_t advanced( uint32_t index ) noexcept
        {
            return (index + 1) % SPAN;
        }

        static constexpr uint32_t between( uint32_t from, uint32_t to ) noexcept
        {
            return (to + SPAN - from) % SPAN;
        }

    public:
        using status_result = minstd::status_result<ring_queue_result_code>;
        using claim_result = minstd::reference_result<ring_queue_result_code, T>;
        using front_result = minstd::reference_result<ring_queue_result_code, const T>;

        bool empty() const noexcept
        {
            return load(start_) == load(end_);
        }

        //  How many wait, the front included; another may be added, or taken, at once.

        size_t size() const noexcept
        {
            return between(load(start_), load(end_));
        }

        status_result push_back( const T &value )
        {
            const claim_result added = claim_back();

            if (!added)
            {
                return minstd::unexpected(added.result_code());
            }

            *added = value;

            return commit_back();
        }

        //  The element past the newest, for the producer to fill in place, which saves a copy: commit_back() adds it.
        //      Until filled it holds an old value.  Claiming again before committing gives the same element.

        claim_result claim_back() noexcept
        {
            const uint32_t end = load(end_);

            if (between(load(start_), end) == CAPACITY)
            {
                return minstd::unexpected(ring_queue_result_code::FULL);
            }

            return elements_[end % CAPACITY];
        }

        status_result commit_back() noexcept
        {
            const uint32_t end = load(end_);

            if (between(load(start_), end) == CAPACITY)
            {
                return minstd::unexpected(ring_queue_result_code::FULL);
            }

            __atomic_store_n(&end_, advanced(end), __ATOMIC_SEQ_CST);

            return {};
        }

        //  The oldest element, to be used before it is popped.

        front_result front() const noexcept
        {
            const uint32_t start = load(start_);

            if (start == load(end_))
            {
                return minstd::unexpected(ring_queue_result_code::EMPTY);
            }

            return elements_[start % CAPACITY];
        }

        status_result pop_front() noexcept
        {
            const uint32_t start = load(start_);

            if (start == load(end_))
            {
                return minstd::unexpected(ring_queue_result_code::EMPTY);
            }

            __atomic_store_n(&start_, advanced(start), __ATOMIC_SEQ_CST);

            return {};
        }

    private:
        uint32_t                         start_ = 0;         //  the consumer's
        uint32_t                         end_ = 0;           //  the producer's
        minstd::array<T, CAPACITY>       elements_;

        static uint32_t load( const uint32_t &index ) noexcept
        {
            return __atomic_load_n(&index, __ATOMIC_SEQ_CST);
        }
    };
} // namespace minimaltcpip
