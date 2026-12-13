// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include <array>
#include <optional>

namespace minimaltcpip
{
    //  The latest value one task put, taken at most once by another: a triple buffer.  Neither waits for the other,
    //      and a put replaces a value not yet taken.
    //
    //      One producer and one consumer may each run on its own task or core, without a lock: the producer calls put(),
    //      the consumer take().  Each owns one slot, and they trade through a third, so no slot is ever touched by both.
    //
    //      latest_value<udp_error> latest;
    //
    //      latest.put(error);                                                  //  the producer
    //
    //      if (const minstd::optional<udp_error> taken = latest.take())       //  the consumer
    //      {
    //          use(*taken);
    //      }

    template <typename T>
    class latest_value
    {
    private:
        static constexpr uint32_t SLOT_MASK = 3;
        static constexpr uint32_t FRESH = 4;                    //  in shared_: put since the last take

    public:
        void put( const T &value ) noexcept
        {
            slots_[producers_] = value;
            producers_ = __atomic_exchange_n(&shared_, producers_ | FRESH, __ATOMIC_SEQ_CST) & SLOT_MASK;
        }

        //  Only the producer sets FRESH, so once seen it stays until this exchange takes it.

        minstd::optional<T> take() noexcept
        {
            if ((__atomic_load_n(&shared_, __ATOMIC_SEQ_CST) & FRESH) == 0)
            {
                return minstd::nullopt;
            }

            consumers_ = __atomic_exchange_n(&shared_, consumers_, __ATOMIC_SEQ_CST) & SLOT_MASK;

            return slots_[consumers_];
        }

    private:
        minstd::array<T, 3>     slots_ = {};
        uint32_t                producers_ = 0;
        uint32_t                shared_ = 1;
        uint32_t                consumers_ = 2;
    };
} // namespace minimaltcpip
