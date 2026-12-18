// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <atomic>

#include "control_block.h"
#include "enum_set.h"

namespace minimaltcpip
{
#ifdef INCLUDE_TEST_HELPERS
    class network_stack_test_access;
#endif

    using completion_events = enum_set<completion_event, uint32_t>;

    //  The signal indexes of the owners signalled since the last take.

    class signalled_owners
    {
    public:
        constexpr signalled_owners() noexcept = default;

        constexpr explicit signalled_owners( uint64_t bits ) noexcept
            : bits_(bits)
        {
        }

        constexpr bool contains( uint32_t index ) const noexcept
        {
            return (index < 64) && ((bits_ & (1ULL << index)) != 0);
        }

        constexpr bool empty() const noexcept
        {
            return bits_ == 0;
        }

        //  f(uint32_t index), lowest first.
        template <typename F>
        void for_each( F &&f ) const
        {
            for (uint32_t index = 0; index < 64; index++)
            {
                if ((bits_ & (1ULL << index)) != 0)
                {
                    f(index);
                }
            }
        }

    private:
        uint64_t        bits_ = 0;
    };

    //  Lock-free signals from the stack to the owners waiting on it, one slot per owner: the events completed for it,
    //      and the state it is in.  The stack is the one writer and calls signal() and publish() under its caller's
    //      lock.  Every other call is safe from any task or core without it, and every atomic is a 32-bit word, so it
    //      needs no more of a target than 32-bit atomics.
    //
    //      Each slot keeps the low 24 bits of the generation of the owner its events and state are for: a signal for a
    //      new generation replaces the events of the old one, and an owner takes only its own.  The sequence advances
    //      with every signal for the slot, whichever owner of it the signal was for, so a waiter may wake for nothing
    //      and re-checks.  A state published before a signal is seen by whoever sees that signal's sequence.
    //
    //      completion_signals<32> signals;
    //
    //      signals.signal(index, id.generation_, completion_event::RECEIVED);         //  the stack
    //
    //      const uint32_t seen = signals.sequence(index);                             //  a waiter
    //      ...  sleep until signals.sequence(index) != seen, then:
    //      const completion_events events = signals.take_events(index, id.generation_);

    template <size_t OWNERS>
    class completion_signals
    {
        static_assert((OWNERS > 0) && (OWNERS <= 64), "take_signalled() returns one 64-bit set");
        static_assert(static_cast<uint32_t>(completion_event::ACCEPTABLE) < 8, "a slot's events fit in 8 bits");

    private:
        static constexpr uint32_t PAYLOAD_BITS = 8;
        static constexpr uint32_t PAYLOAD_MASK = (1U << PAYLOAD_BITS) - 1;
        static constexpr size_t SIGNALLED_WORDS = (OWNERS + 31) / 32;

        //  The generation's low 24 bits above 8 of events or state.  Generations 2^24 apart look alike, which needs a
        //      slot reused 16 million times between two takes by one owner.

        static constexpr uint32_t tagged( uint32_t generation, uint32_t payload ) noexcept
        {
            return (generation << PAYLOAD_BITS) | (payload & PAYLOAD_MASK);
        }

        static constexpr bool same_generation( uint32_t word, uint32_t generation ) noexcept
        {
            return (word >> PAYLOAD_BITS) == ((generation << PAYLOAD_BITS) >> PAYLOAD_BITS);
        }

        static constexpr uint32_t payload_of( uint32_t word ) noexcept
        {
            return word & PAYLOAD_MASK;
        }

    public:
        static constexpr uint32_t MAX_STATE = PAYLOAD_MASK;

        //  An index at or past OWNERS is ignored.
        void signal( uint32_t index, uint32_t generation, completion_event event ) noexcept
        {
            if (index >= OWNERS)
            {
                return;
            }

            minstd::atomic<uint32_t> &slot = events_[index];
            uint32_t word = slot.load(minstd::memory_order_relaxed);
            uint32_t wanted;

            do
            {
                const uint32_t kept = same_generation(word, generation) ? payload_of(word) : 0;

                wanted = tagged(generation, kept | completion_events::bit(event));
            } while (!slot.compare_exchange_strong(word, wanted, minstd::memory_order_release, minstd::memory_order_relaxed));

            //  One writer: a load and a store, not a read-modify-write.  The events are written first, so a waiter that
            //      sees the new sequence takes them.

            sequences_[index].store(sequences_[index].load(minstd::memory_order_relaxed) + 1, minstd::memory_order_release);
            signalled_[index / 32].fetch_or(1U << (index % 32), minstd::memory_order_release);
        }

        uint32_t sequence( uint32_t index ) const noexcept
        {
            return (index < OWNERS) ? sequences_[index].load(minstd::memory_order_acquire) : 0;
        }

        //  The events signalled for this generation of the slot's owner since its last take, and none for another.
        completion_events take_events( uint32_t index, uint32_t generation ) noexcept
        {
            if (index >= OWNERS)
            {
                return {};
            }

            minstd::atomic<uint32_t> &slot = events_[index];
            uint32_t word = slot.load(minstd::memory_order_acquire);

            do
            {
                if (!same_generation(word, generation) || (payload_of(word) == 0))
                {
                    return {};
                }
            } while (!slot.compare_exchange_strong(word, tagged(generation, 0), minstd::memory_order_acq_rel, minstd::memory_order_acquire));

            return completion_events(payload_of(word));
        }

        //  An index at or past OWNERS is ignored.
        void publish( uint32_t index, uint32_t generation, uint32_t state ) noexcept
        {
            if (index < OWNERS)
            {
                states_[index].store(tagged(generation, state), minstd::memory_order_release);
            }
        }

        //  The state last published for this generation of the slot's owner, 0 for another.
        uint32_t published( uint32_t index, uint32_t generation ) const noexcept
        {
            if (index >= OWNERS)
            {
                return 0;
            }

            const uint32_t word = states_[index].load(minstd::memory_order_acquire);

            return same_generation(word, generation) ? payload_of(word) : 0;
        }

        signalled_owners take_signalled() noexcept
        {
            uint64_t bits = 0;

            for (size_t word = 0; word < SIGNALLED_WORDS; word++)
            {
                bits |= static_cast<uint64_t>(signalled_[word].exchange(0, minstd::memory_order_acq_rel)) << (32 * word);
            }

            return signalled_owners(bits);
        }

    private:
#ifdef INCLUDE_TEST_HELPERS
        friend class network_stack_test_access;
#endif

        minstd::array<minstd::atomic<uint32_t>, OWNERS>              events_{};
        minstd::array<minstd::atomic<uint32_t>, OWNERS>              sequences_{};
        minstd::array<minstd::atomic<uint32_t>, OWNERS>              states_{};
        minstd::array<minstd::atomic<uint32_t>, SIGNALLED_WORDS>     signalled_{};
    };
} // namespace minimaltcpip
