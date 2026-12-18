// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include <algorithm>
#include <array>
#include <concepts>
#include <functional>
#include <optional>
#include <result>

#include "network_interface.h"
#include "network_stack.h"
#include "network_stack_limits.h"
#include "stack_owners.h"
#include "stack_time.h"

namespace minimaltcpip
{
#ifdef INCLUDE_TEST_HELPERS
    class shared_stack_test_access;
#endif

    //  What shared_stack needs from an OS, adapted by static functions so that the OS's own types are used as they are.
    //      Each type is default-constructible; wrap a primitive that must be created in a class that creates it.
    //
    //      lock(mutex), unlock(mutex)        a mutex a task blocks on, held across calls into the stack
    //      wait(queue, ready, timeout)       returns once ready() holds, at a wake_all(), or after 'timeout'.  ready()
    //                                            is checked under the queue's own lock, so a wake_all() after it
    //                                            comes to hold is never missed.  Waking for nothing is harmless.
    //      wake_all(queue)
    //      ring(doorbell)                    from any task, or an interrupt: an interface's activity rings it
    //      sleep(doorbell, timeout)          returns at a ring, one since the last sleep included, or after 'timeout'.
    //                                            Only run_once() sleeps on it.
    //      now()                             a monotonic clock, as a stack_time
    //      held(mutex)                       optional: whether the calling task holds it.  Given it, the stack checks
    //                                            every call needing the lock is made holding it (serialization_check).
    //
    //      No timeout passed is longer than an hour.

    template <typename P>
    concept stack_primitives = requires(typename P::mutex_type &mutex, typename P::wait_queue_type &queue,
                                        typename P::doorbell_type &doorbell, milliseconds timeout)
    {
        P::lock(mutex);
        P::unlock(mutex);
        P::wait(queue, []() { return true; }, timeout);
        P::wake_all(queue);
        P::ring(doorbell);
        P::sleep(doorbell, timeout);
        { P::now() } -> minstd::same_as<stack_time>;
    };

    template <typename P>
    concept stack_primitives_with_holder = stack_primitives<P> && requires(const typename P::mutex_type &mutex)
    {
        { P::held(mutex) } -> minstd::same_as<bool>;
    };

    //  A network_stack shared by an OS's tasks.  One task, the network task, calls run_once() in a loop: it reads the
    //      attached interfaces, runs the stack's timers, and sleeps until the next is due or an interface has frames.
    //      Any task calls the stack, or an owner the stack gave out, holding lock(), and waits for an owner with
    //      wait_until(), or with wait_unlocked() for what the owner reads without the lock.  Letting go of the lock wakes the tasks waiting on what the calls under it completed, and the
    //      network task if they left the stack a deadline earlier than its next look.
    //
    //      shared_stack<os_primitives> shared(stack);
    //
    //      for (;;) { shared.run_once(); }                                                //  the network task
    //
    //      minstd::optional<lookup> name;
    //      lookup_status status;
    //
    //      { auto locked = shared.lock();  name.emplace(minstd::move(*locked->start_lookup("example.com", now))); }
    //
    //      shared.wait_unlocked(*name, now + milliseconds(5000), [&]() { return name->state() != lookup_state::WAITING; });
    //
    //      { auto locked = shared.lock();  status = name->status();  name->close(); }
    //
    //  The stack must outlive this, and every interface attached must stay attached until detached or this is gone.

    template <stack_primitives Primitives>
    class shared_stack
    {
    private:
        //  Interface activity, and a connection written or read without the lock, rings the network task's doorbell.

        class activity_doorbell : public network_activity_listener
        {
        public:
            explicit activity_doorbell( shared_stack &shared ) noexcept
                : shared_(shared)
            {
            }

            void activity() override
            {
                Primitives::ring(shared_.doorbell_);
            }

        private:
            shared_stack &shared_;
        };

        class holder_check : public serialization_check
        {
        public:
            explicit holder_check( const shared_stack &shared ) noexcept
                : shared_(shared)
            {
            }

            bool held() const override
            {
                if constexpr (stack_primitives_with_holder<Primitives>)
                {
                    return Primitives::held(shared_.mutex_);
                }
                else
                {
                    return true;
                }
            }

        private:
            const shared_stack &shared_;
        };

        enum class caller : uint32_t
        {
            NETWORK_TASK,
            OTHER_TASK,
        };

        enum class holding : uint32_t
        {
            LOCK,
            NOTHING,
        };

        static constexpr milliseconds LONGEST_WAIT{3600000};

    public:
        using mutex_type = typename Primitives::mutex_type;
        using wait_queue_type = typename Primitives::wait_queue_type;
        using doorbell_type = typename Primitives::doorbell_type;

        //  Frames run_once() takes from one interface before the next gets a turn, letting go of the lock after each
        //      LOCKED_FRAMES so other tasks wait behind no more than those.

        static constexpr uint32_t RECEIVE_BATCH = 32;
        static constexpr uint32_t LOCKED_FRAMES = 8;

        static_assert(RECEIVE_BATCH % LOCKED_FRAMES == 0);
        static_assert(network_stack_limits::MAX_NETWORK_INTERFACES <= 32, "run_once() notes them in a 32-bit set");

        //  The longest run_once() sleeps, so a wake-up missed costs at most this.

        static constexpr milliseconds IDLE_WAKE{1000};

        //  Holds the lock until destroyed, and reaches the stack through operator->.

        class guard
        {
        public:
            guard( const guard & ) = delete;
            guard &operator=( const guard & ) = delete;

            ~guard()
            {
                shared_.unlock(caller_);
            }

            network_stack &operator*() const noexcept
            {
                return shared_.stack_;
            }

            network_stack *operator->() const noexcept
            {
                return &shared_.stack_;
            }

        private:
            friend class shared_stack;

            guard( shared_stack &shared, caller who )
                : shared_(shared),
                  caller_(who)
            {
                Primitives::lock(shared_.mutex_);
            }

            shared_stack &shared_;
            caller caller_;
        };

        explicit shared_stack( network_stack &stack ) noexcept
            : stack_(stack),
              activity_(*this),
              holder_(*this)
        {
            stack_.set_activity_listener(activity_);

            if constexpr (stack_primitives_with_holder<Primitives>)
            {
                stack_.set_serialization_check(holder_);
            }
        }

        ~shared_stack()
        {
            stack_.clear_activity_listener();

            if constexpr (stack_primitives_with_holder<Primitives>)
            {
                stack_.clear_serialization_check();
            }
        }

        shared_stack( const shared_stack & ) = delete;
        shared_stack &operator=( const shared_stack & ) = delete;

        //  Not while this task holds it already.

        guard lock()
        {
            return guard(*this, caller::OTHER_TASK);
        }

        //  Runs attempt() under the lock until it returns true, sleeping until 'owner' completes something between
        //      tries.  False once 'deadline' passes with attempt() never true: what attempt() would do on a timeout is
        //      then the caller's.  attempt() must not lock again.

        template <typename Attempt>
        bool wait_until( const control_block_owner &owner, stack_time deadline, Attempt &&attempt )
        {
            return wait(queue_of(owner), [&owner]() { return owner.completions(); }, deadline, attempt, holding::LOCK);
        }

        //  As wait_until(), with ready() run without the lock: it may call only what an owner gives without one, such as
        //      an echo's or lookup's state(), a connection's progress(), send() and receive(), or a socket's receive()
        //      and take_error().

        template <typename Ready>
        bool wait_unlocked( const control_block_owner &owner, stack_time deadline, Ready &&ready )
        {
            return wait(queue_of(owner), [&owner]() { return owner.completions(); }, deadline, ready, holding::NOTHING);
        }

        //  As wait_until(), woken by any owner's completion: for several owners, or one that another task may replace.

        template <typename Attempt>
        bool wait_until_any( stack_time deadline, Attempt &&attempt )
        {
            return wait(any_queue_, [this]() { return stack_.completions(); }, deadline, attempt, holding::LOCK);
        }

        //  As wait_until_any(), with ready() run without the lock, as for wait_unlocked(): such as a binding's
        //      binding_progress_of(), read by id while another task may close the binding.

        template <typename Ready>
        bool wait_any_unlocked( stack_time deadline, Ready &&ready )
        {
            return wait(any_queue_, [this]() { return stack_.completions(); }, deadline, ready, holding::NOTHING);
        }

        //  Has run_once() read the interface, and its activity ring the network task, until detached.  Attach an
        //      interface once it is bound: frames an unbound interface carries wait for it, as a test may want.  A failure
        //      when network_stack_limits::MAX_NETWORK_INTERFACES are attached already.

        minstd::simple_result attach( network_interface &interface )
        {
            {
                const guard locked = lock();

                if (!index_of(interface))
                {
                    const minstd::optional<uint32_t> free = free_index();

                    if (!free)
                    {
                        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
                    }

                    interfaces_[*free] = minstd::reference_wrapper<network_interface>(interface);
                    interface.set_activity_listener(activity_);
                }
            }

            Primitives::ring(doorbell_);

            return {};
        }

        void detach( network_interface &interface )
        {
            const guard locked = lock();
            const minstd::optional<uint32_t> index = index_of(interface);

            if (index)
            {
                interfaces_[*index].reset();
                interface.clear_activity_listener();
            }
        }

        //  The network task's loop body: up to RECEIVE_BATCH frames from each attached interface, the stack's timers,
        //      then a sleep until the next is due, an interface has frames, or another task's call needs the stack
        //      sooner.  Returns without sleeping while an interface has more frames.

        void run_once()
        {
            bool more = false;
            stack_time wake = NO_DEADLINE;
            uint32_t attached = 0;

            {
                const guard locked(*this, caller::NETWORK_TASK);

                network_task_wake_ = stack_time();         //  looking now: no call needs to ring it

                for (uint32_t index = 0; index < interfaces_.size(); index++)
                {
                    attached |= interfaces_[index] ? (1U << index) : 0;
                }
            }

            for (uint32_t index = 0; index < interfaces_.size(); index++)
            {
                uint32_t taken = 0;
                bool drained = (attached & (1U << index)) == 0;

                while (!drained && (taken < RECEIVE_BATCH))
                {
                    const guard locked(*this, caller::NETWORK_TASK);
                    const uint32_t limit = taken + LOCKED_FRAMES;

                    while (!drained && (taken < limit))
                    {
                        drained = !receive_one(index);
                        taken += drained ? 0 : 1;
                    }
                }

                more = more || (taken == RECEIVE_BATCH);
            }

            {
                const guard locked(*this, caller::NETWORK_TASK);
                const stack_time now = Primitives::now();

                stack_.poll(now);

                const stack_time next = stack_.next_deadline();

                wake = more ? now : minstd::min(next, now + IDLE_WAKE);
                network_task_wake_ = wake;
            }

            if (more)
            {
                return;
            }

            const stack_time now = Primitives::now();

            Primitives::sleep(doorbell_, (wake > now) ? (wake - now) : milliseconds(1));
        }

    private:
#ifdef INCLUDE_TEST_HELPERS
        friend class shared_stack_test_access;
#endif

        using attached_slot = minstd::optional<minstd::reference_wrapper<network_interface>>;

        network_stack &stack_;
        mutex_type mutex_;
        minstd::array<wait_queue_type, network_stack::MAX_OWNERS> owner_queues_;
        wait_queue_type any_queue_;
        doorbell_type doorbell_;
        activity_doorbell activity_;
        holder_check holder_;
        minstd::array<attached_slot, network_stack_limits::MAX_NETWORK_INTERFACES> interfaces_;

        //  When the network task next looks at the stack; under the lock.

        stack_time network_task_wake_ = NO_DEADLINE;

        //  Any task may take another's signals, but only once they were made, so whoever waits on one is woken.

        void unlock( caller who )
        {
            bool sooner = false;

            if (who == caller::OTHER_TASK)
            {
                const stack_time next = stack_.next_deadline();

                sooner = next < network_task_wake_;
                network_task_wake_ = sooner ? next : network_task_wake_;
            }

            Primitives::unlock(mutex_);

            const signalled_owners signalled = stack_.take_signalled();

            if (!signalled.empty())
            {
                signalled.for_each([this](uint32_t index) { Primitives::wake_all(owner_queues_[index]); });
                Primitives::wake_all(any_queue_);
            }

            if (sooner)
            {
                Primitives::ring(doorbell_);
            }
        }

        //  A closed owner's count never moves, so waiting on one lasts until the deadline.

        wait_queue_type &queue_of( const control_block_owner &owner ) noexcept
        {
            return (owner.signal_index() < network_stack::MAX_OWNERS) ? owner_queues_[owner.signal_index()] : any_queue_;
        }

        //  The count is read under the lock after attempt(), when nothing can signal, or without it before attempt(),
        //      so a signal after attempt() looked always moves it.

        template <typename Count, typename Attempt>
        bool wait( wait_queue_type &queue, Count &&count, stack_time deadline, Attempt &&attempt, holding held )
        {
            for (;;)
            {
                bool done = false;
                uint32_t seen = 0;

                if (held == holding::LOCK)
                {
                    const guard locked = lock();

                    done = attempt();
                    seen = count();
                }
                else
                {
                    seen = count();
                    done = attempt();
                }

                const stack_time now = Primitives::now();

                if (done)
                {
                    return true;
                }

                if (now >= deadline)
                {
                    return false;
                }

                const milliseconds left = (deadline - now < LONGEST_WAIT) ? milliseconds(deadline - now) : LONGEST_WAIT;

                Primitives::wait(queue, [&]() { return count() != seen; }, left);
            }
        }

        //  Under the lock.  False once the interface has nothing more, or isn't attached.

        bool receive_one( uint32_t index )
        {
            if (!interfaces_[index])
            {
                return false;
            }

            network_interface &interface = interfaces_[index]->get();
            const network_interface::receive_result received = interface.receive();

            if (!received)
            {
                return false;
            }

            stack_.input(interface, **received, Primitives::now());
            return true;
        }

        minstd::optional<uint32_t> index_of( const network_interface &interface ) const noexcept
        {
            for (uint32_t index = 0; index < interfaces_.size(); index++)
            {
                if (interfaces_[index] && (&interfaces_[index]->get() == &interface))
                {
                    return index;
                }
            }

            return {};
        }

        minstd::optional<uint32_t> free_index() const noexcept
        {
            for (uint32_t index = 0; index < interfaces_.size(); index++)
            {
                if (!interfaces_[index])
                {
                    return index;
                }
            }

            return {};
        }
    };
} // namespace minimaltcpip
