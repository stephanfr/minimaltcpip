// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "fed_interface.h"
#include "shared_stack.h"
#include "stack_test_support.h"

namespace minimaltcpip
{
    class shared_stack_test_access
    {
    public:
        template <typename P>
        static typename P::wait_queue_type &queue_of(shared_stack<P> &shared, const control_block_owner &owner)
        {
            return shared.queue_of(owner);
        }

        template <typename P>
        static typename P::wait_queue_type &any_queue(shared_stack<P> &shared)
        {
            return shared.any_queue_;
        }

        template <typename P>
        static typename P::doorbell_type &doorbell(shared_stack<P> &shared)
        {
            return shared.doorbell_;
        }

        template <typename P>
        static bool locked(shared_stack<P> &shared)
        {
            return shared.mutex_.held_;
        }

        template <typename P>
        static const uint32_t &locks(shared_stack<P> &shared)
        {
            return shared.mutex_.locks_;
        }
    };
} // namespace minimaltcpip

namespace
{
    using namespace minimaltcpip;

    //  One task's view: nothing ever wakes a wait, so each lasts its whole timeout, which the clock then skips.

    struct recording_primitives
    {
        struct mutex_type
        {
            bool held_ = false;
            uint32_t locks_ = 0;
        };

        struct wait_queue_type
        {
            uint32_t waits_ = 0;
            uint32_t wakes_ = 0;
        };

        struct doorbell_type
        {
            uint32_t rings_ = 0;
        };

        static inline stack_time now_;
        static inline minstd::optional<milliseconds> last_wait_;
        static inline minstd::optional<milliseconds> slept_;

        static void reset()
        {
            now_ = stack_time(milliseconds(1000000));
            last_wait_.reset();
            slept_.reset();
        }

        static void lock(mutex_type &mutex)
        {
            CHECK_FALSE_TEXT(mutex.held_, "locked twice");
            mutex.held_ = true;
            mutex.locks_++;
        }

        static void unlock(mutex_type &mutex)
        {
            CHECK_TRUE(mutex.held_);
            mutex.held_ = false;
        }

        static bool held(const mutex_type &mutex)
        {
            return mutex.held_;
        }

        template <typename Ready>
        static void wait(wait_queue_type &queue, Ready &&ready, milliseconds timeout)
        {
            queue.waits_++;
            last_wait_ = timeout;

            if (!ready())
            {
                now_ += timeout;
            }
        }

        static void wake_all(wait_queue_type &queue)
        {
            queue.wakes_++;
        }

        static void ring(doorbell_type &doorbell)
        {
            doorbell.rings_++;
        }

        static void sleep(doorbell_type &, milliseconds timeout)
        {
            slept_ = timeout;
        }

        static stack_time now()
        {
            return now_;
        }
    };

    using test_shared_stack = shared_stack<recording_primitives>;
    using access = shared_stack_test_access;

    const ipv4_address HOST(10, 0, 2, 15);
    const ipv4_address PEER(10, 0, 2, 2);
    const mac_address HOST_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x01);
    const mac_address PEER_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x02);

    ethernet_frame datagram_to(udp_port port)
    {
        const minstd::array<uint8_t, 1> payload = {7};

        return udp_datagram_for({.source_ = PEER, .destination_ = HOST}, 1, {.source_ = udp_port(9000), .destination_ = port}, byte_view(payload))
            .to_frame({.source_ = PEER_MAC, .destination_ = HOST_MAC});
    }

    //  The most frames it handed out under one hold of the lock that 'locks' counts.

    class lock_watching_interface : public fed_interface
    {
    public:
        explicit lock_watching_interface( const uint32_t &locks )
            : fed_interface(HOST_MAC),
              locks_(locks)
        {
        }

        receive_result receive() override
        {
            if (locks_ != seen_)
            {
                seen_ = locks_;
                run_ = 0;
            }

            receive_result received = fed_interface::receive();

            run_ += received ? 1 : 0;
            most_ = (run_ > most_) ? run_ : most_;

            return received;
        }

        uint32_t most() const noexcept
        {
            return most_;
        }

    private:
        const uint32_t &locks_;
        uint32_t seen_ = 0;
        uint32_t run_ = 0;
        uint32_t most_ = 0;
    };

    //  The owner a call gave out.

    template <typename Result>
    auto taken(Result &&result)
    {
        CHECK_TRUE(result.has_value());

        return minstd::move(*result);
    }

    struct shared_fixture
    {
        network_stack::create_result owner_ = create_test_stack();
        network_stack &stack_ = **owner_;
        test_shared_stack shared_{stack_};
        fed_interface nic_{HOST_MAC};

        //  HOST on nic_, its address check skipped through on the clock.

        binding bind_host()
        {
            const test_shared_stack::guard locked = shared_.lock();
            binding bound = taken(locked->bind(nic_, {.ip_address_ = HOST, .prefix_length_ = 24}, recording_primitives::now_));

            for (uint32_t step = 0; (step < 16) && !bound.configuration(); step++)
            {
                recording_primitives::now_ = locked->next_deadline();
                locked->poll(recording_primitives::now_);
            }

            CHECK_TRUE(bound.configuration().has_value());

            return bound;
        }

        //  An echo to PEER that times out in 10 ms, sooner than anything else the stack has due.

        echo echo_soon()
        {
            const test_shared_stack::guard locked = shared_.lock();

            return taken(locked->start_echo(PEER, {.sequence_ = 0, .payload_length_ = 0}, milliseconds(10), recording_primitives::now_));
        }
    };

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(SharedStackLockTests)
    {
        void setup() override
        {
            recording_primitives::reset();
        }
    };
#pragma GCC diagnostic pop

    TEST(SharedStackLockTests, AGuardHoldsTheLockUntilItGoes)
    {
        shared_fixture fixture;

        {
            const test_shared_stack::guard locked = fixture.shared_.lock();

            CHECK_TRUE(access::locked(fixture.shared_));
            CHECK_EQUAL(0, locked->count(stack_counters::UDP_RECEIVED));
        }

        CHECK_FALSE(access::locked(fixture.shared_));
    }

    uint32_t failures_reported = 0;

    void CountFailure(const char *, const char *, const char *, int)
    {
        failures_reported++;
    }

    TEST(SharedStackLockTests, TheStackChecksItIsCalledUnderTheLock)
    {
        const minstd::failure_hook_type previous = minstd::set_failure_hook(CountFailure);

        failures_reported = 0;

        {
            shared_fixture fixture;

            {
                const test_shared_stack::guard locked = fixture.shared_.lock();

                locked->poll(recording_primitives::now_);
            }

            CHECK_EQUAL(0, failures_reported);

            fixture.stack_.poll(recording_primitives::now_);

            CHECK_EQUAL(1, failures_reported);
        }

        //  The check goes with the shared_stack.

        network_stack::create_result outliving = create_test_stack(test_key(70));

        {
            const test_shared_stack shared(**outliving);
        }

        (*outliving)->poll(recording_primitives::now_);

        CHECK_EQUAL(1, failures_reported);

        (void)minstd::set_failure_hook(previous);
    }

    TEST(SharedStackLockTests, LettingGoWakesTheQueuesOfTheOwnersItCompletedFor)
    {
        shared_fixture fixture;
        minstd::optional<binding> bound;
        minstd::optional<udp_socket> first;
        minstd::optional<udp_socket> second;

        bound.emplace(fixture.bind_host());

        {
            const test_shared_stack::guard locked = fixture.shared_.lock();

            first.emplace(taken(locked->open_udp(udp_port(5000))));
            second.emplace(taken(locked->open_udp(udp_port(5001))));
        }

        const uint32_t any_wakes = access::any_queue(fixture.shared_).wakes_;

        {
            const test_shared_stack::guard locked = fixture.shared_.lock();

            locked->input(fixture.nic_, datagram_to(udp_port(5000)), recording_primitives::now_);
        }

        CHECK_EQUAL(1, access::queue_of(fixture.shared_, *first).wakes_);
        CHECK_EQUAL(0, access::queue_of(fixture.shared_, *second).wakes_);
        CHECK_EQUAL(any_wakes + 1, access::any_queue(fixture.shared_).wakes_);

        {
            const test_shared_stack::guard locked = fixture.shared_.lock();
        }

        CHECK_EQUAL(1, access::queue_of(fixture.shared_, *first).wakes_);
        CHECK_EQUAL(any_wakes + 1, access::any_queue(fixture.shared_).wakes_);

        const test_shared_stack::guard locked = fixture.shared_.lock();

        first.reset();
        second.reset();
        bound.reset();
    }

    TEST(SharedStackLockTests, AnotherTasksCallRingsTheNetworkTaskOnlyForAnEarlierDeadline)
    {
        shared_fixture fixture;
        minstd::optional<binding> bound;
        minstd::optional<echo> pinging;
        uint32_t &rings = access::doorbell(fixture.shared_).rings_;

        bound.emplace(fixture.bind_host());
        fixture.shared_.run_once();

        const uint32_t before = rings;

        {
            const test_shared_stack::guard locked = fixture.shared_.lock();
        }

        CHECK_EQUAL(before, rings);

        pinging.emplace(fixture.echo_soon());

        CHECK_EQUAL(before + 1, rings);

        {
            const test_shared_stack::guard locked = fixture.shared_.lock();
        }

        CHECK_EQUAL_TEXT(before + 1, rings, "rang again for a deadline it had rung for");

        fixture.shared_.run_once();

        CHECK_EQUAL(before + 1, rings);

        const test_shared_stack::guard locked = fixture.shared_.lock();

        pinging.reset();
        bound.reset();
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(SharedStackWaitTests)
    {
        void setup() override
        {
            recording_primitives::reset();
        }
    };
#pragma GCC diagnostic pop

    TEST(SharedStackWaitTests, AnAttemptThatSucceedsAtOnceNeverWaits)
    {
        shared_fixture fixture;
        minstd::optional<udp_socket> socket;
        uint32_t attempts = 0;

        {
            const test_shared_stack::guard locked = fixture.shared_.lock();

            socket.emplace(taken(locked->open_udp(udp_port(5000))));
        }

        CHECK_TRUE(fixture.shared_.wait_until(*socket, recording_primitives::now_ + milliseconds(100), [&]()
                                              {
                                                  CHECK_TRUE(access::locked(fixture.shared_));
                                                  attempts++;
                                                  return true; }));

        CHECK_EQUAL(1, attempts);
        CHECK_EQUAL(0, access::queue_of(fixture.shared_, *socket).waits_);

        const test_shared_stack::guard locked = fixture.shared_.lock();

        socket.reset();
    }

    TEST(SharedStackWaitTests, AnAttemptIsRetriedAfterWaitingOnItsOwnersQueue)
    {
        shared_fixture fixture;
        minstd::optional<udp_socket> socket;
        uint32_t attempts = 0;

        {
            const test_shared_stack::guard locked = fixture.shared_.lock();

            socket.emplace(taken(locked->open_udp(udp_port(5000))));
        }

        CHECK_TRUE(fixture.shared_.wait_until(*socket, recording_primitives::now_ + milliseconds(100), [&]()
                                              { return ++attempts == 2; }));

        CHECK_EQUAL(2, attempts);
        CHECK_EQUAL(1, access::queue_of(fixture.shared_, *socket).waits_);
        CHECK_EQUAL(0, access::any_queue(fixture.shared_).waits_);

        const test_shared_stack::guard locked = fixture.shared_.lock();

        socket.reset();
    }

    TEST(SharedStackWaitTests, AnUnlockedWaitChecksWithoutTheLockAndWaitsOnItsOwnersQueue)
    {
        shared_fixture fixture;
        minstd::optional<binding> bound;
        minstd::optional<echo> pinging;
        uint32_t checks = 0;

        bound.emplace(fixture.bind_host());
        pinging.emplace(fixture.echo_soon());

        const uint32_t locks = access::locks(fixture.shared_);

        CHECK_TRUE(fixture.shared_.wait_unlocked(*pinging, recording_primitives::now_ + milliseconds(100), [&]()
                                                 {
                                                     CHECK_FALSE(access::locked(fixture.shared_));
                                                     CHECK_EQUAL(static_cast<int>(echo_state::WAITING), static_cast<int>(pinging->state()));
                                                     return ++checks == 2; }));

        CHECK_EQUAL(locks, access::locks(fixture.shared_));
        CHECK_EQUAL(1, access::queue_of(fixture.shared_, *pinging).waits_);
        CHECK_EQUAL(0, access::any_queue(fixture.shared_).waits_);

        //  The echo times out at the network task's next look, and the next wait sees it at once.

        fixture.shared_.run_once();

        CHECK_TRUE(fixture.shared_.wait_unlocked(*pinging, recording_primitives::now_ + milliseconds(100), [&]()
                                                 { return pinging->state() == echo_state::TIMED_OUT; }));
        CHECK_EQUAL(1, access::queue_of(fixture.shared_, *pinging).waits_);

        const test_shared_stack::guard locked = fixture.shared_.lock();

        pinging.reset();
        bound.reset();
    }

    TEST(SharedStackWaitTests, AnUnlockedWaitOnAnyOwnerWatchesABindingByItsId)
    {
        shared_fixture fixture;
        minstd::optional<binding> bound;

        bound.emplace(fixture.bind_host());

        const control_block_id id = bound->id();
        const uint32_t locks = access::locks(fixture.shared_);
        uint32_t checks = 0;

        CHECK_FALSE(fixture.shared_.wait_any_unlocked(recording_primitives::now_ + milliseconds(100), [&]()
                                                      {
                                                          CHECK_FALSE(access::locked(fixture.shared_));
                                                          checks++;
                                                          return !fixture.stack_.binding_progress_of(id).bound_; }));

        CHECK_EQUAL(locks, access::locks(fixture.shared_));
        CHECK_EQUAL(1, access::any_queue(fixture.shared_).waits_);
        CHECK_EQUAL(2, checks);

        {
            const test_shared_stack::guard locked = fixture.shared_.lock();

            bound.reset();
        }

        CHECK_TRUE(fixture.shared_.wait_any_unlocked(recording_primitives::now_ + milliseconds(100), [&]()
                                                     { return !fixture.stack_.binding_progress_of(id).bound_; }));
        CHECK_EQUAL(1, access::any_queue(fixture.shared_).waits_);
    }

    TEST(SharedStackWaitTests, AWaitGivesUpOnceItsDeadlinePasses)
    {
        shared_fixture fixture;
        const stack_time deadline = recording_primitives::now_ + milliseconds(250);
        uint32_t attempts = 0;

        CHECK_FALSE(fixture.shared_.wait_until_any(deadline, [&]()
                                                   {
                                                       attempts++;
                                                       return false; }));

        CHECK_EQUAL(1, access::any_queue(fixture.shared_).waits_);
        CHECK_EQUAL(250, recording_primitives::last_wait_->count());
        CHECK_EQUAL(2, attempts);
        CHECK_TRUE(recording_primitives::now_ >= deadline);
        CHECK_FALSE(access::locked(fixture.shared_));
    }

    TEST(SharedStackWaitTests, AWaitWithNoDeadlineSleepsAnHourAtATime)
    {
        shared_fixture fixture;
        uint32_t attempts = 0;

        CHECK_TRUE(fixture.shared_.wait_until_any(NO_DEADLINE, [&]()
                                                  { return ++attempts == 3; }));

        CHECK_EQUAL(2, access::any_queue(fixture.shared_).waits_);
        CHECK_EQUAL(3600000, recording_primitives::last_wait_->count());
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(SharedStackNetworkTaskTests)
    {
        void setup() override
        {
            recording_primitives::reset();
        }
    };
#pragma GCC diagnostic pop

    TEST(SharedStackNetworkTaskTests, OnlyAttachedInterfacesAreRead)
    {
        shared_fixture fixture;
        const ethernet_frame frame = datagram_to(udp_port(5000));

        CHECK_TRUE(fixture.nic_.feed(frame));
        CHECK_TRUE(fixture.nic_.feed(frame));

        fixture.shared_.run_once();

        CHECK_EQUAL(2, fixture.nic_.waiting());

        CHECK_TRUE(fixture.shared_.attach(fixture.nic_).has_value());
        CHECK_TRUE(fixture.nic_.has_listener());

        fixture.shared_.run_once();

        CHECK_EQUAL(0, fixture.nic_.waiting());

        fixture.shared_.detach(fixture.nic_);

        CHECK_FALSE(fixture.nic_.has_listener());
        CHECK_TRUE(fixture.nic_.feed(frame));

        fixture.shared_.run_once();

        CHECK_EQUAL(1, fixture.nic_.waiting());
    }

    TEST(SharedStackNetworkTaskTests, AnAttachedInterfacesActivityRingsTheNetworkTask)
    {
        shared_fixture fixture;
        uint32_t &rings = access::doorbell(fixture.shared_).rings_;

        CHECK_TRUE(fixture.shared_.attach(fixture.nic_).has_value());

        const uint32_t attached = rings;

        CHECK_TRUE(attached > 0);
        CHECK_TRUE(fixture.nic_.feed(datagram_to(udp_port(5000))));
        CHECK_EQUAL(attached + 1, rings);

        fixture.shared_.detach(fixture.nic_);
    }

    TEST(SharedStackNetworkTaskTests, AttachingTwiceTakesOneSlotAndAFullTableRefuses)
    {
        shared_fixture fixture;
        minstd::array<fed_interface, network_stack_limits::MAX_NETWORK_INTERFACES> others = {{fed_interface(HOST_MAC), fed_interface(HOST_MAC), fed_interface(HOST_MAC), fed_interface(HOST_MAC)}};

        static_assert(network_stack_limits::MAX_NETWORK_INTERFACES == 4, "one interface named for each slot");

        CHECK_TRUE(fixture.shared_.attach(fixture.nic_).has_value());
        CHECK_TRUE(fixture.shared_.attach(fixture.nic_).has_value());

        for (uint32_t i = 0; i + 1 < others.size(); i++)
        {
            CHECK_TRUE(fixture.shared_.attach(others[i]).has_value());
        }

        CHECK_FALSE(fixture.shared_.attach(others.back()).has_value());
        CHECK_FALSE(others.back().has_listener());

        fixture.shared_.detach(fixture.nic_);

        CHECK_TRUE(fixture.shared_.attach(others.back()).has_value());

        for (fed_interface &other : others)
        {
            fixture.shared_.detach(other);
        }
    }

    TEST(SharedStackNetworkTaskTests, ABatchLeftWaitingIsReadBeforeSleeping)
    {
        shared_fixture fixture;
        const ethernet_frame frame = datagram_to(udp_port(5000));

        CHECK_TRUE(fixture.shared_.attach(fixture.nic_).has_value());

        for (uint32_t i = 0; i < test_shared_stack::RECEIVE_BATCH + 1; i++)
        {
            CHECK_TRUE(fixture.nic_.feed(frame));
        }

        fixture.shared_.run_once();

        CHECK_EQUAL(1, fixture.nic_.waiting());
        CHECK_FALSE(recording_primitives::slept_.has_value());

        fixture.shared_.run_once();

        CHECK_EQUAL(0, fixture.nic_.waiting());
        CHECK_TRUE(recording_primitives::slept_.has_value());

        fixture.shared_.detach(fixture.nic_);
    }

    TEST(SharedStackNetworkTaskTests, TheNetworkTaskLetsGoOfTheLockAfterEachFewFrames)
    {
        shared_fixture fixture;
        lock_watching_interface nic(access::locks(fixture.shared_));
        const ethernet_frame frame = datagram_to(udp_port(5000));

        CHECK_TRUE(fixture.shared_.attach(nic).has_value());

        for (uint32_t i = 0; i < 2 * test_shared_stack::LOCKED_FRAMES + 1; i++)
        {
            CHECK_TRUE(nic.feed(frame));
        }

        fixture.shared_.run_once();

        CHECK_EQUAL(0, nic.waiting());
        CHECK_EQUAL(test_shared_stack::LOCKED_FRAMES, nic.most());
        CHECK_FALSE(access::locked(fixture.shared_));

        fixture.shared_.detach(nic);
    }

    TEST(SharedStackNetworkTaskTests, TheNetworkTaskSleepsUntilTheNextDeadlineOrAtMostIdleWake)
    {
        shared_fixture fixture;

        fixture.shared_.run_once();

        CHECK_EQUAL(test_shared_stack::IDLE_WAKE.count(), recording_primitives::slept_->count());

        minstd::optional<binding> bound;
        minstd::optional<echo> pinging;

        bound.emplace(fixture.bind_host());
        pinging.emplace(fixture.echo_soon());

        fixture.shared_.run_once();

        CHECK_TRUE(recording_primitives::slept_->count() <= 10);

        const test_shared_stack::guard locked = fixture.shared_.lock();

        pinging.reset();
        bound.reset();
    }
} // namespace
