// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "fed_interface.h"
#include "stack_test_support.h"
#include "test_platform.h"

namespace
{
    using namespace minimaltcpip;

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

    //  The most frames it handed out under one hold of the platform's lock, and whether every one was under it.

    class lock_watching_interface : public fed_interface
    {
    public:
        explicit lock_watching_interface( const test_platform &platform )
            : fed_interface(HOST_MAC),
              platform_(platform)
        {
        }

        receive_result receive() override
        {
            if (platform_.locks_ != seen_)
            {
                seen_ = platform_.locks_;
                run_ = 0;
            }

            always_locked_ = always_locked_ && platform_.held_;

            receive_result received = fed_interface::receive();

            run_ += received ? 1 : 0;
            most_ = (run_ > most_) ? run_ : most_;

            return received;
        }

        uint32_t most() const noexcept
        {
            return most_;
        }

        bool always_locked() const noexcept
        {
            return always_locked_;
        }

    private:
        const test_platform &platform_;
        uint32_t seen_ = 0;
        uint32_t run_ = 0;
        uint32_t most_ = 0;
        bool always_locked_ = true;
    };

    //  The owner a call gave out.

    template <typename Result>
    auto taken(Result &&result)
    {
        CHECK_TRUE(result.has_value());

        return minstd::move(*result);
    }

    struct stack_fixture
    {
        test_platform platform_;
        network_stack::create_result owner_ = create_test_stack(test_key(), platform_);
        network_stack &stack_ = **owner_;
        fed_interface nic_{HOST_MAC};

        //  HOST on nic_, its address check skipped through on the clock.

        attached_interface attach_host()
        {
            attached_interface bound = attach_static(stack_, nic_, {.ip_address_ = HOST, .prefix_length_ = 24});

            for (uint32_t step = 0; (step < 16) && !bound.configuration(); step++)
            {
                test_clock() = next_deadline(stack_);
                poll(stack_);
            }

            CHECK_TRUE(bound.configuration().has_value());

            return bound;
        }

        //  An echo to PEER that times out in 10 ms, sooner than anything else the stack has due.

        echo echo_soon()
        {
            return taken(stack_.interfaces().start_echo(PEER, {.sequence_ = 0, .payload_length_ = 0}, milliseconds(10)));
        }
    };

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(StackLockTests)
    {
    };
#pragma GCC diagnostic pop

    TEST(StackLockTests, LettingGoWakesTheQueuesOfTheOwnersItCompletedFor)
    {
        stack_fixture fixture;
        const attached_interface bound = fixture.attach_host();
        const udp_socket first = taken(fixture.stack_.interfaces().open_udp(udp_port(5000)));
        const udp_socket second = taken(fixture.stack_.interfaces().open_udp(udp_port(5001)));
        const uint32_t any_wakes = fixture.platform_.wakes_[network_stack::ANY_QUEUE];

        input(fixture.stack_, fixture.nic_, datagram_to(udp_port(5000)));

        CHECK_EQUAL(1, fixture.platform_.wakes_[first.signal_index()]);
        CHECK_EQUAL(0, fixture.platform_.wakes_[second.signal_index()]);
        CHECK_EQUAL(any_wakes + 1, fixture.platform_.wakes_[network_stack::ANY_QUEUE]);

        (void)bound.configuration();

        CHECK_EQUAL(1, fixture.platform_.wakes_[first.signal_index()]);
        CHECK_EQUAL(any_wakes + 1, fixture.platform_.wakes_[network_stack::ANY_QUEUE]);
    }

    TEST(StackLockTests, AnotherTasksCallRingsTheNetworkTaskOnlyForAnEarlierDeadline)
    {
        stack_fixture fixture;
        const attached_interface bound = fixture.attach_host();

        fixture.stack_.run_once();

        const uint32_t before = fixture.platform_.rings_;

        (void)bound.configuration();

        CHECK_EQUAL(before, fixture.platform_.rings_);

        const echo pinging = fixture.echo_soon();

        CHECK_EQUAL(before + 1, fixture.platform_.rings_);

        (void)bound.configuration();

        CHECK_EQUAL_TEXT(before + 1, fixture.platform_.rings_, "rang again for a deadline it had rung for");

        fixture.stack_.run_once();

        CHECK_EQUAL(before + 1, fixture.platform_.rings_);
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(StackWaitTests)
    {
    };
#pragma GCC diagnostic pop

    TEST(StackWaitTests, ACheckThatHoldsAtOnceNeverWaits)
    {
        stack_fixture fixture;
        udp_socket socket = taken(fixture.stack_.interfaces().open_udp(udp_port(5000)));
        uint32_t checks = 0;

        CHECK_TRUE(socket.wait_until(fixture.stack_.now() + milliseconds(100), [&]()
                                     {
                                         checks++;
                                         return true; }));

        CHECK_EQUAL(1, checks);
        CHECK_EQUAL(0, fixture.platform_.waits_[socket.signal_index()]);
    }

    TEST(StackWaitTests, ACheckIsRetriedAfterWaitingOnItsOwnersQueue)
    {
        stack_fixture fixture;
        udp_socket socket = taken(fixture.stack_.interfaces().open_udp(udp_port(5000)));
        uint32_t checks = 0;

        CHECK_TRUE(socket.wait_until(fixture.stack_.now() + milliseconds(100), [&]()
                                     { return ++checks == 2; }));

        CHECK_EQUAL(2, checks);
        CHECK_EQUAL(1, fixture.platform_.waits_[socket.signal_index()]);
        CHECK_EQUAL(0, fixture.platform_.waits_[network_stack::ANY_QUEUE]);
    }

    //  The check runs without the lock, so it may call what takes it.

    TEST(StackWaitTests, ACheckMayCallWhatTakesTheLock)
    {
        stack_fixture fixture;
        const attached_interface bound = fixture.attach_host();
        echo pinging = fixture.echo_soon();
        uint32_t checks = 0;

        CHECK_TRUE(pinging.wait_until(fixture.stack_.now() + milliseconds(100), [&]()
                                      {
                                          CHECK_FALSE(fixture.platform_.held_);
                                          CHECK_EQUAL(static_cast<int>(echo_state::WAITING), static_cast<int>(pinging.status().state_));
                                          return ++checks == 2; }));

        CHECK_EQUAL(1, fixture.platform_.waits_[pinging.signal_index()]);

        //  The echo times out at the network task's next look, and the next wait sees it at once.

        fixture.stack_.run_once();

        CHECK_TRUE(pinging.wait_until(fixture.stack_.now() + milliseconds(100), [&]()
                                      { return pinging.state() == echo_state::TIMED_OUT; }));
        CHECK_EQUAL(1, fixture.platform_.waits_[pinging.signal_index()]);
    }

    TEST(StackWaitTests, AnOwnersWaitTakesWhatWasCompletedForIt)
    {
        stack_fixture fixture;
        const attached_interface bound = fixture.attach_host();
        udp_socket socket = taken(fixture.stack_.interfaces().open_udp(udp_port(5000)));

        input(fixture.stack_, fixture.nic_, datagram_to(udp_port(5000)));

        CHECK_TRUE(socket.wait(fixture.stack_.now() + milliseconds(100)) == completion_events().add(completion_event::RECEIVED));
        CHECK_EQUAL(0, fixture.platform_.waits_[socket.signal_index()]);

        const stack_time deadline = fixture.stack_.now() + milliseconds(100);

        CHECK_TRUE(socket.wait(deadline).empty());
        CHECK_EQUAL(1, fixture.platform_.waits_[socket.signal_index()]);
        CHECK_TRUE(fixture.stack_.now() >= deadline);
    }

    TEST(StackWaitTests, AClosedOwnersWaitReturnsAtOnce)
    {
        stack_fixture fixture;
        udp_socket socket = taken(fixture.stack_.interfaces().open_udp(udp_port(5000)));
        const stack_time start = fixture.stack_.now();

        socket.close();

        CHECK_FALSE(socket.wait_until(start + milliseconds(100), []()
                                      { return false; }));
        CHECK_TRUE(socket.wait(start + milliseconds(100)).empty());
        CHECK_TRUE(fixture.stack_.now() == start);
        CHECK_EQUAL(0, fixture.platform_.waits_[socket.signal_index()]);
    }

    TEST(StackWaitTests, AWaitOnAnyOwnerWatchesAnInterfaceByItsId)
    {
        stack_fixture fixture;
        minstd::optional<attached_interface> bound;

        bound.emplace(fixture.attach_host());

        const control_block_id id = bound->id();
        uint32_t checks = 0;

        CHECK_FALSE(fixture.stack_.wait_any(fixture.stack_.now() + milliseconds(100), [&]()
                                            {
                                                checks++;
                                                return !fixture.stack_.interface_progress_of(id).attached_; }));

        CHECK_EQUAL(1, fixture.platform_.waits_[network_stack::ANY_QUEUE]);
        CHECK_EQUAL(2, checks);

        bound.reset();

        CHECK_TRUE(fixture.stack_.wait_any(fixture.stack_.now() + milliseconds(100), [&]()
                                           { return !fixture.stack_.interface_progress_of(id).attached_; }));
        CHECK_EQUAL(1, fixture.platform_.waits_[network_stack::ANY_QUEUE]);
    }

    TEST(StackWaitTests, AWaitGivesUpOnceItsDeadlinePasses)
    {
        stack_fixture fixture;
        const stack_time deadline = fixture.stack_.now() + milliseconds(250);
        uint32_t checks = 0;

        CHECK_FALSE(fixture.stack_.wait_any(deadline, [&]()
                                            {
                                                checks++;
                                                return false; }));

        CHECK_EQUAL(1, fixture.platform_.waits_[network_stack::ANY_QUEUE]);
        CHECK_EQUAL(250, fixture.platform_.last_wait_->count());
        CHECK_EQUAL(2, checks);
        CHECK_TRUE(fixture.stack_.now() >= deadline);
    }

    TEST(StackWaitTests, AWaitWithNoDeadlineSleepsAnHourAtATime)
    {
        stack_fixture fixture;
        uint32_t checks = 0;

        CHECK_TRUE(fixture.stack_.wait_any(NO_DEADLINE, [&]()
                                           { return ++checks == 3; }));

        CHECK_EQUAL(2, fixture.platform_.waits_[network_stack::ANY_QUEUE]);
        CHECK_EQUAL(3600000, fixture.platform_.last_wait_->count());
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(StackNetworkTaskTests)
    {
    };
#pragma GCC diagnostic pop

    TEST(StackNetworkTaskTests, OnlyAttachedInterfacesAreRead)
    {
        stack_fixture fixture;
        const ethernet_frame frame = datagram_to(udp_port(5000));
        minstd::optional<attached_interface> attached;

        CHECK_TRUE(fixture.nic_.feed(frame));
        CHECK_TRUE(fixture.nic_.feed(frame));

        fixture.stack_.run_once();

        CHECK_EQUAL(2, fixture.nic_.waiting());

        attached.emplace(taken(attach(fixture.stack_, fixture.nic_)));
        CHECK_TRUE(fixture.nic_.has_listener());

        fixture.stack_.run_once();

        CHECK_EQUAL(0, fixture.nic_.waiting());

        attached.reset();

        CHECK_FALSE(fixture.nic_.has_listener());
        CHECK_TRUE(fixture.nic_.feed(frame));

        fixture.stack_.run_once();

        CHECK_EQUAL(1, fixture.nic_.waiting());
    }

    TEST(StackNetworkTaskTests, AnInterfaceAttachedAsALinkDeviceIsLeftToTheCaller)
    {
        stack_fixture fixture;
        const uint32_t rings = fixture.platform_.rings_;
        const attached_interface attached = taken(attach(fixture.stack_, static_cast<link_device &>(fixture.nic_)));

        CHECK_FALSE(fixture.nic_.has_listener());
        CHECK_EQUAL(rings, fixture.platform_.rings_);
        CHECK_TRUE(fixture.nic_.feed(datagram_to(udp_port(5000))));

        fixture.stack_.run_once();

        CHECK_EQUAL(1, fixture.nic_.waiting());
    }

    TEST(StackNetworkTaskTests, AnAttachedInterfacesActivityRingsTheNetworkTask)
    {
        stack_fixture fixture;
        const attached_interface attached = taken(attach(fixture.stack_, fixture.nic_));
        const uint32_t rings = fixture.platform_.rings_;

        CHECK_TRUE(rings > 0);
        CHECK_TRUE(fixture.nic_.feed(datagram_to(udp_port(5000))));
        CHECK_EQUAL(rings + 1, fixture.platform_.rings_);
    }

    TEST(StackNetworkTaskTests, AttachingTwiceOrPastTheTableIsRefused)
    {
        stack_fixture fixture;
        minstd::array<fed_interface, network_stack_limits::MAX_NETWORK_INTERFACES> others = {{fed_interface(HOST_MAC), fed_interface(HOST_MAC), fed_interface(HOST_MAC), fed_interface(HOST_MAC)}};
        minstd::array<minstd::optional<attached_interface>, network_stack_limits::MAX_NETWORK_INTERFACES> attached;

        static_assert(network_stack_limits::MAX_NETWORK_INTERFACES == 4, "one interface named for each slot");

        attached[0].emplace(taken(attach(fixture.stack_, fixture.nic_)));

        CHECK_EQUAL(static_cast<int>(network_stack::attach_result_code::ALREADY_ATTACHED),
                    static_cast<int>(attach(fixture.stack_, fixture.nic_).result_code()));
        CHECK_EQUAL(static_cast<int>(network_stack::attach_result_code::ALREADY_ATTACHED),
                    static_cast<int>(attach(fixture.stack_, static_cast<link_device &>(fixture.nic_)).result_code()));

        for (uint32_t i = 1; i < attached.size(); i++)
        {
            attached[i].emplace(taken(attach(fixture.stack_, others[i])));
        }

        CHECK_EQUAL(static_cast<int>(network_stack::attach_result_code::TABLE_FULL), static_cast<int>(attach(fixture.stack_, others[0]).result_code()));
        CHECK_FALSE(others[0].has_listener());

        attached[0].reset();

        attached[0].emplace(taken(attach(fixture.stack_, others[0])));
    }

    TEST(StackNetworkTaskTests, ABatchLeftWaitingIsReadBeforeSleeping)
    {
        stack_fixture fixture;
        const ethernet_frame frame = datagram_to(udp_port(5000));
        const attached_interface attached = taken(attach(fixture.stack_, fixture.nic_));

        for (uint32_t i = 0; i < network_stack::RECEIVE_BATCH + 1; i++)
        {
            CHECK_TRUE(fixture.nic_.feed(frame));
        }

        fixture.stack_.run_once();

        CHECK_EQUAL(1, fixture.nic_.waiting());
        CHECK_FALSE(fixture.platform_.slept_.has_value());

        fixture.stack_.run_once();

        CHECK_EQUAL(0, fixture.nic_.waiting());
        CHECK_TRUE(fixture.platform_.slept_.has_value());
    }

    TEST(StackNetworkTaskTests, TheNetworkTaskReadsUnderTheLockAndLetsGoAfterEachFewFrames)
    {
        stack_fixture fixture;
        lock_watching_interface nic(fixture.platform_);
        const ethernet_frame frame = datagram_to(udp_port(5000));
        const attached_interface attached = taken(attach(fixture.stack_, nic));

        for (uint32_t i = 0; i < 2 * network_stack::LOCKED_FRAMES + 1; i++)
        {
            CHECK_TRUE(nic.feed(frame));
        }

        fixture.stack_.run_once();

        CHECK_EQUAL(0, nic.waiting());
        CHECK_EQUAL(network_stack::LOCKED_FRAMES, nic.most());
        CHECK_TRUE(nic.always_locked());
        CHECK_FALSE(fixture.platform_.held_);
    }

    TEST(StackNetworkTaskTests, TheNetworkTaskSleepsUntilTheNextDeadlineOrAtMostIdleWake)
    {
        stack_fixture fixture;

        fixture.stack_.run_once();

        CHECK_EQUAL(network_stack::IDLE_WAKE.count(), fixture.platform_.slept_->count());

        const attached_interface bound = fixture.attach_host();
        const echo pinging = fixture.echo_soon();

        fixture.stack_.run_once();

        CHECK_TRUE(fixture.platform_.slept_->count() <= 10);
    }
} // namespace
