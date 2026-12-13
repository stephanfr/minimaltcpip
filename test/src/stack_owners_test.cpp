// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "minimaltcpip.h"
#include "network_stack_test_access.h"
#include "stack_test_support.h"

#include <utility>

namespace
{
    using namespace minimaltcpip;

    using LookupState = lookup_state;
    using ReceiveCode = receive_udp_result_code;

    //  What a start or an open made; fails the test if it made nothing.

    template <typename RESULT>
    auto Started(RESULT &&result)
    {
        CHECK_TRUE(result.has_value());
        return minstd::move(*result);
    }

    uint32_t failures_reported = 0;

    //  Answers as told, counting the times it is asked.

    class switchable_check : public serialization_check
    {
    public:
        bool held() const override
        {
            asked_++;
            return held_;
        }

        bool held_ = true;
        mutable uint32_t asked_ = 0;
    };

    void CountFailure(const char *, const char *, const char *, int)
    {
        failures_reported++;
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(StackOwnerTests)
    {
        network_stack::create_result owner = create_test_stack();
        network_stack &stack = **owner;

        void teardown() override
        {
            CHECK_EQUAL(0, network_stack_test_access::owners(stack));
            CHECK_TRUE(network_stack_test_access::dispatcher_agrees(stack));
            CHECK_TRUE(network_stack_test_access::published_states_agree(stack));
        }

        //  Opening it again closes it again at once.

        bool PortFree(udp_port port)
        {
            return stack.open_udp(port).has_value();
        }

        uint32_t Owners()
        {
            return network_stack_test_access::owners(stack);
        }
    };
#pragma GCC diagnostic pop

    TEST(StackOwnerTests, ASocketClosesWhenDestroyed)
    {
        {
            const udp_socket socket = Started(stack.open_udp(udp_port(5000)));

            CHECK_FALSE(PortFree(udp_port(5000)));
            CHECK_EQUAL(1, Owners());
        }

        CHECK_TRUE(PortFree(udp_port(5000)));
        CHECK_EQUAL(0, Owners());
    }

    TEST(StackOwnerTests, ASocketClosesOnce)
    {
        udp_socket first = Started(stack.open_udp(udp_port(5000)));

        first.close();
        CHECK_TRUE(first.id() == control_block_id());
        CHECK_EQUAL(udp_port(5000), first.port());
        CHECK_EQUAL(static_cast<int>(ReceiveCode::CLOSED), static_cast<int>(first.receive().result_code()));

        //  Closing it again leaves alone the socket that took its port and its slot.

        const udp_socket second = Started(stack.open_udp(udp_port(5000)));

        first.close();
        CHECK_FALSE(PortFree(udp_port(5000)));
        CHECK_EQUAL(1, Owners());
    }

    TEST(StackOwnerTests, AMovedSocketIsClosedOnlyByItsNewOwner)
    {
        udp_socket first = Started(stack.open_udp(udp_port(5000)));
        const control_block_id id = first.id();
        udp_socket second = minstd::move(first);

        CHECK_TRUE(second.id() == id);
        CHECK_TRUE(first.id() == control_block_id());
        CHECK_EQUAL(udp_port(5000), second.port());
        CHECK_EQUAL(static_cast<int>(ReceiveCode::CLOSED), static_cast<int>(first.receive().result_code()));
        CHECK_EQUAL(static_cast<int>(ReceiveCode::EMPTY), static_cast<int>(second.receive().result_code()));

        first.close();
        CHECK_FALSE(PortFree(udp_port(5000)));
        CHECK_EQUAL(1, Owners());
    }

    TEST(StackOwnerTests, AssigningASocketClosesTheOneItHeld)
    {
        udp_socket kept = Started(stack.open_udp(udp_port(5000)));
        udp_socket moved = Started(stack.open_udp(udp_port(5001)));

        kept = minstd::move(moved);

        CHECK_TRUE(PortFree(udp_port(5000)));
        CHECK_FALSE(PortFree(udp_port(5001)));
        CHECK_EQUAL(udp_port(5001), kept.port());
        CHECK_EQUAL(static_cast<int>(ReceiveCode::CLOSED), static_cast<int>(moved.receive().result_code()));
        CHECK_EQUAL(1, Owners());
    }

    //  Each stack issues the same first id, and the socket closes only its own.

    TEST(StackOwnerTests, ASocketReachesOnlyTheStackThatOpenedIt)
    {
        network_stack::create_result other_owner = create_test_stack(test_key(100));
        network_stack &other = **other_owner;
        udp_socket here = Started(stack.open_udp(udp_port(5000)));
        const udp_socket there = Started(other.open_udp(udp_port(5000)));

        CHECK_TRUE(here.id() == there.id());

        here.close();

        CHECK_TRUE(PortFree(udp_port(5000)));
        CHECK_FALSE(other.open_udp(udp_port(5000)).has_value());
        CHECK_EQUAL(1, network_stack_test_access::owners(other));
    }

    //  A bad name and localhost settle at once, with no interface.

    TEST(StackOwnerTests, ALookupClosesWhenDestroyedAndOnce)
    {
        {
            const lookup resolving = Started(stack.start_lookup("a..b", At(0)));

            CHECK_EQUAL(1, Owners());
        }

        CHECK_EQUAL(0, Owners());

        lookup first = Started(stack.start_lookup("a..b", At(0)));

        first.close();
        CHECK_TRUE(first.id() == control_block_id());
        CHECK_EQUAL(static_cast<int>(LookupState::CLOSED), static_cast<int>(first.status().state_));
        CHECK_FALSE(first.status().address_.has_value());

        const lookup second = Started(stack.start_lookup("localhost", At(0)));

        first.close();
        CHECK_EQUAL(static_cast<int>(LookupState::RESOLVED), static_cast<int>(second.status().state_));
        CHECK_EQUAL(1, Owners());
    }

    TEST(StackOwnerTests, AMovedLookupIsClosedOnlyByItsNewOwner)
    {
        lookup first = Started(stack.start_lookup("localhost", At(0)));
        lookup second = minstd::move(first);

        first.close();
        CHECK_EQUAL(static_cast<int>(LookupState::CLOSED), static_cast<int>(first.status().state_));
        CHECK_EQUAL(static_cast<int>(LookupState::RESOLVED), static_cast<int>(second.status().state_));
        CHECK_TRUE(second.status().address_ == ipv4_address::loopback());
        CHECK_EQUAL(1, Owners());

        //  Assigning closes the one it held.

        lookup other = Started(stack.start_lookup("a..b", At(0)));

        second = minstd::move(other);
        CHECK_EQUAL(static_cast<int>(LookupState::BAD_NAME), static_cast<int>(second.status().state_));
        CHECK_EQUAL(1, Owners());
    }

    //  localhost settles before start_lookup() returns the owner, and the owner still hears of it.

    TEST(StackOwnerTests, AnOwnerIsSignalledWhatItsControlBlockCompleted)
    {
        lookup resolved = Started(stack.start_lookup("localhost", At(0)));
        const signalled_owners signalled = stack.take_signalled();

        CHECK_EQUAL(1, resolved.completions());
        CHECK_TRUE(signalled.contains(resolved.signal_index()));
        CHECK_TRUE(resolved.take_events() == completion_events().add(completion_event::SETTLED));
        CHECK_TRUE(resolved.take_events().empty());
        CHECK_TRUE(stack.take_signalled().empty());
        CHECK_EQUAL(1, resolved.completions());
    }

    TEST(StackOwnerTests, EachOpenOwnerHasASignalIndexOfItsOwn)
    {
        constexpr uint32_t SOCKETS = network_stack_test_access::MAX_UDP_SOCKETS;
        constexpr uint32_t LOOKUPS = network_stack_test_access::MAX_LOOKUPS;

        minstd::array<minstd::optional<udp_socket>, SOCKETS> sockets;
        minstd::array<minstd::optional<lookup>, LOOKUPS> lookups;
        minstd::array<uint32_t, SOCKETS + LOOKUPS> indexes{};

        for (uint32_t i = 0; i < SOCKETS; i++)
        {
            sockets[i].emplace(Started(stack.open_udp(udp_port(static_cast<uint16_t>(5000 + i)))));
            indexes[i] = sockets[i]->signal_index();
        }

        for (uint32_t i = 0; i < LOOKUPS; i++)
        {
            lookups[i].emplace(Started(stack.start_lookup("localhost", At(0))));
            indexes[SOCKETS + i] = lookups[i]->signal_index();
        }

        for (uint32_t i = 0; i < indexes.size(); i++)
        {
            CHECK_TRUE(indexes[i] < network_stack::MAX_OWNERS);

            for (uint32_t j = i + 1; j < indexes.size(); j++)
            {
                CHECK_TRUE(indexes[i] != indexes[j]);
            }
        }
    }

    TEST(StackOwnerTests, ALookupsStateReadsWithoutTheLockAsItsStatusDoes)
    {
        lookup resolved = Started(stack.start_lookup("localhost", At(0)));
        const lookup refused = Started(stack.start_lookup("a..b", At(0)));

        CHECK_EQUAL(static_cast<int>(LookupState::RESOLVED), static_cast<int>(resolved.state()));
        CHECK_EQUAL(static_cast<int>(LookupState::BAD_NAME), static_cast<int>(refused.state()));

        lookup moved = minstd::move(resolved);

        CHECK_EQUAL(static_cast<int>(LookupState::CLOSED), static_cast<int>(resolved.state()));
        CHECK_EQUAL(static_cast<int>(LookupState::RESOLVED), static_cast<int>(moved.state()));

        moved.close();
        CHECK_EQUAL(static_cast<int>(LookupState::CLOSED), static_cast<int>(moved.state()));
    }

    TEST(StackOwnerTests, AClosedOwnerHasNoCompletionsOrEvents)
    {
        lookup resolved = Started(stack.start_lookup("localhost", At(0)));

        resolved.close();

        CHECK_EQUAL(0, resolved.completions());
        CHECK_TRUE(resolved.take_events().empty());
    }

    TEST(StackOwnerTests, AMovedOwnerKeepsItsSignals)
    {
        lookup first = Started(stack.start_lookup("localhost", At(0)));
        const uint32_t index = first.signal_index();
        lookup second = minstd::move(first);

        CHECK_EQUAL(index, second.signal_index());
        CHECK_EQUAL(1, second.completions());
        CHECK_EQUAL(0, first.completions());
        CHECK_TRUE(first.take_events().empty());
        CHECK_TRUE(second.take_events().contains(completion_event::SETTLED));
    }

    TEST(StackOwnerTests, DestroyingAStackWithAnOwnerOpenIsAContractViolation)
    {
        const minstd::failure_hook_type previous = minstd::set_failure_hook(CountFailure);

        failures_reported = 0;

        {
            network_stack::create_result tidy = create_test_stack(test_key(50));
            const udp_socket closed = Started((*tidy)->open_udp(udp_port(5000)));
        }

        CHECK_EQUAL(0, failures_reported);

        network_stack::create_result doomed = create_test_stack(test_key(60));
        udp_socket open = Started((*doomed)->open_udp(udp_port(5000)));

        network_stack_test_access::abandon(open);

        {
            const minstd::unique_ptr<network_stack> destroyed = minstd::move(*doomed);
        }

        CHECK_EQUAL(1, failures_reported);

        (void)minstd::set_failure_hook(previous);
    }

    TEST(StackOwnerTests, ACallWithoutTheLockIsAContractViolation)
    {
        const minstd::failure_hook_type previous = minstd::set_failure_hook(CountFailure);
        switchable_check check;

        failures_reported = 0;
        stack.set_serialization_check(check);

        {
            udp_socket socket = Started(stack.open_udp(udp_port(5000)));

            (void)socket.send({.ip_address_ = ipv4_address::loopback(), .port_ = udp_port(7)}, byte_view(), At(0));
            stack.poll(At(0));
            CHECK_EQUAL(0, failures_reported);
            CHECK_TRUE(check.asked_ >= 3);

            check.held_ = false;

            (void)stack.next_deadline();
            (void)socket.send({.ip_address_ = ipv4_address::loopback(), .port_ = udp_port(7)}, byte_view(), At(0));
            CHECK_EQUAL(2, failures_reported);

            //  The lock-free reads never ask.

            const uint32_t asked = check.asked_;

            (void)stack.completions();
            (void)stack.take_signalled();
            (void)stack.count(stack_counters::UDP_RECEIVED);
            (void)socket.completions();
            (void)socket.take_events();
            (void)socket.receive();
            (void)socket.take_error();
            CHECK_EQUAL(asked, check.asked_);

            check.held_ = true;
        }

        stack.clear_serialization_check();
        check.held_ = false;
        stack.poll(At(0));
        CHECK_EQUAL(2, failures_reported);

        (void)minstd::set_failure_hook(previous);
    }
} // namespace
