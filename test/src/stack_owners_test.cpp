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
} // namespace
