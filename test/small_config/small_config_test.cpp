// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "neighbour_cache.h"
#include "network_stack.h"
#include "router_list.h"
#include "stack_test_support.h"

#include <optional>

//  Built, with the library, against test/small_config/minimaltcpip_config.h: the limits it gives are the ones the stack
//      holds to, and what it leaves out keeps its default.

namespace
{
    using namespace minimaltcpip;

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(SmallConfigTests)
    {};
#pragma GCC diagnostic pop

    TEST(SmallConfigTests, ConfiguredValuesReplaceTheDefaultsAndTheRestStay)
    {
        CHECK_EQUAL(2U, network_stack_test_access::MAX_UDP_SOCKETS);
        CHECK_EQUAL(1U, network_stack::MAX_BINDINGS);
        CHECK_EQUAL(2U, ipv6_configuration().addresses_.size());
        CHECK_EQUAL(4U, neighbour_cache::ENTRIES);
        CHECK_EQUAL(1U, neighbour_cache::OTHERS_ENTRIES);
        CHECK_EQUAL(1U, router_list::ROUTERS);
        CHECK_EQUAL(2U, router_list::PREFIXES);
        CHECK_EQUAL(1U, router_list::DNS_SERVERS);
        CHECK_EQUAL(4096U, network_stack_limits::TCP_SEND_BUFFER);
        CHECK_EQUAL(4096U, network_stack_limits::TCP_RECEIVE_BUFFER);
        CHECK_EQUAL(1024U, network_stack_limits::MAX_TCP_READ);
        CHECK_TRUE(network_stack_limits::TCP_TIME_WAIT == minstd::chrono::milliseconds(110000));

        CHECK_TRUE(network_stack_limits::TCP_R2 == default_limits::TCP_R2);
        CHECK_EQUAL(default_limits::DNS_ATTEMPTS, network_stack_limits::DNS_ATTEMPTS);
        CHECK_EQUAL(2U + 1U + 2U + 1U + 2U + 1U, network_stack::MAX_OWNERS);
    }

    TEST(SmallConfigTests, TheStackIsSmallerAndHoldsOnlyWhatItsLimitsAllow)
    {
        CHECK_TRUE(sizeof(network_stack) < 64 * 1024);

        network_stack::create_result created = create_test_stack();
        network_stack &stack = **created;
        minstd::array<minstd::optional<udp_socket>, 3> sockets;
        minstd::array<minstd::optional<tcp_listener>, 2> listeners;
        uint32_t opened = 0;
        uint32_t listening = 0;

        for (uint32_t i = 0; i < sockets.size(); i++)
        {
            network_stack::open_udp_result socket = stack.interfaces().open_udp(udp_port(static_cast<uint16_t>(5000 + i)));

            if (socket)
            {
                sockets[i].emplace(minstd::move(*socket));
                opened++;
            }
            else
            {
                CHECK_EQUAL(static_cast<int>(network_stack::open_udp_result_code::NO_FREE_SOCKET), static_cast<int>(socket.result_code()));
            }
        }

        for (uint32_t i = 0; i < listeners.size(); i++)
        {
            network_stack::listen_tcp_result listener = stack.interfaces().listen_tcp(tcp_port(static_cast<uint16_t>(80 + i)), {});

            if (listener)
            {
                listeners[i].emplace(minstd::move(*listener));
                listening++;
            }
            else
            {
                CHECK_EQUAL(static_cast<int>(network_stack::listen_tcp_result_code::NO_FREE_LISTENER), static_cast<int>(listener.result_code()));
            }
        }

        CHECK_EQUAL(2U, opened);
        CHECK_EQUAL(1U, listening);
    }
} // namespace
