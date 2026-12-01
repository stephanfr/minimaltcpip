// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include "net/network_stack.h"

class network_stack_test_access
{
public:
    static constexpr uint32_t MAX_ECHOES = network_stack::MAX_ECHOES;
    static constexpr uint32_t MAX_HELD_FRAMES = network_stack::MAX_HELD_FRAMES;
    static constexpr uint32_t MAX_UDP_SOCKETS = network_stack::MAX_UDP_SOCKETS;
    static constexpr uint32_t UDP_QUEUE_DEPTH = network_stack::UDP_QUEUE_DEPTH;
    static constexpr uint16_t FIRST_EPHEMERAL_PORT = network_stack::FIRST_EPHEMERAL_PORT;
    static constexpr uint32_t MAX_LOOKUPS = network_stack::MAX_LOOKUPS;
    static constexpr uint64_t DNS_RETRY_MS = dns_lookup::RETRY_MS;
    static constexpr uint32_t DNS_ATTEMPTS = dns_lookup::ATTEMPTS;

    static control_block_id binding_id(const network_stack &stack, uint32_t binding)
    {
        return stack.binding_id(binding);
    }

    //  Insure that each live control block is found by its own key, and nothing but those and the reserved port is bound.

    static bool dispatcher_agrees(const network_stack &stack)
    {
        size_t expected = 1;
        bool agrees = true;

        auto expect = [&](const dispatch_key &key, control_block_id owner)
        {
            const frame_dispatcher::find_result found = stack.dispatcher_.find(key);

            agrees = agrees && found && (*found == owner);
            expected++;
        };

        stack.echoes_.for_each([&](control_block_id which, const icmp_echo &echo)
                               { expect(dispatch_key::for_echo(echo.identifier()), which); });

        stack.lookups_.for_each([&](control_block_id which, const dns_lookup &lookup)
                                {
                                    if (lookup.port() != 0)
                                    {
                                        expect(dispatch_key::for_udp(lookup.port()), which);
                                    } });

        for (uint32_t i = 0; i < network_stack::MAX_UDP_SOCKETS; i++)
        {
            const network_stack::udp_socket &socket = stack.sockets_[i];

            if (socket.open_)
            {
                expect(dispatch_key::for_udp(socket.port_), {.kind_ = control_block_kind::UDP_SOCKET, .slot_ = i, .generation_ = socket.generation_});
            }
        }

        for (uint32_t i = 0; i < network_stack::MAX_BINDINGS; i++)
        {
            const network_stack::binding_record &binding = stack.bindings_[i];

            if (binding.bound() && (binding.dhcp_.state() != dhcp_client::client_state::STOPPED))
            {
                expect(dispatch_key::for_udp(DHCP_CLIENT_PORT, i), stack.binding_id(i));
            }
        }

        return agrees && (stack.dispatcher_.size() == expected);
    }
};
