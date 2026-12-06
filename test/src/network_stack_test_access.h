// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include "network_stack.h"

namespace minimaltcpip
{
    class network_stack_test_access
    {
    public:
        static constexpr uint32_t MAX_ECHOES = network_stack::MAX_ECHOES;
        static constexpr uint32_t MAX_HELD_FRAMES = ipv4_output::MAX_HELD_FRAMES;
        static constexpr uint32_t MAX_UDP_SOCKETS = network_stack::MAX_UDP_SOCKETS;
        static constexpr uint32_t UDP_QUEUE_DEPTH = udp_socket_block::QUEUE_DEPTH;
        static constexpr uint16_t FIRST_EPHEMERAL_PORT = network_stack::FIRST_EPHEMERAL_PORT;
        static constexpr uint32_t MAX_LOOKUPS = network_stack::MAX_LOOKUPS;
        static constexpr milliseconds DNS_RETRY_INTERVAL = dns_lookup::RETRY_INTERVAL;
        static constexpr uint32_t DNS_ATTEMPTS = dns_lookup::ATTEMPTS;

        //  As a connection would send it, before there are any.

        static control_block_sender::send_result send_tcp(network_stack &stack, const ipv4_endpoints &addresses, const tcp_segment_fields &fields,
                                                          byte_view payload, stack_time now)
        {
            network_stack::owner_sender sender(stack, control_block_id(), now);

            return sender.send_tcp(addresses, fields, payload);
        }

        static uint32_t owners(const network_stack &stack)
        {
            return stack.owners_;
        }

        //  Lets go of its stack without closing: the stack still counts it.

        static void abandon(control_block_owner &owner)
        {
            owner.stack_.reset();
            owner.id_ = control_block_id();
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
                                        if (lookup.port() != udp_port())
                                        {
                                            expect(dispatch_key::for_udp(lookup.port()), which);
                                        } });

            stack.sockets_.for_each([&](control_block_id which, const udp_socket_block &socket)
                                    { expect(dispatch_key::for_udp(socket.port()), which); });

            for (uint32_t i = 0; i < network_stack::MAX_BINDINGS; i++)
            {
                if (stack.links_[i].bound() && (stack.bindings_[i].dhcp_.state() != dhcp_client::client_state::STOPPED))
                {
                    expect(dispatch_key::for_udp(DHCP_CLIENT_PORT, i), stack.binding_id(i));
                }
            }

            return agrees && (stack.dispatcher_.size() == expected);
        }
    };
} // namespace minimaltcpip
