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
        static constexpr uint32_t MAX_HELD_FRAMES = held_datagrams::MAX_HELD;
        static constexpr uint32_t MAX_UDP_SOCKETS = network_stack::MAX_UDP_SOCKETS;
        static constexpr uint32_t UDP_QUEUE_DEPTH = udp_socket_block::QUEUE_DEPTH;
        static constexpr uint16_t FIRST_EPHEMERAL_PORT = network_stack::FIRST_EPHEMERAL_PORT;
        static constexpr uint32_t MAX_LOOKUPS = network_stack::MAX_LOOKUPS;
        static constexpr milliseconds DNS_RETRY_INTERVAL = dns_lookup::RETRY_INTERVAL;
        static constexpr milliseconds DNS_RESOLUTION_DELAY = dns_lookup::RESOLUTION_DELAY;
        static constexpr uint32_t DNS_ATTEMPTS = dns_lookup::ATTEMPTS;
        static constexpr uint32_t MAX_TCP_CONNECTIONS = network_stack::MAX_TCP_CONNECTIONS;
        static constexpr uint32_t MAX_TCP_LISTENERS = network_stack::MAX_TCP_LISTENERS;

        //  What run_once() does with a frame, its timers and its wake-up, for a test that reads the interface itself.  The
        //      time is the platform's.

        static network_stack::attach_result attach(network_stack &stack, link_device &device)
        {
            return stack.attach_link(device, network_stack::attached_slot());
        }

        static void input(network_stack &stack, link_device &device, const ethernet_frame &frame)
        {
            const network_stack::lock_scope locked(stack, network_stack::lock_holder::NETWORK_TASK);

            stack.receive_frame(device, frame, stack.now());
        }

        static void poll(network_stack &stack)
        {
            const network_stack::lock_scope locked(stack, network_stack::lock_holder::NETWORK_TASK);

            stack.run_timers(stack.now());
        }

        static stack_time next_deadline(network_stack &stack)
        {
            const network_stack::lock_scope locked(stack, network_stack::lock_holder::NETWORK_TASK);

            stack.network_task_wake_ = stack.earliest_deadline();

            return stack.network_task_wake_;
        }

        //  As a connection would send it, before there are any.

        static control_block_sender::send_result send_tcp(network_stack &stack, uint32_t link, const ip_endpoints &addresses,
                                                          const tcp_segment_fields &fields, byte_view payload, stack_time now)
        {
            return stack.send_tcp_by(link, addresses, fields, payload, control_block_id(), now);
        }

        static uint32_t owners(const network_stack &stack)
        {
            return stack.owners_;
        }

        static uint32_t signal_index(control_block_id id)
        {
            return network_stack::signal_index(id);
        }

        //  The owner a signal index is for, given the low 24 bits of its generation.

        static control_block_id id_at(uint32_t index, uint32_t generation)
        {
            struct kind_slots
            {
                control_block_kind        kind_;
                uint32_t                  slots_;
            };

            constexpr kind_slots KINDS[] = {{control_block_kind::ECHO, network_stack::MAX_ECHOES},
                                            {control_block_kind::LOOKUP, network_stack::MAX_LOOKUPS},
                                            {control_block_kind::UDP_SOCKET, network_stack::MAX_UDP_SOCKETS},
                                            {control_block_kind::BINDING, network_stack::MAX_BINDINGS},
                                            {control_block_kind::TCP_CONNECTION, network_stack::MAX_TCP_CONNECTIONS},
                                            {control_block_kind::TCP_LISTENER, network_stack::MAX_TCP_LISTENERS}};

            for (const kind_slots &kind : KINDS)
            {
                for (uint32_t slot = 0; slot < kind.slots_; slot++)
                {
                    const control_block_id id = {.kind_ = kind.kind_, .slot_ = slot, .generation_ = generation};

                    if (network_stack::signal_index(id) == index)
                    {
                        return id;
                    }
                }
            }

            return control_block_id();
        }

        //  An owner, and the events signalled for it.

        struct signalled
        {
            control_block_id        which_;
            completion_events       events_;
        };

        //  Whoever's events a slot holds, taken: empty events when there are none.

        static signalled take_slot(network_stack &stack, uint32_t index)
        {
            using signals = completion_signals<network_stack::MAX_OWNERS>;

            const uint32_t word = stack.signals_.events_[index].fetch_and(~signals::PAYLOAD_MASK);

            return {.which_ = id_at(index, word >> signals::PAYLOAD_BITS), .events_ = completion_events(signals::payload_of(word))};
        }

        static completion_events take_events(network_stack &stack, control_block_id id)
        {
            return stack.signals_.take_events(network_stack::signal_index(id), id.generation_);
        }

        //  That each echo, lookup and owned connection has published the state its status gives.

        static bool published_states_agree(const network_stack &stack)
        {
            bool agrees = true;

            auto agree = [&](control_block_id which, uint32_t state)
            {
                agrees = agrees && (stack.signals_.published(network_stack::signal_index(which), which.generation_) == state);
            };

            stack.echoes_.for_each([&](control_block_id which, const icmp_echo &echo)
                                   { agree(which, static_cast<uint32_t>(echo.status().state_)); });
            stack.lookups_.for_each([&](control_block_id which, const dns_lookup &lookup)
                                    { agree(which, static_cast<uint32_t>(lookup.status().state_)); });
            stack.connections_.for_each([&](control_block_id which, const network_stack::tcp_connection_record &record)
                                        {
                                            if (record.keeper_ == network_stack::tcp_keeper::OWNER)
                                            {
                                                agree(which, network_stack::packed(record.block_.status()));
                                            } });

            for (uint32_t index = 0; index < network_stack::MAX_BINDINGS; index++)
            {
                const control_block_id which = stack.binding_id(index);
                const attached_interface::address_status_result status = stack.address_status_for(which);

                if (status)
                {
                    agree(which, network_stack::packed(*status, stack.ipv6_state_of(index)));
                }
            }

            return agrees;
        }

        //  Those whose owners have closed them included.

        static size_t connections(const network_stack &stack)
        {
            size_t count = 0;

            stack.connections_.for_each([&count](control_block_id, const network_stack::tcp_connection_record &)
                                        { count++; });

            return count;
        }

        //  Whether a datagram sent earlier still waits for ARP.

        static bool holds_datagrams(const network_stack &stack)
        {
            return !stack.output_.shared_.held_.is_empty();
        }

        static size_t time_wait_size(const network_stack &stack)
        {
            return stack.time_wait_.size();
        }

        static tcp_time_wait_table::find_result time_wait_entry(const network_stack &stack, uint32_t link, const tcp_endpoints &endpoints)
        {
            return stack.time_wait_.find(link, endpoints);
        }

        //  Lets go of its stack without closing: the stack still counts it.

        static void abandon(control_block_owner &owner)
        {
            owner.stack_.reset();
            owner.id_ = control_block_id();
        }

        //  Insure that each live control block is found by its own key, and nothing but those and the reserved ports is bound.

        static bool dispatcher_agrees(const network_stack &stack)
        {
            size_t expected = 2;
            bool agrees = true;

            auto expect = [&](const dispatch_key &key, control_block_id owner)
            {
                const frame_dispatcher::find_result found = stack.dispatcher_.find(key);

                agrees = agrees && found && (*found == owner);
                expected++;
            };

            //  On the interfaces of its group: none, once all of them are detached.

            auto expect_on_group = [&](dispatch_key key, control_block_id owner)
            {
                key.interfaces_ = stack.interfaces_of(stack.groups_[stack.signal_index(owner)]);

                if (key.interfaces_ == interface_set())
                {
                    expected++;
                    return;
                }

                expect(key, owner);
            };

            stack.echoes_.for_each([&](control_block_id which, const icmp_echo &echo)
                                   {
                                       const ip_address destination = echo.status().destination_;
                                       const dispatch_key key = dispatch_key::for_echo(echo.identifier(), interface_set::every(), destination.family());

                                       //  One to a link-local address goes with its link.

                                       if (destination.is_ipv6() && destination.as_ipv6()->is_link_local() && !stack.dispatcher_.find(key))
                                       {
                                           expected++;
                                           return;
                                       }

                                       expect(key, which); });

            stack.lookups_.for_each([&](control_block_id which, const dns_lookup &lookup)
                                    {
                                        if (lookup.port() != udp_port())
                                        {
                                            expect(dispatch_key::for_udp(lookup.port()), which);
                                        } });

            stack.sockets_.for_each([&](control_block_id which, const udp_socket_block &socket)
                                    { expect_on_group(dispatch_key::for_udp(socket.port()), which); });

            stack.connections_.for_each([&](control_block_id which, const network_stack::tcp_connection_record &record)
                                        {
                                            const tcp_status status = record.block_.status();

                                            if (status.state_ != tcp_state::CLOSED)
                                            {
                                                expect(dispatch_key::for_tcp(status.endpoints_, interface_set::only(record.link_)), which);
                                            } });

            stack.listeners_.for_each([&](control_block_id which, const network_stack::tcp_listener_record &listener)
                                      { expect_on_group(dispatch_key::for_tcp_listener(listener.port_), which); });

            for (uint32_t i = 0; i < network_stack::MAX_BINDINGS; i++)
            {
                if (stack.links_[i].bound() && (stack.bindings_[i].dhcp_.state() != dhcp_client::client_state::STOPPED))
                {
                    expect(dispatch_key::for_udp(DHCP_CLIENT_PORT, interface_set::only(i)), stack.binding_id(i));
                }

                if (stack.links_[i].bound() && (stack.bindings_[i].dhcpv6_.state() != dhcpv6_client::client_state::STOPPED))
                {
                    expect(dispatch_key::for_udp(DHCPV6_CLIENT_PORT, interface_set::only(i)), stack.binding_id(i));
                }
            }

            return agrees && (stack.dispatcher_.size() == expected);
        }
    };
} // namespace minimaltcpip
