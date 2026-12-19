// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include <sched.h>

#include <optional>

#include "fed_interface.h"
#include "pthread_platform.h"
#include "stack_test_support.h"
#include "thread_test_support.h"

namespace
{
    using namespace minimaltcpip;

    //  Owners opened and destroyed on several threads while the network thread runs: each thread opens every kind, on
    //      the default group and on a group of one, looks at it, and lets go of it at once, through a move, or by
    //      close().  A peer stack on its own thread settles them meanwhile: it answers pings, resets connections and
    //      refuses DNS queries with port unreachable.  Another thread attaches and detaches a second interface, so the
    //      default group changes underneath them, and a feeder gives the sockets datagrams.  TSan checks every access.

    const ipv4_address HOST(10, 0, 2, 15);
    const ipv4_address PEER(10, 0, 2, 2);
    const ipv4_address SPARE(10, 0, 3, 15);
    const mac_address HOST_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x01);
    const mac_address PEER_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x02);
    const mac_address SPARE_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x03);

    constexpr uint32_t OPENERS = 4;
    constexpr uint32_t ROUNDS = 1500;              //  for each opener
    constexpr uint32_t ATTACHES = 500;
    constexpr uint16_t FIRST_UDP_PORT = 6000;
    constexpr uint16_t FIRST_TCP_PORT = 7000;

    enum class owner_kind : uint32_t
    {
        UDP_SOCKET = 0,
        LOOKUP,
        ECHO,
        TCP_CONNECTION,
        TCP_LISTENER,
        GROUP_UDP_SOCKET,
        COUNT,
    };

    constexpr uint32_t KINDS = static_cast<uint32_t>(owner_kind::COUNT);

    ethernet_frame DatagramTo(uint16_t port)
    {
        const minstd::array<uint8_t, 8> payload = {1, 2, 3, 4, 5, 6, 7, 8};

        return udp_datagram_for({.source_ = PEER, .destination_ = HOST}, 1, {.source_ = udp_port(9000), .destination_ = udp_port(port)}, byte_view(payload))
            .to_frame({.source_ = PEER_MAC, .destination_ = HOST_MAC});
    }

    //  One of the threads opening owners and letting go of them.

    struct Opener
    {
        //  Lets go of 'owner' as 'how' says, after looking at it from this thread.

        template <typename OWNER>
        void Finish(OWNER &&owner, uint32_t how)
        {
            (void)owner.take_events();
            (void)owner.completions();

            switch (how % 3)
            {
            case 0:
                break;                                                  //  destroyed at the end of the round

            case 1:
            {
                auto moved = minstd::move(owner);                       //  the moved-from one is destroyed too

                (void)moved.take_events();
                break;
            }

            default:
                owner.close();
                owner.close();
                break;
            }
        }

        template <typename RESULT>
        bool Opened(RESULT &result, owner_kind kind)
        {
            if (!result)
            {
                failures_.Add();
                return false;
            }

            __atomic_fetch_add(&opened_[static_cast<uint32_t>(kind)], 1, __ATOMIC_RELAXED);
            return true;
        }

        void operator()()
        {
            Random random(0x9E3779B9U * (index_ + 1));
            const udp_port own_udp_port(static_cast<uint16_t>(FIRST_UDP_PORT + 2 * index_));
            const udp_port own_group_port(static_cast<uint16_t>(FIRST_UDP_PORT + 2 * index_ + 1));
            const tcp_port own_tcp_port(static_cast<uint16_t>(FIRST_TCP_PORT + index_));

            for (uint32_t round = 0; round < ROUNDS; round++)
            {
                const uint32_t roll = random.Next();
                const uint32_t how = roll >> 8;

                switch (static_cast<owner_kind>(roll % KINDS))
                {
                case owner_kind::UDP_SOCKET:
                {
                    network_stack::open_udp_result socket = stack_.interfaces().open_udp(own_udp_port);

                    if (Opened(socket, owner_kind::UDP_SOCKET))
                    {
                        for (udp_socket::receive_result datagram = socket->receive(); datagram; datagram = socket->receive())
                        {
                        }

                        Finish(*socket, how);
                    }
                    break;
                }

                case owner_kind::LOOKUP:
                {
                    network_stack::start_lookup_result name = stack_.interfaces().start_lookup("peer.test");

                    if (Opened(name, owner_kind::LOOKUP))
                    {
                        (void)name->wait_until(pthread_platform::clock() + milliseconds(how % 3),
                                               [&]() { return name->status().state_ != lookup_state::WAITING; });
                        Finish(*name, how);
                    }
                    break;
                }

                case owner_kind::ECHO:
                {
                    network_stack::start_echo_result ping = stack_.interfaces().start_echo(PEER, {.sequence_ = static_cast<uint16_t>(round), .payload_length_ = 8},
                                                                                            milliseconds(1 + how % 5));

                    if (Opened(ping, owner_kind::ECHO))
                    {
                        (void)ping->wait_until(pthread_platform::clock() + milliseconds(how % 3),
                                               [&]() { return ping->state() != echo_state::WAITING; });
                        (void)ping->status();
                        Finish(*ping, how);
                    }
                    break;
                }

                case owner_kind::TCP_CONNECTION:
                {
                    network_stack::connect_tcp_result connection = stack_.interfaces().connect_tcp({.ip_address_ = PEER, .port_ = tcp_port(7)}, {});

                    if (!connection && (connection.result_code() == network_stack::connect_tcp_result_code::NO_FREE_CONNECTION))
                    {
                        __atomic_fetch_add(&connections_refused_, 1, __ATOMIC_RELAXED);
                    }
                    else if (Opened(connection, owner_kind::TCP_CONNECTION))
                    {
                        (void)connection->wait_until(pthread_platform::clock() + milliseconds(how % 3),
                                                     [&]() { return connection->status().state_ != tcp_state::SYN_SENT; });

                        if (how % 4 == 0)
                        {
                            (void)connection->abort();
                        }

                        Finish(*connection, how);
                    }
                    break;
                }

                case owner_kind::TCP_LISTENER:
                {
                    network_stack::listen_tcp_result listener = stack_.interfaces().listen_tcp(own_tcp_port, {});

                    if (Opened(listener, owner_kind::TCP_LISTENER))
                    {
                        (void)listener->accept();
                        Finish(*listener, how);
                    }
                    break;
                }

                default:
                {
                    network_stack::open_udp_result socket = just_host_.open_udp(own_group_port);

                    if (Opened(socket, owner_kind::GROUP_UDP_SOCKET))
                    {
                        Finish(*socket, how);
                    }
                    break;
                }
                }
            }
        }

        network_stack &stack_;
        const interface_group &just_host_;
        uint32_t index_;
        minstd::array<uint32_t, KINDS> &opened_;
        uint32_t &connections_refused_;
        Failures &failures_;
    };

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(StackOwnerConcurrencyTests)
    {};
#pragma GCC diagnostic pop

    TEST(StackOwnerConcurrencyTests, OwnersOpenedAndDestroyedOnSeveralThreadsLeaveNoSlotHeld)
    {
        pthread_platform platform;
        network_stack::create_result owner = create_test_stack(test_key(), platform);
        network_stack &stack = **owner;
        pthread_platform peer_platform;
        network_stack::create_result peer_owner = create_test_stack(test_key(2), peer_platform);
        network_stack &peer = **peer_owner;
        fed_interface nic{HOST_MAC};
        fed_interface peer_nic{PEER_MAC};
        fed_interface spare{SPARE_MAC};
        minstd::optional<attached_interface> host;
        minstd::optional<attached_interface> peer_interface;

        nic.link(peer_nic);
        host.emplace(attach_static(stack, nic, {.ip_address_ = HOST, .prefix_length_ = 24, .gateway_ip_address_ = PEER, .dns_server_ip_address_ = PEER}));
        peer_interface.emplace(attach_static(peer, peer_nic, {.ip_address_ = PEER, .prefix_length_ = 24}));

        for (uint32_t step = 0; (step < 32) && !(host->configuration() && peer_interface->configuration()); step++)
        {
            const stack_time now = stack.now();
            const stack_time next = minstd::min(next_deadline(stack), next_deadline(peer));

            if (next > now)
            {
                pthread_platform::advance(next - now);
            }

            poll(stack);
            poll(peer);
        }

        CHECK_TRUE(host->configuration().has_value());
        CHECK_TRUE(peer_interface->configuration().has_value());

        const network_stack::group_result just_host = stack.group({*host});

        CHECK_TRUE(just_host.has_value());

        Failures failures;
        Flag stop;
        minstd::array<uint32_t, KINDS> opened{};
        uint32_t connections_refused = 0;

        auto network = [&]()
        {
            while (!stop.IsSet())
            {
                stack.run_once();
            }
        };

        auto peer_network = [&]()
        {
            while (!stop.IsSet())
            {
                peer.run_once();
            }
        };

        auto feeder = [&]()
        {
            for (uint32_t round = 0; !stop.IsSet(); round++)
            {
                (void)nic.feed(DatagramTo(static_cast<uint16_t>(FIRST_UDP_PORT + (round % (2 * OPENERS)))));
                sched_yield();
            }
        };

        auto attacher = [&]()
        {
            for (uint32_t round = 0; round < ATTACHES; round++)
            {
                network_stack::attach_result attached = stack.attach(spare);

                if (!attached)
                {
                    failures.Add();
                    continue;
                }

                if ((round % 2 == 0) && !attached->configure({.ip_address_ = SPARE, .prefix_length_ = 24}))
                {
                    failures.Add();
                }

                sched_yield();
            }
        };

        minstd::array<Opener, OPENERS> openers = {{{stack, *just_host, 0, opened, connections_refused, failures},
                                                   {stack, *just_host, 1, opened, connections_refused, failures},
                                                   {stack, *just_host, 2, opened, connections_refused, failures},
                                                   {stack, *just_host, 3, opened, connections_refused, failures}}};

        Thread networking(network);
        Thread peer_networking(peer_network);
        Thread feeding(feeder);
        Thread attaching(attacher);
        Thread opener_0(openers[0]);
        Thread opener_1(openers[1]);
        Thread opener_2(openers[2]);
        Thread opener_3(openers[3]);

        opener_0.Join();
        opener_1.Join();
        opener_2.Join();
        opener_3.Join();
        attaching.Join();
        stop.Set();
        feeding.Join();
        networking.Join();
        peer_networking.Join();

        CHECK_EQUAL(0, failures.Count());

        for (uint32_t kind = 0; kind < KINDS; kind++)
        {
            CHECK_TEXT(opened[kind] > ROUNDS / KINDS, "a kind of owner was hardly opened");
        }

        CHECK_TRUE(connections_refused < opened[static_cast<uint32_t>(owner_kind::TCP_CONNECTION)]);
        CHECK_EQUAL(1, network_stack_test_access::owners(stack));

        host.reset();
        peer_interface.reset();

        CHECK_EQUAL(0, network_stack_test_access::owners(stack));
    }
} // namespace
