// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "fed_interface.h"
#include "network_stack_test_access.h"
#include "pthread_primitives.h"
#include "stack_test_support.h"
#include "thread_test_support.h"

//  Two stacks, each shared through shared_stack over POSIX threads, linked by their interfaces, with a connection
//      between them.  At each end one thread writes and another reads, both without the lock, while each stack's network
//      thread runs.  Run under `make tsan` to have the races checked as well as the bytes.

namespace
{
    using namespace minimaltcpip;

    using PthreadStack = shared_stack<pthread_primitives>;

    const ipv4_address CLIENT(10, 0, 3, 15);
    const ipv4_address SERVER(10, 0, 3, 2);
    const mac_address CLIENT_MAC(0x02, 0x54, 0x4E, 0x00, 0x01, 0x01);
    const mac_address SERVER_MAC(0x02, 0x54, 0x4E, 0x00, 0x01, 0x02);
    const tcp_port PORT(8080);

    constexpr size_t STREAM = 400000;               //  each way: many times what the buffers hold
    constexpr size_t MOST = 3000;
    constexpr milliseconds WAIT_TIMEOUT(30000);     //  past any RTO a frame lost to a full interface costs

    uint8_t StreamByte(size_t position)
    {
        return static_cast<uint8_t>(position * 7 + (position >> 8));
    }

    stack_time Deadline()
    {
        return pthread_primitives::now() + WAIT_TIMEOUT;
    }

    //  A stack, bound and attached.

    class End
    {
    public:
        End(const stack_key &key, mac_address address, ipv4_address ip_address)
            : owner_(create_test_stack(key)),
              nic_(address),
              ip_address_(ip_address)
        {
        }

        ~End()
        {
            shared_.detach(nic_);

            const PthreadStack::guard locked = shared_.lock();

            binding_.reset();
        }

        void Bind()
        {
            const PthreadStack::guard locked = shared_.lock();
            network_stack::bind_result bound = locked->bind(nic_, {.ip_address_ = ip_address_, .prefix_length_ = 24}, pthread_primitives::now());

            CHECK_TRUE(bound.has_value());
            binding_.emplace(minstd::move(*bound));
        }

        bool Configured()
        {
            const PthreadStack::guard locked = shared_.lock();

            return binding_->configuration().has_value();
        }

        stack_time NextDeadline()
        {
            return shared_.lock()->next_deadline();
        }

        void Poll()
        {
            shared_.lock()->poll(pthread_primitives::now());
        }

        void Attach()
        {
            CHECK_TRUE(shared_.attach(nic_).has_value());
        }

        PthreadStack &Shared()
        {
            return shared_;
        }

        fed_interface &Nic()
        {
            return nic_;
        }

    private:
        network_stack::create_result owner_;
        PthreadStack shared_{**owner_};
        fed_interface nic_;
        ipv4_address ip_address_;
        minstd::optional<binding> binding_;
    };

    //  Writes the stream in pieces of random size, each attempt inside the wait so no SENDABLE is missed, then shuts down.

    class Writer
    {
    public:
        Writer(PthreadStack &shared, tcp_connection &connection, uint32_t seed, Failures &failures, Failures &lost_wakes)
            : shared_(shared),
              connection_(connection),
              seed_(seed),
              failures_(failures),
              lost_wakes_(lost_wakes)
        {
        }

        void operator()()
        {
            Random random(seed_);
            size_t sent = 0;

            while (sent < STREAM)
            {
                const size_t left = STREAM - sent;
                const size_t length = 1 + (random.Next() % ((left < MOST) ? left : MOST));
                byte_buffer<MOST> piece;

                for (size_t i = 0; i < length; i++)
                {
                    piece.append(StreamByte(sent + i));
                }

                bool failed = false;

                const bool wrote = shared_.wait_unlocked(connection_, Deadline(), [&]()
                                                         {
                                                             const tcp_connection::send_result queued = connection_.send(piece.view());

                                                             if (queued)
                                                             {
                                                                 sent += *queued;
                                                                 return *queued > 0;
                                                             }

                                                             failed = (queued.result_code() != tcp_connection_result_code::FULL);

                                                             return failed; });

                if (failed)
                {
                    failures_.Add();
                    return;
                }

                if (!wrote)
                {
                    lost_wakes_.Add();
                    return;
                }
            }

            const PthreadStack::guard locked = shared_.lock();

            if (!connection_.shutdown(pthread_primitives::now()))
            {
                failures_.Add();
            }
        }

    private:
        PthreadStack &shared_;
        tcp_connection &connection_;
        uint32_t seed_;
        Failures &failures_;
        Failures &lost_wakes_;
    };

    //  Reads until END, checking every byte, each attempt inside the wait so no RECEIVED is missed.

    class Reader
    {
    public:
        Reader(PthreadStack &shared, tcp_connection &connection, Failures &failures, Failures &lost_wakes)
            : shared_(shared),
              connection_(connection),
              failures_(failures),
              lost_wakes_(lost_wakes)
        {
        }

        void operator()()
        {
            for (bool ended = false; !ended;)
            {
                const bool read = shared_.wait_unlocked(connection_, Deadline(), [&]()
                                                        {
                                                            const tcp_connection::receive_result bytes = connection_.receive();

                                                            if (bytes)
                                                            {
                                                                for (size_t i = 0; i < bytes->length(); i++)
                                                                {
                                                                    if (bytes->view()[i] != StreamByte(received_ + i))
                                                                    {
                                                                        failures_.Add();
                                                                    }
                                                                }

                                                                received_ += bytes->length();
                                                                return true;
                                                            }

                                                            if (bytes.result_code() == tcp_connection_result_code::EMPTY)
                                                            {
                                                                return false;
                                                            }

                                                            if (bytes.result_code() != tcp_connection_result_code::END)
                                                            {
                                                                failures_.Add();
                                                            }

                                                            ended = true;
                                                            return true; });

                if (!read)
                {
                    lost_wakes_.Add();
                    return;
                }
            }
        }

        size_t Received() const
        {
            return received_;
        }

    private:
        PthreadStack &shared_;
        tcp_connection &connection_;
        Failures &failures_;
        Failures &lost_wakes_;
        size_t received_ = 0;
    };

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(SharedStackTcpConcurrencyTests)
    {};
#pragma GCC diagnostic pop

    TEST(SharedStackTcpConcurrencyTests, WritersAndReadersWithoutTheLockLoseNoByteAndNoWakeUp)
    {
        End client(test_key(1), CLIENT_MAC, CLIENT);
        End server(test_key(101), SERVER_MAC, SERVER);
        Failures failures;
        Failures lost_wakes;
        Flag stop;

        client.Nic().link(server.Nic());
        client.Bind();
        server.Bind();

        //  The clock skips through both address checks, and what they send waits on the interfaces, which drop the rest.

        for (uint32_t step = 0; !client.Configured() || !server.Configured(); step++)
        {
            CHECK_TRUE(step < 32);

            const stack_time next = (client.NextDeadline() < server.NextDeadline()) ? client.NextDeadline() : server.NextDeadline();
            const stack_time now = pthread_primitives::now();

            if (next > now)
            {
                pthread_primitives::advance(next - now);
            }

            client.Poll();
            server.Poll();
        }

        client.Attach();
        server.Attach();

        auto client_network = [&]()
        {
            while (!stop.IsSet())
            {
                client.Shared().run_once();
            }
        };

        auto server_network = [&]()
        {
            while (!stop.IsSet())
            {
                server.Shared().run_once();
            }
        };

        Thread client_networking(client_network);
        Thread server_networking(server_network);

        minstd::optional<tcp_listener> listener;
        minstd::optional<tcp_connection> connecting;
        minstd::optional<tcp_connection> accepted;

        {
            const PthreadStack::guard locked = server.Shared().lock();
            network_stack::listen_tcp_result listening = locked->listen_tcp(PORT, {});

            CHECK_TRUE(listening.has_value());
            listener.emplace(minstd::move(*listening));
        }

        {
            const PthreadStack::guard locked = client.Shared().lock();
            network_stack::connect_tcp_result connected = locked->connect_tcp({.ip_address_ = SERVER, .port_ = PORT}, {}, pthread_primitives::now());

            CHECK_TRUE(connected.has_value());
            connecting.emplace(minstd::move(*connected));
        }

        CHECK_TRUE(server.Shared().wait_until(*listener, Deadline(), [&]()
                                              {
                                                  tcp_listener::accept_result taken = listener->accept();

                                                  if (taken)
                                                  {
                                                      accepted.emplace(minstd::move(*taken));
                                                  }

                                                  return taken.has_value(); }));

        CHECK_TRUE(client.Shared().wait_unlocked(*connecting, Deadline(), [&]()
                                                 { return connecting->progress().state_ != tcp_state::SYN_SENT; }));
        CHECK_EQUAL(static_cast<int>(tcp_state::ESTABLISHED), static_cast<int>(connecting->progress().state_));

        Writer client_writer(client.Shared(), *connecting, 0x2545F491, failures, lost_wakes);
        Writer server_writer(server.Shared(), *accepted, 0x9E3779B9, failures, lost_wakes);
        Reader client_reader(client.Shared(), *connecting, failures, lost_wakes);
        Reader server_reader(server.Shared(), *accepted, failures, lost_wakes);

        Thread client_writing(client_writer);
        Thread server_writing(server_writer);
        Thread client_reading(client_reader);
        Thread server_reading(server_reader);

        client_writing.Join();
        server_writing.Join();
        client_reading.Join();
        server_reading.Join();

        stop.Set();
        client_networking.Join();
        server_networking.Join();

        CHECK_EQUAL(0U, failures.Count());
        CHECK_EQUAL(0U, lost_wakes.Count());
        CHECK_EQUAL(STREAM, client_reader.Received());
        CHECK_EQUAL(STREAM, server_reader.Received());

        {
            const PthreadStack::guard locked = client.Shared().lock();

            connecting.reset();
        }

        {
            const PthreadStack::guard locked = server.Shared().lock();

            accepted.reset();
            listener.reset();
        }
    }
} // namespace
