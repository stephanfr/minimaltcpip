// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "ip_family_support.h"
#include "minimaltcpip.h"
#include "network_stack_test_access.h"
#include "stack_test_support.h"

#include <algorithm>
#include <array>
#include <optional>
#include <utility>

namespace
{
    using namespace minimaltcpip;

    using Counter = network_stack::counter;
    using Event = completion_event;
    using State = tcp_state;
    using Ending = tcp_ending;
    using Code = tcp_connection_result_code;
    using ConnectCode = network_stack::connect_tcp_result_code;
    using ListenCode = network_stack::listen_tcp_result_code;
    using AcceptCode = accept_tcp_result_code;

    const mac_address CLIENT_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x01);
    const mac_address SERVER_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x02);
    const mac_address FAKE_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x07);
    const tcp_port HTTP(80);

    constexpr uint32_t MAX_TCP_CONNECTIONS = network_stack_test_access::MAX_TCP_CONNECTIONS;
    constexpr uint32_t MAX_TCP_LISTENERS = network_stack_test_access::MAX_TCP_LISTENERS;
    constexpr size_t SEND_BUFFER = network_stack_limits::TCP_SEND_BUFFER;
    constexpr size_t RECEIVE_BUFFER = network_stack_limits::TCP_RECEIVE_BUFFER;

    template <typename RESULT>
    auto Started(RESULT &&result)
    {
        CHECK_TRUE(result.has_value());
        return minstd::move(*result);
    }

    //  Bytes whose value is their position modulo 251, so a byte out of place shows.

    template <size_t CAPACITY = SEND_BUFFER>
    byte_buffer<CAPACITY> Stream(size_t position, size_t length)
    {
        byte_buffer<CAPACITY> bytes;

        for (size_t i = 0; i < length; i++)
        {
            bytes.append(static_cast<uint8_t>((position + i) % 251));
        }

        return bytes;
    }

    tcp_port Port(uint32_t number)
    {
        return tcp_port(static_cast<uint16_t>(number));
    }

    //  One end of the Ethernet: what its stack transmits waits here until the test passes it on.

    class LinkEnd : public link_device
    {
    public:
        static constexpr uint32_t CAPACITY = 64;

        using take_result = minstd::reference_result<minstd::simple_success_or_failure, const ethernet_frame>;

        explicit LinkEnd(const mac_address &address)
            : address_(address)
        {
        }

        mac_address address() const override
        {
            return address_;
        }

        minstd::optional<uint32_t> mtu() const override
        {
            return 1500;
        }

        bool link_up() const override
        {
            return true;
        }

        uint32_t link_ups() const override
        {
            return 1;
        }

        transmit_result transmit(const ethernet_frame &frame) override
        {
            if (count_ >= CAPACITY)
            {
                return minstd::unexpected(transmit_result_code::FULL);
            }

            frames_[count_++] = frame;

            return {};
        }

        //  The oldest frame not yet taken, which stays valid until a take finds none.

        take_result Take()
        {
            if (taken_ >= count_)
            {
                taken_ = count_ = 0;
                return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
            }

            return frames_[taken_++];
        }

        void Drop()
        {
            taken_ = count_ = 0;
        }

        uint32_t Pending() const
        {
            return count_ - taken_;
        }

    private:
        mac_address address_;
        minstd::array<ethernet_frame, CAPACITY> frames_;
        uint32_t count_ = 0;
        uint32_t taken_ = 0;
    };

    //  The control bits of a TCP segment in 'frame', if it is one.

    minstd::optional<tcp_control> ControlOf(const LinkEnd::take_result &frame)
    {
        const minstd::optional<tcp_segment> segment = frame ? segment_in(*frame) : minstd::nullopt;

        return segment ? minstd::optional<tcp_control>(segment->control()) : minstd::nullopt;
    }

    tcp_sequence SequenceOf(const LinkEnd::take_result &frame)
    {
        CHECK_TRUE(frame.has_value());

        const minstd::optional<tcp_segment> segment = segment_in(*frame);

        CHECK_TRUE(segment.has_value());

        return segment->sequence();
    }

    //  Through status() and the lock-free progress() alike.

    void CheckState(const tcp_connection &connection, State state, Ending ending = Ending::OPEN)
    {
        CHECK_EQUAL(static_cast<int>(state), static_cast<int>(connection.status().state_));
        CHECK_EQUAL(static_cast<int>(ending), static_cast<int>(connection.status().ending_));
        CHECK_EQUAL(static_cast<int>(state), static_cast<int>(connection.progress().state_));
        CHECK_EQUAL(static_cast<int>(ending), static_cast<int>(connection.progress().ending_));
    }

    //  Reads 'length' bytes of the stream from 'position', then checks what the next read gives.

    void CheckRead(tcp_connection &connection, size_t position, size_t length, Code next = Code::EMPTY)
    {
        size_t read = 0;

        while (read < length)
        {
            const tcp_connection::receive_result bytes = connection.receive();

            CHECK_TRUE(bytes.has_value());
            CHECK_TRUE(bytes->length() > 0);

            for (size_t i = 0; i < bytes->length(); i++)
            {
                CHECK_EQUAL((position + read + i) % 251, (*bytes)[i]);
            }

            read += bytes->length();
        }

        CHECK_EQUAL(length, read);
        CHECK_EQUAL(static_cast<int>(next), static_cast<int>(connection.receive().result_code()));
    }

    void CheckCompletion(const completion_log::entry &done, control_block_id which, Event event)
    {
        CHECK_TRUE(done.which_ == which);
        CHECK_TRUE(done.events_ == completion_events().add(event));
    }

    //  A connection, its listener, and the end the listener handed out.

    struct Connection
    {
        tcp_listener listener_;
        tcp_connection client_;
        tcp_connection server_;
    };

    //  The README's TCP examples, each between its markers exactly as the README shows it: tools/check_readme.py checks
    //      that they agree.  What the README leaves to its caller, handle(), serve() and warn(), records here.

    constexpr size_t README_BYTES = 40000;          //  more than a send buffer holds

    byte_buffer<README_BYTES> handled;
    minstd::optional<tcp_connection> served;
    uint32_t warnings = 0;
    ip_address warned_by;

    void handle(byte_view bytes)
    {
        handled.append(bytes);
    }

    void serve(tcp_connection &&connection)
    {
        served.emplace(minstd::move(connection));
    }

    void warn(const ip_address &reporter, uint8_t type, uint8_t code)
    {
        CHECK_EQUAL(reporter.is_ipv6() ? icmpv6::TIME_EXCEEDED : icmp_message::TIME_EXCEEDED, type);
        CHECK_EQUAL(0, code);
        warned_by = reporter;
        warnings++;
    }

    network_stack::connect_tcp_result ReadmeConnect(network_stack &stack, const ip_address &server, stack_time now)
    {
        test_clock() = now;

        //  README: begin
        const tcp_endpoint echo_server = {.ip_address_ = server, .port_ = tcp_port(7)};

        network_stack::connect_tcp_result opened = stack.interfaces().connect_tcp(echo_server, {});
        //  README: end

        return opened;
    }

    network_stack::listen_tcp_result ReadmeListen(network_stack &stack)
    {
        //  README: begin
        network_stack::listen_tcp_result listening = stack.interfaces().listen_tcp(tcp_port(7), {});
        //  README: end

        return listening;
    }

    void ReadmeAccept(network_stack::listen_tcp_result &listening)
    {
        //  README: begin
        for (;;)
        {
            tcp_listener::accept_result accepted = listening->accept();

            if (!accepted)
            {
                break;                                                                   //  EMPTY
            }

            serve(minstd::move(*accepted));
        }
        //  README: end
    }

    size_t ReadmeSend(tcp_connection &connection, byte_view data, size_t sent)
    {
        //  README: begin
        while (sent < data.length())
        {
            const tcp_connection::send_result queued = connection.send(data.subview(sent));

            if (!queued)
            {
                break;                                                                   //  FULL: wait for SENDABLE
            }

            sent += *queued;
        }
        //  README: end

        return sent;
    }

    void ReadmeReceive(tcp_connection &connection)
    {
        //  README: begin
        for (;;)
        {
            const tcp_connection::receive_result received = connection.receive();

            if (!received)
            {
                break;                                                                   //  EMPTY: wait for RECEIVED, or END
            }

            handle(*received);
        }
        //  README: end
    }

    void ReadmeClose(tcp_connection &connection, stack_time now)
    {
        test_clock() = now;

        //  README: begin
        (void)connection.shutdown();                                                     //  a FIN after what is queued

        //  ... read until END, then:

        connection.close();
        //  README: end
    }

    void ReadmeError(tcp_connection &connection)
    {
        //  README: begin
        const tcp_connection::error_result error = connection.take_error();

        if (error && (error->reason_ == tcp_error_reason::ICMP_ERROR))
        {
            warn(error->reporter_, error->type_, error->code_);
        }
        //  README: end
    }

    //  A client and a server, each a stack, on one Ethernet; FAKE is a host the tests speak for.

    struct TcpStackTests : public Utest
    {
        const ip_family family_;
        const ip_address CLIENT = host_address(family_, 15);
        const ip_address SERVER = host_address(family_, 2);
        const ip_address FAKE = host_address(family_, 77);
        const ip_address REMOTE = remote_address(family_);

        static constexpr uint32_t LINK = 1;

        test_platform client_platform;
        test_platform server_platform;
        network_stack::create_result client_owner = create_test_stack(test_key(1), client_platform);
        network_stack::create_result server_owner = create_test_stack(test_key(101), server_platform);
        network_stack &client = **client_owner;
        network_stack &server = **server_owner;
        LinkEnd client_nic{CLIENT_MAC};
        LinkEnd server_nic{SERVER_MAC};
        stack_time now = At(0);
        LinkEnd client_idle_nic{FAKE_MAC};
        LinkEnd server_idle_nic{FAKE_MAC};
        minstd::optional<attached_interface> client_idle;
        minstd::optional<attached_interface> server_idle;
        minstd::optional<attached_interface> client_attached;
        minstd::optional<attached_interface> server_attached;

        explicit TcpStackTests(ip_family family)
            : family_(family)
        {
        }

        //  Binds both, without a gateway, and polls them until they have checked their addresses and have nothing left to
        //      announce, keeping what they send off the link.  The first interface of each stays idle, so nothing works only
        //      for the first.

        void setup() override
        {
            client_idle.emplace(Started(attach(client, client_idle_nic)));
            server_idle.emplace(Started(attach(server, server_idle_nic)));
            client_attached.emplace(attach_host(at(now, client), client_nic, CLIENT));
            server_attached.emplace(attach_host(at(now, server), server_nic, SERVER));

            for (stack_time next = now; next != NO_DEADLINE; next = minstd::min(next_deadline(client), next_deadline(server)))
            {
                now = next;
                poll(client, now);
                poll(server, now);
                client_nic.Drop();
                server_nic.Drop();
            }

            CHECK_TRUE(has_address(*client_attached, family_) && has_address(*server_attached, family_));
            take_completions(client);
            take_completions(server);
        }

        void teardown() override
        {
            CHECK_TRUE(network_stack_test_access::dispatcher_agrees(client));
            CHECK_TRUE(network_stack_test_access::dispatcher_agrees(server));
            CHECK_TRUE(network_stack_test_access::published_states_agree(client));
            CHECK_TRUE(network_stack_test_access::published_states_agree(server));
        }

        //  What a segment of either family may carry over a link or path of this MTU.

        uint32_t MssFor(uint32_t mtu) const
        {
            return static_cast<uint32_t>(mtu - ip_datagram::header_size(family_) - tcp_segment::HEADER_SIZE);
        }

        //  A segment of the client's that Pump() loses the first 'times_' it goes, or the first time delivers after the
        //      client's next frame, found by where its text starts in what the client sends from the first Lose() or
        //      Delay() on.

        enum class Fate : uint32_t
        {
            DELIVERED,
            LOST,
            LATE,
            TOO_BIG
        };

        struct Loss
        {
            size_t                      offset_ = 0;
            uint32_t                    times_ = 0;
            Fate                        fate_ = Fate::LOST;
        };

        minstd::array<Loss, 4> losses_{};
        size_t loss_count_ = 0;
        minstd::optional<tcp_sequence> stream_start_;

        //  A router's MTU on the way to the server: what the client sends past it is refused as too big.

        minstd::optional<uint32_t> path_mtu_;

        void Lose(size_t offset, uint32_t times = 1)
        {
            CHECK_TRUE(loss_count_ < losses_.size());
            losses_[loss_count_++] = {.offset_ = offset, .times_ = times};
        }

        void Delay(size_t offset)
        {
            CHECK_TRUE(loss_count_ < losses_.size());
            losses_[loss_count_++] = {.offset_ = offset, .times_ = 1, .fate_ = Fate::LATE};
        }

        Fate FateOf(const ethernet_frame &frame)
        {
            const minstd::optional<ip_packet> packet = packet_in(frame);

            if (packet && path_mtu_ && (packet->bytes().length() > *path_mtu_))
            {
                return Fate::TOO_BIG;
            }

            const minstd::optional<tcp_segment> segment = segment_in(frame);

            if ((loss_count_ == 0) || !segment || segment->payload().empty())
            {
                return Fate::DELIVERED;
            }

            stream_start_ = stream_start_.value_or(segment->sequence());

            for (size_t i = 0; i < loss_count_; i++)
            {
                if ((losses_[i].times_ > 0) && (losses_[i].offset_ == (segment->sequence() - *stream_start_)))
                {
                    losses_[i].times_--;
                    return losses_[i].fate_;
                }
            }

            return Fate::DELIVERED;
        }

        //  Passes frames each way until neither stack sends any more.

        void Pump()
        {
            for (bool moved = true; moved;)
            {
                moved = false;

                minstd::optional<ethernet_frame> late;

                for (LinkEnd::take_result frame = client_nic.Take(); frame; frame = client_nic.Take())
                {
                    switch (FateOf(*frame))
                    {
                    case Fate::DELIVERED:
                        input(server, server_nic, *frame, now);

                        if (late)
                        {
                            input(server, server_nic, *late, now);
                            late.reset();
                        }
                        break;

                    case Fate::LATE:
                        late = *frame;
                        break;

                    case Fate::LOST:
                        break;

                    case Fate::TOO_BIG:
                        input(client, client_nic, ErrorAbout(*frame, icmp_error_kind::PACKET_TOO_BIG, *path_mtu_), now);
                        break;
                    }

                    moved = true;
                }

                if (late)
                {
                    input(server, server_nic, *late, now);
                }

                for (LinkEnd::take_result frame = server_nic.Take(); frame; frame = server_nic.Take())
                {
                    input(client, client_nic, *frame, now);
                    moved = true;
                }
            }
        }

        //  Pumps, and runs out each ACK a stack delays, until neither sends any more.

        void Exchange()
        {
            Poll();
            Pump();

            for (uint32_t rounds = 0;; rounds++)
            {
                const stack_time next = (next_deadline(client) < next_deadline(server)) ? next_deadline(client) : next_deadline(server);

                if (next > now + network_stack_limits::TCP_DELAYED_ACK)
                {
                    return;
                }

                CHECK_TRUE(rounds < 20);
                now = (next > now) ? next : now;
                poll(client, now);
                poll(server, now);
                Pump();
            }
        }

        //  'frame', a segment from the client, marked urgent up to 'pointer'.

        ethernet_frame MarkedUrgent(const ethernet_frame &frame, uint16_t pointer) const
        {
            const tcp_segment segment = segment_in(frame).value();
            tcp_control control = segment.control();

            control.urg_ = true;

            const tcp_segment_fields fields = {.ports_ = {.source_ = segment.source_port(), .destination_ = segment.destination_port()},
                                               .sequence_ = segment.sequence(),
                                               .acknowledgment_ = segment.acknowledgment(),
                                               .control_ = control,
                                               .window_ = segment.window(),
                                               .urgent_pointer_ = pointer};

            return tcp_segment_for({.source_ = CLIENT, .destination_ = SERVER}, 1, fields, segment.payload())
                .to_frame({.source_ = CLIENT_MAC, .destination_ = SERVER_MAC});
        }

        //  The frame the client sent next, which the test keeps from the server.

        ethernet_frame TakeFromClient()
        {
            const LinkEnd::take_result frame = client_nic.Take();

            CHECK_TRUE(frame.has_value());

            return *frame;
        }

        //  An ICMP error from the server to the client, about what the client sent in 'original'; for one too big, with the
        //      next hop's MTU.

        ethernet_frame ErrorAbout(const ethernet_frame &original, icmp_error_kind kind, uint32_t next_hop_mtu = 0) const
        {
            return error_about(original, {.kind_ = kind, .mtu_ = next_hop_mtu}, SERVER).to_frame({.source_ = SERVER_MAC, .destination_ = CLIENT_MAC});
        }

        void DeliverOneToClient()
        {
            const LinkEnd::take_result frame = server_nic.Take();

            CHECK_TRUE(frame.has_value());
            input(client, client_nic, *frame, now);
        }

        tcp_connection Connect(tcp_port port = HTTP)
        {
            return Started(at(now, client.interfaces()).connect_tcp({.ip_address_ = SERVER, .port_ = port}, {}));
        }

        //  A connection whose handshake has finished, and nothing left to complete at either end.

        Connection Connected()
        {
            tcp_listener listener = Started(server.interfaces().listen_tcp(HTTP, {}));
            tcp_connection connecting = Connect();

            Pump();

            tcp_connection accepted = Started(listener.accept());

            take_completions(client);
            take_completions(server);

            return {.listener_ = minstd::move(listener), .client_ = minstd::move(connecting), .server_ = minstd::move(accepted)};
        }

        //  Polls both stacks now, as their network tasks do once woken.

        void Poll()
        {
            poll(client, now);
            poll(server, now);
        }

        //  Queues the stream's bytes from 'position', and polls to send them.

        tcp_connection::send_result Send(tcp_connection &connection, size_t position, size_t length)
        {
            const tcp_connection::send_result queued = Queue(connection, position, length);

            Poll();

            return queued;
        }

        tcp_connection::send_result Queue(tcp_connection &connection, size_t position, size_t length)
        {
            const byte_buffer<SEND_BUFFER> bytes = Stream(position, length);

            return connection.send(bytes.view());
        }

        //  Polls both stacks through every deadline, RTOs included, until the server has 'length' bytes to read.

        void DeliverAll(Connection &connection, size_t length)
        {
            Exchange();

            for (uint32_t polls = 0; connection.server_.status().readable_ < length; polls++)
            {
                CHECK_TRUE(polls < 10);
                now = (next_deadline(client) < next_deadline(server)) ? next_deadline(client) : next_deadline(server);
                poll(client, now);
                poll(server, now);
                Exchange();
            }
        }

        //  Sends a buffer's worth from the client and reads it, until the client's congestion window holds 'bytes'.

        void GrowCongestionWindow(Connection &connection, size_t bytes)
        {
            for (uint32_t rounds = 0; connection.client_.status().congestion_window_ < bytes; rounds++)
            {
                CHECK_TRUE(rounds < 10);
                CHECK_EQUAL(SEND_BUFFER, *Send(connection.client_, 0, SEND_BUFFER));
                Exchange();
                CheckRead(connection.server_, 0, SEND_BUFFER);
                Exchange();
            }

            take_completions(client);
            take_completions(server);
        }

        //  The server learns FAKE's address, so what it sends FAKE goes out at once and the client ignores it.

        void IntroduceFake()
        {
            input(server, server_nic, question({.hardware_ = FAKE_MAC, .address_ = FAKE}, {.hardware_ = SERVER_MAC, .address_ = SERVER}), now);
            server_nic.Drop();
        }

        void FromFake(const tcp_segment_fields &fields)
        {
            input(server, server_nic, tcp_segment_for({.source_ = FAKE, .destination_ = SERVER}, 1, fields, byte_view()).to_frame({.source_ = FAKE_MAC, .destination_ = SERVER_MAC}), now);
        }

        void SynFromFake(tcp_port port)
        {
            FromFake({.ports_ = {.source_ = port, .destination_ = HTTP}, .sequence_ = tcp_sequence(1000), .control_ = {.syn_ = true}});
        }

        //  Closes 'connection' and polls its stack, which owes it a FIN or a RST at once.

        void Close(network_stack &stack, tcp_connection &connection)
        {
            connection.close();
            CHECK_TRUE(next_deadline(stack) <= now);
            poll(stack, now);
        }

        //  Passes on what the server has sent, and loses what the client sends back.

        void DeliverToClientOnly()
        {
            for (LinkEnd::take_result frame = server_nic.Take(); frame; frame = server_nic.Take())
            {
                input(client, client_nic, *frame, now);
            }

            client_nic.Drop();
        }
    };

    TEST_EACH_FAMILY(TcpStackTests, ConnectingFinishesTheHandshakeAtBothEnds)
    {
        tcp_listener listener = Started(server.interfaces().listen_tcp(HTTP, {}));
        const tcp_connection connecting = Connect();

        CheckState(connecting, State::SYN_SENT);
        Pump();

        check_only_completion(client, connecting.id(), Event::CONNECTED);
        check_only_completion(server, listener.id(), Event::ACCEPTABLE);

        const tcp_connection accepted = Started(listener.accept());

        check_no_completions(server);
        CheckState(connecting, State::ESTABLISHED);
        CheckState(accepted, State::ESTABLISHED);
        CHECK_FALSE(connecting.status().passive_);
        CHECK_TRUE(accepted.status().passive_);

        const tcp_endpoints ends = connecting.status().endpoints_;

        CHECK_TRUE(ends.local_.ip_address_ == CLIENT);
        CHECK_TRUE(ends.local_.port_.value() >= network_stack_test_access::FIRST_EPHEMERAL_PORT);
        CHECK_TRUE(ends.remote_ == (tcp_endpoint{.ip_address_ = SERVER, .port_ = HTTP}));
        CHECK_TRUE(accepted.status().endpoints_ == (tcp_endpoints{.local_ = ends.remote_, .remote_ = ends.local_}));

        CHECK_EQUAL(MssFor(1500), connecting.status().send_mss_);
        CHECK_EQUAL(MssFor(1500), accepted.status().send_mss_);

        CHECK_EQUAL(1, client.count(Counter::TCP_CONNECTS));
        CHECK_EQUAL(0, client.count(Counter::TCP_ACCEPTS));
        CHECK_EQUAL(1, server.count(Counter::TCP_ACCEPTS));
        CHECK_EQUAL(0, server.count(Counter::TCP_CONNECTS));
    }

    TEST_EACH_FAMILY(TcpStackTests, BytesFlowBothWays)
    {
        Connection connection = Connected();

        CHECK_EQUAL(100, *Send(connection.client_, 0, 100));
        Pump();
        check_only_completion(server, connection.server_.id(), Event::RECEIVED);
        CheckRead(connection.server_, 0, 100);

        CHECK_EQUAL(5000, *Send(connection.server_, 7, 5000));
        Exchange();
        check_only_completion(client, connection.client_.id(), Event::RECEIVED);
        CheckRead(connection.client_, 7, 5000);
    }

    TEST_EACH_FAMILY(TcpStackTests, DataSentBeforeTheHandshakeIsReportedWhenTheConnectionIsAccepted)
    {
        tcp_listener listener = Started(server.interfaces().listen_tcp(HTTP, {}));
        tcp_connection connecting = Connect();

        CHECK_EQUAL(100, *Send(connecting, 0, 100));
        Pump();
        check_only_completion(server, listener.id(), Event::ACCEPTABLE);

        tcp_connection accepted = Started(listener.accept());

        check_only_completion(server, accepted.id(), Event::RECEIVED);
        CheckRead(accepted, 0, 100);
    }

    TEST_EACH_FAMILY(TcpStackTests, AcceptHandsOutConnectionsInTheOrderTheirHandshakesFinished)
    {
        tcp_listener listener = Started(server.interfaces().listen_tcp(HTTP, {}));

        //  FAKE opens first, and finishes its handshake after the client.

        IntroduceFake();
        SynFromFake(Port(40000));

        const tcp_sequence server_sequence = SequenceOf(server_nic.Take());
        const tcp_connection first = Connect();

        Pump();
        check_only_completion(server, listener.id(), Event::ACCEPTABLE);

        FromFake({.ports_ = {.source_ = Port(40000), .destination_ = HTTP}, .sequence_ = tcp_sequence(1001), .acknowledgment_ = server_sequence + 1, .control_ = {.ack_ = true}});
        check_no_completions(server);

        const tcp_connection accepted_first = Started(listener.accept());

        check_only_completion(server, listener.id(), Event::ACCEPTABLE);

        const tcp_connection accepted_second = Started(listener.accept());

        check_no_completions(server);
        CHECK_TRUE(accepted_first.status().endpoints_.remote_ == first.status().endpoints_.local_);
        CHECK_TRUE(accepted_second.status().endpoints_.remote_ == (tcp_endpoint{.ip_address_ = FAKE, .port_ = Port(40000)}));
        CHECK_EQUAL(static_cast<int>(AcceptCode::EMPTY), static_cast<int>(listener.accept().result_code()));
    }

    TEST_EACH_FAMILY(TcpStackTests, AConnectionToAPortNobodyListensOnIsRefused)
    {
        tcp_connection connecting = Connect(Port(81));

        Pump();
        check_only_completion(client, connecting.id(), Event::SETTLED);
        CheckState(connecting, State::CLOSED, Ending::REFUSED);
        CHECK_EQUAL(1, client.count(Counter::TCP_CONNECT_FAILURES));
        CHECK_EQUAL(0, client.count(Counter::TCP_CONNECTS));
        CHECK_EQUAL(1, server.count(Counter::TCP_RESETS_SENT));
        CHECK_TRUE(network_stack_test_access::dispatcher_agrees(client));
        CHECK_EQUAL(static_cast<int>(Code::CLOSED), static_cast<int>(Send(connecting, 0, 1).result_code()));
    }

    TEST_EACH_FAMILY(TcpStackTests, AnErrorReachesAConnectionOnlyWhileItsSegmentIsInFlight)
    {
        Connection connection = Connected();

        CHECK_EQUAL(10U, *Send(connection.client_, 0, 10));

        const ethernet_frame sent = TakeFromClient();

        input(client, client_nic, ErrorAbout(sent, icmp_error_kind::TIME_EXCEEDED), now);
        check_only_completion(client, connection.client_.id(), Event::ERROR_REPORTED);

        const tcp_connection::error_result error = connection.client_.take_error();

        CHECK_TRUE(error.value().reason_ == tcp_error_reason::ICMP_ERROR);
        CHECK_TRUE(error.value().reporter_ == SERVER);
        CHECK_TRUE(error.value().kind_ == icmp_error_kind::TIME_EXCEEDED);
        CHECK_EQUAL((family_ == ip_family::IPV4) ? icmp_message::TIME_EXCEEDED : icmpv6::TIME_EXCEEDED, error.value().type_);
        CheckState(connection.client_, State::ESTABLISHED);

        input(server, server_nic, sent, now);
        Exchange();
        CheckRead(connection.server_, 0, 10);
        take_completions(client);
        take_completions(server);

        input(client, client_nic, ErrorAbout(sent, icmp_error_kind::TIME_EXCEEDED), now);
        check_no_completions(client);
        CHECK_EQUAL(1, client.count(Counter::TCP_ICMP_IGNORED));
        CHECK_EQUAL(static_cast<int>(Code::EMPTY), static_cast<int>(connection.client_.take_error().result_code()));
    }

    //  IPv6 has no such error.

    TEST_IPV4_ONLY(TcpStackTests, ProtocolUnreachableEndsAConnectBeforeTheHandshake)
    {
        const Connection resolved = Connected();
        tcp_connection connecting = Connect(Port(81));
        const ethernet_frame syn = TakeFromClient();

        input(client, client_nic, ErrorAbout(syn, icmp_error_kind::PROTOCOL_UNREACHABLE), now);
        check_only_completion(client, connecting.id(), Event::SETTLED);
        CheckState(connecting, State::CLOSED, Ending::UNREACHABLE);
        CHECK_EQUAL(1, client.count(Counter::TCP_CONNECT_FAILURES));
        CHECK_TRUE(network_stack::to_string(Ending::UNREACHABLE) == "unreachable");
        CheckState(resolved.client_, State::ESTABLISHED);
    }

    TEST_EACH_FAMILY(TcpStackTests, AnErrorAboutASegmentFromAListenersPortIsIgnored)
    {
        Connection connection = Connected();
        const ethernet_frame from_the_server = tcp_segment_for({.source_ = CLIENT, .destination_ = REMOTE}, 1,
                                                               {.ports_ = {.source_ = HTTP, .destination_ = Port(40000)}, .control_ = {.ack_ = true}},
                                                               byte_view())
                                                   .to_frame({.source_ = CLIENT_MAC, .destination_ = SERVER_MAC});
        const tcp_listener listener = Started(client.interfaces().listen_tcp(HTTP, {}));

        input(client, client_nic, ErrorAbout(from_the_server, icmp_error_kind::PORT_UNREACHABLE), now);
        check_no_completions(client);
        CHECK_EQUAL(0, client.count(Counter::TCP_ICMP_IGNORED));
        CheckState(connection.client_, State::ESTABLISHED);
    }

    TEST_EACH_FAMILY(TcpStackTests, ASmallerPathMtuMidwayThroughATransferIsLearnedByEveryConnectionToTheHost)
    {
        const uint32_t path_mtu = (family_ == ip_family::IPV4) ? 1000 : 1300;
        const uint32_t path_mss = MssFor(path_mtu);

        Connection connection = Connected();
        const tcp_connection other = Connect();

        Pump();

        const tcp_connection other_accepted = Started(connection.listener_.accept());

        take_completions(client);
        take_completions(server);
        CHECK_TRUE(connection.client_.status().send_mss_ > path_mss);

        path_mtu_ = path_mtu;
        CHECK_EQUAL(SEND_BUFFER, *Send(connection.client_, 0, SEND_BUFFER));
        DeliverAll(connection, SEND_BUFFER);
        CheckRead(connection.server_, 0, SEND_BUFFER);

        CHECK_EQUAL(path_mss, connection.client_.status().send_mss_);
        CHECK_EQUAL(path_mss, other.status().send_mss_);
        CHECK_EQUAL(0, client.count(Counter::TCP_RETRANSMITTED));
        CHECK_EQUAL(0, client.count(Counter::TCP_ICMP_IGNORED));
        CHECK_TRUE(client.count(Counter::ICMP_ERRORS_RECEIVED) > 0);
        check_no_completions(client);
        CheckState(other_accepted, State::ESTABLISHED);
    }

    //  IPv6 asks five seconds after the next use of a neighbour in doubt (RFC 4861 7.3.3), so a retransmission later.

    TEST_EACH_FAMILY(TcpStackTests, FromTheR1thRetransmissionTheNextHopIsAskedForAgain)
    {
        Connection connection = Connected();

        CHECK_EQUAL(10U, *Send(connection.client_, 0, 10));
        (void)TakeFromClient();
        client_nic.Drop();

        //  Polls the client to its next deadline, dropping what it sends; true if that asked who the server is.

        const auto asked_for_server = [this]()
        {
            bool asked = false;

            now = next_deadline(client);
            poll(client, now);

            for (LinkEnd::take_result frame = client_nic.Take(); frame; frame = client_nic.Take())
            {
                asked = asked || (asked_for(*frame) == SERVER);
            }

            return asked;
        };

        for (uint32_t polls = 0; client.count(Counter::TCP_RETRANSMITTED) < network_stack_limits::TCP_R1; polls++)
        {
            CHECK_TRUE(polls < 20);
            CHECK_FALSE(asked_for_server());
        }

        const uint32_t last = network_stack_limits::TCP_R1 + ((family_ == ip_family::IPV4) ? 0 : 1);
        bool asked = false;

        for (uint32_t polls = 0; !asked && (client.count(Counter::TCP_RETRANSMITTED) <= last); polls++)
        {
            CHECK_TRUE(polls < 20);
            asked = asked_for_server();
        }

        CHECK_TRUE(asked);
        take_completions(client);
    }

    TEST_EACH_FAMILY(TcpStackTests, ShuttingDownTellsASenderThatFoundNoRoom)
    {
        Connection connection = Connected();

        CHECK_EQUAL(SEND_BUFFER, *Send(connection.client_, 0, SEND_BUFFER));
        CHECK_EQUAL(static_cast<int>(Code::FULL), static_cast<int>(Send(connection.client_, SEND_BUFFER, 100).result_code()));
        check_no_completions(client);

        CHECK_TRUE(at(now, connection.client_).shutdown().has_value());
        check_only_completion(client, connection.client_.id(), Event::SENDABLE);
        CHECK_EQUAL(static_cast<int>(Code::CLOSING), static_cast<int>(Send(connection.client_, SEND_BUFFER, 100).result_code()));

        //  Once: the room its ACKs then make is of no use.

        Exchange();
        check_no_completions(client);
    }

    TEST_EACH_FAMILY(TcpStackTests, SendableComesOnceTheSendBufferHasRoomAgain)
    {
        Connection connection = Connected();

        CHECK_EQUAL(SEND_BUFFER, *Send(connection.client_, 0, SEND_BUFFER));
        CHECK_EQUAL(static_cast<int>(Code::FULL), static_cast<int>(Send(connection.client_, SEND_BUFFER, 100).result_code()));
        check_no_completions(client);

        //  The first ACK makes room.

        for (LinkEnd::take_result frame = client_nic.Take(); frame; frame = client_nic.Take())
        {
            input(server, server_nic, *frame, now);
        }

        DeliverOneToClient();
        check_only_completion(client, connection.client_.id(), Event::SENDABLE);

        Exchange();
        check_no_completions(client);
        check_only_completion(server, connection.server_.id(), Event::RECEIVED);

        //  A send that finds room enough asks for nothing.

        CHECK_EQUAL(100, *Send(connection.client_, SEND_BUFFER, 100));
        CheckRead(connection.server_, 0, SEND_BUFFER);
        Pump();
        check_no_completions(client);
    }

    TEST_EACH_FAMILY(TcpStackTests, ASendThatQueuesOnlySomeAsksForRoom)
    {
        Connection connection = Connected();

        CHECK_EQUAL(SEND_BUFFER - 100, *Send(connection.client_, 0, SEND_BUFFER - 100));
        CHECK_EQUAL(100, *Send(connection.client_, SEND_BUFFER - 100, 1000));
        Pump();
        check_only_completion(client, connection.client_.id(), Event::SENDABLE);
    }

    TEST_EACH_FAMILY(TcpStackTests, ASendGoesOutAtTheNextPoll)
    {
        Connection connection = Connected();
        const uint32_t rings = client_platform.rings_;

        CHECK_EQUAL(3000, *Queue(connection.client_, 0, 3000));
        CHECK_EQUAL(0U, client_nic.Pending());
        CHECK_EQUAL(rings + 1, client_platform.rings_);

        poll(client, now);
        CHECK_TRUE(client_nic.Pending() > 0);
        Exchange();
        check_only_completion(server, connection.server_.id(), Event::RECEIVED);
        CheckRead(connection.server_, 0, 3000);

        const uint32_t before_empty = client_platform.rings_;

        CHECK_EQUAL(0, *Queue(connection.client_, 0, 0));
        CHECK_EQUAL(before_empty, client_platform.rings_);          //  nothing queued, nothing to do
    }

    TEST_EACH_FAMILY(TcpStackTests, AReceiveOffersTheWindowAtTheNextPoll)
    {
        Connection connection = Connected();

        CHECK_EQUAL(SEND_BUFFER, *Send(connection.client_, 0, SEND_BUFFER));
        DeliverAll(connection, SEND_BUFFER);
        CHECK_EQUAL(0U, connection.server_.status().readable_ - SEND_BUFFER);
        CHECK_EQUAL(100, *Send(connection.client_, SEND_BUFFER, 100));          //  held back by the closed window
        Pump();
        take_completions(client);
        take_completions(server);

        const uint32_t rings = server_platform.rings_;

        CheckRead(connection.server_, 0, SEND_BUFFER);
        CHECK_TRUE(server_platform.rings_ > rings);     //  from each read past the point, until the network task catches up
        CHECK_EQUAL(0U, server_nic.Pending());

        poll(server, now);
        CHECK_EQUAL(1U, server_nic.Pending());          //  the window update
        Exchange();
        check_only_completion(server, connection.server_.id(), Event::RECEIVED);
        CheckRead(connection.server_, SEND_BUFFER, 100);
    }

    TEST_EACH_FAMILY(TcpStackTests, AReceiverHearsOfDataOnceAReceiveLeftNothing)
    {
        Connection connection = Connected();

        CHECK_EQUAL(3000, *Send(connection.client_, 0, 3000));
        Exchange();
        check_only_completion(server, connection.server_.id(), Event::RECEIVED);

        CHECK_EQUAL(network_stack_limits::MAX_TCP_READ, connection.server_.receive()->length());
        check_no_completions(server);

        CHECK_EQUAL(1000, *Send(connection.client_, 3000, 1000));
        Exchange();
        check_no_completions(server);

        CheckRead(connection.server_, network_stack_limits::MAX_TCP_READ, 4000 - network_stack_limits::MAX_TCP_READ);
        CHECK_EQUAL(1000, *Send(connection.client_, 4000, 1000));
        Exchange();
        check_only_completion(server, connection.server_.id(), Event::RECEIVED);
        CheckRead(connection.server_, 4000, 1000);
    }

    TEST_EACH_FAMILY(TcpStackTests, ASenderHearsOfRoomOnceASendFoundTooLittle)
    {
        Connection connection = Connected();

        CHECK_EQUAL(SEND_BUFFER - 100, *Queue(connection.client_, 0, SEND_BUFFER - 100));
        CHECK_EQUAL(100, *Queue(connection.client_, SEND_BUFFER - 100, 1000));
        CHECK_EQUAL(static_cast<int>(Code::FULL), static_cast<int>(Queue(connection.client_, SEND_BUFFER, 100).result_code()));
        check_no_completions(client);

        poll(client, now);
        Exchange();
        check_only_completion(client, connection.client_.id(), Event::SENDABLE);
        CheckRead(connection.server_, 0, SEND_BUFFER);
    }

    TEST_EACH_FAMILY(TcpStackTests, SendsAndReceivesTellHowTheConnectionEnded)
    {
        Connection connection = Connected();

        CHECK_EQUAL(100, *Queue(connection.client_, 0, 100));
        CHECK_TRUE(at(now, connection.client_).shutdown().has_value());
        CHECK_EQUAL(static_cast<int>(Code::CLOSING), static_cast<int>(Queue(connection.client_, 100, 1).result_code()));
        Exchange();
        CheckRead(connection.server_, 0, 100, Code::END);
        CHECK_EQUAL(static_cast<int>(Code::END), static_cast<int>(connection.server_.receive().result_code()));

        CHECK_EQUAL(100, *Send(connection.server_, 0, 100));
        Exchange();
        at(now, connection.client_).abort();
        CHECK_EQUAL(static_cast<int>(Code::CLOSED), static_cast<int>(connection.client_.receive().result_code()));     //  a reset flushes it
        CHECK_EQUAL(static_cast<int>(Code::CLOSED), static_cast<int>(Queue(connection.client_, 0, 1).result_code()));
        Pump();
        CHECK_EQUAL(static_cast<int>(Code::CLOSED), static_cast<int>(connection.server_.receive().result_code()));
        CHECK_EQUAL(static_cast<int>(Code::CLOSED), static_cast<int>(Queue(connection.server_, 0, 1).result_code()));

        connection.server_.close();
        CHECK_EQUAL(static_cast<int>(Code::CLOSED), static_cast<int>(connection.server_.receive().result_code()));
        CHECK_EQUAL(static_cast<int>(Code::CLOSED), static_cast<int>(Queue(connection.server_, 0, 1).result_code()));
        take_completions(client);
        take_completions(server);
    }

    TEST_EACH_FAMILY(TcpStackTests, ClosingBothWaysSettlesBothEnds)
    {
        Connection connection = Connected();

        CHECK_TRUE(at(now, connection.client_).shutdown().has_value());
        Pump();
        check_only_completion(server, connection.server_.id(), Event::RECEIVED);
        CHECK_EQUAL(static_cast<int>(Code::END), static_cast<int>(connection.server_.receive().result_code()));
        CheckState(connection.client_, State::FIN_WAIT_2);

        CHECK_TRUE(at(now, connection.server_).shutdown().has_value());
        Pump();

        const completion_log finished = take_completions(client);

        CHECK_EQUAL(1, finished.size());
        CHECK_TRUE(finished[0].which_ == connection.client_.id());
        CHECK_TRUE(finished[0].events_ == completion_events().add(Event::SETTLED).add(Event::RECEIVED));
        CHECK_EQUAL(static_cast<int>(Code::END), static_cast<int>(connection.client_.receive().result_code()));
        check_only_completion(server, connection.server_.id(), Event::SETTLED);
        CheckState(connection.client_, State::TIME_WAIT, Ending::CLOSED);
        CheckState(connection.server_, State::CLOSED, Ending::CLOSED);
        CHECK_TRUE(network_stack_test_access::dispatcher_agrees(server));

        CHECK_EQUAL(0, client.count(Counter::TCP_CONNECT_FAILURES));
        CHECK_EQUAL(0, server.count(Counter::TCP_CONNECT_FAILURES));

        now = now + network_stack_limits::TCP_TIME_WAIT;
        poll(client, now);
        CheckState(connection.client_, State::CLOSED, Ending::CLOSED);
        CHECK_TRUE(network_stack_test_access::dispatcher_agrees(client));
    }

    TEST_EACH_FAMILY(TcpStackTests, ShuttingDownBeforeTheHandshakeEndsTheConnection)
    {
        tcp_connection connecting = Connect();

        check_no_completions(client);
        CHECK_TRUE(at(now, connecting).shutdown().has_value());
        CheckState(connecting, State::CLOSED, Ending::CLOSED);
        check_only_completion(client, connecting.id(), Event::SETTLED);
        CHECK_TRUE(network_stack_test_access::dispatcher_agrees(client));
        CHECK_EQUAL(1, client.count(Counter::TCP_CONNECT_FAILURES));
        CHECK_EQUAL(static_cast<int>(Code::CLOSED), static_cast<int>(at(now, connecting).shutdown().result_code()));
    }

    TEST_EACH_FAMILY(TcpStackTests, AnAbortBeforeTheHandshakeCountsAFailedOpen)
    {
        tcp_connection connecting = Connect();

        at(now, connecting).abort();
        CheckState(connecting, State::CLOSED, Ending::ABORTED);
        check_only_completion(client, connecting.id(), Event::SETTLED);
        CHECK_EQUAL(1, client.count(Counter::TCP_CONNECT_FAILURES));

        at(now, connecting).abort();
        CHECK_EQUAL(1, client.count(Counter::TCP_CONNECT_FAILURES));
    }

    TEST_EACH_FAMILY(TcpStackTests, AnAbortResetsThePeer)
    {
        Connection connection = Connected();

        at(now, connection.client_).abort();
        CheckState(connection.client_, State::CLOSED, Ending::ABORTED);
        check_only_completion(client, connection.client_.id(), Event::SETTLED);        //  for another task that waits on it
        CHECK_TRUE(network_stack_test_access::dispatcher_agrees(client));

        at(now, connection.client_).abort();
        check_no_completions(client);
        CHECK_EQUAL(0, client.count(Counter::TCP_CONNECT_FAILURES));            //  it had opened

        Pump();
        check_only_completion(server, connection.server_.id(), Event::SETTLED);
        CheckState(connection.server_, State::CLOSED, Ending::RESET);
        CHECK_EQUAL(1, server.count(Counter::TCP_RESETS_RECEIVED));
    }

    TEST_EACH_FAMILY(TcpStackTests, ListeningRefusesPortZeroAPortInUseAndOneListenerTooMany)
    {
        CHECK_EQUAL(static_cast<int>(ListenCode::BAD_PORT), static_cast<int>(server.interfaces().listen_tcp(tcp_port(), {}).result_code()));

        minstd::array<minstd::optional<tcp_listener>, MAX_TCP_LISTENERS> listeners;

        for (uint32_t i = 0; i < MAX_TCP_LISTENERS; i++)
        {
            listeners[i].emplace(Started(server.interfaces().listen_tcp(Port(80 + i), {})));
            CHECK_TRUE(listeners[i]->port() == Port(80 + i));
        }

        CHECK_EQUAL(static_cast<int>(ListenCode::PORT_IN_USE), static_cast<int>(server.interfaces().listen_tcp(HTTP, {}).result_code()));
        CHECK_EQUAL(static_cast<int>(ListenCode::NO_FREE_LISTENER), static_cast<int>(server.interfaces().listen_tcp(Port(90), {}).result_code()));

        listeners[0].reset();
        listeners[0].emplace(Started(server.interfaces().listen_tcp(HTTP, {})));

        //  UDP's ports are another protocol's.

        const udp_socket socket = Started(server.interfaces().open_udp(udp_port(80)));
    }

    TEST_EACH_FAMILY(TcpStackTests, ConnectingRefusesWhatItCannotReach)
    {
        const counter_values before = counter_snapshot(client);
        const tcp_endpoint server_http = {.ip_address_ = SERVER, .port_ = HTTP};
        const ip_address unusable = (family_ == ip_family::IPV4) ? ip_address(ipv4_address::broadcast()) : ip_address(ipv6_address::all_nodes());
        const auto refusal = [&](const tcp_endpoint &remote, const network_stack::connect_options &options)
        { return static_cast<int>(at(now, client.interfaces()).connect_tcp(remote, options).result_code()); };

        CHECK_EQUAL(static_cast<int>(ConnectCode::BAD_PORT), refusal({.ip_address_ = SERVER, .port_ = tcp_port()}, {}));
        CHECK_EQUAL(static_cast<int>(ConnectCode::BAD_TIMEOUT), refusal(server_http, {.give_up_after_ = milliseconds(0)}));
        CHECK_EQUAL(static_cast<int>(ConnectCode::BAD_DESTINATION), refusal({.ip_address_ = unusable, .port_ = HTTP}, {}));
        CHECK_EQUAL(static_cast<int>(ConnectCode::BAD_DESTINATION), refusal({.ip_address_ = CLIENT, .port_ = HTTP}, {}));
        CHECK_EQUAL(static_cast<int>(ConnectCode::NO_ROUTE), refusal({.ip_address_ = REMOTE, .port_ = HTTP}, {}));
        check_counter_changes(before, client);
        CHECK_EQUAL(2, network_stack_test_access::owners(client));

        minstd::array<minstd::optional<tcp_connection>, MAX_TCP_CONNECTIONS> connections;

        for (uint32_t i = 0; i < MAX_TCP_CONNECTIONS; i++)
        {
            connections[i].emplace(Connect());
        }

        CHECK_EQUAL(static_cast<int>(ConnectCode::NO_FREE_CONNECTION), refusal(server_http, {}));
    }

    TEST_EACH_FAMILY(TcpStackTests, APinnedGroupConnectsFromItsAddressOrNotAtAll)
    {
        const tcp_endpoint server_http = {.ip_address_ = SERVER, .port_ = HTTP};
        const network_stack::group_result pinned = client.group({{*client_attached, CLIENT}});
        const network_stack::group_result missed = client.group({{*client_attached, SERVER}});
        const tcp_connection connecting = Started(at(now, *pinned).connect_tcp(server_http, {}));

        CHECK_TRUE(connecting.status().endpoints_.local_.ip_address_ == CLIENT);
        CHECK_EQUAL(static_cast<int>(ConnectCode::BAD_LOCAL_ADDRESS), static_cast<int>(at(now, *missed).connect_tcp(server_http, {}).result_code()));
    }

    TEST_EACH_FAMILY(TcpStackTests, AnAckToAListenersPortIsResetAndAnythingElseButASynIsDropped)
    {
        tcp_listener listener = Started(server.interfaces().listen_tcp(HTTP, {}));
        const tcp_ports ports = {.source_ = Port(40000), .destination_ = HTTP};

        IntroduceFake();
        FromFake({.ports_ = ports, .sequence_ = tcp_sequence(1000), .acknowledgment_ = tcp_sequence(5000), .control_ = {.ack_ = true}});
        CHECK_TRUE(ControlOf(server_nic.Take()) == (tcp_control{.rst_ = true}));
        CHECK_EQUAL(1, server.count(Counter::TCP_RESETS_SENT));

        FromFake({.ports_ = ports, .sequence_ = tcp_sequence(1000), .control_ = {.rst_ = true}});
        FromFake({.ports_ = ports, .sequence_ = tcp_sequence(1000), .control_ = {.fin_ = true}});
        CHECK_EQUAL(0, server_nic.Pending());
        check_no_completions(server);
        CHECK_TRUE(network_stack_test_access::dispatcher_agrees(server));
    }

    TEST_EACH_FAMILY(TcpStackTests, ASynTakesTheSlotOfTheOldestHalfOpenConnection)
    {
        tcp_listener listener = Started(server.interfaces().listen_tcp(HTTP, {}));

        IntroduceFake();

        for (uint32_t i = 0; i < MAX_TCP_CONNECTIONS; i++)
        {
            SynFromFake(Port(40000 + i));
        }

        CHECK_EQUAL(0, server.count(Counter::TCP_SYNS_DROPPED));

        const tcp_connection connecting = Connect();

        Pump();
        check_only_completion(client, connecting.id(), Event::CONNECTED);
        CHECK_EQUAL(1, server.count(Counter::TCP_SYNS_DROPPED));

        //  The first is gone and the second is still there, so a SYN for the first takes the second's slot, and one
        //      for the second needs none.

        SynFromFake(Port(40001));
        CHECK_EQUAL(1, server.count(Counter::TCP_SYNS_DROPPED));
        SynFromFake(Port(40000));
        CHECK_EQUAL(2, server.count(Counter::TCP_SYNS_DROPPED));

        //  That one took the second's slot, but is the newest, so the third goes next.

        SynFromFake(Port(40008));
        CHECK_EQUAL(3, server.count(Counter::TCP_SYNS_DROPPED));
        SynFromFake(Port(40000));
        CHECK_EQUAL(3, server.count(Counter::TCP_SYNS_DROPPED));

        const tcp_connection accepted = Started(listener.accept());

        CHECK_TRUE(accepted.status().endpoints_.remote_ == connecting.status().endpoints_.local_);
    }

    TEST_EACH_FAMILY(TcpStackTests, ASynFindingEveryConnectionEstablishedIsDropped)
    {
        tcp_listener listener = Started(server.interfaces().listen_tcp(HTTP, {}));
        minstd::array<minstd::optional<tcp_connection>, MAX_TCP_CONNECTIONS> connections;

        for (uint32_t i = 0; i < MAX_TCP_CONNECTIONS; i++)
        {
            connections[i].emplace(Connect());
            Pump();
        }

        IntroduceFake();
        take_completions(server);

        SynFromFake(Port(40000));
        CHECK_EQUAL(1, server.count(Counter::TCP_SYNS_DROPPED));
        CHECK_EQUAL(0, server_nic.Pending());

        for (uint32_t i = 0; i < MAX_TCP_CONNECTIONS; i++)
        {
            const tcp_connection accepted = Started(listener.accept());
        }
    }

    TEST_EACH_FAMILY(TcpStackTests, ASynFloodLeavesRoomForRealConnectionsAndSparesEstablishedOnes)
    {
        constexpr uint32_t SYNS = 1000;
        constexpr uint32_t ANSWERED = SYNS - 2;     //  FAKE's last: a client that answers the SYN-ACK once the flood is over

        Connection established = Connected();
        const tcp_connection waiting = Connect();   //  its handshake finishes, but it isn't accepted until after the flood

        Pump();
        take_completions(client);
        take_completions(server);

        //  From FAKE's ports and from on-link addresses that answer no question, a millisecond apart.

        const counter_values before = counter_snapshot(server);
        minstd::optional<tcp_sequence> answered_syn_ack;

        IntroduceFake();

        for (uint32_t i = 0; i < SYNS; i++)
        {
            const ip_address source = ((i % 2) == 0) ? FAKE : host_address(family_, static_cast<uint8_t>(100 + (i % 100)));
            const tcp_segment_fields fields = {.ports_ = {.source_ = Port(10000 + i), .destination_ = HTTP}, .sequence_ = tcp_sequence(1000 * i), .control_ = {.syn_ = true}};

            input(server, server_nic, tcp_segment_for({.source_ = source, .destination_ = SERVER}, 1, fields, byte_view()).to_frame({.source_ = FAKE_MAC, .destination_ = SERVER_MAC}), now);

            if (i == ANSWERED)
            {
                answered_syn_ack = SequenceOf(server_nic.Take());
            }

            Tick(now);
            poll(server, now);
            server_nic.Drop();
        }

        CHECK_EQUAL(SYNS, server.count(Counter::TCP_RECEIVED) - before[static_cast<size_t>(Counter::TCP_RECEIVED)]);
        CHECK_TRUE(server.count(Counter::TCP_SYNS_DROPPED) - before[static_cast<size_t>(Counter::TCP_SYNS_DROPPED)] >= SYNS - MAX_TCP_CONNECTIONS);
        CHECK_EQUAL(0, server.count(Counter::TCP_RESETS_SENT) - before[static_cast<size_t>(Counter::TCP_RESETS_SENT)]);
        check_no_completions(server);

        //  The connection that was waiting is still there, and the one whose SYN came late in the flood finishes its
        //      handshake: the oldest half-open connections were the ones to go.

        const tcp_connection accepted_waiting = Started(established.listener_.accept());

        CHECK_TRUE(accepted_waiting.status().endpoints_.remote_ == waiting.status().endpoints_.local_);
        CHECK_EQUAL(static_cast<int>(AcceptCode::EMPTY), static_cast<int>(established.listener_.accept().result_code()));

        FromFake({.ports_ = {.source_ = Port(10000 + ANSWERED), .destination_ = HTTP},
                  .sequence_ = tcp_sequence(1000 * ANSWERED + 1),
                  .acknowledgment_ = *answered_syn_ack + 1,
                  .control_ = {.ack_ = true}});

        const tcp_connection accepted_late = Started(established.listener_.accept());

        CHECK_TRUE(accepted_late.status().endpoints_.remote_.ip_address_ == FAKE);
        CHECK_TRUE(accepted_late.status().endpoints_.remote_.port_ == Port(10000 + ANSWERED));

        //  A new client still gets in, and the connection already established still carries data both ways.

        const tcp_connection connecting = Connect();

        Pump();

        const tcp_connection accepted = Started(established.listener_.accept());

        CHECK_TRUE(accepted.status().endpoints_.remote_ == connecting.status().endpoints_.local_);
        CheckState(connecting, State::ESTABLISHED);
        CheckState(established.server_, State::ESTABLISHED);
        CHECK_EQUAL(1000U, *Send(established.client_, 0, 1000));
        CHECK_EQUAL(1000U, *Send(established.server_, 0, 1000));
        Exchange();
        CheckRead(established.server_, 0, 1000);
        CheckRead(established.client_, 0, 1000);
    }

    TEST_EACH_FAMILY(TcpStackTests, ClosingAListenerResetsTheConnectionsItHasNotHandedOut)
    {
        tcp_listener listener = Started(server.interfaces().listen_tcp(HTTP, {}));
        tcp_connection connecting = Connect();

        Pump();
        take_completions(client);
        take_completions(server);
        listener.close();
        CHECK_TRUE(next_deadline(server) <= now);

        poll(server, now);
        Pump();
        check_only_completion(client, connecting.id(), Event::SETTLED);
        CheckState(connecting, State::CLOSED, Ending::RESET);
        check_no_completions(server);
        CHECK_EQUAL(1, server.count(Counter::TCP_RESETS_SENT));
    }

    TEST_EACH_FAMILY(TcpStackTests, AClosedOwnerReportsClosed)
    {
        Connection connection = Connected();
        tcp_connection moved = minstd::move(connection.client_);

        const auto check_closed = [this](tcp_connection &closed)
        {
            closed.close();

            CHECK_EQUAL(static_cast<int>(Code::CLOSED), static_cast<int>(Send(closed, 0, 1).result_code()));
            CHECK_EQUAL(static_cast<int>(Code::CLOSED), static_cast<int>(closed.receive().result_code()));
            CHECK_EQUAL(static_cast<int>(Code::CLOSED), static_cast<int>(at(now, closed).shutdown().result_code()));
            CHECK_EQUAL(static_cast<int>(Code::CLOSED), static_cast<int>(closed.take_error().result_code()));
            CheckState(closed, State::CLOSED);
            at(now, closed).abort();
        };

        check_closed(connection.client_);       //  moved from
        check_closed(moved);

        connection.listener_.close();
        CHECK_EQUAL(static_cast<int>(AcceptCode::CLOSED), static_cast<int>(connection.listener_.accept().result_code()));
        CHECK_TRUE(connection.listener_.port() == HTTP);
        CHECK_EQUAL(3, network_stack_test_access::owners(server));
    }

    TEST_EACH_FAMILY(TcpStackTests, ClosingSendsWhatIsQueuedThenAFin)
    {
        Connection connection = Connected();

        CHECK_EQUAL(3000, *Send(connection.client_, 0, 3000));
        Close(client, connection.client_);
        Pump();
        check_only_completion(server, connection.server_.id(), Event::RECEIVED);
        CheckRead(connection.server_, 0, 3000, Code::END);
        take_completions(server);

        //  The stack finishes the close without telling anyone, and keeps only a TIME-WAIT entry.

        CHECK_TRUE(at(now, connection.server_).shutdown().has_value());
        Pump();
        check_only_completion(server, connection.server_.id(), Event::SETTLED);
        CheckState(connection.server_, State::CLOSED, Ending::CLOSED);
        check_no_completions(client);
        CHECK_EQUAL(1, network_stack_test_access::time_wait_size(client));
        CHECK_TRUE(network_stack_test_access::dispatcher_agrees(client));
    }

    TEST_EACH_FAMILY(TcpStackTests, AHalfClosedConnectionStillReceives)
    {
        Connection connection = Connected();

        CHECK_TRUE(at(now, connection.client_).shutdown().has_value());
        Pump();
        take_completions(server);
        CHECK_EQUAL(static_cast<int>(Code::END), static_cast<int>(connection.server_.receive().result_code()));

        CHECK_EQUAL(500, *Send(connection.server_, 0, 500));
        Pump();
        check_only_completion(client, connection.client_.id(), Event::RECEIVED);
        CheckRead(connection.client_, 0, 500);
        CheckState(connection.client_, State::FIN_WAIT_2);
    }

    TEST_EACH_FAMILY(TcpStackTests, ClosingWithDataUnreadResetsThePeer)
    {
        Connection connection = Connected();

        CHECK_EQUAL(100, *Send(connection.server_, 0, 100));
        Pump();
        Close(client, connection.client_);
        CHECK_EQUAL(1, client.count(Counter::TCP_RESETS_SENT));

        Pump();
        check_only_completion(server, connection.server_.id(), Event::SETTLED);
        CheckState(connection.server_, State::CLOSED, Ending::RESET);
        CHECK_EQUAL(0, network_stack_test_access::time_wait_size(client));
    }

    //  What the last receive() gave is still held, but it isn't unread.

    TEST_EACH_FAMILY(TcpStackTests, ClosingOnceEverythingHasBeenReadSendsAFin)
    {
        Connection connection = Connected();

        CHECK_EQUAL(100, *Send(connection.server_, 0, 100));
        Pump();
        CHECK_EQUAL(100U, connection.client_.receive()->length());
        Close(client, connection.client_);
        CHECK_EQUAL(0, client.count(Counter::TCP_RESETS_SENT));

        Pump();
        CHECK_EQUAL(static_cast<int>(Code::END), static_cast<int>(connection.server_.receive().result_code()));
        CheckState(connection.server_, State::CLOSE_WAIT);
        take_completions(server);
    }

    TEST_EACH_FAMILY(TcpStackTests, DataArrivingAfterCloseResetsThePeer)
    {
        Connection connection = Connected();

        Close(client, connection.client_);
        Pump();
        take_completions(server);

        CHECK_EQUAL(100, *Send(connection.server_, 0, 100));
        Pump();
        check_only_completion(server, connection.server_.id(), Event::SETTLED);
        CheckState(connection.server_, State::CLOSED, Ending::RESET);
        CHECK_EQUAL(1, client.count(Counter::TCP_RESETS_SENT));
    }

    //  Its peer answers every probe but never reads, and would otherwise keep one of the few slots for good.

    TEST_EACH_FAMILY(TcpStackTests, AClosedConnectionGivesUpOnAPeerThatTakesNothing)
    {
        Connection connection = Connected();
        const stack_time closed = now;

        (void)Send(connection.client_, 0, SEND_BUFFER);
        DeliverAll(connection, SEND_BUFFER);
        (void)Send(connection.client_, 0, 1000);
        Close(client, connection.client_);
        take_completions(server);

        while ((connection.server_.status().state_ != State::CLOSED) && (now < closed + 10 * network_stack_limits::TCP_R2))
        {
            now = (next_deadline(client) < next_deadline(server)) ? next_deadline(client) : next_deadline(server);
            Poll();
            Pump();
        }

        CheckState(connection.server_, State::CLOSED, Ending::RESET);
        CHECK_TRUE(now >= closed + network_stack_limits::TCP_R2);
        CHECK_TRUE(now <= closed + network_stack_limits::TCP_R2 + 2 * network_stack_limits::TCP_MAX_RTO);
        CHECK_EQUAL(1U, client.count(Counter::TCP_TIMEOUTS));
        CHECK_TRUE(network_stack_test_access::dispatcher_agrees(client));
    }

    TEST_EACH_FAMILY(TcpStackTests, AClosedConnectionWaitsInFinWait2ForAMinute)
    {
        Connection connection = Connected();

        Close(client, connection.client_);
        Pump();
        take_completions(server);

        const stack_time closed = now;

        CHECK_TRUE(next_deadline(client) <= closed + network_stack_limits::TCP_FIN_WAIT_2_TIMEOUT);

        now = closed + network_stack_limits::TCP_FIN_WAIT_2_TIMEOUT - milliseconds(1);
        poll(client, now);
        poll(server, now);
        Pump();
        check_no_completions(server);

        now = closed + network_stack_limits::TCP_FIN_WAIT_2_TIMEOUT;
        poll(client, now);
        Pump();
        check_only_completion(server, connection.server_.id(), Event::SETTLED);
        CheckState(connection.server_, State::CLOSED, Ending::RESET);
        CHECK_EQUAL(0, network_stack_test_access::time_wait_size(client));
    }

    TEST_EACH_FAMILY(TcpStackTests, TimeWaitAcknowledgesAFinSentAgainUntilItEnds)
    {
        Connection connection = Connected();

        Close(client, connection.client_);
        Pump();
        take_completions(server);

        //  The client's ACK of the server's FIN is lost, so the server sends its FIN again.

        CHECK_TRUE(at(now, connection.server_).shutdown().has_value());
        DeliverToClientOnly();
        CHECK_EQUAL(1, network_stack_test_access::time_wait_size(client));
        CheckState(connection.server_, State::LAST_ACK);

        now = next_deadline(server);
        poll(server, now);
        Pump();
        check_only_completion(server, connection.server_.id(), Event::SETTLED);
        CheckState(connection.server_, State::CLOSED, Ending::CLOSED);

        //  The FIN restarted TIME-WAIT: polled at every deadline before its end, the client keeps it.

        const stack_time ends = now + network_stack_limits::TCP_TIME_WAIT;

        for (uint32_t polls = 0; next_deadline(client) < ends; polls++)
        {
            CHECK_TRUE(polls < 100);

            now = next_deadline(client);
            poll(client, now);
            poll(server, now);
            Pump();
        }

        CHECK_TRUE(next_deadline(client) == ends);
        CHECK_EQUAL(1, network_stack_test_access::time_wait_size(client));

        now = ends;
        poll(client, now);
        CHECK_EQUAL(0, network_stack_test_access::time_wait_size(client));
    }

    TEST_EACH_FAMILY(TcpStackTests, ClosingAConnectionInTimeWaitKeepsItsEntry)
    {
        Connection connection = Connected();

        CHECK_TRUE(at(now, connection.client_).shutdown().has_value());
        Pump();
        CHECK_TRUE(at(now, connection.server_).shutdown().has_value());
        Pump();
        CheckState(connection.client_, State::TIME_WAIT, Ending::CLOSED);

        const tcp_endpoints ends = connection.client_.status().endpoints_;

        connection.client_.close();
        CHECK_EQUAL(1, network_stack_test_access::time_wait_size(client));
        CHECK_TRUE(network_stack_test_access::time_wait_entry(client, LINK, ends).has_value());
        CHECK_TRUE(network_stack_test_access::dispatcher_agrees(client));
    }

    TEST_EACH_FAMILY(TcpStackTests, ASynPastTimeWaitOpensANewConnectionAndAnOldOneIsAcknowledged)
    {
        Connection connection = Connected();
        const tcp_endpoints ends = connection.server_.status().endpoints_;

        Close(server, connection.server_);
        Pump();
        CHECK_TRUE(at(now, connection.client_).shutdown().has_value());
        Pump();
        CHECK_EQUAL(1, network_stack_test_access::time_wait_size(server));

        const tcp_sequence expected = network_stack_test_access::time_wait_entry(server, LINK, ends)->rcv_nxt_;
        const auto syn = [&](tcp_sequence sequence)
        {
            input(server, server_nic, tcp_segment_for({.source_ = CLIENT, .destination_ = SERVER}, 1, {.ports_ = {.source_ = ends.remote_.port_, .destination_ = HTTP}, .sequence_ = sequence, .control_ = {.syn_ = true}}, byte_view()).to_frame({.source_ = CLIENT_MAC, .destination_ = SERVER_MAC}), now);
        };

        syn(tcp_sequence(expected.value() - 1));
        CHECK_TRUE(ControlOf(server_nic.Take()) == (tcp_control{.ack_ = true}));
        CHECK_EQUAL(1, network_stack_test_access::time_wait_size(server));

        syn(expected + 100000);
        CHECK_TRUE(ControlOf(server_nic.Take()) == (tcp_control{.ack_ = true, .syn_ = true}));
        CHECK_EQUAL(0, network_stack_test_access::time_wait_size(server));
        server_nic.Drop();
    }

    TEST_EACH_FAMILY(TcpStackTests, AReopenedConnectionStartsPastTheOldOnesSequenceNumbers)
    {
        Connection connection = Connected();
        const tcp_endpoints ends = connection.server_.status().endpoints_;

        //  No time passes, so the ISN clock stays behind what the server sends.

        CHECK_EQUAL(10000U, *Send(connection.server_, 0, 10000));
        Pump();
        Close(server, connection.server_);
        Pump();
        CHECK_TRUE(at(now, connection.client_).shutdown().has_value());
        Pump();

        const tcp_time_wait_entry old = *network_stack_test_access::time_wait_entry(server, LINK, ends);

        input(server, server_nic, tcp_segment_for({.source_ = CLIENT, .destination_ = SERVER}, 1, {.ports_ = {.source_ = ends.remote_.port_, .destination_ = HTTP}, .sequence_ = old.rcv_nxt_ + 100000, .control_ = {.syn_ = true}}, byte_view()).to_frame({.source_ = CLIENT_MAC, .destination_ = SERVER_MAC}), now);

        const LinkEnd::take_result answer = server_nic.Take();

        CHECK_TRUE(segment_in(*answer)->sequence() > old.snd_nxt_);
        server_nic.Drop();
    }

    TEST_EACH_FAMILY(TcpStackTests, AConnectionClosedBeforeItsHandshakeLeavesNothingBehind)
    {
        const tcp_listener listener = Started(server.interfaces().listen_tcp(HTTP, {}));
        tcp_connection connecting = Connect();

        Close(client, connecting);
        Pump();
        check_no_completions(client);
        check_no_completions(server);
        CHECK_TRUE(network_stack_test_access::dispatcher_agrees(server));
        CHECK_EQUAL(0, network_stack_test_access::time_wait_size(client));
    }

    TEST_EACH_FAMILY(TcpStackTests, ACompletionForAClosedConnectionNamesNoOtherOwner)
    {
        Connection connection = Connected();
        const control_block_id closed = connection.client_.id();

        CHECK_EQUAL(100, *Send(connection.server_, 0, 100));
        Pump();
        Close(client, connection.client_);
        Pump();

        const tcp_connection reopened = Connect();
        const completion_log log = take_completions(client);

        CHECK_EQUAL(closed.slot_, reopened.id().slot_);
        CHECK_EQUAL(1, log.size());
        CheckCompletion(log[0], closed, Event::RECEIVED);
        CHECK_FALSE(log[0].which_ == reopened.id());
    }

    TEST_EACH_FAMILY(TcpStackTests, LosingTheAddressEndsItsConnectionsWithoutAWord)
    {
        Connection connection = Connected();
        tcp_connection closing = Connect();

        Pump();
        take_completions(client);
        Close(client, closing);
        client_nic.Drop();

        const control_block_id lost = client_attached->id();

        client_attached.reset();

        const completion_log log = take_completions(client);

        CHECK_EQUAL(2, log.size());
        CHECK_TRUE(log.contains(connection.client_.id(), Event::SETTLED));
        CHECK_TRUE(log.contains(lost, Event::RELEASED));
        CheckState(connection.client_, State::CLOSED, Ending::ADDRESS_LOST);
        CHECK_EQUAL(0, client_nic.Pending());
        CheckState(connection.server_, State::ESTABLISHED);
        CHECK_TRUE(network_stack_test_access::dispatcher_agrees(client));
    }

    TEST_EACH_FAMILY(TcpStackTests, NoDelayReachesConnectedAndAcceptedConnections)
    {
        //  With Nagle, a second small write waits for the first to be acknowledged.

        Connection nagle = Connected();

        for (tcp_connection *end : {&nagle.client_, &nagle.server_})
        {
            CHECK_EQUAL(10U, Send(*end, 0, 10).value());
            CHECK_EQUAL(10U, Send(*end, 10, 10).value());
        }

        CHECK_EQUAL(1U, client_nic.Pending());
        CHECK_EQUAL(1U, server_nic.Pending());
        client_nic.Drop();
        server_nic.Drop();

        tcp_listener listener = Started(server.interfaces().listen_tcp(Port(81), {.no_delay_ = true}));
        tcp_connection client_end = Started(at(now, client.interfaces()).connect_tcp({.ip_address_ = SERVER, .port_ = Port(81)}, {.no_delay_ = true}));

        Pump();

        tcp_connection server_end = Started(listener.accept());

        for (tcp_connection *end : {&client_end, &server_end})
        {
            CHECK_EQUAL(10U, Send(*end, 0, 10).value());
            CHECK_EQUAL(10U, Send(*end, 10, 10).value());
        }

        CHECK_EQUAL(2U, client_nic.Pending());
        CHECK_EQUAL(2U, server_nic.Pending());
        client_nic.Drop();
        server_nic.Drop();
        take_completions(client);
        take_completions(server);
    }

    TEST_EACH_FAMILY(TcpStackTests, AnUrgentPointerIsReportedThoughSomethingIsAlreadyReadable)
    {
        Connection connection = Connected();

        CHECK_EQUAL(10, *Send(connection.client_, 0, 10));
        Exchange();
        check_only_completion(server, connection.server_.id(), Event::RECEIVED);

        CHECK_EQUAL(10, *Send(connection.client_, 10, 10));

        const LinkEnd::take_result frame = client_nic.Take();

        CHECK_TRUE(frame.has_value());
        input(server, server_nic, MarkedUrgent(*frame, 5), now);
        check_only_completion(server, connection.server_.id(), Event::RECEIVED);
        CHECK_EQUAL(15U, connection.server_.status().urgent_);        //  everything before the pointer, the first 10 bytes too
        CHECK_EQUAL(20U, connection.server_.status().readable_);

        CheckRead(connection.server_, 0, 20);
        CHECK_EQUAL(0U, connection.server_.status().urgent_);
    }

    TEST_EACH_FAMILY(TcpStackTests, ASlowReaderClosesTheWindowAndTheWriterProbesUntilItOpens)
    {
        Connection connection = Connected();

        CHECK_EQUAL(SEND_BUFFER, *Send(connection.client_, 0, SEND_BUFFER));
        Exchange();
        CHECK_EQUAL(0U, connection.client_.status().queued_);
        CHECK_EQUAL(SEND_BUFFER, *Send(connection.client_, SEND_BUFFER, SEND_BUFFER));
        CHECK_EQUAL(0U, client_nic.Pending());

        //  Nothing is read, so each probe is answered with the window still closed.

        for (int probes = 0; probes < 3; probes++)
        {
            now = next_deadline(client);
            poll(client, now);
            poll(server, now);
            CHECK_EQUAL(1U, client_nic.Pending());
            Pump();
        }

        CHECK_EQUAL(SEND_BUFFER, connection.client_.status().queued_);
        CheckState(connection.client_, State::ESTABLISHED);

        //  Reading opens it, and the rest follows.

        CheckRead(connection.server_, 0, SEND_BUFFER);
        Exchange();
        CHECK_EQUAL(0U, connection.client_.status().queued_);
        CheckRead(connection.server_, SEND_BUFFER, SEND_BUFFER);
        take_completions(client);
        take_completions(server);
    }

    TEST_EACH_FAMILY(TcpStackTests, EverySecondFullSegmentIsAcknowledgedAtOnce)
    {
        Connection connection = Connected();
        const size_t mss = connection.client_.status().send_mss_;

        GrowCongestionWindow(connection, 10 * mss);
        CHECK_EQUAL(10 * mss, *Send(connection.client_, 0, 10 * mss));
        CHECK_EQUAL(10U, client_nic.Pending());

        for (LinkEnd::take_result frame = client_nic.Take(); frame; frame = client_nic.Take())
        {
            input(server, server_nic, *frame, now);
        }

        CHECK_EQUAL(5U, server_nic.Pending());
        take_completions(server);
    }

    TEST_EACH_FAMILY(TcpStackTests, TheCongestionWindowGrowsBySlowStartUntilTheSendBufferIsWhatLimitsSending)
    {
        Connection connection = Connected();
        const uint32_t mss = connection.client_.status().send_mss_;

        CHECK_EQUAL(10 * mss, connection.client_.status().congestion_window_);
        GrowCongestionWindow(connection, SEND_BUFFER + mss);

        for (int rounds = 0; rounds < 10; rounds++)
        {
            CHECK_EQUAL(SEND_BUFFER, *Send(connection.client_, 0, SEND_BUFFER));
            Exchange();
            CheckRead(connection.server_, 0, SEND_BUFFER);
            Exchange();
        }

        CHECK_TRUE(connection.client_.status().congestion_window_ <= 2 * SEND_BUFFER + mss);
        CHECK_EQUAL(UINT16_MAX, connection.client_.status().slow_start_threshold_);
        CHECK_EQUAL(0, client.count(Counter::TCP_RETRANSMITTED));
        CHECK_EQUAL(0, client.count(Counter::TCP_FAST_RETRANSMITS));
    }

    //  The server keeps what arrives past a gap, so one loss is repaired by a fast retransmit, and a second in the same
    //      window in the same recovery, with no RTO.

    TEST_EACH_FAMILY(TcpStackTests, LossesInTheWindowAreRepairedWithoutATimeout)
    {
        const size_t lost[][2] = {{4, 0}, {3, 6}};

        for (const size_t (&segments)[2] : lost)
        {
            const uint64_t losses = (segments[1] > 0) ? 2 : 1;
            Connection connection = Connected();
            const size_t mss = connection.client_.status().send_mss_;
            const uint32_t fast = client.count(Counter::TCP_FAST_RETRANSMITS);
            const uint32_t timed_out = client.count(Counter::TCP_RETRANSMITTED);

            GrowCongestionWindow(connection, 10 * mss);
            loss_count_ = 0;
            stream_start_.reset();

            for (size_t segment : segments)
            {
                if (segment > 0)
                {
                    Lose(segment * mss);
                }
            }

            CHECK_EQUAL(SEND_BUFFER, *Send(connection.client_, 0, SEND_BUFFER));
            DeliverAll(connection, SEND_BUFFER);
            CheckRead(connection.server_, 0, SEND_BUFFER);
            CHECK_EQUAL(losses, client.count(Counter::TCP_FAST_RETRANSMITS) - fast);
            CHECK_EQUAL(0, client.count(Counter::TCP_RETRANSMITTED) - timed_out);
            CHECK_TRUE(connection.client_.status().slow_start_threshold_ < UINT16_MAX);
            at(now, connection.client_).abort();
            Exchange();
            take_completions(client);
            take_completions(server);
        }
    }

    TEST_EACH_FAMILY(TcpStackTests, SegmentsArrivingOutOfOrderAreTakenWithoutARetransmission)
    {
        Connection connection = Connected();
        const size_t mss = connection.client_.status().send_mss_;

        GrowCongestionWindow(connection, 10 * mss);
        loss_count_ = 0;
        stream_start_.reset();
        Delay(2 * mss);
        Delay(6 * mss);

        const uint64_t out_of_order = server.count(Counter::TCP_OUT_OF_ORDER);

        CHECK_EQUAL(SEND_BUFFER, *Send(connection.client_, 0, SEND_BUFFER));
        DeliverAll(connection, SEND_BUFFER);
        CheckRead(connection.server_, 0, SEND_BUFFER);
        CHECK_EQUAL(2, server.count(Counter::TCP_OUT_OF_ORDER) - out_of_order);
        CHECK_EQUAL(0, client.count(Counter::TCP_FAST_RETRANSMITS));
        CHECK_EQUAL(0, client.count(Counter::TCP_RETRANSMITTED));
        CHECK_EQUAL(UINT16_MAX, connection.client_.status().slow_start_threshold_);
    }

    TEST_EACH_FAMILY(TcpStackTests, ALossWithTooFewSegmentsAfterItWaitsForTheRto)
    {
        Connection connection = Connected();
        const size_t mss = connection.client_.status().send_mss_;

        GrowCongestionWindow(connection, 10 * mss);
        Lose(8 * mss);
        CHECK_EQUAL(SEND_BUFFER, *Send(connection.client_, 0, SEND_BUFFER));
        DeliverAll(connection, SEND_BUFFER);
        CheckRead(connection.server_, 0, SEND_BUFFER);
        CHECK_EQUAL(0, client.count(Counter::TCP_FAST_RETRANSMITS));
        CHECK_EQUAL(1, client.count(Counter::TCP_RETRANSMITTED));
    }

    TEST_EACH_FAMILY(TcpStackTests, ALostFastRetransmissionWaitsForTheRto)
    {
        Connection connection = Connected();
        const size_t mss = connection.client_.status().send_mss_;

        GrowCongestionWindow(connection, 10 * mss);
        Lose(4 * mss, 2);
        CHECK_EQUAL(SEND_BUFFER, *Send(connection.client_, 0, SEND_BUFFER));
        DeliverAll(connection, SEND_BUFFER);
        CheckRead(connection.server_, 0, SEND_BUFFER);
        CHECK_EQUAL(1, client.count(Counter::TCP_FAST_RETRANSMITS));
        CHECK_EQUAL(1, client.count(Counter::TCP_RETRANSMITTED));
    }

    TEST_EACH_FAMILY(TcpStackTests, EveryCodeHasItsName)
    {
        CHECK_TRUE(network_stack::to_string(ConnectCode::SUCCESS) == "connecting");
        CHECK_TRUE(network_stack::to_string(ConnectCode::BAD_PORT) == "bad port");
        CHECK_TRUE(network_stack::to_string(ConnectCode::BAD_TIMEOUT) == "bad timeout");
        CHECK_TRUE(network_stack::to_string(ConnectCode::BAD_LOCAL_ADDRESS) == "not an address in use");
        CHECK_TRUE(network_stack::to_string(ConnectCode::BAD_DESTINATION) == "bad destination");
        CHECK_TRUE(network_stack::to_string(ConnectCode::NO_ROUTE) == "no route");
        CHECK_TRUE(network_stack::to_string(ConnectCode::AMBIGUOUS_LINK) == "ambiguous link");
        CHECK_TRUE(network_stack::to_string(ConnectCode::NO_FREE_CONNECTION) == "no free connection");

        CHECK_TRUE(network_stack::to_string(ListenCode::SUCCESS) == "listening");
        CHECK_TRUE(network_stack::to_string(ListenCode::BAD_PORT) == "bad port");
        CHECK_TRUE(network_stack::to_string(ListenCode::PORT_IN_USE) == "port in use");
        CHECK_TRUE(network_stack::to_string(ListenCode::NO_FREE_LISTENER) == "no free listener");

        CHECK_TRUE(network_stack::to_string(AcceptCode::SUCCESS) == "accepted");
        CHECK_TRUE(network_stack::to_string(AcceptCode::EMPTY) == "none to accept");
        CHECK_TRUE(network_stack::to_string(AcceptCode::CLOSED) == "closed");

        CHECK_TRUE(network_stack::to_string(Code::SUCCESS) == "success");
        CHECK_TRUE(network_stack::to_string(Code::FULL) == "send buffer full");
        CHECK_TRUE(network_stack::to_string(Code::EMPTY) == "empty");
        CHECK_TRUE(network_stack::to_string(Code::END) == "end");
        CHECK_TRUE(network_stack::to_string(Code::CLOSING) == "closing");
        CHECK_TRUE(network_stack::to_string(Code::CLOSED) == "closed");

        CHECK_TRUE(network_stack::to_string(State::CLOSED) == "CLOSED");
        CHECK_TRUE(network_stack::to_string(State::SYN_SENT) == "SYN-SENT");
        CHECK_TRUE(network_stack::to_string(State::SYN_RECEIVED) == "SYN-RECEIVED");
        CHECK_TRUE(network_stack::to_string(State::ESTABLISHED) == "ESTABLISHED");
        CHECK_TRUE(network_stack::to_string(State::FIN_WAIT_1) == "FIN-WAIT-1");
        CHECK_TRUE(network_stack::to_string(State::FIN_WAIT_2) == "FIN-WAIT-2");
        CHECK_TRUE(network_stack::to_string(State::CLOSE_WAIT) == "CLOSE-WAIT");
        CHECK_TRUE(network_stack::to_string(State::CLOSING) == "CLOSING");
        CHECK_TRUE(network_stack::to_string(State::LAST_ACK) == "LAST-ACK");
        CHECK_TRUE(network_stack::to_string(State::TIME_WAIT) == "TIME-WAIT");

        CHECK_TRUE(network_stack::to_string(Ending::OPEN) == "open");
        CHECK_TRUE(network_stack::to_string(Ending::CLOSED) == "closed");
        CHECK_TRUE(network_stack::to_string(Ending::REFUSED) == "refused");
        CHECK_TRUE(network_stack::to_string(Ending::RESET) == "reset");
        CHECK_TRUE(network_stack::to_string(Ending::TIMED_OUT) == "timed out");
        CHECK_TRUE(network_stack::to_string(Ending::ABORTED) == "aborted");
        CHECK_TRUE(network_stack::to_string(Ending::ADDRESS_LOST) == "address lost");
    }

    //  The README's examples: a client and an echo server, a send loop that waits for SENDABLE, and an error.

    TEST_EACH_FAMILY(TcpStackTests, TheReadmesClientAndServerExchangeAnEchoAndClose)
    {
        network_stack::listen_tcp_result listening = ReadmeListen(server);
        tcp_connection connection = Started(ReadmeConnect(client, SERVER, now));

        CHECK_TRUE(listening.has_value());
        Pump();
        check_only_completion(client, connection.id(), Event::CONNECTED);
        check_only_completion(server, listening->id(), Event::ACCEPTABLE);

        ReadmeAccept(listening);
        CHECK_TRUE(served.has_value());

        tcp_connection echo = minstd::move(*served);
        const byte_buffer<README_BYTES> request = Stream<README_BYTES>(0, 3000);

        served.reset();
        CHECK_EQUAL(3000U, ReadmeSend(connection, request.view(), 0));
        Exchange();
        check_only_completion(server, echo.id(), Event::RECEIVED);

        handled.clear();
        ReadmeReceive(echo);
        CHECK_TRUE(equal_bytes(handled.view(), request.view()));
        CHECK_EQUAL(3000U, ReadmeSend(echo, handled.view(), 0));
        CHECK_TRUE(at(now, echo).shutdown().has_value());
        Exchange();

        handled.clear();
        ReadmeReceive(connection);
        CHECK_TRUE(equal_bytes(handled.view(), request.view()));
        CHECK_EQUAL(static_cast<int>(Code::END), static_cast<int>(connection.receive().result_code()));

        ReadmeClose(connection, now);
        Exchange();
        CHECK_EQUAL(static_cast<int>(Code::END), static_cast<int>(echo.receive().result_code()));
        CheckState(echo, State::TIME_WAIT, Ending::CLOSED);
        echo.close();
        CHECK_EQUAL(2, network_stack_test_access::owners(client));
        CHECK_EQUAL(3, network_stack_test_access::owners(server));
        CHECK_EQUAL(1U, network_stack_test_access::time_wait_size(server));
    }

    TEST_EACH_FAMILY(TcpStackTests, TheReadmesSendLoopStopsWhenFullAndGoesOnAfterSendable)
    {
        Connection connection = Connected();
        const byte_buffer<README_BYTES> data = Stream<README_BYTES>(0, README_BYTES);
        size_t sent = 0;
        uint32_t sendable = 0;

        handled.clear();

        for (uint32_t rounds = 0; sent < data.length(); rounds++)
        {
            CHECK_TRUE(rounds < 20);
            sent = ReadmeSend(connection.client_, data.view(), sent);

            if (sent < data.length())
            {
                CHECK_EQUAL(static_cast<int>(Code::FULL), static_cast<int>(connection.client_.send(data.view().subview(sent)).result_code()));
            }

            Exchange();
            ReadmeReceive(connection.server_);
            Exchange();

            const completion_log done = take_completions(client);

            for (size_t i = 0; i < done.size(); i++)
            {
                sendable += ((done[i].which_ == connection.client_.id()) && done[i].events_.contains(Event::SENDABLE)) ? 1 : 0;
            }
        }

        Exchange();
        ReadmeReceive(connection.server_);
        CHECK_TRUE(sendable > 0);
        CHECK_TRUE(equal_bytes(handled.view(), data.view()));
    }

    TEST_EACH_FAMILY(TcpStackTests, TheReadmesErrorExampleWarnsOfAnIcmpError)
    {
        Connection connection = Connected();

        CHECK_EQUAL(10U, *Send(connection.client_, 0, 10));
        input(client, client_nic, ErrorAbout(TakeFromClient(), icmp_error_kind::TIME_EXCEEDED), now);
        check_only_completion(client, connection.client_.id(), Event::ERROR_REPORTED);

        warnings = 0;
        ReadmeError(connection.client_);
        CHECK_EQUAL(1U, warnings);
        CHECK_TRUE(warned_by == SERVER);
        ReadmeError(connection.client_);
        CHECK_EQUAL(1U, warnings);
    }

    TEST_EACH_FAMILY(TcpStackTests, ReadingABufferFilledBeforeTheAcceptOpensTheWindowAtOnce)
    {
        tcp_listener listener = Started(server.interfaces().listen_tcp(HTTP, {}));
        tcp_connection connecting = Connect();

        Pump();
        (void)Queue(connecting, 0, SEND_BUFFER);
        Exchange();

        tcp_connection accepted = Started(listener.accept());

        CHECK_EQUAL(SEND_BUFFER, accepted.status().readable_);
        CHECK_EQUAL(1000U, *Queue(connecting, SEND_BUFFER, 1000));
        Poll();
        Pump();
        CHECK_EQUAL(SEND_BUFFER, accepted.status().readable_);

        CheckRead(accepted, 0, SEND_BUFFER);
        Poll();
        Pump();
        CheckRead(accepted, SEND_BUFFER, 1000);
    }

    //  IPv4 believes no less than MIN_MTU, and IPv6 nothing below what every link carries.

    TEST_EACH_FAMILY(TcpStackTests, AForgedTinyPathMtuDoesNotStopNewConnections)
    {
        const uint32_t carried = (family_ == ip_family::IPV4) ? path_mtu_cache::MIN_MTU : ipv6_header::MINIMUM_MTU;
        const uint32_t believed = (family_ == ip_family::IPV4) ? path_mtu_cache::MIN_MTU : 1500;
        Connection connection = Connected();

        path_mtu_ = 68;
        (void)Send(connection.client_, 0, 1000);
        Pump();
        path_mtu_ = carried;

        tcp_connection second = Connect();

        Pump();

        tcp_connection accepted = Started(connection.listener_.accept());

        CHECK_EQUAL(MssFor(believed), second.status().send_mss_);
        (void)Send(second, 0, 1000);
        Exchange();
        CheckRead(accepted, 0, 1000);
    }

    TEST_EACH_FAMILY(TcpStackTests, ANeighbourInUseIsStillKnownOnceItsEntryWouldHaveExpired)
    {
        Connection connection = Connected();
        const stack_time start = now;

        while (now < start + 2 * network_stack_limits::ARP_LIFETIME)
        {
            const stack_time before = now;

            CHECK_EQUAL(SEND_BUFFER, *Send(connection.client_, 0, SEND_BUFFER));
            DeliverAll(connection, SEND_BUFFER);
            CheckRead(connection.server_, 0, SEND_BUFFER);
            Exchange();

            now = before + milliseconds(2000);
            Poll();
            Pump();
        }

        CHECK_EQUAL(0U, client.count(Counter::HELD_FRAMES_DROPPED));
        CHECK_EQUAL(0U, server.count(Counter::HELD_FRAMES_DROPPED));
        CHECK_EQUAL(0U, client.count(Counter::TCP_FAST_RETRANSMITS));
    }
} // namespace
