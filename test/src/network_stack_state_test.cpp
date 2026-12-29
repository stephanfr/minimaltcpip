// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include <array>
#include <optional>
#include <utility>

#include "ip_family_support.h"
#include "minimaltcpip.h"
#include "network_stack_test_access.h"
#include "simulated_link.h"
#include "stack_successor.h"
#include "stack_test_support.h"

//  What a stack hands to another.  network_stack_tcp_random_test.cpp does it at any moment of a connection.

namespace
{
    using namespace minimaltcpip;

    using Access = network_stack_test_access;
    using Code = tcp_connection_result_code;
    using RestoreCode = network_stack::restore_result_code;

    const mac_address HOST_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x01);
    const mac_address PEER_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x02);
    const tcp_port HTTP(80);
    const tcp_port CHAT(7000);

    template <typename RESULT>
    auto Started(RESULT &&result)
    {
        CHECK_TRUE(result.has_value());
        return minstd::move(*result);
    }

    //  One whose link can come up again.

    class Nic : public link_device
    {
    public:
        explicit Nic(const mac_address &address)
            : queue_(address)
        {
        }

        mac_address address() const override
        {
            return queue_.address();
        }

        minstd::optional<uint32_t> mtu() const override
        {
            return queue_.mtu();
        }

        bool link_up() const override
        {
            return true;
        }

        uint32_t link_ups() const override
        {
            return link_ups_;
        }

        transmit_result transmit(const ethernet_frame &frame) override
        {
            return queue_.transmit(frame);
        }

        queued_interface queue_;
        uint32_t link_ups_ = 1;
    };

    //  A host that hands over, and its peer, which knows nothing of it.

    struct StackStateFixture : public Utest
    {
        const ip_family family_;
        const ip_address host_ = host_address(family_, 15);
        const ip_address peer_ = host_address(family_, 2);
        test_platform peer_platform_;
        network_stack::create_result owner_ = create_test_stack();
        network_stack::create_result peer_owner_ = create_test_stack(test_key(9), peer_platform_);
        Nic nic_{HOST_MAC};
        Nic peer_nic_{PEER_MAC};
        minstd::optional<attached_interface> bound_;
        minstd::optional<attached_interface> peer_bound_;

        static state_pipe &Pipe()
        {
            static state_pipe pipe;

            return pipe;
        }

        explicit StackStateFixture(ip_family family)
            : family_(family)
        {
            test_clock() = stack_time(milliseconds(1000000));
            bound_.emplace(attach_host(Stack(), nic_, host_));
            peer_bound_.emplace(attach_host(Peer(), peer_nic_, peer_));
            Exchange(Stack(), milliseconds(10000));
            CHECK_TRUE(has_address(*bound_, family_));
        }

        network_stack &Stack()
        {
            return **owner_;
        }

        network_stack &Peer()
        {
            return **peer_owner_;
        }

        //  Both network tasks and the link between them, in steps of 10 ms.

        void Exchange(network_stack &host, milliseconds time)
        {
            for (const stack_time end = test_clock() + time; test_clock() < end; test_clock() += milliseconds(10))
            {
                poll(host);
                poll(Peer());
                Carry(nic_, Peer(), peer_nic_);
                Carry(peer_nic_, host, nic_);
            }
        }

        static void Carry(Nic &from, network_stack &to, Nic &device)
        {
            for (queued_interface::take_result frame = from.queue_.take(); frame; frame = from.queue_.take())
            {
                input(to, device, *frame);
            }
        }

        void Save()
        {
            Pipe().clear();
            Stack().save(Pipe());
        }

        //  The old stack's owners close with the fixture, and it never runs again.

        void HandOver(stack_successor &next)
        {
            Save();
            CHECK_TRUE(next.restore(Pipe()).has_value());
            CHECK_TRUE(Pipe().read_all());
            Check(next);
        }

        static void Check(stack_successor &next)
        {
            CHECK_TRUE(Access::dispatcher_agrees(next.stack()));
            CHECK_TRUE(Access::published_states_agree(next.stack()));
        }

        tcp_connection Connected(tcp_listener &listener)
        {
            tcp_connection connection = Started(Peer().interfaces().connect_tcp({.ip_address_ = host_, .port_ = HTTP}, {}));

            Exchange(Stack(), milliseconds(100));
            accepted_.emplace(Started(listener.accept()));

            return connection;
        }

        minstd::optional<tcp_connection> accepted_;             //  the host's end

        static minstd::string_view Text(byte_view bytes)
        {
            static minstd::array<char, 64> text;

            for (size_t i = 0; i < bytes.length(); i++)
            {
                text[i] = static_cast<char>(bytes[i]);
            }

            return minstd::string_view(text.data(), bytes.length());
        }

        static void CheckReceived(minstd::string_view expected, tcp_connection &connection, size_t most = network_stack_limits::MAX_TCP_READ)
        {
            const tcp_connection::receive_result bytes = connection.receive(most);

            CHECK_TRUE(bytes.has_value());
            CHECK_TRUE(Text(*bytes) == expected);
        }

        static byte_view Bytes(minstd::string_view text)
        {
            return byte_view(reinterpret_cast<const uint8_t *>(text.data()), text.size());
        }
    };

    TEST_EACH_FAMILY(StackStateFixture, StreamsGoOnBothWaysWhereTheyWere)
    {
        tcp_listener listener = Started(Stack().interfaces().listen_tcp(HTTP, {}));
        tcp_connection peers = Connected(listener);

        CHECK_TRUE(peers.send(Bytes("one two three")).has_value());
        Exchange(Stack(), milliseconds(50));
        CheckReceived("one ", *accepted_, 4);
        CHECK_TRUE(accepted_->send(Bytes("written before")).has_value());

        stack_successor next(nic_);

        HandOver(next);
        CHECK_EQUAL(1U, next.connections_.size());
        CHECK_TRUE(next.connections_[0].id() == accepted_->id());
        CheckReceived("two three", next.connections_[0]);
        CHECK_TRUE(next.connections_[0].send(Bytes(", and after")).has_value());
        CHECK_TRUE(next.connections_[0].shutdown().has_value());
        CHECK_TRUE(peers.shutdown().has_value());
        Exchange(next.stack(), milliseconds(3000));
        CheckReceived("written before, and after", peers);
        CHECK_EQUAL(static_cast<int>(Code::END), static_cast<int>(peers.receive().result_code()));
        CHECK_EQUAL(static_cast<int>(Code::END), static_cast<int>(next.connections_[0].receive().result_code()));
    }

    TEST_EACH_FAMILY(StackStateFixture, ListenersGoOnListeningAndGiveOutWhatWaitedToBeAccepted)
    {
        tcp_listener listener = Started(Stack().interfaces().listen_tcp(HTTP, {}));
        tcp_listener chat = Started(Started(Stack().group({{*bound_, host_}})).listen_tcp(CHAT, {}));
        tcp_connection waiting = Started(Peer().interfaces().connect_tcp({.ip_address_ = host_, .port_ = HTTP}, {}));

        CHECK_TRUE(waiting.send(Bytes("hello")).has_value());
        Exchange(Stack(), milliseconds(100));

        stack_successor next(nic_);

        HandOver(next);
        CHECK_EQUAL(0U, next.connections_.size());
        CHECK_EQUAL(2U, next.listeners_.size());
        CHECK_TRUE(next.listeners_[0].id() == listener.id());
        CHECK_TRUE(next.listeners_[1].id() == chat.id());
        CHECK_TRUE(next.listeners_[1].port() == CHAT);

        tcp_connection accepted = Started(next.listeners_[0].accept());

        CheckReceived("hello", accepted);

        const tcp_connection late = Started(Peer().interfaces().connect_tcp({.ip_address_ = host_, .port_ = CHAT}, {}));

        Exchange(next.stack(), milliseconds(3000));
        CHECK_TRUE(next.listeners_[1].accept().has_value());
    }

    TEST_EACH_FAMILY(StackStateFixture, ClosedConnectionsStillFinishAndTimeWaitStillAnswers)
    {
        tcp_listener listener = Started(Stack().interfaces().listen_tcp(HTTP, {}));
        tcp_connection peers = Connected(listener);

        CHECK_TRUE(accepted_->send(Bytes("goodbye")).has_value());
        accepted_.reset();

        stack_successor next(nic_);

        HandOver(next);
        CHECK_EQUAL(0U, next.connections_.size());
        CHECK_EQUAL(1U, Access::connections(next.stack()));
        Exchange(next.stack(), milliseconds(3000));
        CheckReceived("goodbye", peers);
        CHECK_EQUAL(static_cast<int>(Code::END), static_cast<int>(peers.receive().result_code()));
        peers.close();
        Exchange(next.stack(), milliseconds(100));
        CHECK_EQUAL(0U, Access::connections(next.stack()));
        CHECK_EQUAL(1U, Access::time_wait_size(next.stack()));

        stack_successor last(nic_);

        Pipe().clear();
        next.stack().save(Pipe());
        CHECK_TRUE(last.restore(Pipe()).has_value());
        CHECK_EQUAL(1U, Access::time_wait_size(last.stack()));
        last.run(network_stack_limits::TCP_TIME_WAIT);
        CHECK_EQUAL(0U, Access::time_wait_size(last.stack()));
    }

    TEST_EACH_FAMILY(StackStateFixture, WhoeverFoundNoRoomOrNothingToReadStillHears)
    {
        tcp_listener listener = Started(Stack().interfaces().listen_tcp(HTTP, {}));
        tcp_connection peers = Connected(listener);
        minstd::array<uint8_t, 1024> block{};

        while (accepted_->send(byte_view(block)).has_value())
        {
        }

        CHECK_EQUAL(static_cast<int>(Code::EMPTY), static_cast<int>(accepted_->receive().result_code()));

        stack_successor next(nic_);

        HandOver(next);
        (void)next.connections_[0].take_events();
        CHECK_TRUE(peers.send(Bytes("one")).has_value());

        for (tcp_connection::receive_result bytes = peers.receive(); bytes || (bytes.result_code() == Code::EMPTY); bytes = peers.receive())
        {
            if (!bytes && (next.connections_[0].status().queued_ == 0))
            {
                break;
            }

            Exchange(next.stack(), milliseconds(10));
        }

        const completion_events events = next.connections_[0].take_events();

        CHECK_TRUE(events.contains(completion_event::SENDABLE));
        CHECK_TRUE(events.contains(completion_event::RECEIVED));
    }

    TEST_EACH_FAMILY(StackStateFixture, AddressesStayInUseUnlessTheLinkCameUpMeanwhile)
    {
        stack_successor next(nic_);

        HandOver(next);
        CHECK_TRUE(has_address(*next.bound_, family_));
        next.run(milliseconds(10));
        CHECK_TRUE(has_address(*next.bound_, family_));

        stack_successor moved(nic_);

        Save();
        nic_.link_ups_++;
        CHECK_TRUE(moved.restore(Pipe()).has_value());
        poll(moved.stack());
        CHECK_FALSE(has_address(*moved.bound_, family_));
        moved.run(milliseconds(20000));
        CHECK_TRUE(has_address(*moved.bound_, family_));
    }

    TEST_EACH_FAMILY(StackStateFixture, TheStateIsTheSameOnceRestored)
    {
        tcp_listener listener = Started(Stack().interfaces().listen_tcp(HTTP, {}));
        tcp_connection peers = Connected(listener);

        CHECK_TRUE(peers.send(Bytes("one two three")).has_value());
        Exchange(Stack(), milliseconds(50));
        CHECK_TRUE(accepted_->send(Bytes("four")).has_value());        //  so both stacks look at it as they save
        check_state_survives(Stack(), nic_);
    }

    TEST_EACH_FAMILY(StackStateFixture, OnlyANewStackOnTheSameInterfacesTakesIt)
    {
        const auto refusal = [](stack_successor &next)
        {
            Pipe().rewind();
            return static_cast<int>(next.restore(Pipe()).result_code());
        };

        stack_successor used(nic_);
        stack_successor other(peer_nic_);
        stack_successor next(nic_);
        const tcp_listener listener = Started(used.stack().interfaces().listen_tcp(HTTP, {}));

        Save();
        CHECK_EQUAL(static_cast<int>(RestoreCode::NOT_FRESH), refusal(used));
        CHECK_EQUAL(static_cast<int>(RestoreCode::OTHER_INTERFACES), refusal(other));
        Pipe().at(7)++;
        CHECK_EQUAL(static_cast<int>(RestoreCode::OTHER_LAYOUT), refusal(next));
        Pipe().at(7)--;
        CHECK_EQUAL(static_cast<int>(RestoreCode::SUCCESS), refusal(next));
    }

    //  Whatever it says, a stack that refuses is as new, and one that accepts goes on without harm.

    TEST_EACH_FAMILY(StackStateFixture, ADamagedStateIsRefusedOrHarmless)
    {
        constexpr uint32_t DAMAGES = 1500;

        die dice(static_cast<uint64_t>(family_) + 5);
        tcp_listener listener = Started(Stack().interfaces().listen_tcp(HTTP, {}));
        tcp_connection peers = Connected(listener);
        const tcp_connection waiting = Started(Peer().interfaces().connect_tcp({.ip_address_ = host_, .port_ = HTTP}, {}));
        uint32_t refused = 0;

        CHECK_TRUE(peers.send(Bytes("one two three")).has_value());
        CHECK_TRUE(accepted_->send(Bytes("four")).has_value());
        Exchange(Stack(), milliseconds(50));
        Save();

        const size_t whole = Pipe().length();
        const stack_time saved = test_clock();

        for (uint32_t i = 0; i < DAMAGES; i++)
        {
            stack_successor next(nic_);
            const size_t position = 16 + dice.below(static_cast<uint32_t>(whole) - 16);
            const uint8_t kept = Pipe().at(position);
            const bool cut = dice.below(4) == 0;

            test_clock() = saved;
            Pipe().rewind();

            if (cut)
            {
                Pipe().cut(position);
            }
            else
            {
                Pipe().at(position) = (dice.below(2) == 0) ? static_cast<uint8_t>(dice.below(256)) : static_cast<uint8_t>(kept ^ (1U << dice.below(8)));
            }

            const bool taken = next.restore(Pipe()).has_value();

            CHECK_FALSE(cut && taken);
            Check(next);
            Pipe().cut(whole);
            Pipe().at(position) = kept;

            if (!taken)
            {
                refused++;
                CHECK_EQUAL(0U, next.connections_.size() + next.listeners_.size());
                Pipe().rewind();
                CHECK_TRUE(next.restore(Pipe()).has_value());
                continue;
            }

            for (size_t j = 0; j < next.connections_.size(); j++)
            {
                (void)next.connections_[j].receive();
                (void)next.connections_[j].send(Bytes("more"));
            }

            next.run(milliseconds(100000), 50);

            for (queued_interface::take_result frame = nic_.queue_.take(); frame; frame = nic_.queue_.take())
            {
            }
        }

        CHECK_TRUE(refused > DAMAGES / 4);
        CHECK_TRUE(refused < DAMAGES);
    }

    //  A sink that is its own source.

    struct ArchivedValues
    {
        uint8_t small_ = 0;
        minstd::optional<stack_time> when_;
        ip_address address_;
        byte_buffer<8> bytes_;

        template <typename Archive, typename Self>
        static void transfer(Archive &archive, Self &self)
        {
            archive(self.small_, self.when_, self.address_, self.bytes_);
        }
    };

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(StackStateArchiveTests)
    {
        static state_pipe &Pipe()
        {
            static state_pipe pipe;

            return pipe;
        }

        void setup() override
        {
            Pipe().clear();
        }
    };
#pragma GCC diagnostic pop

    TEST(StackStateArchiveTests, ValuesComeBackAsTheyWere)
    {
        state_writer writer(Pipe());
        state_reader reader(Pipe());
        ArchivedValues values{.small_ = 200, .when_ = NO_DEADLINE, .address_ = host_address(ip_family::IPV6, 4), .bytes_ = {}};
        ArchivedValues read;

        values.bytes_.append(uint8_t(5));
        writer(values, milliseconds(77));

        milliseconds interval{0};

        reader(read, interval);
        CHECK_TRUE(reader.ok());
        CHECK_EQUAL(200, read.small_);
        CHECK_TRUE(*read.when_ == NO_DEADLINE);
        CHECK_TRUE(read.address_ == values.address_);
        CHECK_TRUE(equal_bytes(read.bytes_.view(), values.bytes_.view()));
        CHECK_EQUAL(77, interval.count());
    }

    TEST(StackStateArchiveTests, WhatDoesNotFitFailsAndEverythingAfterItIsZero)
    {
        state_writer writer(Pipe());
        state_reader reader(Pipe());
        uint8_t small = 1;
        uint32_t next = 1;

        writer(uint32_t(256), uint32_t(9));
        reader(small, next);
        CHECK_FALSE(reader.ok());
        CHECK_EQUAL(0U, next);
    }
} // namespace
