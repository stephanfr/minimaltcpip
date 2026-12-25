// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "control_block_test_support.h"
#include "udp_socket_block.h"

#include <array>
#include <stdint.h>

namespace
{
    using namespace minimaltcpip;

    using Counter = stack_counters;
    using ReceiveCode = receive_udp_result_code;

    const ipv4_address PEER(10, 0, 2, 2);
    const ipv4_address ROUTER(10, 0, 2, 3);
    constexpr udp_port PORT(5000);

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(UdpSocketBlockTests)
    {
        recording_sender sender;
        udp_socket_block socket{PORT};

        //  A datagram of three bytes of 'value', from port 100 + value.

        step Input(uint8_t value)
        {
            const minstd::array<uint8_t, 3> payload = {value, value, value};

            return socket.on_input({.source_ = {.ip_address_ = PEER, .port_ = udp_port(static_cast<uint16_t>(100 + value))}, .payload_ = byte_view(payload)}, sender);
        }

        void CheckReceives(uint8_t value)
        {
            const minstd::array<uint8_t, 3> expected = {value, value, value};
            const udp_socket_block::receive_result received = socket.receive();

            CHECK_TRUE(received.has_value());
            CHECK_TRUE(received->source_.ip_address_ == PEER);
            CHECK_EQUAL(udp_port(static_cast<uint16_t>(100 + value)), received->source_.port_);
            CHECK_TRUE(equal_bytes(received->payload_.view(), byte_view(expected)));
        }

        void CheckEmpty()
        {
            CHECK_EQUAL(static_cast<int>(ReceiveCode::EMPTY), static_cast<int>(socket.receive().result_code()));
        }
    };
#pragma GCC diagnostic pop

    TEST(UdpSocketBlockTests, KeepsItsPortAndStartsEmpty)
    {
        CHECK_EQUAL(PORT, socket.port());
        CheckEmpty();
        CHECK_EQUAL(static_cast<int>(ReceiveCode::EMPTY), static_cast<int>(socket.take_error().result_code()));
    }

    TEST(UdpSocketBlockTests, GivesTheAddressesOfAnIpv6Datagram)
    {
        const ip_address peer = *ip_address::from_string("2001:db8::2");
        const ip_address ours = *ip_address::from_string("2001:db8::15");

        (void)socket.on_input({.destination_ = ours, .source_ = {.ip_address_ = peer, .port_ = udp_port(53)}}, sender);

        const udp_socket_block::receive_result received = socket.receive();

        CHECK_TRUE(received.has_value());
        CHECK_TRUE(received->source_.ip_address_ == peer);
        CHECK_TRUE(received->destination_ == ours);
    }

    TEST(UdpSocketBlockTests, QueuesUpToItsDepthThenCountsTheDrops)
    {
        check_step(Input(0), delivery::ACCEPTED, completion_event::RECEIVED);

        for (uint8_t i = 1; i < udp_socket_block::QUEUE_DEPTH; i++)
        {
            check_step(Input(i), delivery::ACCEPTED, minstd::nullopt);
        }

        check_step(Input(99), delivery::ACCEPTED, minstd::nullopt, Counter::UDP_QUEUE_DROPS);

        for (uint8_t i = 0; i < udp_socket_block::QUEUE_DEPTH; i++)
        {
            CheckReceives(i);
        }

        CheckEmpty();
    }

    TEST(UdpSocketBlockTests, ADatagramBeingReadStaysWholeWhileTheQueueFillsBehindIt)
    {
        Input(0);

        const udp_socket_block::receive_result held = socket.receive();

        CHECK_TRUE(held.has_value());

        for (uint8_t i = 1; i <= udp_socket_block::QUEUE_DEPTH; i++)
        {
            check_step(Input(i), delivery::ACCEPTED, (i == 1) ? minstd::optional<completion_event>(completion_event::RECEIVED) : minstd::nullopt);
        }

        check_step(Input(99), delivery::ACCEPTED, minstd::nullopt, Counter::UDP_QUEUE_DROPS);

        const minstd::array<uint8_t, 3> expected = {0, 0, 0};

        CHECK_TRUE(equal_bytes(held->payload_.view(), byte_view(expected)));

        for (uint8_t i = 1; i <= udp_socket_block::QUEUE_DEPTH; i++)
        {
            CheckReceives(i);
        }

        CheckEmpty();
    }

    TEST(UdpSocketBlockTests, ReceivedIsReportedOnlyOnceAReceiveFoundOrLeftTheQueueEmpty)
    {
        check_step(Input(1), delivery::ACCEPTED, completion_event::RECEIVED);
        check_step(Input(2), delivery::ACCEPTED, minstd::nullopt);
        CheckReceives(1);

        //  One is still queued.

        check_step(Input(3), delivery::ACCEPTED, minstd::nullopt);
        CheckReceives(2);
        CheckReceives(3);
        CheckEmpty();

        check_step(Input(4), delivery::ACCEPTED, completion_event::RECEIVED);

        //  Taking the last one is enough, without a receive that finds nothing.

        CheckReceives(4);
        check_step(Input(5), delivery::ACCEPTED, completion_event::RECEIVED);
    }

    TEST(UdpSocketBlockTests, KeepsItsOrderAsTheQueueWraps)
    {
        for (uint8_t i = 0; i < 3 * udp_socket_block::QUEUE_DEPTH; i++)
        {
            Input(i);
            Input(i + 100);
            CheckReceives(i);
            CheckReceives(i + 100);
        }

        CheckEmpty();
    }

    TEST(UdpSocketBlockTests, ReportsEachErrorAndKeepsTheLatestUntilTaken)
    {
        for (const uint8_t code : {uint8_t(1), icmp_message::CODE_PORT_UNREACHABLE})
        {
            check_step(socket.on_icmp_error({.destination_ = {.ip_address_ = PEER, .port_ = udp_port(7)},
                                             .reporter_ = ROUTER,
                                             .kind_ = icmp_message::error_kind(icmp_message::DESTINATION_UNREACHABLE, code),
                                             .type_ = icmp_message::DESTINATION_UNREACHABLE,
                                             .code_ = code}),
                       delivery::ACCEPTED, completion_event::ERROR_REPORTED);
        }

        const udp_socket_block::error_result error = socket.take_error();

        CHECK_TRUE(error.has_value());
        CHECK_TRUE(error->destination_.ip_address_ == PEER);
        CHECK_EQUAL(udp_port(7), error->destination_.port_);
        CHECK_TRUE(error->reporter_ == ROUTER);
        CHECK_TRUE(error->kind_ == icmp_error_kind::PORT_UNREACHABLE);
        CHECK_EQUAL(icmp_message::DESTINATION_UNREACHABLE, error->type_);
        CHECK_EQUAL(icmp_message::CODE_PORT_UNREACHABLE, error->code_);

        CHECK_EQUAL(static_cast<int>(ReceiveCode::EMPTY), static_cast<int>(socket.take_error().result_code()));
    }

    TEST(UdpSocketBlockTests, HasNoDeadlineAndIgnoresFailedSends)
    {
        CHECK_EQUAL(NO_DEADLINE, socket.next_deadline());
        check_step(socket.on_deadline(At(1000000), sender), delivery::ACCEPTED, minstd::nullopt);

        for (const send_failure failure : {send_failure::UNRESOLVED, send_failure::NOT_SENT})
        {
            check_step(socket.on_send_failed(failure), delivery::ACCEPTED, minstd::nullopt);
        }

        CHECK_EQUAL(static_cast<int>(ReceiveCode::EMPTY), static_cast<int>(socket.take_error().result_code()));
        CHECK_EQUAL(0, sender.datagrams_sent_);
    }
} // namespace
