// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "control_block_test_support.h"
#include "icmp_echo.h"

#include <stdint.h>

namespace
{
    using namespace minimaltcpip;

    using Counter = stack_counters;
    using State = echo_state;
    using SendCode = control_block_sender::send_result_code;

    const ipv4_address DESTINATION(10, 0, 2, 2);
    const ipv4_address ROUTER(10, 0, 2, 3);
    constexpr uint16_t IDENTIFIER = 0x1234;
    constexpr uint16_t SEQUENCE = 9;
    constexpr size_t LENGTH = 56;
    constexpr stack_time START = At(1000);
    constexpr milliseconds TIMEOUT = 2000ms;
    constexpr icmp_echo_fields REQUEST = {.type_ = icmp_message::ECHO_REQUEST, .identifier_ = IDENTIFIER, .sequence_ = SEQUENCE};

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(IcmpEchoTests)
    {
        recording_sender sender;
        icmp_echo echo{DESTINATION, REQUEST, LENGTH, TIMEOUT, START};

        step Reply(ipv4_address source = DESTINATION, uint16_t sequence = SEQUENCE, size_t length = LENGTH)
        {
            return echo.on_input({.source_ = source, .sequence_ = sequence, .payload_length_ = length, .now_ = START + 5ms}, sender);
        }

        step Error(ipv4_address destination = DESTINATION, uint16_t sequence = SEQUENCE)
        {
            return echo.on_icmp_error({.destination_ = {.ip_address_ = destination, .port_ = udp_port(0)},
                                       .reporter_ = ROUTER,
                                       .kind_ = icmp_error_kind::OTHER_UNREACHABLE,
                                       .type_ = icmp_message::DESTINATION_UNREACHABLE,
                                       .code_ = 1,
                                       .sequence_ = sequence,
                                       .now_ = START + 5ms});
        }

        void CheckState(State expected)
        {
            CHECK_EQUAL(static_cast<int>(expected), static_cast<int>(echo.status().state_));
        }
    };
#pragma GCC diagnostic pop

    TEST(IcmpEchoTests, StartSendsOneRequestAndWaits)
    {
        CheckState(State::WAITING);
        CHECK_EQUAL(0, sender.echoes_sent_);
        CHECK_EQUAL(IDENTIFIER, echo.identifier());

        CHECK_TRUE(echo.start(sender).has_value());

        CheckState(State::WAITING);
        CHECK_EQUAL(1, sender.echoes_sent_);
        CHECK_TRUE(sender.echoes_[0].destination_ == DESTINATION);
        CHECK_EQUAL(icmp_message::ECHO_REQUEST, sender.echoes_[0].fields_.type_);
        CHECK_EQUAL(IDENTIFIER, sender.echoes_[0].fields_.identifier_);
        CHECK_EQUAL(SEQUENCE, sender.echoes_[0].fields_.sequence_);
        CHECK_EQUAL(LENGTH, sender.echoes_[0].payload_length_);
        CHECK_TRUE(echo.status().destination_ == DESTINATION);
        CHECK_EQUAL(START, echo.status().sent_);
    }

    TEST(IcmpEchoTests, AStartThatFailsSaysWhy)
    {
        const SendCode failures[] = {SendCode::BAD_DESTINATION, SendCode::NO_ROUTE, SendCode::TOO_LONG, SendCode::NOT_SENT};

        for (const SendCode failure : failures)
        {
            icmp_echo failing{DESTINATION, REQUEST, LENGTH, TIMEOUT, START};

            sender.result_ = failure;
            CHECK_EQUAL(static_cast<int>(failure), static_cast<int>(failing.start(sender).result_code()));
        }
    }

    TEST(IcmpEchoTests, EachLaterSendFailureSettlesItsState)
    {
        const struct
        {
            send_failure failure_;
            State state_;
        } failures[] = {{send_failure::UNRESOLVED, State::UNRESOLVED}, {send_failure::NOT_SENT, State::NOT_SENT}};

        for (const auto &failure : failures)
        {
            icmp_echo failing{DESTINATION, REQUEST, LENGTH, TIMEOUT, START};

            CHECK_TRUE(failing.start(sender).has_value());
            check_step(failing.on_send_failed(failure.failure_), delivery::ACCEPTED, completion_event::SETTLED);
            CHECK_EQUAL(static_cast<int>(failure.state_), static_cast<int>(failing.status().state_));
        }
    }

    TEST(IcmpEchoTests, AMatchingReplySettlesIt)
    {
        CHECK_TRUE(echo.start(sender).has_value());

        check_step(Reply(), delivery::ACCEPTED, completion_event::SETTLED, Counter::ICMP_ECHO_REPLIES);
        CheckState(State::REPLIED);
        CHECK_TRUE(echo.status().responder_ == DESTINATION);
        CHECK_EQUAL(START + 5ms, echo.status().answered_);
    }

    TEST(IcmpEchoTests, AMismatchedReplyChangesNothing)
    {
        CHECK_TRUE(echo.start(sender).has_value());

        check_step(Reply(ROUTER), delivery::ACCEPTED, minstd::nullopt);
        check_step(Reply(DESTINATION, SEQUENCE + 1), delivery::ACCEPTED, minstd::nullopt);
        check_step(Reply(DESTINATION, SEQUENCE, LENGTH + 1), delivery::ACCEPTED, minstd::nullopt);

        CheckState(State::WAITING);
        CHECK_EQUAL(At(0), echo.status().answered_);
    }

    TEST(IcmpEchoTests, OneToAnIpv6HostTakesAReplyOnlyFromIt)
    {
        const ip_address host = *ip_address::from_string("::ffff:10.0.2.2");
        icmp_echo ipv6{host, REQUEST, LENGTH, TIMEOUT, START};

        CHECK_TRUE(ipv6.start(sender).has_value());
        CHECK_TRUE(sender.echoes_[0].destination_ == host);

        //  DESTINATION is the IPv4 address in it.

        (void)ipv6.on_input({.source_ = DESTINATION, .sequence_ = SEQUENCE, .payload_length_ = LENGTH, .now_ = START}, sender);
        CHECK_EQUAL(static_cast<int>(State::WAITING), static_cast<int>(ipv6.status().state_));

        (void)ipv6.on_input({.source_ = host, .sequence_ = SEQUENCE, .payload_length_ = LENGTH, .now_ = START}, sender);
        CHECK_EQUAL(static_cast<int>(State::REPLIED), static_cast<int>(ipv6.status().state_));
        CHECK_TRUE(ipv6.status().responder_ == host);
    }

    TEST(IcmpEchoTests, AnErrorAboutItSettlesIt)
    {
        CHECK_TRUE(echo.start(sender).has_value());

        check_step(Error(ROUTER), delivery::ACCEPTED, minstd::nullopt);
        check_step(Error(DESTINATION, SEQUENCE + 1), delivery::ACCEPTED, minstd::nullopt);
        CheckState(State::WAITING);

        check_step(Error(), delivery::ACCEPTED, completion_event::SETTLED);
        CheckState(State::UNREACHABLE);
        CHECK_TRUE(echo.status().responder_ == ROUTER);
        CHECK_TRUE(echo.status().error_kind_ == icmp_error_kind::OTHER_UNREACHABLE);
        CHECK_EQUAL(icmp_message::DESTINATION_UNREACHABLE, echo.status().error_type_);
        CHECK_EQUAL(1, echo.status().error_code_);
        CHECK_EQUAL(START + 5ms, echo.status().answered_);
    }

    TEST(IcmpEchoTests, OnceSettledNothingChangesIt)
    {
        CHECK_TRUE(echo.start(sender).has_value());
        Reply();

        check_step(Reply(), delivery::ACCEPTED, minstd::nullopt);
        check_step(Error(), delivery::ACCEPTED, minstd::nullopt);
        check_step(echo.on_send_failed(send_failure::NOT_SENT), delivery::ACCEPTED, minstd::nullopt);
        check_step(echo.on_deadline(START + TIMEOUT, sender), delivery::ACCEPTED, minstd::nullopt);

        CheckState(State::REPLIED);
        CHECK_EQUAL(NO_DEADLINE, echo.next_deadline());
        CHECK_TRUE(echo.status().responder_ == DESTINATION);
    }

    TEST(IcmpEchoTests, ItTimesOutAtItsDeadline)
    {
        CHECK_TRUE(echo.start(sender).has_value());

        CHECK_EQUAL(START + TIMEOUT, echo.next_deadline());
        check_step(echo.on_deadline(START + TIMEOUT - 1ms, sender), delivery::ACCEPTED, minstd::nullopt);
        CheckState(State::WAITING);

        check_step(echo.on_deadline(START + TIMEOUT, sender), delivery::ACCEPTED, completion_event::SETTLED);
        CheckState(State::TIMED_OUT);
        CHECK_EQUAL(NO_DEADLINE, echo.next_deadline());
        CHECK_EQUAL(1, sender.echoes_sent_);
    }
} // namespace
