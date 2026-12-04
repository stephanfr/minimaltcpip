// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "control_block_test_support.h"
#include "frame_editor.h"
#include "dns_lookup.h"

#include <stdint.h>

namespace
{
    using namespace minimaltcpip;

    using Counter = stack_counters;
    using State = lookup_state;

    const ipv4_address SERVER(10, 0, 2, 2);
    const ipv4_address ROUTER(10, 0, 2, 3);
    const ipv4_address ANSWER(10, 0, 2, 7);
    constexpr uint16_t ID = 0x1234;
    constexpr uint16_t PORT = 50000;
    constexpr uint32_t TTL = 60;
    constexpr uint64_t START = 1000;

    using Message = byte_editor<512>;

    dns_name Name()
    {
        return dns_name::parse("peer.tnic").value();
    }

    //  A response with one A record when its flags have no error.

    Message Response(uint16_t id, uint16_t flags = 0x8180)
    {
        const dns_query::bytes_type query = dns_query{id, Name()}.to_bytes();
        Message message(query.view());
        const size_t question = message.length();
        const bool answered = (flags & 0x020F) == 0;

        message.set_be16(2, flags);
        message.set_be16(6, answered ? 1 : 0);

        if (answered)
        {
            message.set_be16(question, 0xC00C);
            message.set_be16(question + 2, 1);
            message.set_be16(question + 4, 1);
            message.set_be32(question + 6, TTL);
            message.set_be16(question + 10, 4);
            message.set_be32(question + 12, ANSWER.value());
            message.set_length(question + 16);
        }

        return message;
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(DnsLookupTests)
    {
        recording_sender sender;
        dns_lookup lookup{Name(), {.server_ = SERVER}, ID, PORT};

        void Start()
        {
            check_step(lookup.start(START, sender), delivery::ACCEPTED, minstd::nullopt, Counter::DNS_QUERIES_SENT);
        }

        step Input(const Message &message, ipv4_address source = SERVER, uint16_t port = DNS_SERVER_PORT)
        {
            return lookup.on_input({.source_ = {.ip_address_ = source, .port_ = port}, .payload_ = message.bytes(), .now_ms_ = START + 1}, sender);
        }

        step Error(uint8_t type, uint8_t code, ipv4_address reporter = SERVER, const udp_endpoint &destination = {SERVER, DNS_SERVER_PORT})
        {
            return lookup.on_icmp_error({.destination_ = destination, .reporter_ = reporter, .type_ = type, .code_ = code, .now_ms_ = START + 1});
        }

        void CheckState(State expected)
        {
            CHECK_EQUAL(static_cast<int>(expected), static_cast<int>(lookup.status().state_));
        }
    };
#pragma GCC diagnostic pop

    TEST(DnsLookupTests, StartSendsOneQueryToTheServer)
    {
        CheckState(State::WAITING);
        CHECK_EQUAL(0, sender.datagrams_sent_);
        CHECK_EQUAL(dns_lookup::NO_DEADLINE, lookup.next_deadline());
        CHECK_EQUAL(PORT, lookup.port());
        CHECK_TRUE(lookup.name() == Name());

        Start();

        CHECK_EQUAL(1, sender.datagrams_sent_);
        CHECK_EQUAL(PORT, sender.datagrams_[0].source_port_);
        CHECK_TRUE(sender.datagrams_[0].destination_.ip_address_ == SERVER);
        CHECK_EQUAL(DNS_SERVER_PORT, sender.datagrams_[0].destination_.port_);

        const dns_query::bytes_type query = dns_query{ID, Name()}.to_bytes();

        CHECK_TRUE(sender.datagrams_[0].payload_.view() == query.view());
        CHECK_EQUAL(1, lookup.status().queries_);
        CHECK_EQUAL(START + dns_lookup::RETRY_MS, lookup.next_deadline());
    }

    TEST(DnsLookupTests, RetriesThenTimesOut)
    {
        Start();

        for (uint32_t query = 2; query <= dns_lookup::ATTEMPTS; query++)
        {
            const uint64_t due = lookup.next_deadline();

            check_step(lookup.on_deadline(due, sender), delivery::ACCEPTED, minstd::nullopt, Counter::DNS_QUERIES_SENT);
            CHECK_EQUAL(query, lookup.status().queries_);
            CHECK_EQUAL(query, sender.datagrams_sent_);
            CHECK_EQUAL(due + dns_lookup::RETRY_MS, lookup.next_deadline());
            CHECK_TRUE(sender.datagrams_[query - 1].payload_.view() == sender.datagrams_[0].payload_.view());
        }

        check_step(lookup.on_deadline(lookup.next_deadline(), sender), delivery::ACCEPTED, completion_event::SETTLED);
        CheckState(State::TIMED_OUT);
        CHECK_EQUAL(dns_lookup::ATTEMPTS, sender.datagrams_sent_);
        CHECK_EQUAL(dns_lookup::NO_DEADLINE, lookup.next_deadline());
    }

    TEST(DnsLookupTests, AFailedSendIsLeftToTheRetry)
    {
        sender.result_ = control_block_sender::send_result_code::NO_ROUTE;
        Start();
        CheckState(State::WAITING);

        for (const send_failure failure : {send_failure::NO_ROUTE, send_failure::UNRESOLVED, send_failure::NOT_SENT})
        {
            check_step(lookup.on_send_failed(failure), delivery::ACCEPTED, minstd::nullopt);
        }

        CheckState(State::WAITING);
        CHECK_EQUAL(START + dns_lookup::RETRY_MS, lookup.next_deadline());
    }

    TEST(DnsLookupTests, AnAnswerResolvesItWithAResultToCache)
    {
        Start();
        CHECK_FALSE(lookup.result().has_value());

        check_step(Input(Response(ID)), delivery::ACCEPTED, completion_event::SETTLED, Counter::DNS_RESPONSES);
        CheckState(State::RESOLVED);
        CHECK_TRUE(lookup.status().ip_address_ == ANSWER);
        CHECK_FALSE(lookup.status().cached_);
        CHECK_TRUE(lookup.result().has_value());
        CHECK_TRUE(lookup.result()->ip_address_ == ANSWER);
        CHECK_EQUAL(TTL, lookup.result()->ttl_seconds_);
        CHECK_EQUAL(START + 1, lookup.result()->received_ms_);
        CHECK_EQUAL(dns_lookup::NO_DEADLINE, lookup.next_deadline());
    }

    TEST(DnsLookupTests, EachErrorResponseSettlesItsState)
    {
        const struct
        {
            uint16_t flags_;
            State state_;
        } responses[] = {{0x8183, State::NOT_FOUND}, {0x8182, State::SERVER_FAILED}, {0x8380, State::TRUNCATED}};

        for (const auto &response : responses)
        {
            dns_lookup failing{Name(), {.server_ = SERVER}, ID, PORT};
            const Message message = Response(ID, response.flags_);

            failing.start(START, sender);
            check_step(failing.on_input({.source_ = {.ip_address_ = SERVER, .port_ = DNS_SERVER_PORT}, .payload_ = message.bytes()}, sender),
                       delivery::ACCEPTED, completion_event::SETTLED, Counter::DNS_RESPONSES);
            CHECK_EQUAL(static_cast<int>(response.state_), static_cast<int>(failing.status().state_));
            CHECK_FALSE(failing.result().has_value());
            CHECK_EQUAL(dns_lookup::NO_DEADLINE, failing.next_deadline());
        }
    }

    TEST(DnsLookupTests, AnotherSourceIsIgnoredAndAnotherResponseOnlyCounted)
    {
        Start();

        check_step(Input(Response(ID), ROUTER), delivery::IGNORED, minstd::nullopt, Counter::DNS_RESPONSES_IGNORED);
        check_step(Input(Response(ID), SERVER, 5353), delivery::IGNORED, minstd::nullopt, Counter::DNS_RESPONSES_IGNORED);
        check_step(Input(Response(ID + 1)), delivery::ACCEPTED, minstd::nullopt, Counter::DNS_RESPONSES_IGNORED);

        Message truncated = Response(ID);

        truncated.set_length(5);
        check_step(Input(truncated), delivery::ACCEPTED, minstd::nullopt, Counter::DNS_RESPONSES_IGNORED);

        CheckState(State::WAITING);
        CHECK_EQUAL(START + dns_lookup::RETRY_MS, lookup.next_deadline());
    }

    TEST(DnsLookupTests, OnceSettledItRefusesInputAndIgnoresTheRest)
    {
        Start();
        Input(Response(ID));

        check_step(Input(Response(ID)), delivery::REFUSED, minstd::nullopt);
        check_step(Error(icmp_message::DESTINATION_UNREACHABLE, icmp_message::CODE_PORT_UNREACHABLE), delivery::ACCEPTED, minstd::nullopt);
        check_step(lookup.on_deadline(START + 100000, sender), delivery::ACCEPTED, minstd::nullopt);

        CheckState(State::RESOLVED);
        CHECK_EQUAL(1, sender.datagrams_sent_);
    }

    TEST(DnsLookupTests, OnlyTheServerRefusingAQuerySettlesIt)
    {
        constexpr uint8_t UNREACHABLE = icmp_message::DESTINATION_UNREACHABLE;
        constexpr uint8_t PORT_CODE = icmp_message::CODE_PORT_UNREACHABLE;

        Start();

        check_step(Error(UNREACHABLE, PORT_CODE, ROUTER), delivery::ACCEPTED, minstd::nullopt);
        check_step(Error(UNREACHABLE, 1), delivery::ACCEPTED, minstd::nullopt);
        check_step(Error(icmp_message::TIME_EXCEEDED, PORT_CODE), delivery::ACCEPTED, minstd::nullopt);
        check_step(Error(UNREACHABLE, PORT_CODE, SERVER, {ROUTER, DNS_SERVER_PORT}), delivery::ACCEPTED, minstd::nullopt);
        check_step(Error(UNREACHABLE, PORT_CODE, SERVER, {SERVER, 5353}), delivery::ACCEPTED, minstd::nullopt);
        CheckState(State::WAITING);

        for (const uint8_t code : {PORT_CODE, icmp_message::CODE_PROTOCOL_UNREACHABLE})
        {
            dns_lookup refused{Name(), {.server_ = SERVER}, ID, PORT};

            refused.start(START, sender);
            check_step(refused.on_icmp_error({.destination_ = {SERVER, DNS_SERVER_PORT}, .reporter_ = SERVER, .type_ = UNREACHABLE, .code_ = code}),
                       delivery::ACCEPTED, completion_event::SETTLED);
            CHECK_EQUAL(static_cast<int>(State::SERVER_UNREACHABLE), static_cast<int>(refused.status().state_));
            CHECK_EQUAL(dns_lookup::NO_DEADLINE, refused.next_deadline());
        }
    }

    TEST(DnsLookupTests, OneSettledFromTheStartHasNoPortDeadlineOrResult)
    {
        const dns_lookup cached({.state_ = State::RESOLVED, .ip_address_ = ANSWER, .cached_ = true});
        const dns_lookup bad_name({.state_ = State::BAD_NAME});

        CHECK_EQUAL(static_cast<int>(State::RESOLVED), static_cast<int>(cached.status().state_));
        CHECK_TRUE(cached.status().ip_address_ == ANSWER);
        CHECK_TRUE(cached.status().cached_);

        CHECK_EQUAL(static_cast<int>(State::BAD_NAME), static_cast<int>(bad_name.status().state_));
        CHECK_TRUE(bad_name.status().ip_address_.is_unspecified());
        CHECK_FALSE(bad_name.status().cached_);

        for (const dns_lookup &settled : {cached, bad_name})
        {
            CHECK_EQUAL(0, settled.port());
            CHECK_EQUAL(0, settled.status().queries_);
            CHECK_EQUAL(dns_lookup::NO_DEADLINE, settled.next_deadline());
            CHECK_FALSE(settled.result().has_value());
        }
    }
} // namespace
