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
    const ipv6_address IPV6_ANSWER(0x2001, 0xDB8, 0, 0, 0, 0, 0, 7);
    constexpr uint16_t ID = 0x1234;
    constexpr uint16_t IPV6_ID = 0x5678;
    constexpr udp_port PORT(50000);
    constexpr uint32_t TTL = 60;
    constexpr stack_time START = At(1000);

    using Message = byte_editor<512>;

    dns_name Name()
    {
        return dns_name::parse("peer.tnic").value();
    }

    dns_lookup::questions Asking(ip_family family = ip_family::IPV4, uint16_t id = ID)
    {
        dns_lookup::questions asked;

        asked.push_back({.family_ = family, .id_ = id});

        return asked;
    }

    dns_lookup::questions BothFamilies(uint16_t ipv6_id = IPV6_ID)
    {
        dns_lookup::questions asked = Asking();

        asked.push_back({.family_ = ip_family::IPV6, .id_ = ipv6_id});

        return asked;
    }

    //  A response with an address of the family when its flags have no error and 'found' says so.

    Message Response(uint16_t id, uint16_t flags = 0x8180, ip_family family = ip_family::IPV4, bool found = true)
    {
        const dns_query::bytes_type query = dns_query{id, Name(), family}.to_bytes();
        Message message(query.view());
        const size_t question = message.length();
        const bool answered = found && ((flags & 0x020F) == 0);
        const size_t length = (family == ip_family::IPV4) ? 4 : ipv6_address::LENGTH;

        message.set_be16(2, flags);
        message.set_be16(6, answered ? 1 : 0);

        if (answered)
        {
            message.set_be16(question, 0xC00C);
            message.set_be16(question + 2, (family == ip_family::IPV4) ? 1 : 28);
            message.set_be16(question + 4, 1);
            message.set_be32(question + 6, TTL);
            message.set_be16(question + 10, static_cast<uint16_t>(length));

            if (family == ip_family::IPV4)
            {
                message.set_be32(question + 12, ANSWER.value());
            }
            else
            {
                message.set_bytes(question + 12, IPV6_ANSWER.bytes());
            }

            message.set_length(question + 12 + length);
        }

        return message;
    }

    Message Ipv6Response(uint16_t flags = 0x8180, bool found = true)
    {
        return Response(IPV6_ID, flags, ip_family::IPV6, found);
    }

    Message NoRecord(ip_family family = ip_family::IPV4)
    {
        return Response((family == ip_family::IPV4) ? ID : IPV6_ID, 0x8180, family, false);
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(DnsLookupTests)
    {
        recording_sender sender;
        dns_lookup lookup{Name(), {.server_ = SERVER}, Asking(), PORT};

        void Start()
        {
            check_step(lookup.start(START, sender), delivery::ACCEPTED, minstd::nullopt);
        }

        step Input(const Message &message, ipv4_address source = SERVER, udp_port port = DNS_SERVER_PORT)
        {
            return lookup.on_input({.source_ = {.ip_address_ = source, .port_ = port}, .payload_ = message.bytes(), .now_ = START + 1ms}, sender);
        }

        step Error(uint8_t type, uint8_t code, ipv4_address reporter = SERVER, const udp_endpoint &destination = {SERVER, DNS_SERVER_PORT})
        {
            return lookup.on_icmp_error({.destination_ = destination, .reporter_ = reporter, .kind_ = icmp_message::error_kind(type, code),
                                         .type_ = type, .code_ = code, .now_ = START + 1ms});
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
        CHECK_EQUAL(NO_DEADLINE, lookup.next_deadline());
        CHECK_EQUAL(PORT, lookup.port());
        CHECK_TRUE(lookup.name() == Name());

        Start();

        CHECK_EQUAL(1, sender.datagrams_sent_);
        CHECK_EQUAL(PORT, sender.datagrams_[0].source_port_);
        CHECK_TRUE(sender.datagrams_[0].destination_.ip_address_ == SERVER);
        CHECK_EQUAL(DNS_SERVER_PORT, sender.datagrams_[0].destination_.port_);

        const dns_query::bytes_type query = dns_query{ID, Name(), ip_family::IPV4}.to_bytes();

        CHECK_TRUE(equal_bytes(sender.datagrams_[0].payload_.view(), query.view()));
        CHECK_EQUAL(1, lookup.status().queries_);
        CHECK_EQUAL(START + dns_lookup::RETRY_INTERVAL, lookup.next_deadline());
    }

    TEST(DnsLookupTests, RetriesThenTimesOut)
    {
        Start();

        for (uint32_t query = 2; query <= dns_lookup::ATTEMPTS; query++)
        {
            const stack_time due = lookup.next_deadline();

            check_step(lookup.on_deadline(due, sender), delivery::ACCEPTED, minstd::nullopt);
            CHECK_EQUAL(query, lookup.status().queries_);
            CHECK_EQUAL(query, sender.datagrams_sent_);
            CHECK_EQUAL(due + dns_lookup::RETRY_INTERVAL, lookup.next_deadline());
            CHECK_TRUE(equal_bytes(sender.datagrams_[query - 1].payload_.view(), sender.datagrams_[0].payload_.view()));
        }

        check_step(lookup.on_deadline(lookup.next_deadline() - 1ms, sender), delivery::ACCEPTED, minstd::nullopt);
        CheckState(State::WAITING);

        check_step(lookup.on_deadline(lookup.next_deadline(), sender), delivery::ACCEPTED, completion_event::SETTLED);
        CheckState(State::TIMED_OUT);
        CHECK_EQUAL(dns_lookup::ATTEMPTS, sender.datagrams_sent_);
        CHECK_EQUAL(NO_DEADLINE, lookup.next_deadline());
    }

    TEST(DnsLookupTests, AFailedSendIsLeftToTheRetry)
    {
        sender.result_ = control_block_sender::send_result_code::NO_ROUTE;
        Start();
        CheckState(State::WAITING);

        for (const send_failure failure : {send_failure::UNRESOLVED, send_failure::NOT_SENT})
        {
            check_step(lookup.on_send_failed(failure), delivery::ACCEPTED, minstd::nullopt);
        }

        CheckState(State::WAITING);
        CHECK_EQUAL(START + dns_lookup::RETRY_INTERVAL, lookup.next_deadline());
    }

    TEST(DnsLookupTests, AnAnswerResolvesItWithAnAnswerToCache)
    {
        Start();
        CHECK_EQUAL(0, lookup.answered().size());

        check_step(Input(Response(ID)), delivery::ACCEPTED, completion_event::SETTLED, Counter::DNS_RESPONSES);
        CheckState(State::RESOLVED);
        CHECK_EQUAL(1, lookup.status().addresses_.size());
        CHECK_TRUE(lookup.status().addresses_[0] == ANSWER);
        CHECK_FALSE(lookup.status().cached_);
        CHECK_EQUAL(1, lookup.answered().size());
        CHECK_EQUAL(static_cast<int>(ip_family::IPV4), static_cast<int>(lookup.answered()[0].family_));
        CHECK_TRUE(lookup.answered()[0].ip_address_ == ip_address(ANSWER));
        CHECK_EQUAL(TTL, lookup.answered()[0].ttl_seconds_);
        CHECK_EQUAL(START + 1ms, lookup.answered()[0].received_);
        CHECK_EQUAL(NO_DEADLINE, lookup.next_deadline());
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
            dns_lookup failing{Name(), {.server_ = SERVER}, Asking(), PORT};
            const Message message = Response(ID, response.flags_);

            failing.start(START, sender);
            check_step(failing.on_input({.source_ = {.ip_address_ = SERVER, .port_ = DNS_SERVER_PORT}, .payload_ = message.bytes()}, sender),
                       delivery::ACCEPTED, completion_event::SETTLED, Counter::DNS_RESPONSES);
            CHECK_EQUAL(static_cast<int>(response.state_), static_cast<int>(failing.status().state_));
            CHECK_EQUAL(0, failing.status().addresses_.size());
            CHECK_EQUAL(NO_DEADLINE, failing.next_deadline());

            //  Only that the name has no address is worth remembering.

            CHECK_EQUAL((response.state_ == State::NOT_FOUND) ? 1 : 0, failing.answered().size());
        }
    }

    TEST(DnsLookupTests, AnotherSourceIsIgnoredAndAnotherResponseOnlyCounted)
    {
        Start();

        check_step(Input(Response(ID), ROUTER), delivery::IGNORED, minstd::nullopt, Counter::DNS_RESPONSES_IGNORED);
        check_step(Input(Response(ID), SERVER, udp_port(5353)), delivery::IGNORED, minstd::nullopt, Counter::DNS_RESPONSES_IGNORED);
        check_step(Input(Response(ID + 1)), delivery::ACCEPTED, minstd::nullopt, Counter::DNS_RESPONSES_IGNORED);
        check_step(Input(Response(ID, 0x8180, ip_family::IPV6)), delivery::ACCEPTED, minstd::nullopt, Counter::DNS_RESPONSES_IGNORED);

        Message truncated = Response(ID);

        truncated.set_length(5);
        check_step(Input(truncated), delivery::ACCEPTED, minstd::nullopt, Counter::DNS_RESPONSES_IGNORED);

        CheckState(State::WAITING);
        CHECK_EQUAL(START + dns_lookup::RETRY_INTERVAL, lookup.next_deadline());
    }

    TEST(DnsLookupTests, OnceSettledItRefusesInputAndIgnoresTheRest)
    {
        Start();
        Input(Response(ID));

        check_step(Input(Response(ID)), delivery::REFUSED, minstd::nullopt);
        check_step(Error(icmp_message::DESTINATION_UNREACHABLE, icmp_message::CODE_PORT_UNREACHABLE), delivery::ACCEPTED, minstd::nullopt);
        check_step(lookup.on_deadline(START + 100000ms, sender), delivery::ACCEPTED, minstd::nullopt);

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
        check_step(Error(UNREACHABLE, PORT_CODE, SERVER, {SERVER, udp_port(5353)}), delivery::ACCEPTED, minstd::nullopt);
        CheckState(State::WAITING);

        for (const uint8_t code : {PORT_CODE, icmp_message::CODE_PROTOCOL_UNREACHABLE})
        {
            dns_lookup refused{Name(), {.server_ = SERVER}, Asking(), PORT};

            refused.start(START, sender);
            check_step(refused.on_icmp_error({.destination_ = {SERVER, DNS_SERVER_PORT}, .reporter_ = SERVER,
                                              .kind_ = icmp_message::error_kind(UNREACHABLE, code)}),
                       delivery::ACCEPTED, completion_event::SETTLED);
            CHECK_EQUAL(static_cast<int>(State::SERVER_UNREACHABLE), static_cast<int>(refused.status().state_));
            CHECK_EQUAL(NO_DEADLINE, refused.next_deadline());
        }
    }

    TEST(DnsLookupTests, AnErrorsKindDecidesAndNotItsTypeOrCode)
    {
        const auto report_of = [](icmp_error_kind kind, uint8_t type, uint8_t code) -> icmp_report
        { return {.destination_ = {SERVER, DNS_SERVER_PORT}, .reporter_ = SERVER, .kind_ = kind, .type_ = type, .code_ = code}; };

        Start();

        check_step(lookup.on_icmp_error(report_of(icmp_error_kind::OTHER_UNREACHABLE, icmp_message::DESTINATION_UNREACHABLE, icmp_message::CODE_PORT_UNREACHABLE)),
                   delivery::ACCEPTED, minstd::nullopt);
        CheckState(State::WAITING);

        //  ICMPv6's numbers for port unreachable.

        check_step(lookup.on_icmp_error(report_of(icmp_error_kind::PORT_UNREACHABLE, 1, 4)), delivery::ACCEPTED, completion_event::SETTLED);
        CheckState(State::SERVER_UNREACHABLE);
    }

    TEST(DnsLookupTests, OneSettledFromTheStartHasNoPortDeadlineOrAnswers)
    {
        lookup_addresses answer;

        answer.push_back(ANSWER);

        const dns_lookup cached({.state_ = State::RESOLVED, .addresses_ = answer, .cached_ = true});
        const dns_lookup bad_name({.state_ = State::BAD_NAME});

        CHECK_EQUAL(static_cast<int>(State::RESOLVED), static_cast<int>(cached.status().state_));
        CHECK_TRUE(cached.status().ipv4() == ANSWER);
        CHECK_TRUE(cached.status().cached_);

        CHECK_EQUAL(static_cast<int>(State::BAD_NAME), static_cast<int>(bad_name.status().state_));
        CHECK_EQUAL(0, bad_name.status().addresses_.size());
        CHECK_FALSE(bad_name.status().cached_);

        for (const dns_lookup &settled : {cached, bad_name})
        {
            CHECK_EQUAL(udp_port(0), settled.port());
            CHECK_EQUAL(0, settled.status().queries_);
            CHECK_EQUAL(NO_DEADLINE, settled.next_deadline());
            CHECK_EQUAL(0, settled.answered().size());
        }
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(DnsLookupBothFamiliesTests)
    {
        recording_sender sender;
        dns_lookup lookup{Name(), {.server_ = SERVER}, BothFamilies(), PORT};

        void setup() override
        {
            lookup.start(START, sender);
        }

        step Input(const Message &message, stack_time now = START + 1ms)
        {
            return lookup.on_input({.source_ = {.ip_address_ = SERVER, .port_ = DNS_SERVER_PORT}, .payload_ = message.bytes(), .now_ = now}, sender);
        }

        void CheckState(State expected)
        {
            CHECK_EQUAL(static_cast<int>(expected), static_cast<int>(lookup.status().state_));
        }

        //  The query sent at 'index', for this family by this id.

        void CheckQuery(uint32_t index, ip_family family, uint16_t id)
        {
            const dns_query::bytes_type query = dns_query(id, Name(), family).to_bytes();

            CHECK_TRUE(equal_bytes(sender.datagrams_[index].payload_.view(), query.view()));
        }
    };
#pragma GCC diagnostic pop

    TEST(DnsLookupBothFamiliesTests, BothQueriesGoTogetherEachByItsOwnId)
    {
        CHECK_EQUAL(2, sender.datagrams_sent_);
        CHECK_EQUAL(2, lookup.status().queries_);
        CheckQuery(0, ip_family::IPV4, ID);
        CheckQuery(1, ip_family::IPV6, IPV6_ID);

        for (uint32_t i = 0; i < 2; i++)
        {
            CHECK_EQUAL(PORT, sender.datagrams_[i].source_port_);
            CHECK_TRUE(sender.datagrams_[i].destination_.ip_address_ == SERVER);
        }

        check_step(lookup.on_deadline(START + dns_lookup::RETRY_INTERVAL, sender), delivery::ACCEPTED, minstd::nullopt);
        CHECK_EQUAL(4, sender.datagrams_sent_);
        CHECK_EQUAL(4, lookup.status().queries_);
        CheckQuery(2, ip_family::IPV4, ID);
        CheckQuery(3, ip_family::IPV6, IPV6_ID);
    }

    TEST(DnsLookupBothFamiliesTests, AnAnsweredQueryIsNotAskedAgain)
    {
        check_step(Input(NoRecord()), delivery::ACCEPTED, minstd::nullopt, Counter::DNS_RESPONSES);
        CheckState(State::WAITING);
        CHECK_EQUAL(START + dns_lookup::RETRY_INTERVAL, lookup.next_deadline());

        for (uint32_t round = 2; round <= dns_lookup::ATTEMPTS; round++)
        {
            lookup.on_deadline(lookup.next_deadline(), sender);
            CHECK_EQUAL(round + 1, sender.datagrams_sent_);
            CheckQuery(round, ip_family::IPV6, IPV6_ID);
        }

        check_step(lookup.on_deadline(lookup.next_deadline(), sender), delivery::ACCEPTED, completion_event::SETTLED);
        CheckState(State::TIMED_OUT);
        CHECK_EQUAL(dns_lookup::ATTEMPTS + 1, lookup.status().queries_);
    }

    TEST(DnsLookupBothFamiliesTests, BothAnsweredSettlesItInEitherOrder)
    {
        for (const bool ipv4_first : {true, false})
        {
            dns_lookup both{Name(), {.server_ = SERVER}, BothFamilies(), PORT};
            const Message first = ipv4_first ? Response(ID) : Ipv6Response();
            const Message second = ipv4_first ? Ipv6Response() : Response(ID);
            const auto input = [&](const Message &message)
            { return both.on_input({.source_ = {.ip_address_ = SERVER, .port_ = DNS_SERVER_PORT}, .payload_ = message.bytes(), .now_ = START + 1ms}, sender); };

            both.start(START, sender);
            check_step(input(first), delivery::ACCEPTED, minstd::nullopt, Counter::DNS_RESPONSES);
            CHECK_EQUAL(START + 1ms + dns_lookup::RESOLUTION_DELAY, both.next_deadline());
            CHECK_EQUAL(0, both.status().addresses_.size());

            check_step(input(second), delivery::ACCEPTED, completion_event::SETTLED, Counter::DNS_RESPONSES);
            CHECK_EQUAL(static_cast<int>(State::RESOLVED), static_cast<int>(both.status().state_));
            CHECK_EQUAL(2, both.status().addresses_.size());
            CHECK_TRUE(both.status().addresses_[0] == IPV6_ANSWER);
            CHECK_TRUE(both.status().addresses_[1] == ANSWER);
            CHECK_EQUAL(2, both.answered().size());
            CHECK_EQUAL(NO_DEADLINE, both.next_deadline());
        }
    }

    TEST(DnsLookupBothFamiliesTests, AFirstAddressWaitsForTheOtherOnlyTheResolutionDelay)
    {
        Input(Response(ID), START + 10ms);

        const stack_time due = START + 10ms + 50ms;         //  RFC 8305 3's resolution delay

        CHECK_EQUAL(due, lookup.next_deadline());
        check_step(lookup.on_deadline(due - 1ms, sender), delivery::ACCEPTED, minstd::nullopt);
        CheckState(State::WAITING);

        check_step(lookup.on_deadline(due, sender), delivery::ACCEPTED, completion_event::SETTLED);
        CheckState(State::RESOLVED);
        CHECK_EQUAL(1, lookup.status().addresses_.size());
        CHECK_TRUE(lookup.status().ipv4() == ANSWER);
        CHECK_FALSE(lookup.status().ipv6().has_value());
        CHECK_EQUAL(1, lookup.answered().size());
        CHECK_EQUAL(2, sender.datagrams_sent_);
    }

    TEST(DnsLookupBothFamiliesTests, NoAddressOfOneFamilyWaitsForTheOther)
    {
        Input(NoRecord(ip_family::IPV6));
        CheckState(State::WAITING);
        CHECK_EQUAL(START + dns_lookup::RETRY_INTERVAL, lookup.next_deadline());

        check_step(Input(Response(ID)), delivery::ACCEPTED, completion_event::SETTLED, Counter::DNS_RESPONSES);
        CheckState(State::RESOLVED);
        CHECK_EQUAL(1, lookup.status().addresses_.size());
        CHECK_TRUE(lookup.status().ipv4() == ANSWER);
        CHECK_EQUAL(2, lookup.answered().size());
        CHECK_FALSE(lookup.answered()[0].ip_address_.has_value());
        CHECK_EQUAL(static_cast<int>(ip_family::IPV6), static_cast<int>(lookup.answered()[0].family_));
    }

    TEST(DnsLookupBothFamiliesTests, WithNoAddressTheFirstErrorDecides)
    {
        const Message ipv4_failed = Response(ID, 0x8182);
        const Message ipv4_none = NoRecord();
        const Message ipv6_truncated = Ipv6Response(0x8380);
        const Message ipv6_none = NoRecord(ip_family::IPV6);
        const Message ipv6_found = Ipv6Response();

        const struct
        {
            const Message &ipv4_;
            const Message &ipv6_;
            State state_;
        } cases[] = {
            {ipv4_none, ipv6_none, State::NOT_FOUND},       {ipv4_failed, ipv6_none, State::SERVER_FAILED},
            {ipv4_none, ipv6_truncated, State::TRUNCATED},  {ipv4_failed, ipv6_truncated, State::SERVER_FAILED},
            {ipv4_failed, ipv6_found, State::RESOLVED},
        };

        for (const auto &each : cases)
        {
            for (const bool ipv4_first : {true, false})
            {
                dns_lookup both{Name(), {.server_ = SERVER}, BothFamilies(), PORT};
                const auto input = [&](const Message &message)
                { return both.on_input({.source_ = {.ip_address_ = SERVER, .port_ = DNS_SERVER_PORT}, .payload_ = message.bytes(), .now_ = START + 1ms}, sender); };

                both.start(START, sender);
                sender.datagrams_sent_ = 0;
                input(ipv4_first ? each.ipv4_ : each.ipv6_);
                CHECK_EQUAL(static_cast<int>(State::WAITING), static_cast<int>(both.status().state_));
                check_step(input(ipv4_first ? each.ipv6_ : each.ipv4_), delivery::ACCEPTED, completion_event::SETTLED, Counter::DNS_RESPONSES);
                CHECK_EQUAL(static_cast<int>(each.state_), static_cast<int>(both.status().state_));
            }
        }
    }

    TEST(DnsLookupBothFamiliesTests, TheServerRefusingAfterAnAddressStillResolves)
    {
        Input(Ipv6Response());

        check_step(lookup.on_icmp_error({.destination_ = {SERVER, DNS_SERVER_PORT}, .reporter_ = SERVER, .kind_ = icmp_error_kind::PORT_UNREACHABLE}),
                   delivery::ACCEPTED, completion_event::SETTLED);
        CheckState(State::RESOLVED);
        CHECK_TRUE(lookup.status().ipv6() == IPV6_ANSWER);
        CHECK_FALSE(lookup.status().ipv4().has_value());
    }

    TEST(DnsLookupBothFamiliesTests, AResponseAnswersTheQueryWithItsQuestionThoughTheIdsAreEqual)
    {
        dns_lookup same{Name(), {.server_ = SERVER}, BothFamilies(ID), PORT};
        const Message answer = Response(ID, 0x8180, ip_family::IPV6);

        same.start(START, sender);
        same.on_input({.source_ = {.ip_address_ = SERVER, .port_ = DNS_SERVER_PORT}, .payload_ = answer.bytes(), .now_ = START + 1ms}, sender);
        CHECK_EQUAL(1, same.answered().size());
        CHECK_EQUAL(static_cast<int>(ip_family::IPV6), static_cast<int>(same.answered()[0].family_));
        CHECK_TRUE(same.answered()[0].ip_address_ == ip_address(IPV6_ANSWER));
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(LookupOrderTests)
    {};
#pragma GCC diagnostic pop

    TEST(LookupOrderTests, IPv6GoesFirstUnlessRankedBelowIPv4)
    {
        const struct
        {
            ipv6_address address_;
            bool first_;
        } cases[] = {
            {IPV6_ANSWER, true},
            {ipv6_address(0x2600, 0, 0, 0, 0, 0, 0, 1), true},
            {ipv6_address(0x2001, 0x4860, 0, 0, 0, 0, 0, 1), true},     //  in 2001::/23, not Teredo's /32
            {ipv6_address(0xFD00, 0, 0, 0, 0, 0, 0, 1), false},         //  unique local
            {ipv6_address(0x2002, 0x0A00, 0x0202, 0, 0, 0, 0, 1), false},
            {ipv6_address(0x2003, 0, 0, 0, 0, 0, 0, 1), true},          //  past 6to4's 2002::/16
            {ipv6_address(0x2001, 0, 0x4136, 0, 0, 0, 0, 1), false},
            {ipv6_address(0xFEC0, 0, 0, 0, 0, 0, 0, 1), false},
            {ipv6_address(0x3FFE, 0, 0, 0, 0, 0, 0, 1), false},
        };

        for (const auto &each : cases)
        {
            for (const bool ipv4_found_first : {true, false})
            {
                lookup_addresses found;

                found.push_back(ipv4_found_first ? ip_address(ANSWER) : ip_address(each.address_));
                found.push_back(ipv4_found_first ? ip_address(each.address_) : ip_address(ANSWER));

                const lookup_addresses ordered = dns_lookup::in_order_to_try(found);

                CHECK_EQUAL(2, ordered.size());
                CHECK_TRUE(ordered[0] == (each.first_ ? ip_address(each.address_) : ip_address(ANSWER)));
            }
        }
    }

    TEST(LookupOrderTests, OneAddressOrNoneStaysAsItIs)
    {
        lookup_addresses one;

        one.push_back(ANSWER);

        CHECK_EQUAL(0, dns_lookup::in_order_to_try(lookup_addresses()).size());
        CHECK_EQUAL(1, dns_lookup::in_order_to_try(one).size());
        CHECK_TRUE(dns_lookup::in_order_to_try(one)[0] == ANSWER);

        const lookup_status status = {.state_ = State::RESOLVED, .addresses_ = one};

        CHECK_TRUE(status.ipv4() == ANSWER);
        CHECK_FALSE(status.ipv6().has_value());
    }

    TEST(LookupOrderTests, EachFamilysAddressIsFoundWhereverItStands)
    {
        for (const ipv6_address &ipv6 : {IPV6_ANSWER, ipv6_address(0xFD00, 0, 0, 0, 0, 0, 0, 1)})
        {
            lookup_addresses found;

            found.push_back(ANSWER);
            found.push_back(ipv6);

            const lookup_status status = {.state_ = State::RESOLVED, .addresses_ = dns_lookup::in_order_to_try(found)};

            CHECK_TRUE(status.ipv4() == ANSWER);
            CHECK_TRUE(status.ipv6() == ipv6);
        }
    }
} // namespace
