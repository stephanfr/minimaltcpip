// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "ipv4.h"
#include "tcp.h"
#include "tcp_time_wait_table.h"

namespace
{
    using namespace minimaltcpip;

    using Answer = tcp_time_wait_answer;

    const ipv4_address HOST(10, 0, 2, 15);
    const ipv4_address PEER(10, 0, 2, 2);

    const tcp_endpoints CONNECTION = {.local_ = {.ip_address_ = HOST, .port_ = tcp_port(80)},
                                      .remote_ = {.ip_address_ = PEER, .port_ = tcp_port(40000)}};
    const tcp_endpoints OTHER_CONNECTION = {.local_ = CONNECTION.local_, .remote_ = {.ip_address_ = PEER, .port_ = tcp_port(40001)}};

    const stack_time START = stack_time(milliseconds(5000));
    const stack_time ENDS = START + tcp_time_wait_table::DURATION;

    constexpr uint32_t LINK = 1;
    constexpr uint32_t OTHER_LINK = 2;

    //  RCV.NXT is 1000.

    const tcp_time_wait_entry ENTRY = {.link_ = LINK, .endpoints_ = CONNECTION, .snd_nxt_ = tcp_sequence(7000), .rcv_nxt_ = tcp_sequence(1000), .expires_ = ENDS};

    //  A segment from the peer, built into a datagram and parsed back out of it.

    class Arriving
    {
    public:
        explicit Arriving(const tcp_segment_fields &fields, byte_view payload = byte_view())
            : datagram_(tcp_segment_for({.source_ = PEER, .destination_ = HOST}, 1, fields, payload)),
              segment_(tcp_segment::parse(ipv4_header::parse(datagram_.bytes()).value()).value())
        {
        }

        const tcp_segment &segment() const
        {
            return segment_;
        }

    private:
        ip_datagram datagram_;
        tcp_segment segment_;
    };

    tcp_segment_fields From(uint32_t sequence, const tcp_control &control)
    {
        return {.ports_ = {.source_ = tcp_port(40000), .destination_ = tcp_port(80)},
                .sequence_ = tcp_sequence(sequence),
                .acknowledgment_ = tcp_sequence(7000),
                .control_ = control,
                .window_ = 1000};
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(TcpTimeWaitTableTests)
    {
        tcp_time_wait_table table;

        Answer Input(uint32_t sequence, const tcp_control &control, byte_view payload = byte_view(), stack_time now = START)
        {
            const Arriving arriving(From(sequence, control), payload);

            return table.input(LINK, CONNECTION, arriving.segment(), now);
        }

        void CheckAnswer(Answer expected, Answer answer)
        {
            CHECK_EQUAL(static_cast<int>(expected), static_cast<int>(answer));
        }
    };
#pragma GCC diagnostic pop

    TEST(TcpTimeWaitTableTests, AnEntryIsFoundByItsConnectionUntilItEnds)
    {
        CHECK_EQUAL(0U, table.size());
        CHECK_TRUE(table.next_deadline() == NO_DEADLINE);

        table.add(ENTRY);

        CHECK_EQUAL(1U, table.size());
        CHECK_TRUE(table.find(LINK, CONNECTION).has_value());
        CHECK_EQUAL(7000U, table.find(LINK, CONNECTION)->snd_nxt_.value());
        CHECK_EQUAL(1000U, table.find(LINK, CONNECTION)->rcv_nxt_.value());
        CHECK_FALSE(table.find(LINK, OTHER_CONNECTION).has_value());
        CHECK_TRUE(table.next_deadline() == ENDS);

        table.poll(ENDS - milliseconds(1));
        CHECK_TRUE(table.find(LINK, CONNECTION).has_value());

        table.poll(ENDS);
        CHECK_FALSE(table.find(LINK, CONNECTION).has_value());
        CHECK_EQUAL(0U, table.size());
        CHECK_TRUE(table.next_deadline() == NO_DEADLINE);
    }

    TEST(TcpTimeWaitTableTests, TheSameAddressesOnAnotherLinkAreAnotherConnection)
    {
        const Arriving reset(From(2000, {.rst_ = true}));

        table.add(ENTRY);
        CHECK_FALSE(table.find(OTHER_LINK, CONNECTION).has_value());

        table.add({.link_ = OTHER_LINK, .endpoints_ = CONNECTION, .snd_nxt_ = tcp_sequence(8000), .rcv_nxt_ = tcp_sequence(2000), .expires_ = ENDS});
        CHECK_EQUAL(2U, table.size());
        CHECK_EQUAL(7000U, table.find(LINK, CONNECTION)->snd_nxt_.value());
        CHECK_EQUAL(8000U, table.find(OTHER_LINK, CONNECTION)->snd_nxt_.value());

        CheckAnswer(Answer::NOTHING, table.input(OTHER_LINK, CONNECTION, reset.segment(), START));
        CHECK_FALSE(table.find(OTHER_LINK, CONNECTION).has_value());

        table.remove(OTHER_LINK, CONNECTION);
        CHECK_TRUE(table.find(LINK, CONNECTION).has_value());
    }

    TEST(TcpTimeWaitTableTests, AConnectionAddedAgainReplacesItsEntry)
    {
        table.add(ENTRY);
        table.add({.link_ = LINK, .endpoints_ = OTHER_CONNECTION, .snd_nxt_ = tcp_sequence(1), .rcv_nxt_ = tcp_sequence(2), .expires_ = ENDS + milliseconds(1)});
        table.add({.link_ = LINK, .endpoints_ = CONNECTION, .snd_nxt_ = tcp_sequence(8000), .rcv_nxt_ = tcp_sequence(2000), .expires_ = ENDS + milliseconds(5)});

        CHECK_EQUAL(2U, table.size());
        CHECK_EQUAL(8000U, table.find(LINK, CONNECTION)->snd_nxt_.value());
        CHECK_EQUAL(2000U, table.find(LINK, CONNECTION)->rcv_nxt_.value());
        CHECK_TRUE(table.next_deadline() == ENDS + milliseconds(1));
    }

    TEST(TcpTimeWaitTableTests, WhenFullTheEntryEndingSoonestMakesRoom)
    {
        //  Added out of order, so the one ending soonest is neither the first nor the last added.

        const auto endpoints = [](uint32_t i) {
            return tcp_endpoints{.local_ = CONNECTION.local_, .remote_ = {.ip_address_ = PEER, .port_ = tcp_port(static_cast<uint16_t>(41000 + i))}};
        };
        const auto ends = [](uint32_t i) { return ENDS + milliseconds((i * 7 + 3) % tcp_time_wait_table::ENTRIES); };
        uint32_t soonest = 0;

        for (uint32_t i = 0; i < tcp_time_wait_table::ENTRIES; i++)
        {
            table.add({.link_ = LINK, .endpoints_ = endpoints(i), .snd_nxt_ = tcp_sequence(i), .rcv_nxt_ = tcp_sequence(i), .expires_ = ends(i)});
            soonest = (ends(i) < ends(soonest)) ? i : soonest;
        }

        CHECK_TRUE((soonest != 0) && (soonest != tcp_time_wait_table::ENTRIES - 1));
        CHECK_EQUAL(tcp_time_wait_table::ENTRIES, table.size());

        table.add(ENTRY);

        CHECK_EQUAL(tcp_time_wait_table::ENTRIES, table.size());
        CHECK_TRUE(table.find(LINK, CONNECTION).has_value());

        for (uint32_t i = 0; i < tcp_time_wait_table::ENTRIES; i++)
        {
            CHECK_EQUAL(i != soonest, table.find(LINK, endpoints(i)).has_value());
        }
    }

    TEST(TcpTimeWaitTableTests, AFinSentAgainIsAcknowledgedAndRestartsTheWait)
    {
        table.add(ENTRY);

        const stack_time later = START + milliseconds(30000);

        CheckAnswer(Answer::ACKNOWLEDGE, Input(999, {.ack_ = true, .fin_ = true}, byte_view(), later));
        CHECK_TRUE(table.find(LINK, CONNECTION)->expires_ == later + tcp_time_wait_table::DURATION);
        CHECK_TRUE(table.next_deadline() == later + tcp_time_wait_table::DURATION);
    }

    TEST(TcpTimeWaitTableTests, WhatTakesSequenceNumbersIsAcknowledgedAndABareAckIsNot)
    {
        const minstd::array<uint8_t, 3> data = {1, 2, 3};

        table.add(ENTRY);

        CheckAnswer(Answer::ACKNOWLEDGE, Input(1000, {.ack_ = true}, byte_view(data)));
        CheckAnswer(Answer::ACKNOWLEDGE, Input(1000, {.syn_ = true}));
        CheckAnswer(Answer::ACKNOWLEDGE, Input(500, {.syn_ = true}));
        CheckAnswer(Answer::ACKNOWLEDGE, Input(5000, {.ack_ = true, .syn_ = true}));
        CheckAnswer(Answer::NOTHING, Input(1000, {.ack_ = true}));

        CHECK_TRUE(table.find(LINK, CONNECTION)->expires_ == ENDS);
    }

    TEST(TcpTimeWaitTableTests, OnlyAResetAtRcvNxtEndsTheEntry)
    {
        table.add(ENTRY);

        CheckAnswer(Answer::NOTHING, Input(1001, {.rst_ = true}));
        CheckAnswer(Answer::NOTHING, Input(999, {.ack_ = true, .rst_ = true}));
        CHECK_TRUE(table.find(LINK, CONNECTION).has_value());

        CheckAnswer(Answer::NOTHING, Input(1000, {.rst_ = true}));
        CHECK_FALSE(table.find(LINK, CONNECTION).has_value());
    }

    TEST(TcpTimeWaitTableTests, ASynPastRcvNxtReopensTheConnection)
    {
        table.add(ENTRY);

        CheckAnswer(Answer::REOPEN, Input(1001, {.syn_ = true}));

        //  What opens it needs the old sequence numbers, and then removes it.

        CHECK_TRUE(table.find(LINK, CONNECTION)->snd_nxt_ == ENTRY.snd_nxt_);
        table.remove(LINK, OTHER_CONNECTION);
        CHECK_EQUAL(1U, table.size());
        table.remove(LINK, CONNECTION);
        CHECK_FALSE(table.find(LINK, CONNECTION).has_value());
        CHECK_EQUAL(0U, table.size());
    }

    TEST(TcpTimeWaitTableTests, ASegmentForAConnectionItDoesNotHoldIsLeftAlone)
    {
        const Arriving fin(From(1000, {.ack_ = true, .fin_ = true}));

        table.add({.link_ = LINK, .endpoints_ = OTHER_CONNECTION, .snd_nxt_ = tcp_sequence(7000), .rcv_nxt_ = tcp_sequence(1000), .expires_ = ENDS});

        CheckAnswer(Answer::NOTHING, table.input(LINK, CONNECTION, fin.segment(), START));
        CHECK_TRUE(table.find(LINK, OTHER_CONNECTION)->expires_ == ENDS);
    }
} // namespace
