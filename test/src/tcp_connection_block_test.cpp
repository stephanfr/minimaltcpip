// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "control_block_test_support.h"
#include "thread_test_support.h"
#include "ip_packet.h"
#include "ipv4.h"
#include "ipv6.h"
#include "network_stack_limits.h"
#include "tcp.h"
#include "tcp_connection_block.h"

#include "sized_buffers.h"

#include <array>
#include <initializer_list>
#include <optional>

namespace
{
    using namespace minimaltcpip;

    using Counter = stack_counters;
    using State = tcp_state;
    using Ending = tcp_ending;
    using sent_segment = recording_sender::sent_segment;
    using Code = tcp_connection_result_code;

    constexpr size_t SEND_BUFFER = network_stack_limits::TCP_SEND_BUFFER;
    constexpr size_t RECEIVE_BUFFER = network_stack_limits::TCP_RECEIVE_BUFFER;

    //  A at HOST connects to B at PEER, with RFC 9293's sequence numbers.

    const ipv4_address HOST(10, 0, 2, 15);
    const ipv4_address PEER(10, 0, 2, 2);
    const tcp_port A_PORT(49152);
    const tcp_port B_PORT(80);
    constexpr uint16_t MSS = 1460;

    const tcp_connection_setup A_SETUP = {.addresses_ = {.source_ = HOST, .destination_ = PEER},
                                          .ports_ = {.source_ = A_PORT, .destination_ = B_PORT},
                                          .initial_sequence_ = tcp_sequence(100),
                                          .receive_mss_ = MSS,
                                          .path_mss_ = MSS};

    const tcp_connection_setup B_SETUP = {.addresses_ = {.source_ = PEER, .destination_ = HOST},
                                          .ports_ = {.source_ = B_PORT, .destination_ = A_PORT},
                                          .initial_sequence_ = tcp_sequence(300),
                                          .receive_mss_ = MSS,
                                          .path_mss_ = MSS};

    const ip_endpoints IPV6_ADDRESSES = {.source_ = *ip_address::from_string("2001:db8::15"), .destination_ = *ip_address::from_string("2001:db8::2")};

    const stack_time START = stack_time(milliseconds(1000));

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

    ip_packet packet_of(const ip_datagram &datagram)
    {
        if (const ipv6_header::parse_result ipv6 = ipv6_header::parse(datagram.bytes()))
        {
            return ipv6_packet::parse(*ipv6).value();
        }

        return ipv4_header::parse(datagram.bytes()).value();
    }

    //  A segment as the stack gives it to a connection: built into a datagram, then parsed back out of it.

    class Arriving
    {
    public:
        Arriving(const ip_endpoints &addresses, const tcp_segment_fields &fields, byte_view payload = byte_view())
            : datagram_(tcp_segment_for(addresses, 1, fields, payload)),
              segment_(tcp_segment::parse(packet_of(datagram_)).value())
        {
        }

        explicit Arriving(const sent_segment &sent)
            : Arriving(sent.addresses_, sent.fields_, sent.payload_.view())
        {
        }

        Arriving(const Arriving &) = delete;
        Arriving &operator=(const Arriving &) = delete;

        const tcp_segment &segment() const
        {
            return segment_;
        }

    private:
        ip_datagram datagram_;
        tcp_segment segment_;
    };

    //  A connection, and what it has sent that the test hasn't looked at yet.

    class End
    {
    public:
        explicit End(const tcp_connection_setup &setup)
            : block_(setup, buffers_.regions()),
              setup_(setup)
        {
        }

        End(const tcp_connection_setup &setup, tcp_buffer_regions buffers)
            : block_(setup, buffers),
              setup_(setup)
        {
        }

        tcp_connection_block &block()
        {
            return block_;
        }

        recording_sender &sender()
        {
            return sender_;
        }

        tcp_status status() const
        {
            return block_.status();
        }

        //  The oldest segment it sent that the test hasn't taken.

        const sent_segment &Take()
        {
            CHECK_TRUE(taken_ < sender_.segments_sent_);

            return sender_.segments_[taken_++];
        }

        bool Quiet() const
        {
            return taken_ == sender_.segments_sent_;
        }

        step Receive(const sent_segment &sent, stack_time now = START)
        {
            const Arriving arriving(sent);

            return block_.on_input({.segment_ = arriving.segment(), .now_ = now}, sender_);
        }

        //  A segment from its peer that the test makes up.

        step Receive(const tcp_segment_fields &fields, byte_view payload = byte_view(), stack_time now = START)
        {
            const Arriving arriving({.source_ = setup_.addresses_.destination_, .destination_ = setup_.addresses_.source_},
                                    PeersFields(fields), payload);

            return block_.on_input({.segment_ = arriving.segment(), .now_ = now}, sender_);
        }

        //  The same, carrying the stream's bytes from 'position'.

        step ReceiveStream(const tcp_segment_fields &fields, size_t position, size_t length, stack_time now = START)
        {
            const byte_buffer<tcp_segment::MAX_PAYLOAD> text = Stream<tcp_segment::MAX_PAYLOAD>(position, length);

            return Receive(fields, text.view(), now);
        }

        //  A send as the stack gives it, CLOSED once the connection closed, and what the stack's next poll does with it.

        tcp_connection_block::send_result Send(byte_view data, stack_time now = START)
        {
            if (block_.status().state_ == tcp_state::CLOSED)
            {
                return minstd::unexpected(tcp_connection_result_code::CLOSED);
            }

            const tcp_connection_block::send_result taken = block_.write(data);

            block_.send_written(now, sender_);

            return taken;
        }

        //  Queues the stream's bytes from 'position'.

        tcp_connection_block::send_result Send(size_t position, size_t length, stack_time now = START)
        {
            const byte_buffer<SEND_BUFFER> bytes = Stream(position, length);

            return Send(bytes.view(), now);
        }

        //  A read as the stack gives it, CLOSED once the connection failed, and the window it offers after.

        tcp_connection_block::receive_result Read()
        {
            const tcp_ending ending = block_.status().ending_;

            if ((ending != tcp_ending::OPEN) && (ending != tcp_ending::CLOSED))
            {
                return minstd::unexpected(tcp_connection_result_code::CLOSED);
            }

            const tcp_connection_block::receive_result bytes = block_.read();

            block_.offer_window(sender_);

            return bytes;
        }

        step Accept(const sent_segment &syn, stack_time now = START)
        {
            const Arriving arriving(syn);

            return block_.accept(arriving.segment(), now, sender_);
        }

    private:
        ConnectionBuffers<> buffers_;
        tcp_connection_block block_;
        tcp_connection_setup setup_;
        recording_sender sender_;
        size_t taken_ = 0;

        tcp_segment_fields PeersFields(tcp_segment_fields fields) const
        {
            fields.ports_ = {.source_ = setup_.ports_.destination_, .destination_ = setup_.ports_.source_};

            return fields;
        }
    };

    void CheckSegment(const sent_segment &sent, uint32_t sequence, tcp_control control, uint32_t acknowledgment = 0)
    {
        CHECK_EQUAL(sequence, sent.fields_.sequence_.value());
        CHECK_TRUE(sent.fields_.control_ == control);

        if (control.ack_)
        {
            CHECK_EQUAL(acknowledgment, sent.fields_.acknowledgment_.value());
        }
    }

    void CheckState(const End &end, State state, Ending ending = Ending::OPEN)
    {
        CHECK_EQUAL(static_cast<int>(state), static_cast<int>(end.status().state_));
        CHECK_EQUAL(static_cast<int>(ending), static_cast<int>(end.status().ending_));
    }

    void CheckCode(Code expected, Code actual)
    {
        CHECK_EQUAL(static_cast<int>(expected), static_cast<int>(actual));
    }

    //  Gives every segment 'from' sent that the test hasn't taken to 'to'.

    void Deliver(End &from, End &to, stack_time now = START)
    {
        while (!from.Quiet())
        {
            (void)to.Receive(from.Take(), now);
        }
    }

    //  Runs out the ACK 'end' delayed for what it received at 'received', and gives it.

    const sent_segment &DelayedAck(End &end, stack_time received = START)
    {
        const stack_time due = received + network_stack_limits::TCP_DELAYED_ACK;

        CHECK_TRUE(end.Quiet());
        CHECK_TRUE(end.block().next_deadline() == due);
        (void)end.block().on_deadline(due, end.sender());

        return end.Take();
    }

    //  Delivers each way, with no ACK delayed, until 'from' has sent everything it can.

    void Transfer(End &from, End &to)
    {
        while (!from.Quiet())
        {
            Deliver(from, to);
            (void)to.block().on_deadline(START + network_stack_limits::TCP_DELAYED_ACK, to.sender());
            Deliver(to, from);
        }
    }

    tcp_connection_setup NoDelay(tcp_connection_setup setup)
    {
        setup.no_delay_ = true;

        return setup;
    }

    void Open(End &active, End &passive)
    {
        active.block().connect(START, active.sender());
        passive.Accept(active.Take());
        Deliver(passive, active);
        Deliver(active, passive);
    }

    //  Opens 'end' to a peer the test makes up, which offers 'window'.

    void OpenToAPeer(End &end, uint16_t window, minstd::optional<uint16_t> mss = MSS)
    {
        end.block().connect(START, end.sender());
        end.Take();
        end.Receive({.sequence_ = tcp_sequence(300), .acknowledgment_ = tcp_sequence(101), .control_ = {.ack_ = true, .syn_ = true},
                     .window_ = window, .mss_ = mss});
        end.Take();
    }

    //  Reads everything 'end' has received, which must be the stream from 'position' for 'length' bytes.

    void CheckRead(End &end, size_t position, size_t length)
    {
        size_t read = 0;

        for (tcp_connection_block::receive_result bytes = end.Read(); bytes.has_value();
             bytes = end.Read())
        {
            const byte_buffer<network_stack_limits::MAX_TCP_READ> expected = Stream<network_stack_limits::MAX_TCP_READ>(position + read, bytes.value().length());

            CHECK_TRUE(equal_bytes(bytes.value(), expected.view()));
            read += bytes.value().length();
        }

        CHECK_EQUAL(length, read);
    }

    //  Runs the retransmission timer out.

    step Expire(End &end)
    {
        return end.block().on_deadline(end.block().next_deadline(), end.sender());
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(TcpOpeningTests)
    {
        End a{A_SETUP};
        End b{B_SETUP};
    };
#pragma GCC diagnostic pop

    TEST(TcpOpeningTests, AnIpv6ConnectionKeepsItsAddresses)
    {
        tcp_connection_setup setup = A_SETUP;

        setup.addresses_ = IPV6_ADDRESSES;

        End ipv6(setup);

        ipv6.block().connect(START, ipv6.sender());

        CHECK_TRUE(ipv6.Take().addresses_ == setup.addresses_);
        CHECK_TRUE(ipv6.status().endpoints_.local_.ip_address_ == setup.addresses_.source_);
        CHECK_TRUE(ipv6.status().endpoints_.remote_.ip_address_ == setup.addresses_.destination_);
    }

    TEST(TcpOpeningTests, TheThreeWayHandshake)
    {
        CheckState(a, State::CLOSED);

        check_step(a.block().connect(START, a.sender()), delivery::ACCEPTED, minstd::nullopt);
        CheckState(a, State::SYN_SENT);

        const sent_segment &syn = a.Take();

        CheckSegment(syn, 100, {.syn_ = true});
        CHECK_TRUE(syn.fields_.mss_ == MSS);
        CHECK_EQUAL(RECEIVE_BUFFER, static_cast<size_t>(syn.fields_.window_));
        CHECK_TRUE(syn.addresses_.source_ == HOST);
        CHECK_TRUE(syn.addresses_.destination_ == PEER);
        CHECK_EQUAL(A_PORT, syn.fields_.ports_.source_);
        CHECK_EQUAL(B_PORT, syn.fields_.ports_.destination_);

        check_step(b.Accept(syn), delivery::ACCEPTED, minstd::nullopt);
        CheckState(b, State::SYN_RECEIVED);
        CHECK_TRUE(b.status().passive_);

        const sent_segment &syn_ack = b.Take();

        CheckSegment(syn_ack, 300, {.ack_ = true, .syn_ = true}, 101);
        CHECK_TRUE(syn_ack.fields_.mss_ == MSS);

        check_step(a.Receive(syn_ack), delivery::ACCEPTED, completion_event::CONNECTED);
        CheckState(a, State::ESTABLISHED);
        CHECK_FALSE(a.status().passive_);

        const sent_segment &ack = a.Take();

        CheckSegment(ack, 101, {.ack_ = true}, 301);
        CHECK_FALSE(ack.fields_.mss_.has_value());

        check_step(b.Receive(ack), delivery::ACCEPTED, completion_event::CONNECTED);
        CheckState(b, State::ESTABLISHED);
        CHECK_TRUE(a.Quiet());
        CHECK_TRUE(b.Quiet());
    }

    TEST(TcpOpeningTests, SimultaneousOpen)
    {
        //  Each SYN-ACK repeats a SYN the other end already has, so each is answered with an ACK, which completes the
        //      other end's handshake.

        a.block().connect(START, a.sender());
        b.block().connect(START, b.sender());

        check_step(b.Receive(a.Take()), delivery::ACCEPTED, minstd::nullopt);
        CheckState(b, State::SYN_RECEIVED);
        check_step(a.Receive(b.Take()), delivery::ACCEPTED, minstd::nullopt);
        CheckState(a, State::SYN_RECEIVED);

        const sent_segment &a_syn_ack = a.Take();
        const sent_segment &b_syn_ack = b.Take();

        CheckSegment(a_syn_ack, 100, {.ack_ = true, .syn_ = true}, 301);
        CheckSegment(b_syn_ack, 300, {.ack_ = true, .syn_ = true}, 101);

        check_step(b.Receive(a_syn_ack), delivery::ACCEPTED, minstd::nullopt);
        check_step(a.Receive(b_syn_ack), delivery::ACCEPTED, minstd::nullopt);

        const sent_segment &a_ack = a.Take();
        const sent_segment &b_ack = b.Take();

        CheckSegment(a_ack, 101, {.ack_ = true}, 301);
        CheckSegment(b_ack, 301, {.ack_ = true}, 101);

        check_step(b.Receive(a_ack), delivery::ACCEPTED, completion_event::CONNECTED);
        check_step(a.Receive(b_ack), delivery::ACCEPTED, completion_event::CONNECTED);
        CheckState(a, State::ESTABLISHED);
        CheckState(b, State::ESTABLISHED);
        CHECK_FALSE(a.status().passive_);
        CHECK_FALSE(b.status().passive_);
        CHECK_TRUE(a.Quiet());
        CHECK_TRUE(b.Quiet());
    }

    TEST(TcpOpeningTests, RecoveryFromAnOldDuplicateSyn)
    {
        a.block().connect(START, a.sender());

        const sent_segment &syn = a.Take();

        //  An old SYN reaches B's listener first, and A resets the SYN-ACK that answers it.

        const sent_segment old_syn = {.addresses_ = syn.addresses_,
                                      .fields_ = {.ports_ = syn.fields_.ports_, .sequence_ = tcp_sequence(90), .control_ = {.syn_ = true}}};

        b.Accept(old_syn);
        CheckSegment(b.Take(), 300, {.ack_ = true, .syn_ = true}, 91);

        check_step(a.Receive(b.sender().segments_[0]), delivery::ACCEPTED, minstd::nullopt);
        CheckState(a, State::SYN_SENT);

        const sent_segment &reset = a.Take();

        CheckSegment(reset, 91, {.rst_ = true});

        //  B's half-open connection goes quietly, as if it had never been.

        check_step(b.Receive(reset), delivery::ACCEPTED, completion_event::SETTLED, Counter::TCP_RESETS_RECEIVED);
        CheckState(b, State::CLOSED, Ending::RESET);
        CHECK_TRUE(b.Quiet());

        //  A's own SYN reaches the listener next, which opens a new connection.

        End fresh(B_SETUP);

        fresh.Accept(syn);
        check_step(a.Receive(fresh.Take()), delivery::ACCEPTED, completion_event::CONNECTED);
        check_step(fresh.Receive(a.Take()), delivery::ACCEPTED, completion_event::CONNECTED);
        CheckState(a, State::ESTABLISHED);
        CheckState(fresh, State::ESTABLISHED);
    }

    TEST(TcpOpeningTests, ARstThatAcknowledgesTheSynRefusesTheConnection)
    {
        a.block().connect(START, a.sender());
        a.Take();

        //  Without an ACK, or acknowledging something else, it could be from anyone, and is dropped unanswered.

        check_step(a.Receive({.sequence_ = tcp_sequence(0), .control_ = {.rst_ = true}}), delivery::ACCEPTED, minstd::nullopt);
        check_step(a.Receive({.acknowledgment_ = tcp_sequence(100), .control_ = {.ack_ = true, .rst_ = true}}), delivery::ACCEPTED,
                   minstd::nullopt);
        check_step(a.Receive({.acknowledgment_ = tcp_sequence(102), .control_ = {.ack_ = true, .rst_ = true}}), delivery::ACCEPTED,
                   minstd::nullopt);
        CheckState(a, State::SYN_SENT);
        CHECK_TRUE(a.Quiet());

        check_step(a.Receive({.acknowledgment_ = tcp_sequence(101), .control_ = {.ack_ = true, .rst_ = true}}), delivery::ACCEPTED,
                   completion_event::SETTLED, Counter::TCP_RESETS_RECEIVED);
        CheckState(a, State::CLOSED, Ending::REFUSED);
        CHECK_TRUE(a.Quiet());
    }

    TEST(TcpOpeningTests, SynSentAnswersOnlyAnAckOfSomethingElse)
    {
        a.block().connect(START, a.sender());
        a.Take();

        //  An ACK of anything but the SYN is from an old connection, and is reset at the number it acknowledged.

        for (const uint32_t acknowledged : {100U, 102U, 99U, 5000U})
        {
            check_step(a.Receive({.acknowledgment_ = tcp_sequence(acknowledged), .control_ = {.ack_ = true}}), delivery::ACCEPTED, minstd::nullopt);
            CheckSegment(a.Take(), acknowledged, {.rst_ = true});
        }

        //  The right ACK without a SYN, or no control bits at all, are dropped.

        check_step(a.Receive({.acknowledgment_ = tcp_sequence(101), .control_ = {.ack_ = true}}), delivery::ACCEPTED, minstd::nullopt);
        check_step(a.Receive({.sequence_ = tcp_sequence(300)}), delivery::ACCEPTED, minstd::nullopt);
        CheckState(a, State::SYN_SENT);
        CHECK_TRUE(a.Quiet());
    }

    TEST(TcpOpeningTests, SynReceivedResetsAnAckOfSomethingElse)
    {
        a.block().connect(START, a.sender());
        b.Accept(a.Take());
        b.Take();

        for (const uint32_t acknowledged : {300U, 302U, 5000U})
        {
            check_step(b.Receive({.sequence_ = tcp_sequence(101), .acknowledgment_ = tcp_sequence(acknowledged), .control_ = {.ack_ = true}}),
                       delivery::ACCEPTED, minstd::nullopt);
            CheckSegment(b.Take(), acknowledged, {.rst_ = true});
        }

        CheckState(b, State::SYN_RECEIVED);
    }

    TEST(TcpOpeningTests, ARstInSynReceivedRefusesOnlyAnActiveOpen)
    {
        //  B opened passively, so its connection just goes; A opened actively, so its was refused (RFC 9293 MUST-11).

        a.block().connect(START, a.sender());
        b.Accept(a.Take());
        b.Take();

        check_step(b.Receive({.sequence_ = tcp_sequence(101), .control_ = {.rst_ = true}}), delivery::ACCEPTED, completion_event::SETTLED,
                   Counter::TCP_RESETS_RECEIVED);
        CheckState(b, State::CLOSED, Ending::RESET);

        End c(B_SETUP);

        c.block().connect(START, c.sender());
        c.Take();
        c.Receive({.sequence_ = tcp_sequence(100), .control_ = {.syn_ = true}});
        CheckState(c, State::SYN_RECEIVED);

        check_step(c.Receive({.sequence_ = tcp_sequence(101), .control_ = {.rst_ = true}}), delivery::ACCEPTED, completion_event::SETTLED,
                   Counter::TCP_RESETS_RECEIVED);
        CheckState(c, State::CLOSED, Ending::REFUSED);
    }

    TEST(TcpOpeningTests, ANewSynInSynReceivedEndsAPassiveOpen)
    {
        a.block().connect(START, a.sender());
        b.Accept(a.Take());
        b.Take();

        //  A new SYN in the window: the listener should answer it, so B's half-open connection goes.

        check_step(b.Receive({.sequence_ = tcp_sequence(101), .control_ = {.syn_ = true}}), delivery::ACCEPTED, completion_event::SETTLED);
        CheckState(b, State::CLOSED, Ending::RESET);
        CHECK_TRUE(b.Quiet());

        //  The same SYN again lies before the window, and is answered with an ACK.

        End c(B_SETUP);

        c.Accept(a.sender().segments_[0]);
        c.Take();
        check_step(c.Receive(a.sender().segments_[0]), delivery::ACCEPTED, minstd::nullopt);
        CheckSegment(c.Take(), 301, {.ack_ = true}, 101);
        CheckState(c, State::SYN_RECEIVED);
    }

    TEST(TcpOpeningTests, TheSendMssIsThePeersOfferWithinWhatThePathCarries)
    {
        struct
        {
            minstd::optional<uint16_t> offered_;
            uint16_t path_mss_;
            uint16_t expected_;
        } cases[] = {
            {1000, 1460, 1000},
            {1460, 1200, 1200},
            {minstd::nullopt, 1460, 536},       //  RFC 9293 MUST-15
            {minstd::nullopt, 500, 500},
            {10, 1460, 64},
        };

        for (const auto &mss : cases)
        {
            tcp_connection_setup setup = A_SETUP;

            setup.path_mss_ = mss.path_mss_;

            End active(setup);

            active.block().connect(START, active.sender());
            active.Receive({.sequence_ = tcp_sequence(300), .acknowledgment_ = tcp_sequence(101), .control_ = {.ack_ = true, .syn_ = true},
                            .window_ = 1000, .mss_ = mss.offered_});
            CHECK_EQUAL(mss.expected_, active.status().send_mss_);

            End passive(setup);

            passive.block().accept(Arriving({.source_ = PEER, .destination_ = HOST},
                                            {.ports_ = {.source_ = B_PORT, .destination_ = A_PORT}, .sequence_ = tcp_sequence(300),
                                             .control_ = {.syn_ = true}, .mss_ = mss.offered_})
                                       .segment(),
                                   START, passive.sender());
            CHECK_EQUAL(mss.expected_, passive.status().send_mss_);
        }
    }

    TEST(TcpOpeningTests, AnIpv6PeerThatOffersNoMssTakesWhatEveryLinkCarries)
    {
        tcp_connection_setup setup = A_SETUP;

        setup.addresses_ = IPV6_ADDRESSES;

        End ipv6(setup);

        CHECK_EQUAL(1220, ipv6.status().send_mss_);
        OpenToAPeer(ipv6, 1000, minstd::nullopt);
        CHECK_EQUAL(1220, ipv6.status().send_mss_);

        //  And is taken to send segments of that size: shorter ones aren't full, however many come.

        uint32_t taken = 0;

        for (const uint32_t length : {700U, 690U, 680U, 1220U})
        {
            CHECK_TRUE(ipv6.Quiet());
            ipv6.ReceiveStream({.sequence_ = tcp_sequence(301 + taken), .acknowledgment_ = tcp_sequence(101), .control_ = {.ack_ = true}, .window_ = 1000}, taken, length);
            taken += length;
        }

        CheckSegment(ipv6.Take(), 101, {.ack_ = true}, 301 + taken);
    }

    TEST(TcpOpeningTests, AClosedConnectionRefusesWhatArrives)
    {
        check_step(a.Receive({.sequence_ = tcp_sequence(300), .control_ = {.syn_ = true}}), delivery::REFUSED, minstd::nullopt);

        a.block().connect(START, a.sender());
        a.Take();
        a.Receive({.acknowledgment_ = tcp_sequence(101), .control_ = {.ack_ = true, .rst_ = true}});

        check_step(a.Receive({.sequence_ = tcp_sequence(300), .acknowledgment_ = tcp_sequence(101), .control_ = {.ack_ = true}}),
                   delivery::REFUSED, minstd::nullopt);
        CHECK_TRUE(a.Quiet());
    }
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(TcpDataTests)
    {
        End a{A_SETUP};
        End b{B_SETUP};
    };
#pragma GCC diagnostic pop

    TEST(TcpDataTests, DataFlowsEachWayAndIsAcknowledged)
    {
        Open(a, b);

        const byte_buffer<16> hello = Stream<16>(0, 5);
        const tcp_connection_block::send_result sent = a.Send(hello.view());

        CHECK_EQUAL(5U, sent.value());
        CHECK_EQUAL(5U, a.status().queued_);

        const sent_segment &data = a.Take();

        CheckSegment(data, 101, {.ack_ = true, .psh_ = true}, 301);
        CHECK_TRUE(equal_bytes(data.payload_.view(), hello.view()));

        check_step(b.Receive(data), delivery::ACCEPTED, completion_event::RECEIVED);
        CHECK_EQUAL(5U, b.status().readable_);

        const sent_segment &ack = DelayedAck(b);

        CheckSegment(ack, 301, {.ack_ = true}, 106);
        CHECK_EQUAL(RECEIVE_BUFFER - 5, static_cast<size_t>(ack.fields_.window_));

        //  An ACK that carries nothing isn't answered.

        check_step(a.Receive(ack), delivery::ACCEPTED, minstd::nullopt);
        CHECK_EQUAL(0U, a.status().queued_);
        CHECK_TRUE(a.Quiet());

        CheckRead(b, 0, 5);
        CheckCode(Code::EMPTY, b.Read().result_code());
        CHECK_EQUAL(0U, b.status().readable_);
        CHECK_TRUE(b.Quiet());

        CHECK_EQUAL(3U, b.Send(0, 3).value());
        check_step(a.Receive(b.Take()), delivery::ACCEPTED, completion_event::RECEIVED);
        CheckSegment(DelayedAck(a), 106, {.ack_ = true}, 304);
        CheckRead(a, 0, 3);
    }

    TEST(TcpDataTests, SegmentsAreAtMostTheSendMss)
    {
        tcp_connection_setup setup = NoDelay(A_SETUP);      //  the last segment doesn't wait for the ACKs

        setup.path_mss_ = 1000;

        End small(setup);

        Open(small, b);
        CHECK_EQUAL(2500U, small.Send(0, 2500).value());

        const uint32_t sequences[] = {101, 1101, 2101};
        const size_t lengths[] = {1000, 1000, 500};

        for (size_t i = 0; i < 3; i++)
        {
            const sent_segment &data = small.Take();

            CheckSegment(data, sequences[i], {.ack_ = true, .psh_ = (i == 2)}, 301);
            CHECK_EQUAL(lengths[i], data.payload_.length());

            //  RECEIVED only when the first bytes become readable.

            check_step(b.Receive(data), delivery::ACCEPTED, (i == 0) ? minstd::optional(completion_event::RECEIVED) : minstd::nullopt);

            if (i == 1)
            {
                CheckSegment(b.Take(), 301, {.ack_ = true}, 2101);
            }
        }

        CheckSegment(DelayedAck(b), 301, {.ack_ = true}, 2601);

        CHECK_TRUE(small.Quiet());
        CheckRead(b, 0, 2500);
    }

    TEST(TcpDataTests, TheSenderStaysWithinThePeersWindow)
    {
        OpenToAPeer(a, 1000);

        CHECK_EQUAL(4000U, a.Send(0, 4000).value());
        CheckSegment(a.Take(), 101, {.ack_ = true}, 301);
        CHECK_TRUE(a.Quiet());

        //  The window moves on with each ACK, though less than a full segment waits while something is unacknowledged
        //      (Nagle), and a closed window stops the sender.

        a.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(601), .control_ = {.ack_ = true}, .window_ = 1000});
        CHECK_TRUE(a.Quiet());

        a.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(1101), .control_ = {.ack_ = true}, .window_ = 1000});
        CheckSegment(a.Take(), 1101, {.ack_ = true}, 301);
        CHECK_EQUAL(1000U, a.sender().segments_[a.sender().segments_sent_ - 1].payload_.length());

        a.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(2101), .control_ = {.ack_ = true}, .window_ = 0});
        CHECK_TRUE(a.Quiet());
        CHECK_EQUAL(2000U, a.status().queued_);

        a.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(2101), .control_ = {.ack_ = true}, .window_ = 5000});

        const sent_segment &first = a.Take();

        CheckSegment(first, 2101, {.ack_ = true}, 301);
        CHECK_EQUAL(1460U, first.payload_.length());
        CHECK_TRUE(a.Quiet());

        a.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(3561), .control_ = {.ack_ = true}, .window_ = 5000});

        const sent_segment &last = a.Take();

        CheckSegment(last, 3561, {.ack_ = true, .psh_ = true}, 301);
        CHECK_EQUAL(540U, last.payload_.length());
        CHECK_TRUE(a.Quiet());
    }

    TEST(TcpDataTests, AnOlderSegmentDoesNotChangeTheWindow)
    {
        OpenToAPeer(a, 1000);
        CHECK_EQUAL(3000U, a.Send(0, 3000).value());
        a.Take();

        a.ReceiveStream({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(101), .control_ = {.ack_ = true}, .window_ = 1000}, 0, 10);
        CheckSegment(DelayedAck(a), 1101, {.ack_ = true}, 311);
        a.ReceiveStream({.sequence_ = tcp_sequence(311), .acknowledgment_ = tcp_sequence(1101), .control_ = {.ack_ = true}, .window_ = 0}, 10, 10);
        CheckSegment(DelayedAck(a), 1101, {.ack_ = true}, 321);

        //  This overlaps what has arrived, but was sent before the last: its text is new, its window old.

        a.ReceiveStream({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(1101), .control_ = {.ack_ = true}, .window_ = 4000}, 0, 30);
        CheckSegment(DelayedAck(a), 1101, {.ack_ = true}, 331);
        CHECK_TRUE(a.Quiet());

        a.Receive({.sequence_ = tcp_sequence(331), .acknowledgment_ = tcp_sequence(1101), .control_ = {.ack_ = true}, .window_ = 4000});
        CHECK_EQUAL(1460U, a.Take().payload_.length());
        CHECK_TRUE(a.Quiet());
        a.Receive({.sequence_ = tcp_sequence(331), .acknowledgment_ = tcp_sequence(2561), .control_ = {.ack_ = true}, .window_ = 4000});
        CHECK_EQUAL(540U, a.Take().payload_.length());
        CHECK_TRUE(a.Quiet());
        CheckRead(a, 0, 30);
    }

    TEST(TcpDataTests, SendTakesWhatFitsInTheBuffer)
    {
        OpenToAPeer(a, 0);

        CHECK_EQUAL(10000U, a.Send(0, 10000).value());
        CHECK_EQUAL(SEND_BUFFER - 10000, a.Send(0, 10000).value());
        CheckCode(Code::FULL, a.Send(0, 1).result_code());
        CHECK_EQUAL(0U, a.Send(byte_view()).value());
        CHECK_EQUAL(SEND_BUFFER, a.status().queued_);
        CHECK_TRUE(a.Quiet());
    }

    TEST(TcpDataTests, DataQueuedDuringTheHandshakeIsSentWithItsAck)
    {
        //  A's SYN and B's SYN-ACK carry nothing, and the ACK that completes A's handshake carries A's data.

        a.block().connect(START, a.sender());
        CHECK_EQUAL(100U, a.Send(0, 100).value());
        CHECK_EQUAL(0U, a.Take().payload_.length());
        CHECK_TRUE(a.Quiet());

        b.Accept(a.sender().segments_[0]);
        CHECK_EQUAL(50U, b.Send(0, 50).value());
        CHECK_EQUAL(0U, b.sender().segments_[0].payload_.length());

        check_step(a.Receive(b.Take()), delivery::ACCEPTED, completion_event::CONNECTED);

        const sent_segment &data = a.Take();

        CheckSegment(data, 101, {.ack_ = true, .psh_ = true}, 301);
        CHECK_EQUAL(100U, data.payload_.length());
        CHECK_TRUE(a.Quiet());

        //  B reports CONNECTED with the data readable, and its own data acknowledges it.

        check_step(b.Receive(data), delivery::ACCEPTED, completion_event::CONNECTED);
        CHECK_EQUAL(100U, b.status().readable_);

        const sent_segment &reply = b.Take();

        CheckSegment(reply, 301, {.ack_ = true, .psh_ = true}, 201);
        CHECK_EQUAL(50U, reply.payload_.length());
        CHECK_TRUE(b.Quiet());
        CheckRead(b, 0, 100);
    }

    TEST(TcpDataTests, OnlyNewTextIsTaken)
    {
        Open(a, b);
        CHECK_EQUAL(10U, a.Send(0, 10).value());
        Deliver(a, b);
        DelayedAck(b);

        //  It repeats 4 bytes and brings 6.

        check_step(b.ReceiveStream({.sequence_ = tcp_sequence(107), .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true}}, 6, 10),
                   delivery::ACCEPTED, minstd::nullopt);
        CheckSegment(DelayedAck(b), 301, {.ack_ = true}, 117);

        //  Nothing new: it lies before the window, and is answered with an ACK.

        check_step(b.ReceiveStream({.sequence_ = tcp_sequence(101), .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true}}, 0, 10),
                   delivery::ACCEPTED, minstd::nullopt);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 117);
        CHECK_TRUE(b.Quiet());
        CheckRead(b, 0, 16);
    }

    TEST(TcpDataTests, TextPastAGapIsKeptUntilTheGapFills)
    {
        Open(a, b);

        check_step(b.ReceiveStream({.sequence_ = tcp_sequence(111), .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true}}, 10, 10),
                   delivery::ACCEPTED, minstd::nullopt, Counter::TCP_OUT_OF_ORDER);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 101);
        CHECK_EQUAL(0U, b.status().readable_);
        CHECK_TRUE(b.Quiet());

        check_step(b.ReceiveStream({.sequence_ = tcp_sequence(101), .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true}}, 0, 10),
                   delivery::ACCEPTED, completion_event::RECEIVED);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 121);
        CHECK_EQUAL(20U, b.status().readable_);
        CheckRead(b, 0, 20);
    }

    TEST(TcpDataTests, AnOpenWindowTakesWhatOverlapsIt)
    {
        Open(a, b);

        const uint32_t window_end = 101 + RECEIVE_BUFFER;

        //  An empty segment must start in the window or at its right edge, and isn't answered when it does.

        for (const uint32_t sequence : {101U, window_end - 1, window_end})
        {
            check_step(b.Receive({.sequence_ = tcp_sequence(sequence), .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true}}),
                       delivery::ACCEPTED, minstd::nullopt);
            CHECK_TRUE(b.Quiet());
        }

        stack_time now = START;

        for (const uint32_t sequence : {100U, window_end + 1})
        {
            check_step(b.Receive({.sequence_ = tcp_sequence(sequence), .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true}}, byte_view(), now),
                       delivery::ACCEPTED, minstd::nullopt);
            now += network_stack_limits::TCP_CHALLENGE_ACK_INTERVAL;
            CheckSegment(b.Take(), 301, {.ack_ = true}, 101);
        }

        //  Text must start or end in it.

        b.ReceiveStream({.sequence_ = tcp_sequence(81), .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true}}, 0, 20);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 101);
        CHECK_EQUAL(0U, b.status().readable_);

        b.ReceiveStream({.sequence_ = tcp_sequence(81), .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true}}, 0, 21);
        CheckSegment(DelayedAck(b), 301, {.ack_ = true}, 102);
        CHECK_EQUAL(1U, b.status().readable_);

        check_step(b.ReceiveStream({.sequence_ = tcp_sequence(window_end - 1), .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true}}, 0, 5),
                   delivery::ACCEPTED, minstd::nullopt, Counter::TCP_OUT_OF_ORDER);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 102);
        CHECK_TRUE(b.Quiet());
    }

    TEST(TcpDataTests, AFullBufferClosesTheWindowUntilARead)
    {
        Open(a, b);
        CHECK_EQUAL(SEND_BUFFER, a.Send(0, SEND_BUFFER).value());
        Transfer(a, b);
        CHECK_EQUAL(0U, a.status().queued_);
        CHECK_EQUAL(0U, b.sender().segments_[b.sender().segments_sent_ - 1].fields_.window_);

        //  With the window closed, only an empty segment at RCV.NXT is acceptable.

        const tcp_sequence next = tcp_sequence(101 + RECEIVE_BUFFER);

        b.Receive({.sequence_ = next, .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true}});
        CHECK_TRUE(b.Quiet());

        b.Receive({.sequence_ = next + 1, .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true}});
        CheckSegment(b.Take(), 301, {.ack_ = true}, next.value());

        b.ReceiveStream({.sequence_ = next, .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true}}, 0, 1);
        CheckSegment(b.Take(), 301, {.ack_ = true}, next.value());
        CHECK_EQUAL(RECEIVE_BUFFER, b.status().readable_);

        //  The read that opens it, by letting go of what the one before gave, tells A, as does one that doubles the window
        //      A knows of; the next doesn't need to.

        CHECK_EQUAL(network_stack_limits::MAX_TCP_READ, b.Read().value().length());
        CHECK_TRUE(b.Quiet());

        for (const size_t window : {network_stack_limits::MAX_TCP_READ, 2 * network_stack_limits::MAX_TCP_READ})
        {
            CHECK_EQUAL(network_stack_limits::MAX_TCP_READ, b.Read().value().length());

            const sent_segment &update = b.Take();

            CheckSegment(update, 301, {.ack_ = true}, next.value());
            CHECK_EQUAL(window, static_cast<size_t>(update.fields_.window_));
        }

        CHECK_EQUAL(network_stack_limits::MAX_TCP_READ, b.Read().value().length());
        CHECK_TRUE(b.Quiet());
    }

    TEST(TcpDataTests, AnAckOfWhatWasNotSentIsAnsweredAndItsSegmentDropped)
    {
        Open(a, b);

        b.ReceiveStream({.sequence_ = tcp_sequence(101), .acknowledgment_ = tcp_sequence(302), .control_ = {.ack_ = true}}, 0, 10);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 101);
        CHECK_EQUAL(0U, b.status().readable_);
        CHECK_TRUE(b.Quiet());
    }

    TEST(TcpDataTests, AnOlderAckChangesNothingButItsTextIsTaken)
    {
        OpenToAPeer(a, 1000);
        CHECK_EQUAL(100U, a.Send(0, 100).value());
        a.Take();
        a.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(151), .control_ = {.ack_ = true}, .window_ = 1000});
        CHECK_EQUAL(50U, a.status().queued_);

        check_step(a.ReceiveStream({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(121), .control_ = {.ack_ = true}, .window_ = 0}, 0, 10),
                   delivery::ACCEPTED, completion_event::RECEIVED);
        CHECK_EQUAL(50U, a.status().queued_);
        CHECK_EQUAL(10U, a.status().readable_);
        CheckSegment(DelayedAck(a), 201, {.ack_ = true}, 311);
        CHECK_TRUE(a.Quiet());
    }

    TEST(TcpDataTests, AConnectionThatFailedHasNothingToReadOrSend)
    {
        CheckCode(Code::CLOSED, a.Send(0, 10).result_code());
        CheckCode(Code::EMPTY, a.Read().result_code());

        Open(a, b);
        CHECK_EQUAL(10U, a.Send(0, 10).value());
        Deliver(a, b);

        b.Receive({.sequence_ = tcp_sequence(111), .control_ = {.rst_ = true}});
        CHECK_EQUAL(10U, b.status().readable_);
        CheckCode(Code::CLOSED, b.Read().result_code());
        CheckCode(Code::CLOSED, b.Send(0, 10).result_code());
    }
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(TcpRfc5961Tests)
    {
        End a{A_SETUP};
        End b{B_SETUP};

        void setup() override
        {
            Open(a, b);
        }
    };
#pragma GCC diagnostic pop

    TEST(TcpRfc5961Tests, ARstResetsOnlyAtRcvNxt)
    {
        //  In the window, but not at RCV.NXT: a peer that sent it answers the challenge ACK with a RST at RCV.NXT.

        check_step(b.Receive({.sequence_ = tcp_sequence(102), .control_ = {.rst_ = true}}), delivery::ACCEPTED, minstd::nullopt,
                   Counter::TCP_CHALLENGE_ACKS);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 101);
        CheckState(b, State::ESTABLISHED);

        //  Outside the window, it is dropped unanswered.

        for (const uint32_t sequence : {100U, static_cast<uint32_t>(101 + RECEIVE_BUFFER)})
        {
            check_step(b.Receive({.sequence_ = tcp_sequence(sequence), .control_ = {.rst_ = true}}), delivery::ACCEPTED, minstd::nullopt);
        }

        CHECK_TRUE(b.Quiet());
        CheckState(b, State::ESTABLISHED);

        check_step(b.Receive({.sequence_ = tcp_sequence(101), .control_ = {.rst_ = true}}), delivery::ACCEPTED, completion_event::SETTLED,
                   Counter::TCP_RESETS_RECEIVED);
        CheckState(b, State::CLOSED, Ending::RESET);
    }

    TEST(TcpRfc5961Tests, ASynInASynchronizedStateIsChallenged)
    {
        check_step(b.Receive({.sequence_ = tcp_sequence(201), .control_ = {.syn_ = true}}), delivery::ACCEPTED, minstd::nullopt,
                   Counter::TCP_CHALLENGE_ACKS);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 101);

        //  Outside the window, the acceptability test answers it.

        check_step(b.Receive({.sequence_ = tcp_sequence(50), .control_ = {.syn_ = true}}), delivery::ACCEPTED, minstd::nullopt);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 101);
        CheckState(b, State::ESTABLISHED);

        //  An active open in SYN-RECEIVED is synchronized too.

        End c(A_SETUP);

        c.block().connect(START, c.sender());
        c.Take();
        c.Receive({.sequence_ = tcp_sequence(300), .control_ = {.syn_ = true}});
        c.Take();

        check_step(c.Receive({.sequence_ = tcp_sequence(305), .control_ = {.syn_ = true}}), delivery::ACCEPTED, minstd::nullopt,
                   Counter::TCP_CHALLENGE_ACKS);
        CheckSegment(c.Take(), 101, {.ack_ = true}, 301);
        CheckState(c, State::SYN_RECEIVED);
    }

    TEST(TcpRfc5961Tests, ChallengeAcksAreRateLimited)
    {
        const stack_time next = START + network_stack_limits::TCP_CHALLENGE_ACK_INTERVAL;

        b.Receive({.sequence_ = tcp_sequence(102), .control_ = {.rst_ = true}}, byte_view(), START);
        b.Take();

        check_step(b.Receive({.sequence_ = tcp_sequence(102), .control_ = {.syn_ = true}}, byte_view(), next - milliseconds(1)),
                   delivery::ACCEPTED, minstd::nullopt);
        CHECK_TRUE(b.Quiet());

        check_step(b.Receive({.sequence_ = tcp_sequence(103), .control_ = {.rst_ = true}}, byte_view(), next), delivery::ACCEPTED,
                   minstd::nullopt, Counter::TCP_CHALLENGE_ACKS);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 101);
        CheckState(b, State::ESTABLISHED);
    }

    TEST(TcpRfc5961Tests, AnAckOutOfRangeIsChallengedAndItsSegmentDropped)
    {
        //  B has sent nothing since its SYN.  A offered its whole buffer, then shrank its window: the range runs from the
        //      most it offered.

        b.Receive({.sequence_ = tcp_sequence(101), .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true}, .window_ = 1000});
        CHECK_TRUE(b.Quiet());

        const uint32_t oldest = 301U - static_cast<uint32_t>(RECEIVE_BUFFER);     //  before 0: sequence numbers wrap
        const stack_time next = START + network_stack_limits::TCP_CHALLENGE_ACK_INTERVAL;

        check_step(b.ReceiveStream({.sequence_ = tcp_sequence(101), .acknowledgment_ = tcp_sequence(302), .control_ = {.ack_ = true}}, 0, 10),
                   delivery::ACCEPTED, minstd::nullopt, Counter::TCP_CHALLENGE_ACKS);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 101);

        check_step(b.ReceiveStream({.sequence_ = tcp_sequence(101), .acknowledgment_ = tcp_sequence(oldest - 1), .control_ = {.ack_ = true}},
                                   0, 10, next),
                   delivery::ACCEPTED, minstd::nullopt, Counter::TCP_CHALLENGE_ACKS);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 101);
        CHECK_EQUAL(0U, b.status().readable_);

        //  An old ACK within the range is a duplicate: the segment's text is still taken.

        check_step(b.ReceiveStream({.sequence_ = tcp_sequence(101), .acknowledgment_ = tcp_sequence(oldest), .control_ = {.ack_ = true}}, 0, 10,
                                   next),
                   delivery::ACCEPTED, completion_event::RECEIVED);
        CheckSegment(DelayedAck(b, next), 301, {.ack_ = true}, 111);
        CheckRead(b, 0, 10);
    }

    TEST(TcpRfc5961Tests, HalfOpenConnectionDiscovery)
    {
        //  A crashed with its connection to B open.  B has sent up to 300 and received up to 100.

        tcp_connection_setup crashed = A_SETUP;
        tcp_connection_setup peer = B_SETUP;

        crashed.initial_sequence_ = tcp_sequence(99);
        peer.initial_sequence_ = tcp_sequence(299);

        End old_a(crashed);
        End half_open(peer);

        Open(old_a, half_open);

        //  A restarts and connects again from the same port.  Its SYN lands in B's window, and is challenged.

        tcp_connection_setup restarted = A_SETUP;

        restarted.initial_sequence_ = tcp_sequence(400);

        End new_a(restarted);

        new_a.block().connect(START, new_a.sender());

        const sent_segment &syn = new_a.Take();

        CheckSegment(syn, 400, {.syn_ = true});
        check_step(half_open.Receive(syn), delivery::ACCEPTED, minstd::nullopt, Counter::TCP_CHALLENGE_ACKS);

        const sent_segment &challenge = half_open.Take();

        CheckSegment(challenge, 300, {.ack_ = true}, 100);

        //  The challenge doesn't acknowledge A's SYN, so A resets it, exactly at B's RCV.NXT.

        check_step(new_a.Receive(challenge), delivery::ACCEPTED, minstd::nullopt);

        const sent_segment &reset = new_a.Take();

        CheckSegment(reset, 100, {.rst_ = true});
        check_step(half_open.Receive(reset), delivery::ACCEPTED, completion_event::SETTLED, Counter::TCP_RESETS_RECEIVED);
        CheckState(half_open, State::CLOSED, Ending::RESET);
        CheckState(new_a, State::SYN_SENT);
    }
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(TcpClosingTests)
    {
        End a{A_SETUP};
        End b{B_SETUP};
    };
#pragma GCC diagnostic pop

    TEST(TcpClosingTests, NormalClose)
    {
        Open(a, b);

        CHECK_TRUE(a.block().shutdown(START, a.sender()).has_value());
        CheckState(a, State::FIN_WAIT_1);

        const sent_segment &a_fin = a.Take();

        CheckSegment(a_fin, 101, {.ack_ = true, .fin_ = true}, 301);

        //  B's application learns that A has finished, and can still send.

        check_step(b.Receive(a_fin), delivery::ACCEPTED, completion_event::RECEIVED);
        CheckState(b, State::CLOSE_WAIT);
        CheckCode(Code::END, b.Read().result_code());

        const sent_segment &b_ack = b.Take();

        CheckSegment(b_ack, 301, {.ack_ = true}, 102);
        check_step(a.Receive(b_ack), delivery::ACCEPTED, minstd::nullopt);
        CheckState(a, State::FIN_WAIT_2);

        CHECK_TRUE(b.block().shutdown(START, b.sender()).has_value());
        CheckState(b, State::LAST_ACK);

        const sent_segment &b_fin = b.Take();

        CheckSegment(b_fin, 301, {.ack_ = true, .fin_ = true}, 102);

        //  A has ended, and waits in TIME-WAIT in case its ACK is lost.

        const stack_time later = START + milliseconds(500);

        check_step(a.Receive(b_fin, later), delivery::ACCEPTED, completion_event::SETTLED);
        CheckState(a, State::TIME_WAIT, Ending::CLOSED);
        CHECK_TRUE(a.block().next_deadline() == later + network_stack_limits::TCP_TIME_WAIT);

        const sent_segment &a_ack = a.Take();

        CheckSegment(a_ack, 102, {.ack_ = true}, 302);
        check_step(b.Receive(a_ack), delivery::ACCEPTED, completion_event::SETTLED);
        CheckState(b, State::CLOSED, Ending::CLOSED);
        CHECK_TRUE(b.block().next_deadline() == NO_DEADLINE);

        check_step(a.block().on_deadline(a.block().next_deadline() - milliseconds(1), a.sender()), delivery::ACCEPTED, minstd::nullopt);
        CheckState(a, State::TIME_WAIT, Ending::CLOSED);
        check_step(a.block().on_deadline(a.block().next_deadline(), a.sender()), delivery::ACCEPTED, minstd::nullopt);
        CheckState(a, State::CLOSED, Ending::CLOSED);
        CHECK_TRUE(a.block().next_deadline() == NO_DEADLINE);
        CHECK_TRUE(a.Quiet());
        CHECK_TRUE(b.Quiet());
    }

    TEST(TcpClosingTests, SimultaneousClose)
    {
        Open(a, b);
        CHECK_TRUE(a.block().shutdown(START, a.sender()).has_value());
        CHECK_TRUE(b.block().shutdown(START, b.sender()).has_value());

        const sent_segment &a_fin = a.Take();
        const sent_segment &b_fin = b.Take();

        CheckSegment(a_fin, 101, {.ack_ = true, .fin_ = true}, 301);
        CheckSegment(b_fin, 301, {.ack_ = true, .fin_ = true}, 101);

        //  Each FIN arrives before the ACK of the other.

        check_step(b.Receive(a_fin), delivery::ACCEPTED, completion_event::RECEIVED);
        check_step(a.Receive(b_fin), delivery::ACCEPTED, completion_event::RECEIVED);
        CheckState(a, State::CLOSING);
        CheckState(b, State::CLOSING);

        const sent_segment &a_ack = a.Take();
        const sent_segment &b_ack = b.Take();

        CheckSegment(a_ack, 102, {.ack_ = true}, 302);
        CheckSegment(b_ack, 302, {.ack_ = true}, 102);

        check_step(b.Receive(a_ack), delivery::ACCEPTED, completion_event::SETTLED);
        check_step(a.Receive(b_ack), delivery::ACCEPTED, completion_event::SETTLED);
        CheckState(a, State::TIME_WAIT, Ending::CLOSED);
        CheckState(b, State::TIME_WAIT, Ending::CLOSED);
        CHECK_TRUE(a.Quiet());
        CHECK_TRUE(b.Quiet());
    }

    TEST(TcpClosingTests, TheFinFollowsWhatWasQueued)
    {
        OpenToAPeer(a, 1000);
        CHECK_EQUAL(2500U, a.Send(0, 2500).value());
        a.Take();

        CHECK_TRUE(a.block().shutdown(START, a.sender()).has_value());
        CheckState(a, State::FIN_WAIT_1);
        CHECK_TRUE(a.Quiet());
        CheckCode(Code::CLOSING, a.Send(0, 10).result_code());
        CheckCode(Code::CLOSING, a.block().shutdown(START, a.sender()).result_code());

        a.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(1101), .control_ = {.ack_ = true}, .window_ = 1000});
        CheckSegment(a.Take(), 1101, {.ack_ = true}, 301);
        CHECK_TRUE(a.Quiet());

        //  The last of the data, then the FIN, which waits for no window.

        a.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(2101), .control_ = {.ack_ = true}, .window_ = 500});

        const sent_segment &last = a.Take();

        CheckSegment(last, 2101, {.ack_ = true, .psh_ = true}, 301);
        CHECK_EQUAL(500U, last.payload_.length());
        CheckSegment(a.Take(), 2601, {.ack_ = true, .fin_ = true}, 301);
        CHECK_TRUE(a.Quiet());

        a.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(2601), .control_ = {.ack_ = true}, .window_ = 1000});
        CheckState(a, State::FIN_WAIT_1);
        a.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(2602), .control_ = {.ack_ = true}, .window_ = 1000});
        CheckState(a, State::FIN_WAIT_2);
        CHECK_EQUAL(0U, a.status().queued_);
        CHECK_TRUE(a.Quiet());
    }

    TEST(TcpClosingTests, WhatWasQueuedStillGoesWhenThePeersFinCrossesOurs)
    {
        OpenToAPeer(a, 1000);
        CHECK_EQUAL(2500U, a.Send(0, 2500).value());
        a.Take();
        CHECK_TRUE(a.block().shutdown(START, a.sender()).has_value());

        check_step(a.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(1101), .control_ = {.ack_ = true, .fin_ = true}, .window_ = 1000}),
                   delivery::ACCEPTED, completion_event::RECEIVED);
        CheckState(a, State::CLOSING);

        const sent_segment &next = a.Take();

        CheckSegment(next, 1101, {.ack_ = true}, 302);
        CHECK_EQUAL(1000U, next.payload_.length());
        CHECK_TRUE(a.Quiet());

        a.Receive({.sequence_ = tcp_sequence(302), .acknowledgment_ = tcp_sequence(2101), .control_ = {.ack_ = true}, .window_ = 1000});
        CHECK_EQUAL(500U, a.Take().payload_.length());
        CheckSegment(a.Take(), 2601, {.ack_ = true, .fin_ = true}, 302);
        CHECK_TRUE(a.Quiet());

        check_step(a.Receive({.sequence_ = tcp_sequence(302), .acknowledgment_ = tcp_sequence(2602), .control_ = {.ack_ = true}, .window_ = 1000}),
                   delivery::ACCEPTED, completion_event::SETTLED);
        CheckState(a, State::TIME_WAIT, Ending::CLOSED);
    }

    TEST(TcpClosingTests, AHalfClosedConnectionStillReceives)
    {
        Open(a, b);
        CHECK_TRUE(a.block().shutdown(START, a.sender()).has_value());
        Deliver(a, b);
        Deliver(b, a);
        CheckState(a, State::FIN_WAIT_2);

        CHECK_EQUAL(100U, b.Send(0, 100).value());
        CHECK_TRUE(b.block().shutdown(START, b.sender()).has_value());

        //  B's data, then its FIN: A settles, and still has the data to read before the end.

        check_step(a.Receive(b.Take()), delivery::ACCEPTED, completion_event::RECEIVED);
        check_step(a.Receive(b.Take()), delivery::ACCEPTED, completion_event::SETTLED);
        CheckState(a, State::TIME_WAIT, Ending::CLOSED);
        CheckRead(a, 0, 100);
        CheckCode(Code::END, a.Read().result_code());

        Deliver(a, b);
        CheckState(b, State::CLOSED, Ending::CLOSED);
    }

    TEST(TcpClosingTests, OnlyAFinThatFollowsEverythingBeforeItIsTaken)
    {
        Open(a, b);

        //  Past a gap.

        check_step(b.Receive({.sequence_ = tcp_sequence(111), .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true, .fin_ = true}}),
                   delivery::ACCEPTED, minstd::nullopt);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 101);
        CheckState(b, State::ESTABLISHED);

        //  After text the window cut off.

        const size_t room = RECEIVE_BUFFER - 10;

        CHECK_EQUAL(room, a.Send(0, room).value());
        Transfer(a, b);

        check_step(b.ReceiveStream({.sequence_ = tcp_sequence(static_cast<uint32_t>(101 + room)), .acknowledgment_ = tcp_sequence(301),
                                    .control_ = {.ack_ = true, .fin_ = true}},
                                   room, 20),
                   delivery::ACCEPTED, minstd::nullopt);
        CheckSegment(b.Take(), 301, {.ack_ = true}, static_cast<uint32_t>(111 + room));
        CheckState(b, State::ESTABLISHED);

        //  At RCV.NXT, once a read has opened the window: a closed one takes no FIN.

        CHECK_TRUE(b.Read().has_value());
        CHECK_TRUE(b.Read().has_value());
        b.Take();
        check_step(b.Receive({.sequence_ = tcp_sequence(static_cast<uint32_t>(111 + room)), .acknowledgment_ = tcp_sequence(301),
                              .control_ = {.ack_ = true, .fin_ = true}}),
                   delivery::ACCEPTED, minstd::nullopt);
        CheckSegment(b.Take(), 301, {.ack_ = true}, static_cast<uint32_t>(112 + room));
        CheckState(b, State::CLOSE_WAIT);
    }

    TEST(TcpClosingTests, TimeWaitAnswersARepeatedFinAndClosesOnARst)
    {
        Open(a, b);
        CHECK_TRUE(a.block().shutdown(START, a.sender()).has_value());
        Deliver(a, b);
        Deliver(b, a);
        CHECK_TRUE(b.block().shutdown(START, b.sender()).has_value());

        const sent_segment &b_fin = b.Take();

        a.Receive(b_fin);
        a.Take();
        CheckState(a, State::TIME_WAIT, Ending::CLOSED);

        //  The ACK was lost: B sends its FIN again, and A answers it and starts its wait again.

        const stack_time later = START + milliseconds(10000);

        check_step(a.Receive(b_fin, later), delivery::ACCEPTED, minstd::nullopt);
        CheckSegment(a.Take(), 102, {.ack_ = true}, 302);
        CHECK_TRUE(a.block().next_deadline() == later + network_stack_limits::TCP_TIME_WAIT);

        //  It has already settled, so a RST ends it quietly (RFC 9293 3.10.7.4).

        check_step(a.Receive({.sequence_ = tcp_sequence(302), .control_ = {.rst_ = true}}), delivery::ACCEPTED, minstd::nullopt,
                   Counter::TCP_RESETS_RECEIVED);
        CheckState(a, State::CLOSED, Ending::CLOSED);
        CHECK_TRUE(a.Quiet());
    }

    TEST(TcpClosingTests, ShutdownBeforeTheHandshakeFinishes)
    {
        //  In SYN-SENT, the connection just ends.

        a.block().connect(START, a.sender());
        a.Take();
        CHECK_TRUE(a.block().shutdown(START, a.sender()).has_value());
        CheckState(a, State::CLOSED, Ending::CLOSED);
        CheckCode(Code::CLOSED, a.Send(0, 10).result_code());
        CheckCode(Code::CLOSED, a.block().shutdown(START, a.sender()).result_code());
        CHECK_TRUE(a.Quiet());

        //  In SYN-RECEIVED, the FIN follows the handshake.

        End active(A_SETUP);

        active.block().connect(START, active.sender());
        b.Accept(active.Take());
        b.Take();
        CHECK_TRUE(b.block().shutdown(START, b.sender()).has_value());
        CheckState(b, State::SYN_RECEIVED);
        CHECK_TRUE(b.Quiet());

        check_step(b.Receive({.sequence_ = tcp_sequence(101), .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true}, .window_ = 1000}),
                   delivery::ACCEPTED, completion_event::CONNECTED);
        CheckState(b, State::FIN_WAIT_1);
        CheckSegment(b.Take(), 301, {.ack_ = true, .fin_ = true}, 101);
    }

    TEST(TcpClosingTests, ASynAckMayCarryAFin)
    {
        a.block().connect(START, a.sender());
        a.Take();

        check_step(a.Receive({.sequence_ = tcp_sequence(300), .acknowledgment_ = tcp_sequence(101), .control_ = {.ack_ = true, .syn_ = true, .fin_ = true},
                              .window_ = 1000}),
                   delivery::ACCEPTED, completion_event::CONNECTED);
        CheckState(a, State::CLOSE_WAIT);
        CheckSegment(a.Take(), 101, {.ack_ = true}, 302);
        CheckCode(Code::END, a.Read().result_code());
    }

    TEST(TcpClosingTests, StatusNamesTheEndpointsAndWhetherThePeerHasFinished)
    {
        Open(a, b);

        CHECK_TRUE(a.status().endpoints_ ==
                   (tcp_endpoints{.local_ = {.ip_address_ = HOST, .port_ = A_PORT}, .remote_ = {.ip_address_ = PEER, .port_ = B_PORT}}));
        CHECK_TRUE(b.status().endpoints_ ==
                   (tcp_endpoints{.local_ = {.ip_address_ = PEER, .port_ = B_PORT}, .remote_ = {.ip_address_ = HOST, .port_ = A_PORT}}));
        CHECK_FALSE(b.status().peer_finished_);

        CHECK_TRUE(a.block().shutdown(START, a.sender()).has_value());
        Deliver(a, b);

        CHECK_TRUE(b.status().peer_finished_);
        CHECK_FALSE(a.status().peer_finished_);
    }

    TEST(TcpClosingTests, LosingItsAddressEndsAConnectionWithoutAWord)
    {
        Open(a, b);
        a.ReceiveStream({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(101), .control_ = {.ack_ = true}, .window_ = 10000}, 0, 10);
        CHECK_EQUAL(10U, a.status().readable_);     //  its ACK is never sent

        check_step(a.block().lose_address(), delivery::ACCEPTED, completion_event::SETTLED);
        CheckState(a, State::CLOSED, Ending::ADDRESS_LOST);
        CHECK_TRUE(a.Quiet());
        CHECK_TRUE(a.block().next_deadline() == NO_DEADLINE);
        CheckCode(Code::CLOSED, a.Read().result_code());

        //  Once ended, or in TIME-WAIT, nothing changes.

        check_step(a.block().lose_address(), delivery::ACCEPTED, minstd::nullopt);
        CheckState(a, State::CLOSED, Ending::ADDRESS_LOST);

        End c(A_SETUP);
        End d(B_SETUP);

        Open(c, d);
        CHECK_TRUE(c.block().shutdown(START, c.sender()).has_value());
        Deliver(c, d);
        Deliver(d, c);
        CHECK_TRUE(d.block().shutdown(START, d.sender()).has_value());
        Deliver(d, c);
        CheckState(c, State::TIME_WAIT, Ending::CLOSED);

        check_step(c.block().lose_address(), delivery::ACCEPTED, minstd::nullopt);
        CheckState(c, State::TIME_WAIT, Ending::CLOSED);
    }

    TEST(TcpClosingTests, TimeWaitsEntryHoldsTheNextSequenceNumbersEachWay)
    {
        Open(a, b);
        CHECK_EQUAL(10U, a.Send(0, 10).value());
        Deliver(a, b);
        CHECK_TRUE(a.block().shutdown(START, a.sender()).has_value());
        Deliver(a, b);
        Deliver(b, a);
        CHECK_TRUE(b.block().shutdown(START, b.sender()).has_value());

        const stack_time later = START + milliseconds(700);

        Deliver(b, a, later);
        CheckState(a, State::TIME_WAIT, Ending::CLOSED);

        //  A sent 10 bytes and a FIN after its SYN; B sent only its FIN.

        const tcp_time_wait_entry entry = a.block().time_wait_entry(2);

        CHECK_EQUAL(2U, entry.link_);

        CHECK_TRUE(entry.endpoints_ == a.status().endpoints_);
        CHECK_EQUAL(112U, entry.snd_nxt_.value());
        CHECK_EQUAL(302U, entry.rcv_nxt_.value());
        CHECK_TRUE(entry.expires_ == later + network_stack_limits::TCP_TIME_WAIT);
    }

    TEST(TcpClosingTests, AbortSendsARstOnlyWhereThePeerExpectsOne)
    {
        //  Synchronized, with the peer still to hear from this end: a RST at SND.NXT.

        Open(a, b);
        a.block().abort(a.sender());
        CheckSegment(a.Take(), 101, {.rst_ = true});
        CheckState(a, State::CLOSED, Ending::ABORTED);
        CheckCode(Code::CLOSED, a.Read().result_code());

        //  In SYN-SENT, LAST-ACK and TIME-WAIT it just ends; TIME-WAIT had already ended CLOSED.

        End connecting(A_SETUP);

        connecting.block().connect(START, connecting.sender());
        connecting.Take();
        connecting.block().abort(connecting.sender());
        CheckState(connecting, State::CLOSED, Ending::ABORTED);
        CHECK_TRUE(connecting.Quiet());

        End c(A_SETUP);
        End d(B_SETUP);

        Open(c, d);
        CHECK_TRUE(c.block().shutdown(START, c.sender()).has_value());
        Deliver(c, d);
        Deliver(d, c);
        CHECK_TRUE(d.block().shutdown(START, d.sender()).has_value());
        CheckState(d, State::LAST_ACK);
        Deliver(d, c);
        CheckState(c, State::TIME_WAIT, Ending::CLOSED);
        c.Take();

        d.block().abort(d.sender());
        CheckState(d, State::CLOSED, Ending::ABORTED);
        c.block().abort(c.sender());
        CheckState(c, State::CLOSED, Ending::CLOSED);
        CHECK_TRUE(c.Quiet());
        CHECK_TRUE(d.Quiet());

        //  Once closed, nothing.

        c.block().abort(c.sender());
        CheckState(c, State::CLOSED, Ending::CLOSED);
        CHECK_TRUE(c.Quiet());
    }
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(TcpRetransmissionTests)
    {
        End a{A_SETUP};
        End b{B_SETUP};
    };
#pragma GCC diagnostic pop

    TEST(TcpRetransmissionTests, TheRtoStartsAtOneSecondAndDoublesUpToAMinute)
    {
        a.block().connect(START, a.sender());
        a.Take();
        CHECK_TRUE(a.block().next_deadline() == START + milliseconds(1000));

        check_step(a.block().on_deadline(START + milliseconds(999), a.sender()), delivery::ACCEPTED, minstd::nullopt);
        CHECK_TRUE(a.Quiet());

        //  The application hears of it once, on the R1th retransmission, and IP gets negative advice from then on.  The
        //      eighth would be past the SYN's R2.

        milliseconds rto(1000);
        stack_time now = START;

        for (uint32_t retransmission = 1; retransmission <= 7; retransmission++)
        {
            now += rto;
            rto = (2 * rto < milliseconds(60000)) ? 2 * rto : milliseconds(60000);

            const step resent = a.block().on_deadline(now, a.sender());

            check_step(resent, delivery::ACCEPTED,
                       (retransmission == network_stack_limits::TCP_R1) ? minstd::optional(completion_event::ERROR_REPORTED) : minstd::nullopt,
                       Counter::TCP_RETRANSMITTED);
            CHECK_EQUAL(retransmission >= network_stack_limits::TCP_R1, resent.negative_advice_);
            CheckSegment(a.Take(), 100, {.syn_ = true});
            CHECK_TRUE(a.Quiet());
            CHECK_TRUE(a.block().next_deadline() == now + rto);
        }

        CHECK_TRUE(a.block().take_error().value().reason_ == tcp_error_reason::RETRANSMITTING);
        CheckCode(Code::EMPTY, a.block().take_error().result_code());
    }

    TEST(TcpRetransmissionTests, ASynIsSentForThreeMinutesWhateverR2Is)
    {
        tcp_connection_setup impatient = A_SETUP;

        impatient.give_up_after_ = milliseconds(10000);

        End c(impatient);

        c.block().connect(START, c.sender());

        //  Retransmitted after 1, 3, 7, 15, 31, 63 and 123 seconds; at 183 it gives up.

        uint32_t retransmissions = 0;

        while (c.block().next_deadline() < START + network_stack_limits::TCP_SYN_R2)
        {
            check_step(Expire(c), delivery::ACCEPTED,
                       (++retransmissions == network_stack_limits::TCP_R1) ? minstd::optional(completion_event::ERROR_REPORTED) : minstd::nullopt,
                       Counter::TCP_RETRANSMITTED);
        }

        CHECK_EQUAL(7U, retransmissions);
        CHECK_TRUE(c.block().next_deadline() == START + milliseconds(183000));
        check_step(Expire(c), delivery::ACCEPTED, completion_event::SETTLED, Counter::TCP_TIMEOUTS);
        CheckState(c, State::CLOSED, Ending::TIMED_OUT);
        CHECK_TRUE(c.block().next_deadline() == NO_DEADLINE);
    }

    TEST(TcpRetransmissionTests, DataGivesUpAfterR2WithNothingNewAcknowledged)
    {
        for (const milliseconds r2 : {network_stack_limits::TCP_R2, milliseconds(20000)})
        {
            tcp_connection_setup setup = A_SETUP;

            setup.give_up_after_ = r2;

            End c(setup);
            End d(B_SETUP);

            Open(c, d);
            CHECK_EQUAL(100U, c.Send(0, 100).value());

            stack_time last = START;

            while (c.block().next_deadline() < START + r2)
            {
                last = c.block().next_deadline();
                Expire(c);
            }

            //  Sent at 0, then at 1, 3, 7, 15, 31 and 63 seconds for 100 s, and up to 15 for 20 s.

            CHECK_TRUE(last == START + milliseconds((r2 == network_stack_limits::TCP_R2) ? 63000 : 15000));
            check_step(Expire(c), delivery::ACCEPTED, completion_event::SETTLED, Counter::TCP_TIMEOUTS);
            CheckState(c, State::CLOSED, Ending::TIMED_OUT);
        }
    }

    TEST(TcpRetransmissionTests, TheOldestUnacknowledgedSegmentIsSentAgain)
    {
        tcp_connection_setup setup = A_SETUP;

        setup.path_mss_ = 1000;

        End c(setup);

        OpenToAPeer(c, 10000);
        CHECK_EQUAL(3000U, c.Send(0, 3000).value());
        c.Take();
        c.Take();
        c.Take();

        //  An ACK of the first segment restarts the timer for the rest.

        const stack_time acknowledged = START + milliseconds(100);

        c.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(1101), .control_ = {.ack_ = true}, .window_ = 10000}, byte_view(),
                  acknowledged);
        CHECK_TRUE(c.block().next_deadline() == acknowledged + milliseconds(1000));

        //  One segment, of the send MSS, though more is unacknowledged.

        check_step(Expire(c), delivery::ACCEPTED, minstd::nullopt, Counter::TCP_RETRANSMITTED);

        const sent_segment &again = c.Take();

        CheckSegment(again, 1101, {.ack_ = true}, 301);
        CHECK_EQUAL(1000U, again.payload_.length());
        CHECK_TRUE(c.Quiet());

        //  The count toward R1 starts again with each ACK of something new.

        Expire(c);
        c.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(2101), .control_ = {.ack_ = true}, .window_ = 10000}, byte_view(),
                  START + milliseconds(5000));
        check_step(Expire(c), delivery::ACCEPTED, minstd::nullopt, Counter::TCP_RETRANSMITTED);
        check_step(Expire(c), delivery::ACCEPTED, minstd::nullopt, Counter::TCP_RETRANSMITTED);
        CheckSegment(c.Take(), 1101, {.ack_ = true}, 301);
        CheckSegment(c.Take(), 2101, {.ack_ = true, .psh_ = true}, 301);       //  all that is left
        CheckSegment(c.Take(), 2101, {.ack_ = true, .psh_ = true}, 301);

        //  Once everything is acknowledged, the timer stops.

        c.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(3101), .control_ = {.ack_ = true}, .window_ = 10000}, byte_view(),
                  START + milliseconds(20000));
        CHECK_TRUE(c.block().next_deadline() == NO_DEADLINE);
    }

    TEST(TcpRetransmissionTests, ASynAckAndAFinAreSentAgain)
    {
        a.block().connect(START, a.sender());
        b.Accept(a.Take());
        b.Take();

        check_step(Expire(b), delivery::ACCEPTED, minstd::nullopt, Counter::TCP_RETRANSMITTED);
        CheckSegment(b.Take(), 300, {.ack_ = true, .syn_ = true}, 101);

        a.Receive(b.sender().segments_[0]);
        Deliver(a, b);
        CheckState(b, State::ESTABLISHED);

        CHECK_TRUE(b.block().shutdown(START, b.sender()).has_value());
        b.Take();
        check_step(Expire(b), delivery::ACCEPTED, minstd::nullopt, Counter::TCP_RETRANSMITTED);
        CheckSegment(b.Take(), 301, {.ack_ = true, .fin_ = true}, 101);
        CHECK_TRUE(b.Quiet());
    }

    TEST(TcpRetransmissionTests, SamplesSetTheRtoAsRfc6298Says)
    {
        //  The SYN-ACK comes after 400 ms: SRTT 400, RTTVAR 200, so the RTO is 400 + 4 * 200.

        a.block().connect(START, a.sender());
        a.Take();

        stack_time now = START + milliseconds(400);

        a.Receive({.sequence_ = tcp_sequence(300), .acknowledgment_ = tcp_sequence(101), .control_ = {.ack_ = true, .syn_ = true}, .window_ = 10000},
                  byte_view(), now);
        a.Take();

        //  Then 600 ms: RTTVAR 3/4 * 200 + 1/4 * 200, SRTT 7/8 * 400 + 1/8 * 600.  Then 10 s.

        struct
        {
            milliseconds rtt_;
            milliseconds rto_;          //  before this sample
        } samples[] = {{milliseconds(600), milliseconds(1200)}, {milliseconds(10000), milliseconds(425 + 4 * 200)}};

        uint32_t sent = 101;

        for (const auto &sample : samples)
        {
            CHECK_EQUAL(10U, a.Send(0, 10, now).value());
            a.Take();
            CHECK_TRUE(a.block().next_deadline() == now + sample.rto_);

            now += sample.rtt_;
            sent += 10;
            a.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(sent), .control_ = {.ack_ = true}, .window_ = 10000},
                      byte_view(), now);
        }

        //  RTTVAR (3 * 200 + 9575) / 4, SRTT (7 * 425 + 10000) / 8.

        CHECK_EQUAL(10U, a.Send(0, 10, now).value());
        CHECK_TRUE(a.block().next_deadline() == now + milliseconds(1621 + 4 * 2543));

        //  A short round trip gives at least TCP_MIN_RTO.

        End c(A_SETUP);
        End d(B_SETUP);

        Open(c, d);
        CHECK_EQUAL(10U, c.Send(0, 10).value());
        CHECK_TRUE(c.block().next_deadline() == START + network_stack_limits::TCP_MIN_RTO);
    }

    TEST(TcpRetransmissionTests, OnlyOneSegmentIsTimedAtATime)
    {
        //  The handshake takes 2 s: SRTT 2000, RTTVAR 1000.  Nagle would hold the second segment.

        End quick(NoDelay(A_SETUP));

        quick.block().connect(START, quick.sender());
        quick.Take();

        const stack_time sent = START + milliseconds(2000);

        quick.Receive({.sequence_ = tcp_sequence(300), .acknowledgment_ = tcp_sequence(101), .control_ = {.ack_ = true, .syn_ = true}, .window_ = 10000},
                  byte_view(), sent);
        quick.Take();

        //  The first segment is timed, and the second, sent while it is, isn't.  An ACK of both 2 s after the first is a
        //      sample of 2 s, not 1: RTTVAR 3/4 * 1000, and the RTO 2000 + 4 * 750.

        CHECK_EQUAL(10U, quick.Send(0, 10, sent).value());
        CHECK_EQUAL(10U, quick.Send(10, 10, sent + milliseconds(1000)).value());

        const stack_time acknowledged = sent + milliseconds(2000);

        quick.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(121), .control_ = {.ack_ = true}, .window_ = 10000}, byte_view(),
                  acknowledged);
        CHECK_EQUAL(10U, quick.Send(20, 10, acknowledged).value());
        CHECK_TRUE(quick.block().next_deadline() == acknowledged + milliseconds(5000));
    }

    TEST(TcpRetransmissionTests, ARetransmittedSegmentIsNotSampled)
    {
        Open(a, b);
        CHECK_EQUAL(10U, a.Send(0, 10).value());
        check_step(Expire(a), delivery::ACCEPTED, minstd::nullopt, Counter::TCP_RETRANSMITTED);

        //  The ACK might answer either copy, so it says nothing about the round trip: the backed-off RTO stays.

        const stack_time now = START + milliseconds(1500);

        a.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(111), .control_ = {.ack_ = true}, .window_ = 10000}, byte_view(), now);
        CHECK_EQUAL(10U, a.Send(0, 10, now).value());
        CHECK_TRUE(a.block().next_deadline() == now + milliseconds(2000));
    }

    TEST(TcpRetransmissionTests, DataAfterASynTimedOutStartsWithAThreeSecondRto)
    {
        a.block().connect(START, a.sender());
        Expire(a);

        const stack_time now = START + milliseconds(1500);

        a.Receive({.sequence_ = tcp_sequence(300), .acknowledgment_ = tcp_sequence(101), .control_ = {.ack_ = true, .syn_ = true}, .window_ = 10000},
                  byte_view(), now);
        CHECK_EQUAL(10U, a.Send(0, 10, now).value());
        CHECK_TRUE(a.block().next_deadline() == now + milliseconds(3000));
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(TcpReceiveWindowTests)
    {
    };
#pragma GCC diagnostic pop

    //  B's segments to A can be 9000 bytes, so B opens its window only by half its buffer.

    TEST(TcpReceiveWindowTests, TheWindowOpensByASegmentOrHalfTheBuffer)
    {
        tcp_connection_setup jumbo_a = A_SETUP;
        tcp_connection_setup jumbo_b = B_SETUP;

        jumbo_a.receive_mss_ = 9000;
        jumbo_b.path_mss_ = 9000;

        End a(jumbo_a);
        End b(jumbo_b);

        Open(a, b);
        CHECK_EQUAL(SEND_BUFFER, a.Send(0, SEND_BUFFER).value());
        Transfer(a, b);

        for (int read = 0; read < 4; read++)
        {
            CHECK_EQUAL(network_stack_limits::MAX_TCP_READ, b.Read().value().length());
            CHECK_TRUE(b.Quiet());
        }

        //  A segment the peer sends now still sees a closed window, and its text isn't taken though there is room.

        const tcp_sequence next = tcp_sequence(101 + RECEIVE_BUFFER);

        b.Receive({.sequence_ = next + 1, .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true}});
        CHECK_EQUAL(0U, b.Take().fields_.window_);
        b.ReceiveStream({.sequence_ = next, .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true}}, 0, 100);
        CheckSegment(b.Take(), 301, {.ack_ = true}, next.value());
        CHECK_EQUAL(RECEIVE_BUFFER - 4 * network_stack_limits::MAX_TCP_READ, b.status().readable_);

        CHECK_EQUAL(network_stack_limits::MAX_TCP_READ, b.Read().value().length());

        const sent_segment &update = b.Take();

        CheckSegment(update, 301, {.ack_ = true}, next.value());
        CHECK_EQUAL(RECEIVE_BUFFER / 2, static_cast<size_t>(update.fields_.window_));
    }

    TEST(TcpReceiveWindowTests, TheRightEdgeOfTheWindowStaysPutAsTextArrives)
    {
        End a{A_SETUP};
        End b{B_SETUP};

        Open(a, b);

        const uint32_t right_edge = 101 + RECEIVE_BUFFER;

        for (size_t position = 0; position < 4 * MSS; position += MSS)
        {
            b.ReceiveStream({.sequence_ = tcp_sequence(101 + static_cast<uint32_t>(position)), .acknowledgment_ = tcp_sequence(301),
                             .control_ = {.ack_ = true}},
                            position, MSS);
        }

        CHECK_EQUAL(4 * MSS, b.status().readable_);

        while (!b.Quiet())
        {
            const sent_segment &ack = b.Take();

            CHECK_EQUAL(right_edge, ack.fields_.acknowledgment_.value() + ack.fields_.window_);
        }

        //  A read moves it right by what the one before took, though A only hears of that with B's next segment.

        CHECK_EQUAL(network_stack_limits::MAX_TCP_READ, b.Read().value().length());
        CHECK_EQUAL(network_stack_limits::MAX_TCP_READ, b.Read().value().length());
        CHECK_TRUE(b.Quiet());
        b.Receive({.sequence_ = tcp_sequence(100), .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true}});

        const sent_segment &ack = b.Take();

        CHECK_EQUAL(right_edge + network_stack_limits::MAX_TCP_READ, ack.fields_.acknowledgment_.value() + ack.fields_.window_);
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(TcpSendingTests)
    {
        End a{A_SETUP};
        End b{B_SETUP};
    };
#pragma GCC diagnostic pop

    TEST(TcpSendingTests, NagleJoinsSmallWritesWhileSomethingIsUnacknowledged)
    {
        Open(a, b);
        CHECK_EQUAL(10U, a.Send(0, 10).value());

        const sent_segment &first = a.Take();

        for (size_t position = 10; position < 40; position += 10)
        {
            CHECK_EQUAL(10U, a.Send(position, 10).value());
        }

        CHECK_TRUE(a.Quiet());
        CHECK_EQUAL(40U, a.status().queued_);

        (void)b.Receive(first);
        (void)a.Receive(DelayedAck(b));

        const sent_segment &joined = a.Take();

        CheckSegment(joined, 111, {.ack_ = true, .psh_ = true}, 301);
        CHECK_EQUAL(30U, joined.payload_.length());
        CHECK_TRUE(a.Quiet());
    }

    TEST(TcpSendingTests, AFullSegmentGoesThoughSomethingIsUnacknowledged)
    {
        Open(a, b);
        CHECK_EQUAL(10U, a.Send(0, 10).value());
        a.Take();
        CHECK_EQUAL(MSS + 10, a.Send(10, MSS + 10).value());

        const sent_segment &full = a.Take();

        CheckSegment(full, 111, {.ack_ = true}, 301);
        CHECK_EQUAL(MSS, full.payload_.length());
        CHECK_TRUE(a.Quiet());
    }

    TEST(TcpSendingTests, WithNagleOffEachWriteGoesAtOnce)
    {
        End quick(NoDelay(A_SETUP));

        Open(quick, b);

        for (size_t position = 0; position < 30; position += 10)
        {
            CHECK_EQUAL(10U, quick.Send(position, 10).value());

            const sent_segment &data = quick.Take();

            CheckSegment(data, 101 + static_cast<uint32_t>(position), {.ack_ = true, .psh_ = true}, 301);
            CHECK_EQUAL(10U, data.payload_.length());
        }
    }

    //  The peer has offered 2000 bytes, so a window under 1000 is too small to send into while more is queued.

    TEST(TcpSendingTests, ASmallWindowWaitsUntilItIsHalfTheLargestOffered)
    {
        OpenToAPeer(a, 2000);
        CHECK_EQUAL(5000U, a.Send(0, 5000).value());
        CHECK_EQUAL(1460U, a.Take().payload_.length());
        CHECK_TRUE(a.Quiet());

        a.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(1561), .control_ = {.ack_ = true}, .window_ = 999});
        CHECK_TRUE(a.Quiet());

        a.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(1561), .control_ = {.ack_ = true}, .window_ = 1000});

        const sent_segment &half = a.Take();

        CheckSegment(half, 1561, {.ack_ = true}, 301);
        CHECK_EQUAL(1000U, half.payload_.length());
        CHECK_TRUE(a.Quiet());

        //  What is left all fits, so it goes once nothing is unacknowledged.

        a.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(2561), .control_ = {.ack_ = true}, .window_ = 2000});
        CHECK_EQUAL(1460U, a.Take().payload_.length());
        CHECK_TRUE(a.Quiet());
        a.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(4021), .control_ = {.ack_ = true}, .window_ = 1100});

        const sent_segment &rest = a.Take();

        CheckSegment(rest, 4021, {.ack_ = true, .psh_ = true}, 301);
        CHECK_EQUAL(1080U, rest.payload_.length());
    }

    TEST(TcpSendingTests, WhatASmallWindowAllowsGoesAfterTheOverrideTimeout)
    {
        OpenToAPeer(a, 4000);
        CHECK_EQUAL(5000U, a.Send(0, 5000).value());
        a.Take();
        a.Take();

        const stack_time acknowledged = START + milliseconds(10);

        a.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(3021), .control_ = {.ack_ = true}, .window_ = 1000}, byte_view(),
                  acknowledged);
        CHECK_TRUE(a.Quiet());

        //  The timer runs from when the window first held something back, not from the latest ACK.

        a.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(3021), .control_ = {.ack_ = true}, .window_ = 1000}, byte_view(),
                  acknowledged + milliseconds(100));
        CHECK_TRUE(a.block().next_deadline() == acknowledged + network_stack_limits::TCP_SWS_OVERRIDE);
        check_step(a.block().on_deadline(acknowledged + network_stack_limits::TCP_SWS_OVERRIDE - milliseconds(1), a.sender()), delivery::ACCEPTED,
                   minstd::nullopt);
        CHECK_TRUE(a.Quiet());

        const stack_time overridden = acknowledged + network_stack_limits::TCP_SWS_OVERRIDE;

        check_step(a.block().on_deadline(overridden, a.sender()), delivery::ACCEPTED, minstd::nullopt);

        const sent_segment &small = a.Take();

        CheckSegment(small, 3021, {.ack_ = true}, 301);
        CHECK_EQUAL(1000U, small.payload_.length());
        CHECK_TRUE(a.Quiet());
        CHECK_TRUE(a.block().next_deadline() == overridden + milliseconds(1000));
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(TcpDelayedAckTests)
    {
        End a{A_SETUP};
        End b{B_SETUP};

        void setup() override
        {
            Open(a, b);
        }

        step Text(uint32_t sequence, size_t length, stack_time now = START, tcp_control control = {.ack_ = true})
        {
            return b.ReceiveStream({.sequence_ = tcp_sequence(sequence), .acknowledgment_ = tcp_sequence(301), .control_ = control, .window_ = 10000},
                                   sequence - 101, length, now);
        }
    };
#pragma GCC diagnostic pop

    TEST(TcpDelayedAckTests, AnAckWaitsForMoreTextFromTheFirstUnacknowledged)
    {
        const stack_time later = START + milliseconds(100);
        const stack_time due = START + network_stack_limits::TCP_DELAYED_ACK;

        Text(101, 10);
        Text(111, 10, later);
        CHECK_TRUE(b.Quiet());
        CHECK_TRUE(b.block().next_deadline() == due);

        check_step(b.block().on_deadline(due - milliseconds(1), b.sender()), delivery::ACCEPTED, minstd::nullopt);
        CHECK_TRUE(b.Quiet());

        check_step(b.block().on_deadline(due, b.sender()), delivery::ACCEPTED, minstd::nullopt);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 121);
        CHECK_TRUE(b.block().next_deadline() == NO_DEADLINE);
    }

    TEST(TcpDelayedAckTests, TwoFullSegmentsWorthIsAcknowledgedAtOnce)
    {
        Text(101, MSS);
        CHECK_TRUE(b.Quiet());
        Text(101 + MSS, MSS);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 101 + 2 * MSS);
        CHECK_TRUE(b.block().next_deadline() == NO_DEADLINE);

        //  Smaller segments count by their bytes: 1000, 900 and 1100 make more than 2 * 1460.

        const uint32_t next = 101 + 2 * MSS;

        Text(next, 1000);
        Text(next + 1000, 900);
        CHECK_TRUE(b.Quiet());
        Text(next + 1900, 1100);
        CheckSegment(b.Take(), 301, {.ack_ = true}, next + 3000);
    }

    TEST(TcpDelayedAckTests, APeerWhoseSegmentsAreSmallerIsStillAcknowledgedEverySecondOne)
    {
        uint32_t next = 101;

        for (int pairs = 0; pairs < 3; pairs++)
        {
            Text(next, 1400);
            CHECK_TRUE(b.Quiet());
            Text(next + 1400, 1400);
            next += 2800;
            CheckSegment(b.Take(), 301, {.ack_ = true}, next);
        }

        //  The path's MTU falls, which two segments of the same size show.

        Text(next, 1000);
        CHECK_TRUE(b.Quiet());
        Text(next + 1000, 1000);
        CheckSegment(b.Take(), 301, {.ack_ = true}, next + 2000);

        //  What an application writes a little at a time still waits.

        Text(next + 2000, 10);
        Text(next + 2010, 10);
        Text(next + 2020, 10);
        CHECK_TRUE(b.Quiet());
    }

    TEST(TcpDelayedAckTests, AFinTextPastAGapAndTextFillingItAreAcknowledgedAtOnce)
    {
        Text(101, 10);
        CHECK_TRUE(b.Quiet());

        //  The text is kept, and so is the FIN, until what came before them arrives.

        Text(121, 10, START, {.ack_ = true, .fin_ = true});
        CheckSegment(b.Take(), 301, {.ack_ = true}, 111);

        Text(111, 5);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 116);
        CHECK_FALSE(b.status().peer_finished_);
        Text(116, 5);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 132);
        CheckState(b, State::CLOSE_WAIT);
        CheckRead(b, 0, 30);
        CheckCode(Code::END, b.Read().result_code());
    }

    TEST(TcpDelayedAckTests, AFinPastTheWindowIsNotKept)
    {
        constexpr uint32_t WINDOW = RECEIVE_BUFFER;

        //  The last byte before the FIN doesn't fit, so when what does arrives, the FIN is still to come.

        Text(101 + WINDOW - 99, 100, START, {.ack_ = true, .fin_ = true});
        CheckSegment(b.Take(), 301, {.ack_ = true}, 101);

        for (uint32_t next = 101; next < 101 + WINDOW - 99; next += MSS)
        {
            const uint32_t left = 101 + WINDOW - 99 - next;

            Text(next, (left < MSS) ? left : MSS);
        }

        CHECK_EQUAL(WINDOW, b.status().readable_);
        CHECK_FALSE(b.status().peer_finished_);
        CheckState(b, State::ESTABLISHED);
    }

    TEST(TcpDelayedAckTests, TextPartlyPastTheWindowIsAcknowledgedAtOnce)
    {
        uint32_t next = 101;

        for (int segment = 0; segment < 11; segment++)
        {
            Text(next, MSS);
            next += MSS;
        }

        while (!b.Quiet())
        {
            b.Take();
        }

        Text(next, MSS);

        const sent_segment &ack = b.Take();

        CheckSegment(ack, 301, {.ack_ = true}, 101 + static_cast<uint32_t>(RECEIVE_BUFFER));
        CHECK_EQUAL(0U, ack.fields_.window_);
    }

    TEST(TcpDelayedAckTests, DataSentCarriesTheAckThatWasWaiting)
    {
        Text(101, 10);
        CHECK_EQUAL(10U, b.Send(0, 10).value());
        CheckSegment(b.Take(), 301, {.ack_ = true, .psh_ = true}, 111);
        CHECK_TRUE(b.block().next_deadline() == START + milliseconds(1000));
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(TcpZeroWindowTests)
    {
        End a{A_SETUP};
        End b{B_SETUP};

        //  The peer acknowledges 'acknowledged' and offers 'window'.

        void Answer(uint32_t acknowledged, uint16_t window, stack_time now)
        {
            a.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(acknowledged), .control_ = {.ack_ = true}, .window_ = window},
                      byte_view(), now);
        }

        //  What a small window allows, which waits for the override.

        const sent_segment &DelayedSegment(stack_time now)
        {
            (void)a.block().on_deadline(now + network_stack_limits::TCP_SWS_OVERRIDE, a.sender());

            return a.Take();
        }
    };
#pragma GCC diagnostic pop

    TEST(TcpZeroWindowTests, AClosedWindowIsProbedAtLengtheningIntervalsWhileThePeerAnswers)
    {
        OpenToAPeer(a, 0);
        CHECK_EQUAL(100U, a.Send(0, 100).value());
        CHECK_TRUE(a.Quiet());

        //  The first after the RTO, then twice as long each time up to a minute, for longer than R2.

        stack_time due = START + milliseconds(1000);
        milliseconds interval(1000);

        for (int probes = 0; probes < 8; probes++)
        {
            CHECK_TRUE(a.block().next_deadline() == due);
            check_step(a.block().on_deadline(due, a.sender()), delivery::ACCEPTED, minstd::nullopt);

            const sent_segment &probe = a.Take();

            CheckSegment(probe, 100, {.ack_ = true}, 301);
            CHECK_EQUAL(0U, probe.payload_.length());

            Answer(101, 0, due);
            CHECK_TRUE(a.Quiet());
            interval = (2 * interval < network_stack_limits::TCP_MAX_RTO) ? 2 * interval : network_stack_limits::TCP_MAX_RTO;
            due = due + interval;
        }

        CHECK_TRUE(due > START + 2 * network_stack_limits::TCP_R2);
        CheckState(a, State::ESTABLISHED);

        //  Once the peer stops answering, it gives up R2 after it last did.

        const stack_time answered = due - interval;

        check_step(a.block().on_deadline(due, a.sender()), delivery::ACCEPTED, minstd::nullopt);
        a.Take();
        CHECK_TRUE(due + interval >= answered + network_stack_limits::TCP_R2);
        check_step(a.block().on_deadline(due + interval, a.sender()), delivery::ACCEPTED, completion_event::SETTLED, Counter::TCP_TIMEOUTS);
        CheckState(a, State::CLOSED, Ending::TIMED_OUT);
        CHECK_TRUE(a.Quiet());
    }

    //  Else a peer that never takes what is left would keep the connection's slot for good.

    TEST(TcpZeroWindowTests, OnceItsOwnerHasGoneThePeerMustTakeSomethingWithinR2)
    {
        OpenToAPeer(a, 0);
        CHECK_EQUAL(100U, a.Send(0, 100).value());

        //  It answers each probe, taking nothing but once.  Before the owner went, that could go on.

        stack_time abandoned = NO_DEADLINE;
        stack_time taken = NO_DEADLINE;
        stack_time now = START;

        for (int probes = 0; a.status().state_ != State::CLOSED; probes++)
        {
            CHECK_TRUE(probes < 20);
            now = a.block().next_deadline();

            const step stepped = a.block().on_deadline(now, a.sender());

            if (stepped.event_)
            {
                check_step(stepped, delivery::ACCEPTED, completion_event::SETTLED, Counter::TCP_TIMEOUTS);
                break;
            }

            a.Take();

            if ((abandoned == NO_DEADLINE) && (now > START + 2 * network_stack_limits::TCP_R2))
            {
                abandoned = now;
                a.block().abandon(now);
            }

            if ((abandoned != NO_DEADLINE) && (taken == NO_DEADLINE) && (now > abandoned))
            {
                taken = now;
                Answer(101, 10, now);
                CheckSegment(DelayedSegment(now), 101, {.ack_ = true}, 301);
                Answer(111, 0, now);
            }
            else
            {
                Answer((taken == NO_DEADLINE) ? 101 : 111, 0, now);
            }
        }

        CHECK_TRUE(now >= taken + network_stack_limits::TCP_R2);
        CHECK_TRUE(now <= taken + network_stack_limits::TCP_R2 + network_stack_limits::TCP_MAX_RTO);
        CheckState(a, State::CLOSED, Ending::TIMED_OUT);

        //  The peer is still there, so it is told.

        CHECK_TRUE(a.Take().fields_.control_.rst_);
        CHECK_TRUE(a.Quiet());
    }

    TEST(TcpZeroWindowTests, TheFirstProbeWaitsTheRtoAndProbingStopsOnceTheWindowOpens)
    {
        //  The handshake takes 2 s, so the RTO is 2000 + 4 * 1000.

        const stack_time synchronized = START + milliseconds(2000);
        const milliseconds rto(6000);

        a.block().connect(START, a.sender());
        a.Take();
        a.Receive({.sequence_ = tcp_sequence(300), .acknowledgment_ = tcp_sequence(101), .control_ = {.ack_ = true, .syn_ = true}, .mss_ = MSS},
                  byte_view(), synchronized);
        a.Take();
        CHECK_EQUAL(100U, a.Send(0, 100, synchronized).value());
        CHECK_TRUE(a.block().next_deadline() == synchronized + rto);
        Expire(a);
        a.Take();

        const stack_time opened = synchronized + rto + milliseconds(100);

        Answer(101, 1000, opened);

        const sent_segment &data = a.Take();

        CheckSegment(data, 101, {.ack_ = true, .psh_ = true}, 301);
        CHECK_EQUAL(100U, data.payload_.length());
        CHECK_TRUE(a.block().next_deadline() == opened + rto);
    }

    TEST(TcpZeroWindowTests, AWindowThatShrinksStopsNewDataAndTheRestIsSentAgain)
    {
        OpenToAPeer(a, 3000);
        CHECK_EQUAL(3000U, a.Send(0, 3000).value());
        a.Take();
        a.Take();

        //  The peer takes back its window: it acknowledges the first segment and offers nothing.

        Answer(1561, 0, START + milliseconds(100));
        CHECK_TRUE(a.Quiet());
        CHECK_EQUAL(1540U, a.status().queued_);

        //  The second segment, past the window now, is sent again as usual, and while the peer answers, the connection
        //      doesn't time out.

        stack_time now = START;

        for (int retransmissions = 0; retransmissions < 8; retransmissions++)
        {
            now = a.block().next_deadline();
            (void)a.block().on_deadline(now, a.sender());

            const sent_segment &again = a.Take();

            CheckSegment(again, 1561, {.ack_ = true}, 301);
            CHECK_EQUAL(1460U, again.payload_.length());
            Answer(1561, 0, now);
        }

        CHECK_TRUE(now > START + network_stack_limits::TCP_R2);
        CheckState(a, State::ESTABLISHED);
        CHECK_TRUE(a.Quiet());
    }

    TEST(TcpZeroWindowTests, AClosedWindowStillTakesAnAckAndARst)
    {
        Open(a, b);
        CHECK_EQUAL(SEND_BUFFER, a.Send(0, SEND_BUFFER).value());
        Transfer(a, b);
        CHECK_EQUAL(10U, b.Send(0, 10).value());
        b.Take();

        //  At RCV.NXT, its ACK counts and it is answered, though its text can't be taken.

        const tcp_sequence next = tcp_sequence(101 + RECEIVE_BUFFER);

        b.ReceiveStream({.sequence_ = next, .acknowledgment_ = tcp_sequence(311), .control_ = {.ack_ = true}, .window_ = 10000}, 0, 10);
        CHECK_EQUAL(0U, b.status().queued_);
        CHECK_EQUAL(RECEIVE_BUFFER, b.status().readable_);
        CheckSegment(b.Take(), 311, {.ack_ = true}, next.value());
        CHECK_TRUE(b.Quiet());

        check_step(b.Receive({.sequence_ = next, .control_ = {.rst_ = true}}), delivery::ACCEPTED, completion_event::SETTLED,
                   Counter::TCP_RESETS_RECEIVED);
        CheckState(b, State::CLOSED, Ending::RESET);
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(TcpUrgentTests)
    {
        End a{A_SETUP};
        End b{B_SETUP};

        void setup() override
        {
            Open(a, b);
        }

        //  The stream's bytes from 'sequence', urgent up to 'pointer'.

        step Urgent(uint32_t sequence, size_t length, uint16_t pointer)
        {
            return b.ReceiveStream({.sequence_ = tcp_sequence(sequence),
                                    .acknowledgment_ = tcp_sequence(301),
                                    .control_ = {.urg_ = true, .ack_ = true},
                                    .window_ = 10000,
                                    .urgent_pointer_ = pointer},
                                   sequence - 101, length);
        }
    };
#pragma GCC diagnostic pop

    TEST(TcpUrgentTests, UrgentDataIsReadInlineAndStatusSaysHowMuchIsLeft)
    {
        //  The pointer is the sequence number after the urgent data.

        check_step(Urgent(101, 10, 4), delivery::ACCEPTED, completion_event::RECEIVED);
        CHECK_EQUAL(10U, b.status().readable_);
        CHECK_EQUAL(4U, b.status().urgent_);

        //  The FIN takes a sequence number, but isn't read.

        b.Receive({.sequence_ = tcp_sequence(111), .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true, .fin_ = true}, .window_ = 10000});
        CHECK_EQUAL(4U, b.status().urgent_);
        CheckRead(b, 0, 10);
        CHECK_EQUAL(0U, b.status().urgent_);
    }

    TEST(TcpUrgentTests, ASynAckMayCarryUrgentData)
    {
        End c(A_SETUP);

        c.block().connect(START, c.sender());
        c.Take();

        //  The SYN takes 300, so the first 4 bytes, 301 to 304, are urgent.

        c.ReceiveStream({.sequence_ = tcp_sequence(300),
                         .acknowledgment_ = tcp_sequence(101),
                         .control_ = {.urg_ = true, .ack_ = true, .syn_ = true},
                         .window_ = 10000,
                         .urgent_pointer_ = 5,
                         .mss_ = MSS},
                        0, 10);
        CHECK_EQUAL(10U, c.status().readable_);
        CHECK_EQUAL(4U, c.status().urgent_);
    }

    TEST(TcpUrgentTests, ThePointerOnlyMovesOnAndMayBePastWhatHasArrived)
    {
        Urgent(101, 10, 30);
        CHECK_EQUAL(30U, b.status().urgent_);

        Urgent(111, 10, 5);
        CHECK_EQUAL(30U, b.status().urgent_);

        CheckRead(b, 0, 20);
        CHECK_EQUAL(10U, b.status().urgent_);

        Urgent(121, 10, 20);
        CHECK_EQUAL(20U, b.status().urgent_);
        CheckRead(b, 20, 10);
        CHECK_EQUAL(10U, b.status().urgent_);
    }

    TEST(TcpUrgentTests, AClosedWindowStillTakesTheUrgentPointer)
    {
        CHECK_EQUAL(SEND_BUFFER, a.Send(0, SEND_BUFFER).value());
        Transfer(a, b);

        const uint32_t next = 101 + static_cast<uint32_t>(RECEIVE_BUFFER);

        Urgent(next, 10, 5);
        CHECK_EQUAL(RECEIVE_BUFFER + 5, b.status().urgent_);
        CHECK_EQUAL(RECEIVE_BUFFER, b.status().readable_);
    }

    TEST(TcpUrgentTests, UrgentDataAfterThePeersFinIsIgnored)
    {
        b.Receive({.sequence_ = tcp_sequence(101), .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true, .fin_ = true}, .window_ = 10000});
        CheckState(b, State::CLOSE_WAIT);
        Urgent(102, 10, 5);
        CHECK_EQUAL(0U, b.status().urgent_);
        CHECK_EQUAL(0U, b.status().readable_);
    }

    //  'a', open to a peer the test makes up, which offers its whole buffer.

    TEST_BASE(PeerTest)
    {
        static constexpr uint16_t WINDOW = RECEIVE_BUFFER;

        End a;

        explicit PeerTest(const tcp_connection_setup &opened = A_SETUP)
            : a(opened)
        {
        }

        void setup() override
        {
            OpenToAPeer(a, WINDOW);
        }

        //  The peer acknowledges 'acknowledged'.

        step Answer(uint32_t acknowledged, stack_time now = START, uint16_t window = WINDOW)
        {
            return a.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(acknowledged), .control_ = {.ack_ = true}, .window_ = window},
                             byte_view(), now);
        }

        //  Runs the retransmission timer out, and says when that was.

        stack_time TimeOut()
        {
            const stack_time due = a.block().next_deadline();

            check_step(a.block().on_deadline(due, a.sender()), delivery::ACCEPTED, minstd::nullopt, Counter::TCP_RETRANSMITTED);

            return due;
        }

        //  Takes the segments 'a' sent, which must follow on from 'sequence', and says how many there were.

        size_t TakeFrom(uint32_t sequence)
        {
            size_t segments = 0;

            for (; !a.Quiet(); segments++)
            {
                const sent_segment &data = a.Take();

                CHECK_EQUAL(sequence, data.fields_.sequence_.value());
                sequence += static_cast<uint32_t>(data.payload_.length());
            }

            return segments;
        }

        void CheckWindow(uint32_t congestion_window, uint32_t slow_start_threshold)
        {
            CHECK_EQUAL(congestion_window, a.status().congestion_window_);
            CHECK_EQUAL(slow_start_threshold, a.status().slow_start_threshold_);
        }
    };

    //  The same, with a congestion window of three segments, where the initial one would leave the send buffer little to
    //      grow into: its SYN was lost, and two segments have been acknowledged since.

    const tcp_connection_setup EARLIER_SETUP = {.addresses_ = A_SETUP.addresses_,
                                                .ports_ = A_SETUP.ports_,
                                                .initial_sequence_ = tcp_sequence(100U - 2U * MSS),
                                                .receive_mss_ = MSS,
                                                .path_mss_ = MSS};

    struct SmallWindowTest : public PeerTest
    {
        SmallWindowTest()
            : PeerTest(EARLIER_SETUP)
        {
        }

        void setup() override
        {
            a.block().connect(START - milliseconds(1000), a.sender());
            Expire(a);
            a.Take();
            a.Take();
            a.Receive({.sequence_ = tcp_sequence(300), .acknowledgment_ = tcp_sequence(101U - 2U * MSS), .control_ = {.ack_ = true, .syn_ = true},
                       .window_ = WINDOW, .mss_ = MSS});
            a.Take();
            CHECK_EQUAL(2 * MSS, a.Send(0, 2 * MSS).value());
            Answer(101U - MSS);
            Answer(101);
            a.Take();
            a.Take();
            CHECK_TRUE(a.Quiet());
            CheckWindow(3 * MSS, UINT16_MAX);
        }
    };

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP_BASE(TcpInitialWindowTests, PeerTest)
    {};

    TEST_GROUP_BASE(TcpCongestionWindowTests, SmallWindowTest)
    {};
#pragma GCC diagnostic pop

    //  RFC 6928 2.

    TEST(TcpInitialWindowTests, ItIsTenSegmentsOrAboutFourteenKilobytesOfLargerOnes)
    {
        const uint16_t sizes[] = {536, 1460, 1461, 7300, 7301};
        const uint32_t windows[] = {5360, 14600, 14600, 14600, 14602};

        for (size_t i = 0; i < 5; i++)
        {
            tcp_connection_setup setup = A_SETUP;

            setup.path_mss_ = 9000;

            End end(setup);

            end.block().connect(START, end.sender());
            CHECK_EQUAL(0U, end.status().congestion_window_);
            end.Receive({.sequence_ = tcp_sequence(300), .acknowledgment_ = tcp_sequence(101), .control_ = {.ack_ = true, .syn_ = true},
                         .window_ = WINDOW, .mss_ = sizes[i]});
            CHECK_EQUAL(windows[i], end.status().congestion_window_);
            CHECK_EQUAL(UINT16_MAX, end.status().slow_start_threshold_);
        }

        CHECK_EQUAL(16000U, a.Send(0, 16000).value());
        CHECK_EQUAL(10U, TakeFrom(101));
        CHECK_EQUAL(16000U, a.status().queued_);
    }

    TEST(TcpInitialWindowTests, AConnectionIdleForLongerThanTheRtoStartsAgainFromIt)
    {
        CHECK_EQUAL(10 * MSS, a.Send(0, 10 * MSS).value());
        CHECK_EQUAL(10U, TakeFrom(101));

        for (uint32_t segment = 1; segment <= 4; segment++)
        {
            Answer(101 + segment * MSS);
        }

        Answer(101 + 10 * MSS);
        CheckWindow(14 * MSS, UINT16_MAX);

        //  Idle for exactly the RTO, the window stays.

        const stack_time later = START + milliseconds(1000);

        CHECK_EQUAL(11 * MSS, a.Send(0, 11 * MSS, later).value());
        CHECK_EQUAL(11U, TakeFrom(101 + 10 * MSS));
        Answer(101 + 21 * MSS, later);
        CheckWindow(15 * MSS, UINT16_MAX);

        CHECK_EQUAL(11 * MSS, a.Send(0, 11 * MSS, later + milliseconds(1001)).value());
        CheckWindow(10 * MSS, UINT16_MAX);
        CHECK_EQUAL(10U, TakeFrom(101 + 21 * MSS));
    }

    //  A window that isn't what limits sending says nothing of what the network carries.

    TEST(TcpInitialWindowTests, AWindowThatIsNotUsedDoesNotGrow)
    {
        CHECK_EQUAL(4 * MSS, a.Send(0, 4 * MSS).value());
        CHECK_EQUAL(4U, TakeFrom(101));
        Answer(101 + 4 * MSS);
        CheckWindow(10 * MSS, UINT16_MAX);

        CHECK_EQUAL(5 * MSS, a.Send(0, 5 * MSS).value());
        CHECK_EQUAL(5U, TakeFrom(101 + 4 * MSS));
        Answer(101 + 9 * MSS);
        CheckWindow(11 * MSS, UINT16_MAX);
    }

    TEST(TcpInitialWindowTests, ALostSynLeavesAWindowOfOneSegment)
    {
        End late(A_SETUP);

        late.block().connect(START, late.sender());
        Expire(late);
        late.Take();
        late.Take();
        late.Receive({.sequence_ = tcp_sequence(300), .acknowledgment_ = tcp_sequence(101), .control_ = {.ack_ = true, .syn_ = true},
                      .window_ = WINDOW, .mss_ = MSS});
        late.Take();
        CHECK_EQUAL(MSS, late.status().congestion_window_);

        //  Idle for longer than the RTO, it still has no more than that.

        CHECK_EQUAL(3000U, late.Send(0, 3000, START + milliseconds(10000)).value());
        CHECK_EQUAL(MSS, late.Take().payload_.length());
        CHECK_TRUE(late.Quiet());
        CHECK_EQUAL(MSS, late.status().congestion_window_);
    }

    TEST(TcpCongestionWindowTests, SlowStartAddsWhatEachAckAcknowledgesUpToASegment)
    {
        CHECK_EQUAL(16000U, a.Send(0, 16000).value());
        CHECK_EQUAL(3U, TakeFrom(101));

        //  An ACK of one segment lets two go: the one acknowledged, and one more.

        Answer(1561);
        CheckWindow(4 * MSS, UINT16_MAX);
        CHECK_EQUAL(2U, TakeFrom(4481));

        //  An ACK of two adds only one, and one of 100 bytes adds 100.

        Answer(4481);
        CheckWindow(5 * MSS, UINT16_MAX);
        CHECK_EQUAL(3U, TakeFrom(7401));
        Answer(4581);
        CheckWindow(5 * MSS + 100, UINT16_MAX);
        CHECK_TRUE(a.Quiet());
    }

    TEST(TcpCongestionWindowTests, ATimeoutLeavesOneSegmentAndHalfWhatWasInFlight)
    {
        CHECK_EQUAL(16000U, a.Send(0, 16000).value());
        CHECK_EQUAL(3U, TakeFrom(101));
        Answer(1561);
        Answer(3021);
        Answer(4481);
        CHECK_EQUAL(6U, TakeFrom(4481));
        CheckWindow(6 * MSS, UINT16_MAX);

        const stack_time expired = TimeOut();

        CheckSegment(a.Take(), 4481, {.ack_ = true}, 301);
        CHECK_TRUE(a.Quiet());
        CheckWindow(MSS, 3 * MSS);

        //  Never under two segments.

        Answer(5941, expired);
        CHECK_EQUAL(2U, TakeFrom(5941));
        TimeOut();
        a.Take();
        CheckWindow(MSS, 2 * MSS);
    }

    TEST(TcpCongestionWindowTests, AfterATimeoutWhatWasInFlightGoesAgainAsAcksOpenTheWindow)
    {
        CHECK_EQUAL(10000U, a.Send(0, 10000).value());
        CHECK_EQUAL(3U, TakeFrom(101));

        const stack_time expired = TimeOut();

        CHECK_EQUAL(1U, TakeFrom(101));

        //  Slow start up to the threshold of two segments, then congestion avoidance: new data waits for room.

        Answer(1561, expired);
        CheckWindow(2 * MSS, 2 * MSS);
        CHECK_EQUAL(2U, TakeFrom(1561));
        Answer(3021, expired);
        CheckWindow(2 * MSS, 2 * MSS);
        CHECK_EQUAL(1U, TakeFrom(4481));

        //  A window's worth acknowledged adds a segment.

        Answer(4481, expired);
        CheckWindow(3 * MSS, 2 * MSS);
        CHECK_EQUAL(2U, TakeFrom(5941));
    }

    TEST(TcpCongestionWindowTests, WhatGoesAgainStaysWithinThePeersWindowAndCarriesTheAckOwed)
    {
        CHECK_EQUAL(10000U, a.Send(0, 10000).value());
        CHECK_EQUAL(3U, TakeFrom(101));

        const stack_time expired = TimeOut();

        CHECK_EQUAL(1U, TakeFrom(101));

        //  The congestion window has room for two segments, but the peer offers one, and sends some text.

        a.ReceiveStream({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(1561), .control_ = {.ack_ = true}, .window_ = MSS}, 0, 10,
                        expired);
        CheckWindow(2 * MSS, 2 * MSS);
        CheckSegment(a.Take(), 1561, {.ack_ = true}, 311);
        CHECK_TRUE(a.Quiet());
        CHECK_TRUE(a.block().next_deadline() == expired + milliseconds(2000));
    }

    TEST(TcpCongestionWindowTests, WhatThePeerAcknowledgesAfterATimeoutIsNotSentAgain)
    {
        CHECK_EQUAL(10000U, a.Send(0, 10000).value());
        CHECK_EQUAL(3U, TakeFrom(101));

        const stack_time expired = TimeOut();

        CHECK_EQUAL(1U, TakeFrom(101));

        //  The first two segments had arrived: only the third goes again, then new data.

        Answer(3021, expired);
        CHECK_EQUAL(2U, TakeFrom(3021));
        CheckWindow(2 * MSS, 2 * MSS);
    }

    TEST(TcpCongestionWindowTests, ATimeoutStartsCongestionAvoidanceAfresh)
    {
        CHECK_EQUAL(10000U, a.Send(0, 10000).value());
        CHECK_EQUAL(3U, TakeFrom(101));

        stack_time expired = TimeOut();

        CHECK_EQUAL(1U, TakeFrom(101));
        Answer(1561, expired);
        CHECK_EQUAL(2U, TakeFrom(1561));

        //  Half a window's worth acknowledged in congestion avoidance, then a timeout.

        Answer(3021, expired);
        CHECK_EQUAL(1U, TakeFrom(4481));
        expired = TimeOut();
        CHECK_EQUAL(1U, TakeFrom(3021));
        Answer(4481, expired);
        CHECK_EQUAL(2U, TakeFrom(4481));
        CheckWindow(2 * MSS, 2 * MSS);

        //  The next half doesn't make it a whole one.

        Answer(5941, expired);
        CheckWindow(2 * MSS, 2 * MSS);
    }

    TEST(TcpCongestionWindowTests, AFinPresumedLostGoesAgainWithTheLastData)
    {
        CHECK_EQUAL(2 * MSS, a.Send(0, 2 * MSS).value());
        CHECK_TRUE(a.block().shutdown(START, a.sender()).has_value());
        CheckSegment(a.Take(), 101, {.ack_ = true}, 301);
        CheckSegment(a.Take(), 1561, {.ack_ = true, .psh_ = true}, 301);
        CheckSegment(a.Take(), 3021, {.ack_ = true, .fin_ = true}, 301);

        const stack_time expired = TimeOut();

        CheckSegment(a.Take(), 101, {.ack_ = true}, 301);
        CHECK_TRUE(a.Quiet());

        Answer(1561, expired);
        CheckSegment(a.Take(), 1561, {.ack_ = true, .psh_ = true, .fin_ = true}, 301);
        CHECK_TRUE(a.Quiet());
        Answer(3022, expired);
        CheckState(a, State::FIN_WAIT_2);
    }

    TEST(TcpCongestionWindowTests, ATimeoutSendsTheLastDataAndTheFinTogether)
    {
        CHECK_EQUAL(100U, a.Send(0, 100).value());
        CHECK_TRUE(a.block().shutdown(START, a.sender()).has_value());
        CheckSegment(a.Take(), 101, {.ack_ = true, .psh_ = true}, 301);
        CheckSegment(a.Take(), 201, {.ack_ = true, .fin_ = true}, 301);

        const stack_time expired = TimeOut();

        CheckSegment(a.Take(), 101, {.ack_ = true, .psh_ = true, .fin_ = true}, 301);
        CHECK_TRUE(a.Quiet());
        Answer(202, expired);
        CheckState(a, State::FIN_WAIT_2);
    }

    TEST(TcpCongestionWindowTests, SendingAgainIsNotIdle)
    {
        CHECK_EQUAL(9 * MSS, a.Send(0, 9 * MSS).value());
        CHECK_EQUAL(3U, TakeFrom(101));
        Answer(1561);
        Answer(3021);
        Answer(4481);
        CHECK_EQUAL(6U, TakeFrom(4481));

        //  The last six segments go again, the last of them a second after the last new data went.

        const stack_time expired = TimeOut();

        CHECK_EQUAL(1U, TakeFrom(4481));
        Answer(5941, expired);
        CHECK_EQUAL(2U, TakeFrom(5941));
        Answer(8861, expired);
        CHECK_EQUAL(3U, TakeFrom(8861));
        Answer(13241, expired);
        CheckWindow(4 * MSS, 3 * MSS);

        //  The RTO is two seconds now, and that long after they went, the window stays.

        CHECK_EQUAL(4 * MSS, a.Send(0, 4 * MSS, expired + milliseconds(2000)).value());
        CHECK_EQUAL(4U, TakeFrom(13241));
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP_BASE(TcpFastRecoveryTests, SmallWindowTest)
    {
        static constexpr uint32_t HALF_OF_FIVE = 5 * MSS / 2;

        //  Slow start takes two ACKs, which leaves five segments in flight, from 3021 to 10321.

        void FiveInFlight()
        {
            CHECK_EQUAL(16000U, a.Send(0, 16000).value());
            CHECK_EQUAL(3U, TakeFrom(101));
            Answer(1561);
            Answer(3021);
            CHECK_EQUAL(4U, TakeFrom(4481));
        }

        //  The peer lost the segment at 3021, and has said so three times.

        void FastRetransmitted(stack_time now = START)
        {
            FiveInFlight();
            Answer(3021, now);
            Answer(3021, now);
            CHECK_EQUAL(2U, TakeFrom(10321));
            check_step(Answer(3021, now), delivery::ACCEPTED, minstd::nullopt, Counter::TCP_FAST_RETRANSMITS);
            CHECK_EQUAL(1U, TakeFrom(3021));
        }
    };
#pragma GCC diagnostic pop

    //  The first two each let new data past the window (RFC 3042), which counts for nothing in the threshold.

    TEST(TcpFastRecoveryTests, TheThirdDuplicateAckSendsTheMissingSegmentAtOnce)
    {
        FiveInFlight();
        check_step(Answer(3021), delivery::ACCEPTED, minstd::nullopt);
        CHECK_EQUAL(1U, TakeFrom(10321));
        check_step(Answer(3021), delivery::ACCEPTED, minstd::nullopt);
        CHECK_EQUAL(1U, TakeFrom(11781));
        CheckWindow(5 * MSS, UINT16_MAX);
        check_step(Answer(3021), delivery::ACCEPTED, minstd::nullopt, Counter::TCP_FAST_RETRANSMITS);

        const sent_segment &again = a.Take();

        CheckSegment(again, 3021, {.ack_ = true}, 301);
        CHECK_EQUAL(MSS, again.payload_.length());
        CHECK_TRUE(a.Quiet());
        CheckWindow(HALF_OF_FIVE + 3 * MSS, HALF_OF_FIVE);
    }

    TEST(TcpFastRecoveryTests, OnlyTrueDuplicatesAreCounted)
    {
        //  With nothing outstanding, an ACK of everything isn't a duplicate.

        Answer(101);
        Answer(101);
        check_step(Answer(101), delivery::ACCEPTED, minstd::nullopt);
        CHECK_TRUE(a.Quiet());

        //  Nor is one that changes the window.

        FiveInFlight();
        Answer(3021);
        Answer(3021);
        CHECK_EQUAL(2U, TakeFrom(10321));
        check_step(Answer(3021, START, WINDOW - 1), delivery::ACCEPTED, minstd::nullopt);
        CHECK_TRUE(a.Quiet());
        check_step(Answer(3021, START, WINDOW - 1), delivery::ACCEPTED, minstd::nullopt, Counter::TCP_FAST_RETRANSMITS);
        CHECK_EQUAL(1U, TakeFrom(3021));
    }

    TEST(TcpFastRecoveryTests, NeitherTextNorAFinIsADuplicate)
    {
        FiveInFlight();
        Answer(3021);
        Answer(3021);
        CHECK_EQUAL(2U, TakeFrom(10321));
        check_step(a.ReceiveStream({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(3021), .control_ = {.ack_ = true},
                                    .window_ = WINDOW}, 0, 10),
                   delivery::ACCEPTED, completion_event::RECEIVED);
        CHECK_TRUE(a.Quiet());
        a.Receive({.sequence_ = tcp_sequence(311), .acknowledgment_ = tcp_sequence(3021), .control_ = {.ack_ = true, .fin_ = true}, .window_ = WINDOW});
        CheckSegment(a.Take(), 13241, {.ack_ = true}, 312);
        CHECK_TRUE(a.Quiet());
        check_step(a.Receive({.sequence_ = tcp_sequence(312), .acknowledgment_ = tcp_sequence(3021), .control_ = {.ack_ = true}, .window_ = WINDOW}),
                   delivery::ACCEPTED, minstd::nullopt, Counter::TCP_FAST_RETRANSMITS);
        CHECK_EQUAL(1U, TakeFrom(3021));
    }

    TEST(TcpFastRecoveryTests, EachFurtherDuplicateLetsAnotherSegmentGo)
    {
        FastRetransmitted();
        Answer(3021);
        CheckWindow(HALF_OF_FIVE + 4 * MSS, HALF_OF_FIVE);
        Answer(3021);
        CHECK_TRUE(a.Quiet());

        //  Once the window, less what was in flight, has room for it.

        Answer(3021);
        CHECK_EQUAL(1U, TakeFrom(13241));
    }

    TEST(TcpFastRecoveryTests, APartialAckSendsTheNextMissingSegmentAndOnlyTheFirstRestartsTheTimer)
    {
        FastRetransmitted();

        //  The segment at 5941 was lost too.  The window loses what was acknowledged, but a segment.

        const stack_time first = START + milliseconds(100);

        check_step(Answer(5941, first), delivery::ACCEPTED, minstd::nullopt, Counter::TCP_FAST_RETRANSMITS);
        CheckSegment(a.Take(), 5941, {.ack_ = true}, 301);
        CHECK_TRUE(a.Quiet());
        CheckWindow(HALF_OF_FIVE + 2 * MSS, HALF_OF_FIVE);
        CHECK_TRUE(a.block().next_deadline() == first + milliseconds(1000));

        check_step(Answer(7401, first + milliseconds(100)), delivery::ACCEPTED, minstd::nullopt, Counter::TCP_FAST_RETRANSMITS);
        CheckSegment(a.Take(), 7401, {.ack_ = true}, 301);
        CHECK_TRUE(a.Quiet());
        CHECK_TRUE(a.block().next_deadline() == first + milliseconds(1000));
    }

    TEST(TcpFastRecoveryTests, AFullAckEndsFastRecoveryWithTheWindowWhatIsInFlightAllows)
    {
        FastRetransmitted();
        check_step(Answer(13241), delivery::ACCEPTED, minstd::nullopt);
        CheckWindow(2 * MSS, HALF_OF_FIVE);
        CHECK_EQUAL(1U, TakeFrom(13241));

        //  Duplicates are counted afresh.

        Answer(13241);
        Answer(13241);
        CHECK_TRUE(a.Quiet());
        check_step(Answer(13241), delivery::ACCEPTED, minstd::nullopt, Counter::TCP_FAST_RETRANSMITS);
        CHECK_EQUAL(1U, TakeFrom(13241));
        CheckWindow(2 * MSS + 3 * MSS, 2 * MSS);
    }

    TEST(TcpFastRecoveryTests, AFullAckWithNewDataInFlightLeavesTheWindowAtTheThreshold)
    {
        FastRetransmitted();
        CHECK_EQUAL(2000U, a.Send(16000, 2000).value());

        for (int duplicates = 0; duplicates < 4; duplicates++)
        {
            Answer(3021);
        }

        CHECK_EQUAL(2U, TakeFrom(13241));
        Answer(13241);
        CheckWindow(HALF_OF_FIVE, HALF_OF_FIVE);
        CHECK_TRUE(a.Quiet());
    }

    TEST(TcpFastRecoveryTests, AnAckOfWhatWentAgainSaysNothingOfTheRoundTrip)
    {
        FastRetransmitted(START + milliseconds(100));

        const stack_time repaired = START + milliseconds(3000);

        Answer(13241, repaired);
        CHECK_EQUAL(1U, TakeFrom(13241));
        CHECK_TRUE(a.block().next_deadline() == repaired + milliseconds(1000));
    }

    TEST(TcpFastRecoveryTests, DuplicatesAfterATimeoutDoNotStartFastRecovery)
    {
        FiveInFlight();

        const stack_time expired = TimeOut();

        CHECK_EQUAL(1U, TakeFrom(3021));

        for (int duplicates = 0; duplicates < 3; duplicates++)
        {
            check_step(Answer(3021, expired), delivery::ACCEPTED, minstd::nullopt);
        }

        CHECK_TRUE(a.Quiet());
        CheckWindow(MSS, HALF_OF_FIVE);
    }

    TEST(TcpFastRecoveryTests, ATimeoutEndsFastRecovery)
    {
        FastRetransmitted();

        const stack_time expired = TimeOut();

        constexpr uint32_t HALF_OF_THE_WINDOW = (HALF_OF_FIVE + 3 * MSS) / 2;

        CHECK_EQUAL(1U, TakeFrom(3021));
        CheckWindow(MSS, HALF_OF_THE_WINDOW);
        Answer(3021, expired);
        CheckWindow(MSS, HALF_OF_THE_WINDOW);
        CHECK_TRUE(a.Quiet());
    }

    //  'a', open to a peer the test makes up whose SYN took SACK and scaling.

    struct SackPeerTest : public PeerTest
    {
        void setup() override
        {
            OpenTo({.mss_ = MSS, .window_shift_ = 0, .sack_permitted_ = true});
        }

        //  The peer's SYN-ACK has the options of 'syn'.

        void OpenTo(tcp_segment_fields syn)
        {
            syn.sequence_ = tcp_sequence(300);
            syn.acknowledgment_ = tcp_sequence(101);
            syn.control_ = {.ack_ = true, .syn_ = true};
            syn.window_ = (syn.window_ == 0) ? WINDOW : syn.window_;
            a.block().connect(START, a.sender());
            a.Take();
            a.Receive(syn);
            a.Take();
        }

        //  Where the first byte of the test's segment 'index' is.

        static uint32_t Segment(uint32_t index)
        {
            return 101 + index * MSS;
        }

        //  The peer has everything before segment 'acknowledged', and segments [first, second) of each range.

        step Sack(uint32_t acknowledged, std::initializer_list<minstd::array<uint32_t, 2>> ranges, stack_time now = START)
        {
            tcp_segment_fields fields = {.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(Segment(acknowledged)),
                                         .control_ = {.ack_ = true}, .window_ = WINDOW};

            for (const minstd::array<uint32_t, 2> &range : ranges)
            {
                fields.sack_.push_back({.begin_ = tcp_sequence(Segment(range[0])), .end_ = tcp_sequence(Segment(range[1]))});
            }

            return a.Receive(fields, byte_view(), now);
        }

        static tcp_sack_blocks Blocks(const tcp_sequence_range &range)
        {
            tcp_sack_blocks blocks;

            blocks.push_back(range);

            return blocks;
        }

        void SendTen()
        {
            CHECK_EQUAL(10 * MSS, a.Send(0, 10 * MSS).value());
            CHECK_EQUAL(10U, TakeFrom(101));
        }
    };

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP_BASE(TcpSackRecoveryTests, SackPeerTest)
    {};

    TEST_GROUP_BASE(TcpOptionTests, PeerTest)
    {
        void setup() override
        {}

        //  'end' answers a SYN with 'syn's options.

        static const sent_segment &AnswerToSyn(End &end, tcp_segment_fields syn)
        {
            syn.control_ = {.syn_ = true};
            end.Accept({.addresses_ = {.source_ = PEER, .destination_ = HOST}, .fields_ = syn});

            return end.Take();
        }
    };

    TEST_GROUP_BASE(TcpSackReportTests, SackPeerTest)
    {
        step Text(size_t position, size_t length)
        {
            return a.ReceiveStream({.sequence_ = tcp_sequence(301 + static_cast<uint32_t>(position)), .acknowledgment_ = tcp_sequence(101),
                                    .control_ = {.ack_ = true}, .window_ = WINDOW}, position, length);
        }

        void CheckBlocks(const sent_segment &sent, std::initializer_list<minstd::array<uint32_t, 2>> ranges)
        {
            CHECK_EQUAL(ranges.size(), sent.fields_.sack_.size());

            size_t next = 0;

            for (const minstd::array<uint32_t, 2> &range : ranges)
            {
                CHECK_EQUAL(301 + range[0], sent.fields_.sack_[next].begin_.value());
                CHECK_EQUAL(301 + range[1], sent.fields_.sack_[next].end_.value());
                next++;
            }
        }
    };

    TEST_GROUP_BASE(TcpBusyInterfaceTests, PeerTest)
    {
        static constexpr milliseconds RETRY{1};

        void Busy(bool busy)
        {
            a.sender().result_ = busy ? control_block_sender::send_result_code::BUSY : control_block_sender::send_result_code::SUCCESS;
        }
    };
#pragma GCC diagnostic pop

    TEST(TcpOptionTests, ASynOffersScalingAndSackAndASynAckOnlyWhatTheSynOffered)
    {
        a.block().connect(START, a.sender());

        const sent_segment &syn = a.Take();

        CHECK_EQUAL(tcp_window_shift_for(RECEIVE_BUFFER), *syn.fields_.window_shift_);
        CHECK_TRUE(syn.fields_.sack_permitted_);

        for (const bool scaling : {false, true})
        {
            for (const bool sack : {false, true})
            {
                End passive(A_SETUP);
                const sent_segment &answer = AnswerToSyn(passive, {.window_ = WINDOW, .mss_ = MSS,
                                                                   .window_shift_ = scaling ? minstd::optional<uint8_t>(2) : minstd::nullopt,
                                                                   .sack_permitted_ = sack});

                CHECK_EQUAL(scaling, answer.fields_.window_shift_.has_value());
                CHECK_EQUAL(sack, answer.fields_.sack_permitted_);
            }
        }
    }

    //  The sizes are the buffers': the window it offers, the shift that offers all of it, and what it takes to send.

    TEST(TcpOptionTests, AConnectionOffersAndQueuesWhatItsOwnBuffersHold)
    {
        constexpr size_t SEND = 5000;
        constexpr size_t RECEIVE = 200000;
        static ConnectionBuffers<SEND, RECEIVE> buffers;
        End sized(A_SETUP, buffers.regions());
        End peer(B_SETUP);

        sized.block().connect(START, sized.sender());

        const sent_segment &syn = sized.Take();

        CHECK_EQUAL(2, *syn.fields_.window_shift_);
        CHECK_EQUAL(UINT16_MAX, syn.fields_.window_);

        check_step(peer.Accept(syn), delivery::ACCEPTED, minstd::nullopt);
        Deliver(peer, sized);
        CheckState(sized, State::ESTABLISHED);

        const sent_segment &ack = sized.Take();

        CHECK_EQUAL(RECEIVE >> 2, ack.fields_.window_);
        (void)peer.Receive(ack);
        CHECK_EQUAL(SEND, sized.Send(0, SEND + 1000).value());
        CHECK_EQUAL(SEND, sized.status().queued_);
    }

    //  The window in a SYN is never scaled, and a shift over 14 is 14 (RFC 7323 2.2, 2.3).

    TEST(TcpOptionTests, ThePeersWindowIsScaledOnceBothEndsOfferedIt)
    {
        const struct
        {
            minstd::optional<uint8_t> shift_;
            uint16_t window_;
            size_t sent_;
        } peers[] = {{minstd::nullopt, 730, 730}, {0, 730, 730}, {3, 730, 4 * MSS}, {14, 1, 10000}, {15, 1, 10000}, {255, 1, 10000}};

        for (const auto &peer : peers)
        {
            End end(NoDelay(A_SETUP));

            end.block().connect(START, end.sender());
            end.Take();
            end.Receive({.sequence_ = tcp_sequence(300), .acknowledgment_ = tcp_sequence(101), .control_ = {.ack_ = true, .syn_ = true},
                         .window_ = 100, .mss_ = MSS, .window_shift_ = peer.shift_});
            end.Take();
            CHECK_EQUAL(10000U, end.Send(0, 10000).value());
            CHECK_EQUAL(100U, end.Take().payload_.length());
            CHECK_TRUE(end.Quiet());

            end.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(201), .control_ = {.ack_ = true}, .window_ = peer.window_});

            size_t sent = 0;

            while (!end.Quiet())
            {
                sent += end.Take().payload_.length();
            }

            CHECK_EQUAL((peer.sent_ < 9900) ? peer.sent_ : 9900, sent);
        }
    }

    TEST(TcpSackRecoveryTests, SeveralLossesGoAgainInOneRoundTrip)
    {
        SendTen();

        //  The peer has every other segment up to the fifth, then all the rest.

        check_step(Sack(0, {{1, 2}}), delivery::ACCEPTED, minstd::nullopt);
        check_step(Sack(0, {{3, 4}, {1, 2}}), delivery::ACCEPTED, minstd::nullopt);
        CHECK_TRUE(a.Quiet());

        check_step(Sack(0, {{5, 6}, {3, 4}, {1, 2}}), delivery::ACCEPTED, minstd::nullopt, Counter::TCP_FAST_RETRANSMITS);
        CHECK_EQUAL(1U, TakeFrom(Segment(0)));
        CheckWindow(5 * MSS, 5 * MSS);

        check_step(Sack(0, {{5, 7}, {3, 4}, {1, 2}}), delivery::ACCEPTED, minstd::nullopt);
        CHECK_TRUE(a.Quiet());

        check_step(Sack(0, {{5, 8}, {3, 4}, {1, 2}}), delivery::ACCEPTED, minstd::nullopt, Counter::TCP_FAST_RETRANSMITS);

        const sent_segment &third = a.Take();
        const sent_segment &fifth = a.Take();

        CheckSegment(third, Segment(2), {.ack_ = true}, 301);
        CHECK_EQUAL(MSS, third.payload_.length());
        CheckSegment(fifth, Segment(4), {.ack_ = true}, 301);
        CHECK_EQUAL(MSS, fifth.payload_.length());
        CHECK_TRUE(a.Quiet());

        //  Nothing goes a third time, and new data goes as the network empties.

        CHECK_EQUAL(1000U, a.Send(10 * MSS, 1000).value());
        check_step(Sack(0, {{5, 10}, {3, 4}, {1, 2}}), delivery::ACCEPTED, minstd::nullopt);
        check_step(Sack(2, {{5, 10}, {3, 4}}), delivery::ACCEPTED, minstd::nullopt);
        check_step(Sack(4, {{5, 10}}), delivery::ACCEPTED, minstd::nullopt);
        CHECK_TRUE(a.Quiet());
        check_step(Sack(10, {}), delivery::ACCEPTED, minstd::nullopt);
        CHECK_EQUAL(1U, TakeFrom(Segment(10)));
        CHECK_EQUAL(5 * MSS, a.status().slow_start_threshold_);
    }

    TEST(TcpSackRecoveryTests, RecoveryStartsAsSoonAsEnoughIsHeld)
    {
        SendTen();

        //  One ACK says the peer holds more than two segments past the first.

        check_step(Sack(0, {{1, 4}}), delivery::ACCEPTED, minstd::nullopt, Counter::TCP_FAST_RETRANSMITS);
        CHECK_EQUAL(1U, TakeFrom(Segment(0)));
    }

    TEST(TcpSackRecoveryTests, WhatIsOnlyLateGoesOnceThereIsNothingElseToSend)
    {
        SendTen();
        Sack(0, {{1, 4}});
        CHECK_EQUAL(1U, TakeFrom(Segment(0)));

        //  One segment held past the gap at 6: not enough to say it was lost, but the window has room and no new data.

        check_step(Sack(0, {{7, 10}, {1, 6}}), delivery::ACCEPTED, minstd::nullopt, Counter::TCP_FAST_RETRANSMITS);
        CHECK_EQUAL(1U, TakeFrom(Segment(6)));

        Sack(10, {});
        CHECK_EQUAL(0U, a.status().queued_);
        CHECK_TRUE(a.Quiet());
    }

    TEST(TcpSackRecoveryTests, BlocksOutsideWhatIsInFlightAreIgnored)
    {
        SendTen();

        for (int acks = 0; acks < 5; acks++)
        {
            check_step(Sack(0, {{0, 1}, {9, 11}, {5, 5}, {6, 4}}), delivery::ACCEPTED, minstd::nullopt);
        }

        //  Nor is an ACK that reports nothing new a duplicate.

        for (int acks = 0; acks < 5; acks++)
        {
            check_step(Sack(0, {{3, 4}}), delivery::ACCEPTED, minstd::nullopt);
        }

        CHECK_TRUE(a.Quiet());
        CheckWindow(10 * MSS, UINT16_MAX);
    }

    //  The peer may have dropped it (RFC 2018 8).

    TEST(TcpSackRecoveryTests, ATimeoutForgetsWhatThePeerHeldUntilItSaysSoAgain)
    {
        SendTen();
        Sack(0, {{1, 3}});

        stack_time expired = TimeOut();

        CHECK_EQUAL(1U, TakeFrom(Segment(0)));
        Sack(1, {}, expired);
        CHECK_EQUAL(2U, TakeFrom(Segment(1)));

        //  Now it says it holds two further on, which then take none of the window of three.

        Sack(3, {{4, 6}}, expired);
        CheckSegment(a.Take(), Segment(3), {.ack_ = true}, 301);
        CHECK_EQUAL(2U, TakeFrom(Segment(6)));
        Sack(6, {}, expired);
        CHECK_EQUAL(2U, TakeFrom(Segment(8)));
    }

    TEST(TcpSackRecoveryTests, AfterATimeoutOnlyWhatIsMissingGoesAgain)
    {
        SendTen();

        const stack_time expired = TimeOut();

        CHECK_EQUAL(1U, TakeFrom(Segment(0)));

        //  Half of segment 1 is held, and what goes again stops where that starts.

        a.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(Segment(1)), .control_ = {.ack_ = true}, .window_ = WINDOW,
                   .sack_ = Blocks({.begin_ = tcp_sequence(Segment(1) + MSS / 2), .end_ = tcp_sequence(Segment(2))})},
                  byte_view(), expired);

        const sent_segment &half = a.Take();

        CheckSegment(half, Segment(1), {.ack_ = true}, 301);
        CHECK_EQUAL(MSS / 2, half.payload_.length());
        CHECK_EQUAL(1U, TakeFrom(Segment(2)));
    }

    TEST(TcpSackReportTests, AnAckReportsWhatIsHeldPastAGapTheLatestFirst)
    {
        Text(100, 10);
        CheckBlocks(a.Take(), {{100, 110}});
        Text(300, 10);
        CheckBlocks(a.Take(), {{300, 310}, {100, 110}});
        Text(200, 10);
        CheckBlocks(a.Take(), {{200, 210}, {300, 310}, {100, 110}});
        Text(110, 10);
        CheckBlocks(a.Take(), {{100, 120}, {200, 210}, {300, 310}});

        Text(0, 100);

        const sent_segment &filled = a.Take();

        CHECK_EQUAL(421U, filled.fields_.acknowledgment_.value());
        CheckBlocks(filled, {{200, 210}, {300, 310}});

        Text(120, 180);
        CheckBlocks(a.Take(), {});
    }

    TEST(TcpSackReportTests, DataSentWhileAGapIsOpenLeavesRoomForTheReport)
    {
        Text(100, 10);
        a.Take();
        CHECK_EQUAL(4000U, a.Send(0, 4000).value());

        const sent_segment &first = a.Take();

        CheckBlocks(first, {{100, 110}});
        CHECK_EQUAL(MSS - 12U, first.payload_.length());
        CHECK_EQUAL(first.fields_.sequence_.value() + MSS - 12, a.Take().fields_.sequence_.value());
    }

    TEST(TcpBusyInterfaceTests, WhatAFullInterfaceRefusesGoesOnceItHasRoomAndIsNotALoss)
    {
        Busy(true);
        CHECK_EQUAL(5 * MSS, a.Send(0, 5 * MSS).value());
        CHECK_TRUE(a.block().next_deadline() == START + RETRY);

        //  It is tried again each millisecond for as long as it takes.

        stack_time now = START;

        for (int tries = 0; tries < 2000; tries++)
        {
            now = a.block().next_deadline();
            check_step(a.block().on_deadline(now, a.sender()), delivery::ACCEPTED, minstd::nullopt);
        }

        CHECK_TRUE(now == START + 2000 * RETRY);

        Busy(false);
        check_step(a.block().on_deadline(now + RETRY, a.sender()), delivery::ACCEPTED, minstd::nullopt);
        CHECK_EQUAL(5U, TakeFrom(101));
        CheckWindow(10 * MSS, UINT16_MAX);
        CHECK_TRUE(a.block().next_deadline() == now + RETRY + milliseconds(1000));
    }

    TEST(TcpBusyInterfaceTests, ARetransmissionThatIsRefusedIsTriedAgainWithoutBackingOff)
    {
        CHECK_EQUAL(5 * MSS, a.Send(0, 5 * MSS).value());
        CHECK_EQUAL(5U, TakeFrom(101));

        const stack_time due = a.block().next_deadline();

        Busy(true);
        check_step(a.block().on_deadline(due, a.sender()), delivery::ACCEPTED, minstd::nullopt);
        CheckWindow(10 * MSS, UINT16_MAX);
        CHECK_TRUE(a.block().next_deadline() == due + RETRY);

        Busy(false);
        check_step(a.block().on_deadline(due + RETRY, a.sender()), delivery::ACCEPTED, minstd::nullopt, Counter::TCP_RETRANSMITTED);
        CHECK_EQUAL(1U, TakeFrom(101));
        CheckWindow(MSS, 5 * MSS / 2);
    }

    TEST(TcpBusyInterfaceTests, ASynAnAckAndAFinThatAreRefusedGoToo)
    {
        End opening(A_SETUP);

        opening.sender().result_ = control_block_sender::send_result_code::BUSY;
        opening.block().connect(START, opening.sender());
        CHECK_TRUE(opening.block().next_deadline() == START + RETRY);
        opening.sender().result_ = control_block_sender::send_result_code::SUCCESS;
        opening.block().on_deadline(START + RETRY, opening.sender());
        CheckSegment(opening.Take(), 100, {.syn_ = true});
        CHECK_TRUE(opening.Quiet());

        Busy(true);
        a.ReceiveStream({.sequence_ = tcp_sequence(311), .acknowledgment_ = tcp_sequence(101), .control_ = {.ack_ = true}, .window_ = WINDOW}, 10, 10);
        CHECK_TRUE(a.block().next_deadline() == START + RETRY);
        Busy(false);
        a.block().on_deadline(START + RETRY, a.sender());
        CheckSegment(a.Take(), 101, {.ack_ = true}, 301);
        CHECK_TRUE(a.Quiet());

        Busy(true);
        CHECK_TRUE(a.block().shutdown(START + RETRY, a.sender()).has_value());
        CHECK_TRUE(a.Quiet());
        Busy(false);
        a.block().on_deadline(a.block().next_deadline(), a.sender());
        CheckSegment(a.Take(), 101, {.ack_ = true, .fin_ = true}, 301);
        CHECK_TRUE(a.Quiet());
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(TcpOutOfOrderTests)
    {
        End a{A_SETUP};
        End b{B_SETUP};

        void setup() override
        {
            Open(a, b);
        }

        step Text(uint32_t sequence, size_t length)
        {
            return b.ReceiveStream({.sequence_ = tcp_sequence(sequence), .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true}, .window_ = 10000},
                                   sequence - 101, length);
        }
    };
#pragma GCC diagnostic pop

    TEST(TcpOutOfOrderTests, EachSegmentPastAGapIsAnsweredAtOnceWithTheSameAck)
    {
        check_step(Text(101, 10), delivery::ACCEPTED, completion_event::RECEIVED);
        CHECK_TRUE(b.Quiet());

        for (const uint32_t sequence : {131U, 121U, 141U})
        {
            check_step(Text(sequence, 10), delivery::ACCEPTED, minstd::nullopt, Counter::TCP_OUT_OF_ORDER);
            CheckSegment(b.Take(), 301, {.ack_ = true}, 111);
        }

        CHECK_EQUAL(10U, b.status().readable_);
        check_step(Text(111, 10), delivery::ACCEPTED, minstd::nullopt);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 151);
        CHECK_TRUE(b.Quiet());
        CheckRead(b, 0, 50);
    }

    TEST(TcpOutOfOrderTests, TheFurthestRangeIsForgottenAndTakenWhenSentAgain)
    {
        for (const uint32_t sequence : {201U, 121U, 141U, 161U, 181U})
        {
            Text(sequence, 10);
            CheckSegment(b.Take(), 301, {.ack_ = true}, 101);
        }

        Text(101, 20);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 131);
        Text(131, 10);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 151);
        Text(171, 10);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 151);
        Text(151, 20);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 191);
        CHECK_EQUAL(90U, b.status().readable_);

        Text(191, 20);
        CHECK_TRUE(b.Quiet());
        CheckRead(b, 0, 110);
    }

    TEST(TcpOutOfOrderTests, TextPastAGapIsCutOffAtTheWindow)
    {
        const uint32_t window_end = 101 + RECEIVE_BUFFER;

        Text(window_end - 10, 20);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 101);

        for (uint32_t next = 101; next < window_end - 10;)
        {
            const uint32_t length = ((window_end - 10 - next) < MSS) ? (window_end - 10 - next) : MSS;

            Text(next, length);
            next += length;
            CheckSegment(b.Take(), 301, {.ack_ = true}, (next == window_end - 10) ? window_end : next);
        }

        CHECK_EQUAL(RECEIVE_BUFFER, b.status().readable_);
        CHECK_TRUE(b.Quiet());
        CheckRead(b, 0, RECEIVE_BUFFER);
    }

    TEST(TcpOutOfOrderTests, TextPastAGapIsCutOffAtTheWindowOfferedNotTheBuffer)
    {
        //  A read too small to open the window leaves the buffer more room than the window offered from RCV.NXT, 601.

        Text(101, 500);
        CheckRead(b, 0, 500);

        const uint32_t window_end = 601 + RECEIVE_BUFFER - 500;

        Text(window_end - 500, 1000);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 601);

        for (uint32_t next = 601; next < window_end - 500;)
        {
            const uint32_t length = ((window_end - 500 - next) < MSS) ? (window_end - 500 - next) : MSS;

            Text(next, length);
            next += length;
            CheckSegment(b.Take(), 301, {.ack_ = true}, (next == window_end - 500) ? window_end : next);
        }

        CHECK_EQUAL(RECEIVE_BUFFER - 500, b.status().readable_);
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(TcpIcmpErrorTests)
    {
        End a{A_SETUP};
        End b{B_SETUP};

        icmp_report Report(uint8_t type, uint8_t code) const
        {
            return {.destination_ = {.ip_address_ = PEER, .port_ = udp_port(80)}, .reporter_ = ROUTER, .kind_ = icmp_message::error_kind(type, code),
                    .type_ = type, .code_ = code, .tcp_sequence_ = tcp_sequence(101), .now_ = START};
        }

        static constexpr uint8_t UNREACHABLE = icmp_message::DESTINATION_UNREACHABLE;
        const ipv4_address ROUTER{10, 0, 2, 1};
    };
#pragma GCC diagnostic pop

    TEST(TcpIcmpErrorTests, ASegmentIsInFlightFromSndUnaToSndNxt)
    {
        a.block().connect(START, a.sender());
        CHECK_FALSE(a.block().in_flight(tcp_sequence(99)));
        CHECK_TRUE(a.block().in_flight(tcp_sequence(100)));
        CHECK_FALSE(a.block().in_flight(tcp_sequence(101)));

        b.Accept(a.Take());
        Deliver(b, a);
        Deliver(a, b);
        CHECK_FALSE(a.block().in_flight(tcp_sequence(100)));
        CHECK_FALSE(a.block().in_flight(tcp_sequence(101)));

        CHECK_EQUAL(10U, a.Send(0, 10).value());
        CHECK_FALSE(a.block().in_flight(tcp_sequence(100)));
        CHECK_TRUE(a.block().in_flight(tcp_sequence(101)));
        CHECK_TRUE(a.block().in_flight(tcp_sequence(110)));
        CHECK_FALSE(a.block().in_flight(tcp_sequence(111)));
    }

    TEST(TcpIcmpErrorTests, ASoftErrorIsReportedAndTheConnectionGoesOn)
    {
        const icmp_report soft[] = {Report(UNREACHABLE, 0), Report(UNREACHABLE, 1), Report(UNREACHABLE, 2), Report(UNREACHABLE, 3),
                                    Report(UNREACHABLE, 13), Report(icmp_message::TIME_EXCEEDED, 0), Report(icmp_message::PARAMETER_PROBLEM, 0)};

        Open(a, b);

        for (const icmp_report &report : soft)
        {
            check_step(a.block().on_icmp_error(report), delivery::ACCEPTED, completion_event::ERROR_REPORTED);
            CheckState(a, State::ESTABLISHED);

            const tcp_connection_block::error_result error = a.block().take_error();

            CHECK_TRUE(error.value().reason_ == tcp_error_reason::ICMP_ERROR);
            CHECK_TRUE(error.value().reporter_ == ROUTER);
            CHECK_TRUE(error.value().kind_ == report.kind_);
            CHECK_EQUAL(report.type_, error.value().type_);
            CHECK_EQUAL(report.code_, error.value().code_);
            CheckCode(Code::EMPTY, a.block().take_error().result_code());
        }
    }

    TEST(TcpIcmpErrorTests, ProtocolOrPortUnreachableEndsAConnectionNotYetSynchronized)
    {
        for (const uint8_t code : {icmp_message::CODE_PROTOCOL_UNREACHABLE, icmp_message::CODE_PORT_UNREACHABLE})
        {
            End active{A_SETUP};
            End passive{B_SETUP};

            active.block().connect(START, active.sender());
            passive.Accept(active.Take());
            CheckSegment(passive.Take(), 300, {.ack_ = true, .syn_ = true}, 101);

            check_step(active.block().on_icmp_error(Report(UNREACHABLE, code)), delivery::ACCEPTED, completion_event::SETTLED);
            CheckState(active, State::CLOSED, Ending::UNREACHABLE);
            check_step(passive.block().on_icmp_error(Report(UNREACHABLE, code)), delivery::ACCEPTED, completion_event::SETTLED);
            CheckState(passive, State::CLOSED, Ending::UNREACHABLE);
            CHECK_TRUE(active.Quiet());
            CHECK_TRUE(passive.Quiet());
        }
    }

    TEST(TcpIcmpErrorTests, OtherErrorsOnlyReportBeforeTheHandshake)
    {
        const icmp_report soft[] = {Report(UNREACHABLE, 0), Report(UNREACHABLE, 1), Report(icmp_message::TIME_EXCEEDED, 1),
                                    Report(icmp_message::PARAMETER_PROBLEM, 2)};

        a.block().connect(START, a.sender());

        for (const icmp_report &report : soft)
        {
            check_step(a.block().on_icmp_error(report), delivery::ACCEPTED, completion_event::ERROR_REPORTED);
            CheckState(a, State::SYN_SENT);
            CHECK_EQUAL(report.code_, a.block().take_error().value().code_);
        }
    }

    TEST(TcpIcmpErrorTests, TheKindDecidesAndNotTheTypeOrCode)
    {
        icmp_report too_big = Report(UNREACHABLE, 1);
        icmp_report port = Report(1, 4);                //  ICMPv6's numbers for port unreachable

        too_big.kind_ = icmp_error_kind::PACKET_TOO_BIG;
        port.kind_ = icmp_error_kind::PORT_UNREACHABLE;

        a.block().connect(START, a.sender());

        check_step(a.block().on_icmp_error(too_big), delivery::ACCEPTED, minstd::nullopt);
        CheckState(a, State::SYN_SENT);

        check_step(a.block().on_icmp_error(port), delivery::ACCEPTED, completion_event::SETTLED);
        CheckState(a, State::CLOSED, Ending::UNREACHABLE);
    }

    TEST(TcpIcmpErrorTests, FragmentationNeededIsLeftToTheStack)
    {
        Open(a, b);
        CHECK_EQUAL(10U, a.Send(0, 10).value());

        check_step(a.block().on_icmp_error(Report(UNREACHABLE, icmp_message::CODE_FRAGMENTATION_NEEDED)), delivery::ACCEPTED, minstd::nullopt);
        CheckState(a, State::ESTABLISHED);
        CheckCode(Code::EMPTY, a.block().take_error().result_code());
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(TcpPathMtuTests)
    {
        End a{A_SETUP};
        End b{B_SETUP};

        void setup() override
        {
            Open(a, b);
        }
    };
#pragma GCC diagnostic pop

    TEST(TcpPathMtuTests, WhatIsInFlightGoesAgainAtOnceInSmallerSegments)
    {
        CHECK_EQUAL(2U * MSS, a.Send(0, 2 * MSS).value());

        while (!a.Quiet())
        {
            (void)a.Take();
        }

        const uint32_t window = a.status().congestion_window_;
        const uint32_t threshold = a.status().slow_start_threshold_;

        a.block().path_mss_fell(1000, START, a.sender());
        CHECK_EQUAL(1000, a.status().send_mss_);

        for (uint32_t i = 0; i < 3; i++)
        {
            const sent_segment resent = a.Take();

            CHECK_EQUAL(101 + 1000 * i, resent.fields_.sequence_.value());
            CHECK_EQUAL((i < 2) ? 1000U : 2U * MSS - 2000, resent.payload_.length());
            (void)b.Receive(resent);
        }

        CHECK_TRUE(a.Quiet());
        CHECK_EQUAL(window, a.status().congestion_window_);
        CHECK_EQUAL(threshold, a.status().slow_start_threshold_);

        CheckRead(b, 0, 2 * MSS);
    }

    TEST(TcpPathMtuTests, AnMssNoSmallerChangesNothing)
    {
        CHECK_EQUAL(10U, a.Send(0, 10).value());
        (void)a.Take();

        for (const uint16_t path_mss : {MSS, uint16_t(MSS + 100)})
        {
            a.block().path_mss_fell(path_mss, START, a.sender());
            CHECK_EQUAL(MSS, a.status().send_mss_);
            CHECK_TRUE(a.Quiet());
        }
    }

    TEST(TcpPathMtuTests, WithNothingInFlightOnlyLaterSegmentsAreSmaller)
    {
        a.block().path_mss_fell(1000, START, a.sender());
        CHECK_TRUE(a.Quiet());

        CHECK_EQUAL(1500U, a.Send(0, 1500).value());
        CHECK_EQUAL(1000U, a.Take().payload_.length());
    }

    TEST(TcpPathMtuTests, BeforeTheHandshakeTheMssLearnedFromTheSynIsCapped)
    {
        //  Under the 536 assumed until the SYN-ACK says otherwise, and then a larger one, which changes nothing.

        End active{A_SETUP};
        End passive{B_SETUP};

        active.block().connect(START, active.sender());
        passive.Accept(active.Take());
        active.block().path_mss_fell(500, START, active.sender());
        active.block().path_mss_fell(1000, START, active.sender());
        CHECK_TRUE(active.Quiet());

        Deliver(passive, active);
        CheckState(active, State::ESTABLISHED);
        CHECK_EQUAL(500, active.status().send_mss_);
    }

    TEST(TcpPathMtuTests, WhatGoesAgainIsNotTimed)
    {
        //  Karn's rule: an ACK five seconds on would otherwise raise the RTO past its minimum.

        const stack_time acknowledged = START + milliseconds(5000);

        CHECK_EQUAL(2U * MSS, a.Send(0, 2 * MSS).value());
        Deliver(a, b);
        a.block().path_mss_fell(1000, START, a.sender());
        Deliver(a, b);

        a.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(101 + 2 * MSS), .control_ = {.ack_ = true}, .window_ = 10000},
                  byte_view(), acknowledged);
        CHECK_EQUAL(10U, a.Send(10, 10, acknowledged).value());
        CHECK_TRUE(a.block().next_deadline() == acknowledged + milliseconds(1000));
    }

    TEST(TcpPathMtuTests, ARecoveryThatEndsWhileDataGoesAgainLeavesTwoSegmentsWindow)
    {
        constexpr uint16_t SMALL_MSS = MSS / 2;
        constexpr uint32_t IN_FLIGHT = 10 * MSS;
        const auto acknowledge = [](uint32_t number) -> tcp_segment_fields
        { return {.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(number), .control_ = {.ack_ = true}, .window_ = UINT16_MAX}; };

        //  More duplicates let more of it go again before the ACK of everything, which then is past where that got to.

        for (uint32_t duplicates = 3; duplicates < 10; duplicates++)
        {
            End sender{A_SETUP};

            OpenToAPeer(sender, UINT16_MAX);
            CHECK_EQUAL(IN_FLIGHT, sender.Send(0, IN_FLIGHT).value());

            for (uint32_t i = 0; i < duplicates; i++)
            {
                sender.Receive(acknowledge(101));

                if (i == 2)
                {
                    sender.block().path_mss_fell(SMALL_MSS, START, sender.sender());
                }
            }

            sender.Receive(acknowledge(101 + IN_FLIGHT));
            CHECK_EQUAL(2U * SMALL_MSS, sender.status().congestion_window_);

            while (!sender.Quiet())
            {
                (void)sender.Take();
            }

            CHECK_EQUAL(2U * SMALL_MSS, sender.Send(IN_FLIGHT, 2 * SMALL_MSS).value());
            CHECK_EQUAL(SMALL_MSS, sender.Take().payload_.length());
            CHECK_EQUAL(SMALL_MSS, sender.Take().payload_.length());
        }
    }

    TEST(TcpPathMtuTests, AClosedConnectionSendsNothingAgain)
    {
        CHECK_EQUAL(2U * MSS, a.Send(0, 2 * MSS).value());

        while (!a.Quiet())
        {
            (void)a.Take();
        }

        a.Receive({.sequence_ = tcp_sequence(301), .control_ = {.rst_ = true}});
        CheckState(a, State::CLOSED, Ending::RESET);

        a.block().path_mss_fell(1000, START, a.sender());
        CHECK_TRUE(a.Quiet());
    }

    TEST(TcpBusyInterfaceTests, AWriteFoundAfterTheEndSendsNothing)
    {
        End sender{A_SETUP};

        OpenToAPeer(sender, UINT16_MAX);
        CHECK_EQUAL(8U * MSS, sender.Send(0, 8 * MSS).value());
        (void)sender.block().on_deadline(sender.block().next_deadline(), sender.sender());

        //  The interface is full, so some of what the RTO presumed lost still waits to go again.

        sender.sender().result_ = control_block_sender::send_result_code::BUSY;
        sender.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(101 + MSS), .control_ = {.ack_ = true}, .window_ = UINT16_MAX});
        sender.sender().result_ = control_block_sender::send_result_code::SUCCESS;

        while (!sender.Quiet())
        {
            (void)sender.Take();
        }

        const byte_buffer<MSS> more = Stream<MSS>(8 * MSS, MSS);

        CHECK_EQUAL(MSS, sender.block().write(more.view()).value());
        sender.Receive({.sequence_ = tcp_sequence(301), .control_ = {.rst_ = true}});
        CheckState(sender, State::CLOSED, Ending::RESET);

        sender.block().send_written(START, sender.sender());
        CHECK_TRUE(sender.Quiet());
    }

    TEST(TcpFastRecoveryTests, PartialAcksNeverLeaveTheWindowUnderASegment)
    {
        FastRetransmitted();

        //  The first takes the window down to a segment, and the second would take it lower.

        Answer(11781);
        CheckWindow(MSS, HALF_OF_FIVE);
        Answer(11881);
        CheckWindow(MSS, HALF_OF_FIVE);
    }

    TEST(TcpRfc5961Tests, AnswersToEmptySegmentsOutOfTheWindowAreRateLimited)
    {
        const tcp_segment_fields old = {.sequence_ = tcp_sequence(50), .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true}};

        b.Receive(old);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 101);
        b.Receive(old);
        CHECK_TRUE(b.Quiet());

        //  Text or a FIN sent again always is answered: the ACK of it may have been lost.

        for (uint32_t i = 0; i < 2; i++)
        {
            b.ReceiveStream(old, 0, 10);
            CheckSegment(b.Take(), 301, {.ack_ = true}, 101);
            b.Receive({.sequence_ = tcp_sequence(50), .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true, .fin_ = true}});
            CheckSegment(b.Take(), 301, {.ack_ = true}, 101);
        }

        b.Receive(old, byte_view(), START + network_stack_limits::TCP_CHALLENGE_ACK_INTERVAL);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 101);
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    //  Without Nagle, so what fills a window exactly goes at once.

    TEST_GROUP(TcpFullWindowTests)
    {
        End a{NoDelay(A_SETUP)};
        End b{NoDelay(B_SETUP)};
    };
#pragma GCC diagnostic pop

    //  Each end's ACKs then start at the right edge of the other's window.

    TEST(TcpFullWindowTests, TwoEndsThatFilledEachOthersWindowsRecoverALossWithoutATimeout)
    {
        constexpr size_t WINDOW = 10 * MSS;

        Open(a, b);

        //  The congestion window must not be what limits them.

        while ((a.status().congestion_window_ < RECEIVE_BUFFER) || (b.status().congestion_window_ < RECEIVE_BUFFER))
        {
            a.Send(0, WINDOW);
            Transfer(a, b);
            CheckRead(b, 0, WINDOW);
            Deliver(b, a);
            b.Send(0, WINDOW);
            Transfer(b, a);
            CheckRead(a, 0, WINDOW);
            Deliver(a, b);
        }

        //  The window each offers now, which the other then fills.

        const auto offered = [](End &from, End &to)
        {
            from.Send(0, 10);
            Deliver(from, to);

            const sent_segment &ack = DelayedAck(to);

            from.Receive(ack);

            return static_cast<size_t>(ack.fields_.window_);
        };

        const size_t by_b = offered(a, b);
        const size_t by_a = offered(b, a);

        a.Send(10, by_b);
        b.Send(10, by_a);
        a.Take();
        b.Take();

        uint32_t passed = 0;

        for (; !(a.Quiet() && b.Quiet()) && (passed < 60); passed++)
        {
            if (!a.Quiet())
            {
                b.Receive(a.Take());
            }

            if (!b.Quiet())
            {
                a.Receive(b.Take());
            }
        }

        CHECK_TRUE(a.Quiet() && b.Quiet());
        CHECK_EQUAL(10 + by_a, a.status().readable_);
        CHECK_EQUAL(10 + by_b, b.status().readable_);
    }

    TEST(TcpRetransmissionTests, TheThresholdIsHeldWhileTheSameSegmentTimesOut)
    {
        OpenToAPeer(a, 60000);
        a.Send(0, 10 * MSS);

        Expire(a);
        CHECK_EQUAL(5U * MSS, a.status().slow_start_threshold_);
        Expire(a);
        Expire(a);
        CHECK_EQUAL(5U * MSS, a.status().slow_start_threshold_);

        //  Once something new is acknowledged, the next loss counts.

        a.Receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(101 + 10 * MSS), .control_ = {.ack_ = true}, .window_ = 60000});
        a.Send(0, 2 * MSS);
        Expire(a);
        CHECK_EQUAL(2U * MSS, a.status().slow_start_threshold_);
    }

    //  Checks each segment against the window the test last offered, as more than a recording_sender holds go by.

    class WindowChecker : public control_block_sender
    {
    public:
        send_result send_udp(udp_port, const udp_endpoint &, byte_view) override
        {
            return {};
        }

        send_result send_echo_request(const ip_address &, const icmp_echo_fields &, size_t) override
        {
            return {};
        }

        send_result send_tcp(const ip_endpoints &, const tcp_segment_fields &fields, const byte_pieces &payload) override
        {
            const tcp_sequence end = fields.sequence_ + static_cast<uint32_t>(payload.length());

            next_ = (end > next_) ? end : next_;
            over_ += (end > edge_) ? 1 : 0;

            return {};
        }

        tcp_sequence next_{101};
        tcp_sequence edge_{101};
        uint32_t over_ = 0;
    };

    TEST(TcpDataTests, AWriteDuringASendIsNotSentPastTheWindow)
    {
        constexpr uint16_t WINDOW = 700;

        static ConnectionBuffers<> buffers;
        static tcp_connection_block block(NoDelay(A_SETUP), buffers.regions());
        WindowChecker sender;
        uint32_t done = 0;

        const auto receive = [&](const tcp_segment_fields &fields)
        {
            tcp_segment_fields from_b = fields;

            from_b.ports_ = {.source_ = B_PORT, .destination_ = A_PORT};

            const Arriving arriving({.source_ = PEER, .destination_ = HOST}, from_b);

            block.on_input({.segment_ = arriving.segment(), .now_ = START}, sender);
        };

        block.connect(START, sender);
        sender.edge_ = tcp_sequence(101 + WINDOW);
        receive({.sequence_ = tcp_sequence(300), .acknowledgment_ = tcp_sequence(101), .control_ = {.ack_ = true, .syn_ = true}, .window_ = WINDOW, .mss_ = 536});

        auto write = [&]()
        {
            static const minstd::array<uint8_t, 64> bytes = {};

            while (__atomic_load_n(&done, __ATOMIC_ACQUIRE) == 0)
            {
                (void)block.write(byte_view(bytes));
            }
        };

        Thread writer(write);

        for (uint32_t i = 0; i < 300000; i++)
        {
            sender.edge_ = sender.next_ + WINDOW;
            receive({.sequence_ = tcp_sequence(301), .acknowledgment_ = sender.next_, .control_ = {.ack_ = true}, .window_ = WINDOW});
            block.send_written(START, sender);
        }

        __atomic_store_n(&done, 1U, __ATOMIC_RELEASE);
        writer.Join();

        CHECK_EQUAL(0U, sender.over_);
    }
} // namespace
