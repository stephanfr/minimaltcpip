// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "control_block_test_support.h"
#include "ipv4.h"
#include "network_stack_limits.h"
#include "tcp.h"
#include "tcp_connection_block.h"

namespace
{
    using namespace minimaltcpip;

    using Counter = stack_counters;
    using State = tcp_state;
    using Ending = tcp_ending;
    using sent_segment = recording_sender::sent_segment;
    using Code = tcp_connection_result_code;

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

    const stack_time START = stack_time(milliseconds(1000));

    //  Bytes whose value is their position modulo 251, so a byte out of place shows.

    template <size_t CAPACITY = tcp_connection_block::SEND_BUFFER>
    byte_buffer<CAPACITY> Stream(size_t position, size_t length)
    {
        byte_buffer<CAPACITY> bytes;

        for (size_t i = 0; i < length; i++)
        {
            bytes.append(static_cast<uint8_t>((position + i) % 251));
        }

        return bytes;
    }

    //  A segment as the stack gives it to a connection: built into a datagram, then parsed back out of it.

    class Arriving
    {
    public:
        Arriving(const ipv4_endpoints &addresses, const tcp_segment_fields &fields, byte_view payload = byte_view())
            : datagram_(tcp_segment_for(addresses, 1, fields, payload)),
              segment_(tcp_segment::parse(ipv4_header::parse(datagram_.bytes()).value()).value())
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
        ipv4_datagram datagram_;
        tcp_segment segment_;
    };

    //  A connection, and what it has sent that the test hasn't looked at yet.

    class End
    {
    public:
        explicit End(const tcp_connection_setup &setup)
            : block_(setup),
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
            const byte_buffer<tcp_connection_block::SEND_BUFFER> bytes = Stream(position, length);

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

            if (bytes)
            {
                block_.offer_window(sender_);
            }

            return bytes;
        }

        step Accept(const sent_segment &syn, stack_time now = START)
        {
            const Arriving arriving(syn);

            return block_.accept(arriving.segment(), now, sender_);
        }

    private:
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

    void OpenToAPeer(End &end, uint16_t window)
    {
        end.block().connect(START, end.sender());
        end.Take();
        end.Receive({.sequence_ = tcp_sequence(300), .acknowledgment_ = tcp_sequence(101), .control_ = {.ack_ = true, .syn_ = true},
                     .window_ = window, .mss_ = MSS});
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

            CHECK_TRUE(bytes.value().view() == expected.view());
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

    TEST(TcpOpeningTests, TheThreeWayHandshake)
    {
        CheckState(a, State::CLOSED);

        check_step(a.block().connect(START, a.sender()), delivery::ACCEPTED, minstd::nullopt);
        CheckState(a, State::SYN_SENT);

        const sent_segment &syn = a.Take();

        CheckSegment(syn, 100, {.syn_ = true});
        CHECK_TRUE(syn.fields_.mss_ == MSS);
        CHECK_EQUAL(tcp_connection_block::RECEIVE_BUFFER, static_cast<size_t>(syn.fields_.window_));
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
        CHECK_TRUE(data.payload_.view() == hello.view());

        check_step(b.Receive(data), delivery::ACCEPTED, completion_event::RECEIVED);
        CHECK_EQUAL(5U, b.status().readable_);

        const sent_segment &ack = DelayedAck(b);

        CheckSegment(ack, 301, {.ack_ = true}, 106);
        CHECK_EQUAL(tcp_connection_block::RECEIVE_BUFFER - 5, static_cast<size_t>(ack.fields_.window_));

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
        CHECK_EQUAL(tcp_connection_block::SEND_BUFFER - 10000, a.Send(0, 10000).value());
        CheckCode(Code::FULL, a.Send(0, 1).result_code());
        CHECK_EQUAL(0U, a.Send(byte_view()).value());
        CHECK_EQUAL(tcp_connection_block::SEND_BUFFER, a.status().queued_);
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

        const uint32_t window_end = 101 + tcp_connection_block::RECEIVE_BUFFER;

        //  An empty segment must start in the window, and isn't answered when it does.

        for (const uint32_t sequence : {101U, window_end - 1})
        {
            check_step(b.Receive({.sequence_ = tcp_sequence(sequence), .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true}}),
                       delivery::ACCEPTED, minstd::nullopt);
            CHECK_TRUE(b.Quiet());
        }

        for (const uint32_t sequence : {100U, window_end})
        {
            check_step(b.Receive({.sequence_ = tcp_sequence(sequence), .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true}}),
                       delivery::ACCEPTED, minstd::nullopt);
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
        CHECK_EQUAL(tcp_connection_block::SEND_BUFFER, a.Send(0, tcp_connection_block::SEND_BUFFER).value());
        Transfer(a, b);
        CHECK_EQUAL(0U, a.status().queued_);
        CHECK_EQUAL(0U, b.sender().segments_[b.sender().segments_sent_ - 1].fields_.window_);

        //  With the window closed, only an empty segment at RCV.NXT is acceptable.

        const tcp_sequence next = tcp_sequence(101 + tcp_connection_block::RECEIVE_BUFFER);

        b.Receive({.sequence_ = next, .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true}});
        CHECK_TRUE(b.Quiet());

        b.Receive({.sequence_ = next + 1, .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true}});
        CheckSegment(b.Take(), 301, {.ack_ = true}, next.value());

        b.ReceiveStream({.sequence_ = next, .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true}}, 0, 1);
        CheckSegment(b.Take(), 301, {.ack_ = true}, next.value());
        CHECK_EQUAL(tcp_connection_block::RECEIVE_BUFFER, b.status().readable_);

        //  The read that opens it tells A, as does one that doubles the window A knows of; the next doesn't need to.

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

        for (const uint32_t sequence : {100U, static_cast<uint32_t>(101 + tcp_connection_block::RECEIVE_BUFFER)})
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

        const uint32_t oldest = 301U - static_cast<uint32_t>(tcp_connection_block::RECEIVE_BUFFER);     //  before 0: sequence numbers wrap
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

        const size_t room = tcp_connection_block::RECEIVE_BUFFER - 10;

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

        const tcp_time_wait_entry entry = a.block().time_wait_entry();

        CHECK_TRUE(entry.endpoints_ == a.status().endpoints_);
        CHECK_EQUAL(112U, entry.snd_nxt_.value());
        CHECK_EQUAL(302U, entry.rcv_nxt_.value());
        CHECK_TRUE(entry.ends_ == later + network_stack_limits::TCP_TIME_WAIT);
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
        CHECK_EQUAL(tcp_connection_block::SEND_BUFFER, a.Send(0, tcp_connection_block::SEND_BUFFER).value());
        Transfer(a, b);

        for (int read = 0; read < 3; read++)
        {
            CHECK_EQUAL(network_stack_limits::MAX_TCP_READ, b.Read().value().length());
            CHECK_TRUE(b.Quiet());
        }

        //  A segment the peer sends now still sees a closed window, and its text isn't taken though there is room.

        const tcp_sequence next = tcp_sequence(101 + tcp_connection_block::RECEIVE_BUFFER);

        b.Receive({.sequence_ = next + 1, .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true}});
        CHECK_EQUAL(0U, b.Take().fields_.window_);
        b.ReceiveStream({.sequence_ = next, .acknowledgment_ = tcp_sequence(301), .control_ = {.ack_ = true}}, 0, 100);
        CheckSegment(b.Take(), 301, {.ack_ = true}, next.value());
        CHECK_EQUAL(tcp_connection_block::RECEIVE_BUFFER - 3 * network_stack_limits::MAX_TCP_READ, b.status().readable_);

        CHECK_EQUAL(network_stack_limits::MAX_TCP_READ, b.Read().value().length());

        const sent_segment &update = b.Take();

        CheckSegment(update, 301, {.ack_ = true}, next.value());
        CHECK_EQUAL(tcp_connection_block::RECEIVE_BUFFER / 2, static_cast<size_t>(update.fields_.window_));
    }

    TEST(TcpReceiveWindowTests, TheRightEdgeOfTheWindowStaysPutAsTextArrives)
    {
        End a{A_SETUP};
        End b{B_SETUP};

        Open(a, b);

        const uint32_t right_edge = 101 + tcp_connection_block::RECEIVE_BUFFER;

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

        //  A read moves it right by what it took, though A only hears of that with B's next segment.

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

        //  Smaller segments count by their bytes: three of 1000 make more than 2 * 1460.

        const uint32_t next = 101 + 2 * MSS;

        Text(next, 1000);
        Text(next + 1000, 1000);
        CHECK_TRUE(b.Quiet());
        Text(next + 2000, 1000);
        CheckSegment(b.Take(), 301, {.ack_ = true}, next + 3000);
    }

    TEST(TcpDelayedAckTests, AFinTextPastAGapAndTextFillingItAreAcknowledgedAtOnce)
    {
        Text(101, 10);
        CHECK_TRUE(b.Quiet());

        //  The text is kept, but a FIN past a gap waits for the peer to send it again.

        Text(121, 10, START, {.ack_ = true, .fin_ = true});
        CheckSegment(b.Take(), 301, {.ack_ = true}, 111);

        Text(111, 5);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 116);
        Text(116, 5);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 131);

        Text(131, 0, START, {.ack_ = true, .fin_ = true});
        CheckSegment(b.Take(), 301, {.ack_ = true}, 132);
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

        CheckSegment(ack, 301, {.ack_ = true}, 101 + static_cast<uint32_t>(tcp_connection_block::RECEIVE_BUFFER));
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
        CHECK_EQUAL(tcp_connection_block::SEND_BUFFER, a.Send(0, tcp_connection_block::SEND_BUFFER).value());
        Transfer(a, b);
        CHECK_EQUAL(10U, b.Send(0, 10).value());
        b.Take();

        //  At RCV.NXT, its ACK counts and it is answered, though its text can't be taken.

        const tcp_sequence next = tcp_sequence(101 + tcp_connection_block::RECEIVE_BUFFER);

        b.ReceiveStream({.sequence_ = next, .acknowledgment_ = tcp_sequence(311), .control_ = {.ack_ = true}, .window_ = 10000}, 0, 10);
        CHECK_EQUAL(0U, b.status().queued_);
        CHECK_EQUAL(tcp_connection_block::RECEIVE_BUFFER, b.status().readable_);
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
        CHECK_EQUAL(tcp_connection_block::SEND_BUFFER, a.Send(0, tcp_connection_block::SEND_BUFFER).value());
        Transfer(a, b);

        const uint32_t next = 101 + static_cast<uint32_t>(tcp_connection_block::RECEIVE_BUFFER);

        Urgent(next, 10, 5);
        CHECK_EQUAL(tcp_connection_block::RECEIVE_BUFFER + 5, b.status().urgent_);
        CHECK_EQUAL(tcp_connection_block::RECEIVE_BUFFER, b.status().readable_);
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
        static constexpr uint16_t WINDOW = tcp_connection_block::RECEIVE_BUFFER;

        End a{A_SETUP};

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

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP_BASE(TcpCongestionWindowTests, PeerTest)
    {};
#pragma GCC diagnostic pop

    TEST(TcpCongestionWindowTests, TheInitialWindowIsAboutFourKilobytesInTwoToFourSegments)
    {
        const uint16_t sizes[] = {536, 1095, 1096, 2190, 2191};
        const uint32_t segments[] = {4, 4, 3, 3, 2};

        for (size_t i = 0; i < 5; i++)
        {
            tcp_connection_setup setup = A_SETUP;

            setup.path_mss_ = 4000;

            End end(setup);

            end.block().connect(START, end.sender());
            CHECK_EQUAL(0U, end.status().congestion_window_);
            end.Receive({.sequence_ = tcp_sequence(300), .acknowledgment_ = tcp_sequence(101), .control_ = {.ack_ = true, .syn_ = true},
                         .window_ = WINDOW, .mss_ = sizes[i]});
            CHECK_EQUAL(segments[i] * sizes[i], end.status().congestion_window_);
            CHECK_EQUAL(UINT16_MAX, end.status().slow_start_threshold_);
        }

        CHECK_EQUAL(10000U, a.Send(0, 10000).value());
        CHECK_EQUAL(3U, TakeFrom(101));
        CHECK_EQUAL(10000U, a.status().queued_);
    }

    TEST(TcpCongestionWindowTests, ALostSynLeavesAWindowOfOneSegment)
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

    TEST(TcpCongestionWindowTests, AFinPresumedLostGoesAgainAfterTheData)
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
        CheckSegment(a.Take(), 1561, {.ack_ = true, .psh_ = true}, 301);
        CheckSegment(a.Take(), 3021, {.ack_ = true, .fin_ = true}, 301);
        CHECK_TRUE(a.Quiet());
        Answer(3022, expired);
        CheckState(a, State::FIN_WAIT_2);
    }

    TEST(TcpCongestionWindowTests, AConnectionIdleForLongerThanTheRtoStartsAgainFromTheInitialWindow)
    {
        CHECK_EQUAL(3 * MSS, a.Send(0, 3 * MSS).value());
        CHECK_EQUAL(3U, TakeFrom(101));
        Answer(1561);
        Answer(3021);
        Answer(4481);
        CheckWindow(6 * MSS, UINT16_MAX);

        //  Idle for exactly the RTO, the window stays.

        const stack_time later = START + milliseconds(1000);

        CHECK_EQUAL(6 * MSS, a.Send(0, 6 * MSS, later).value());
        CHECK_EQUAL(6U, TakeFrom(4481));
        Answer(13241, later);
        CheckWindow(7 * MSS, UINT16_MAX);

        const stack_time idle = later + milliseconds(1001);

        CHECK_EQUAL(6 * MSS, a.Send(0, 6 * MSS, idle).value());
        CheckWindow(3 * MSS, UINT16_MAX);
        CHECK_EQUAL(3U, TakeFrom(13241));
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
    TEST_GROUP_BASE(TcpFastRecoveryTests, PeerTest)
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
            check_step(Answer(3021, now), delivery::ACCEPTED, minstd::nullopt, Counter::TCP_FAST_RETRANSMITS);
            CHECK_EQUAL(1U, TakeFrom(3021));
        }
    };
#pragma GCC diagnostic pop

    TEST(TcpFastRecoveryTests, TheThirdDuplicateAckSendsTheMissingSegmentAtOnce)
    {
        FiveInFlight();
        check_step(Answer(3021), delivery::ACCEPTED, minstd::nullopt);
        check_step(Answer(3021), delivery::ACCEPTED, minstd::nullopt);
        CHECK_TRUE(a.Quiet());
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
        check_step(a.ReceiveStream({.sequence_ = tcp_sequence(301), .acknowledgment_ = tcp_sequence(3021), .control_ = {.ack_ = true},
                                    .window_ = WINDOW}, 0, 10),
                   delivery::ACCEPTED, completion_event::RECEIVED);
        CHECK_TRUE(a.Quiet());
        a.Receive({.sequence_ = tcp_sequence(311), .acknowledgment_ = tcp_sequence(3021), .control_ = {.ack_ = true, .fin_ = true}, .window_ = WINDOW});
        CheckSegment(a.Take(), 10321, {.ack_ = true}, 312);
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
        CHECK_EQUAL(1U, TakeFrom(10321));
        Answer(3021);
        CHECK_EQUAL(1U, TakeFrom(11781));
    }

    TEST(TcpFastRecoveryTests, APartialAckSendsTheNextMissingSegmentAndOnlyTheFirstRestartsTheTimer)
    {
        FastRetransmitted();

        //  The segment at 5941 was lost too.  The window loses what was acknowledged, but a segment, so one new segment
        //      goes as well.

        const stack_time first = START + milliseconds(100);

        check_step(Answer(5941, first), delivery::ACCEPTED, minstd::nullopt, Counter::TCP_FAST_RETRANSMITS);
        CheckSegment(a.Take(), 5941, {.ack_ = true}, 301);
        CHECK_EQUAL(1U, TakeFrom(10321));
        CheckWindow(HALF_OF_FIVE + 2 * MSS, HALF_OF_FIVE);
        CHECK_TRUE(a.block().next_deadline() == first + milliseconds(1000));

        check_step(Answer(7401, first + milliseconds(100)), delivery::ACCEPTED, minstd::nullopt, Counter::TCP_FAST_RETRANSMITS);
        CheckSegment(a.Take(), 7401, {.ack_ = true}, 301);
        CHECK_EQUAL(1U, TakeFrom(11781));
        CHECK_TRUE(a.block().next_deadline() == first + milliseconds(1000));
    }

    TEST(TcpFastRecoveryTests, AFullAckEndsFastRecoveryWithTheWindowWhatIsInFlightAllows)
    {
        FastRetransmitted();
        check_step(Answer(10321), delivery::ACCEPTED, minstd::nullopt);
        CheckWindow(2 * MSS, HALF_OF_FIVE);
        CHECK_EQUAL(2U, TakeFrom(10321));

        //  Duplicates are counted afresh, and the window the next recovery inflates lets a new segment go.

        Answer(10321);
        Answer(10321);
        CHECK_TRUE(a.Quiet());
        check_step(Answer(10321), delivery::ACCEPTED, minstd::nullopt, Counter::TCP_FAST_RETRANSMITS);
        CheckSegment(a.Take(), 10321, {.ack_ = true}, 301);
        CHECK_EQUAL(1U, TakeFrom(13241));
        CheckWindow(2 * MSS + 3 * MSS, 2 * MSS);
    }

    TEST(TcpFastRecoveryTests, AFullAckWithNewDataInFlightLeavesTheWindowAtTheThreshold)
    {
        FastRetransmitted();
        Answer(3021);
        Answer(3021);
        CHECK_EQUAL(2U, TakeFrom(10321));
        Answer(10321);
        CheckWindow(HALF_OF_FIVE, HALF_OF_FIVE);
        CHECK_TRUE(a.Quiet());
    }

    TEST(TcpFastRecoveryTests, AnAckOfWhatWentAgainSaysNothingOfTheRoundTrip)
    {
        FastRetransmitted(START + milliseconds(100));

        const stack_time repaired = START + milliseconds(3000);

        Answer(10321, repaired);
        CHECK_EQUAL(2U, TakeFrom(10321));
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

        CHECK_EQUAL(1U, TakeFrom(3021));
        CheckWindow(MSS, HALF_OF_FIVE);
        Answer(3021, expired);
        CheckWindow(MSS, HALF_OF_FIVE);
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
        const uint32_t window_end = 101 + tcp_connection_block::RECEIVE_BUFFER;

        Text(window_end - 10, 20);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 101);

        for (uint32_t next = 101; next < window_end - 10;)
        {
            const uint32_t length = ((window_end - 10 - next) < MSS) ? (window_end - 10 - next) : MSS;

            Text(next, length);
            next += length;
            CheckSegment(b.Take(), 301, {.ack_ = true}, (next == window_end - 10) ? window_end : next);
        }

        CHECK_EQUAL(tcp_connection_block::RECEIVE_BUFFER, b.status().readable_);
        CHECK_TRUE(b.Quiet());
        CheckRead(b, 0, tcp_connection_block::RECEIVE_BUFFER);
    }

    TEST(TcpOutOfOrderTests, TextPastAGapIsCutOffAtTheWindowOfferedNotTheBuffer)
    {
        //  A read too small to open the window leaves the buffer more room than the window offered from RCV.NXT, 601.

        Text(101, 500);
        CheckRead(b, 0, 500);

        const uint32_t window_end = 601 + tcp_connection_block::RECEIVE_BUFFER - 500;

        Text(window_end - 500, 1000);
        CheckSegment(b.Take(), 301, {.ack_ = true}, 601);

        for (uint32_t next = 601; next < window_end - 500;)
        {
            const uint32_t length = ((window_end - 500 - next) < MSS) ? (window_end - 500 - next) : MSS;

            Text(next, length);
            next += length;
            CheckSegment(b.Take(), 301, {.ack_ = true}, (next == window_end - 500) ? window_end : next);
        }

        CHECK_EQUAL(tcp_connection_block::RECEIVE_BUFFER - 500, b.status().readable_);
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(TcpIcmpErrorTests)
    {
        End a{A_SETUP};
        End b{B_SETUP};

        icmp_report Report(uint8_t type, uint8_t code) const
        {
            return {.destination_ = {.ip_address_ = PEER, .port_ = udp_port(80)}, .reporter_ = ROUTER, .type_ = type, .code_ = code,
                    .tcp_sequence_ = tcp_sequence(101), .now_ = START};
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
} // namespace
