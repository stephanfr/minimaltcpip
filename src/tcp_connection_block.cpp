// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "tcp_connection_block.h"

#include <algorithm>

namespace minimaltcpip
{
    tcp_connection_block::tcp_connection_block(const tcp_connection_setup &setup, tcp_buffer_regions buffers) noexcept
        : send_buffer_(buffers.send_),
          receive_buffer_(buffers.receive_.subregion(0, MAX_RECEIVE_BUFFER)),
          setup_(setup),
          send_mss_(default_mss()),
          peer_segment_(minstd::min(setup.receive_mss_, default_mss())),
          ssthresh_(largest_in_flight()),
          snd_una_(setup.initial_sequence_),
          snd_nxt_(setup.initial_sequence_),
          rcv_wnd_(largest_window())
    {
    }

    step tcp_connection_block::connect(stack_time now, control_block_sender &sender)
    {
        now_ = now;
        snd_nxt_ = setup_.initial_sequence_ + 1;
        state_ = tcp_state::SYN_SENT;
        send_syn(sender);
        sent_new(now);

        return {};
    }

    step tcp_connection_block::accept(const tcp_segment &syn, stack_time now, control_block_sender &sender)
    {
        now_ = now;
        passive_ = true;
        rcv_nxt_ = syn.sequence() + 1;
        learn_options(syn);
        snd_nxt_ = setup_.initial_sequence_ + 1;
        state_ = tcp_state::SYN_RECEIVED;
        send_syn(sender);
        sent_new(now);

        return {};
    }

    step tcp_connection_block::on_input(const tcp_input &input, control_block_sender &sender)
    {
        now_ = input.now_;

        switch (state_)
        {
        case tcp_state::CLOSED:
            return {.delivery_ = delivery::REFUSED};

        case tcp_state::SYN_SENT:
            return on_syn_sent(input, sender);

        default:
            return on_synchronized(input, sender);
        }
    }

    //  RFC 9293 3.10.7.3.

    step tcp_connection_block::on_syn_sent(const tcp_input &input, control_block_sender &sender)
    {
        const tcp_segment &segment = input.segment_;
        const tcp_control &control = segment.control();

        //  Our SYN is the only thing it can acknowledge: anything else is from an old connection.

        if (control.ack_ && ((segment.acknowledgment() <= setup_.initial_sequence_) || (segment.acknowledgment() > snd_nxt_)))
        {
            if (!control.rst_)
            {
                send_reset(segment.acknowledgment(), sender);
            }

            return {};
        }

        if (control.rst_)
        {
            if (!control.ack_)
            {
                return {};
            }

            step refused = end(tcp_ending::REFUSED);

            refused.counts_.add(stack_counters::TCP_RESETS_RECEIVED);

            return refused;
        }

        if (!control.syn_)
        {
            return {};
        }

        rcv_nxt_ = segment.sequence() + 1;
        learn_options(segment);

        if (control.ack_)
        {
            synchronize(segment.acknowledgment(), input.now_);
            take_window(segment);
            last_heard_ = input.now_;
            state_ = tcp_state::ESTABLISHED;
            take_urgent(segment);
            (void)take_text(segment);          //  it starts at RCV.NXT

            if (take_fin(segment))
            {
                state_ = tcp_state::CLOSE_WAIT;
            }

            (void)transmit(owed_ack::NOW, input.now_, sender);

            return {.event_ = completion_event::CONNECTED};
        }

        //  A simultaneous open: the peer's SYN crossed ours.  The SYN goes again, so it can't be timed (RFC 6298 3).

        state_ = tcp_state::SYN_RECEIVED;
        send_syn(sender);
        timed_.reset();

        return {};
    }

    //  RFC 9293 3.10.7.4, for every state from SYN-RECEIVED on, with RFC 5961's checks: a RST or SYN that isn't
    //      exactly what the peer would send, and an ACK out of range, only get a challenge ACK.

    step tcp_connection_block::on_synchronized(const tcp_input &input, control_block_sender &sender)
    {
        const tcp_segment &segment = input.segment_;
        const tcp_control &control = segment.control();

        if (!acceptable(segment))
        {
            refuse(segment, input.now_, sender);

            return {};
        }

        last_heard_ = input.now_;

        if (control.rst_)
        {
            return (segment.sequence() == rcv_nxt_) ? reset() : challenge(input.now_, sender);
        }

        if (control.syn_)
        {
            const bool starting_over = passive_ && (state_ == tcp_state::SYN_RECEIVED);

            return starting_over ? end(tcp_ending::RESET) : challenge(input.now_, sender);
        }

        if (!control.ack_)
        {
            return {};
        }

        step taken;

        if (state_ == tcp_state::SYN_RECEIVED)
        {
            if (!finish_handshake(segment, input.now_, sender))
            {
                return {};
            }

            taken.event_ = completion_event::CONNECTED;
        }

        if (!acknowledges_in_range(segment))
        {
            return challenge(input.now_, sender);
        }

        if (take_acknowledgment(segment, input.now_, sender))
        {
            taken.counts_.add(stack_counters::TCP_FAST_RETRANSMITS);
        }

        if (fin_acknowledged())
        {
            if (const step closed = close_our_side(input.now_); closed.event_)
            {
                return closed;
            }
        }

        taken = take_data(segment, input.now_, taken);

        if (transmit(owed(segment), input.now_, sender))
        {
            taken.counts_.add(stack_counters::TCP_FAST_RETRANSMITS);
        }

        return taken;
    }

    //  A segment outside the window: a FIN sent again in TIME-WAIT restarts the wait.

    void tcp_connection_block::refuse(const tcp_segment &segment, stack_time now, control_block_sender &sender)
    {
        if (segment.control().rst_)
        {
            return;
        }

        if ((state_ == tcp_state::TIME_WAIT) && segment.control().fin_)
        {
            time_wait_end_ = now + TIME_WAIT_DURATION;
        }

        correct(segment, now, sender);
    }

    //  The ACK that ends SYN-RECEIVED.  False, after a RST, if it doesn't acknowledge our SYN.

    bool tcp_connection_block::finish_handshake(const tcp_segment &segment, stack_time now, control_block_sender &sender)
    {
        const tcp_sequence acknowledged = segment.acknowledgment();

        if ((acknowledged <= snd_una_) || (acknowledged > snd_nxt_))
        {
            send_reset(acknowledged, sender);

            return false;
        }

        synchronize(acknowledged, now);
        take_window(segment);
        state_ = fin_queued_ ? tcp_state::FIN_WAIT_1 : tcp_state::ESTABLISHED;

        return true;
    }

    //  RFC 5961 5.2: of something sent, and no older than the largest window the peer has offered.

    bool tcp_connection_block::acknowledges_in_range(const tcp_segment &segment) const noexcept
    {
        const tcp_sequence acknowledged = segment.acknowledgment();

        return (acknowledged <= snd_nxt_) && ((acknowledged >= snd_una_) || ((snd_una_ - acknowledged) <= max_snd_wnd_));
    }

    //  The peer has acknowledged our FIN: SETTLED if it had already sent its own.

    step tcp_connection_block::close_our_side(stack_time now) noexcept
    {
        switch (state_)
        {
        case tcp_state::FIN_WAIT_1:
            state_ = tcp_state::FIN_WAIT_2;
            return {};

        case tcp_state::CLOSING:
            return time_wait(now);

        case tcp_state::LAST_ACK:
            return end(tcp_ending::CLOSED);

        default:
            return {};
        }
    }

    //  The peer's FIN, and everything before it, has arrived: SETTLED if it had already acknowledged ours.

    step tcp_connection_block::close_peers_side(stack_time now) noexcept
    {
        switch (state_)
        {
        case tcp_state::ESTABLISHED:
            state_ = tcp_state::CLOSE_WAIT;
            return {};

        case tcp_state::FIN_WAIT_1:
            state_ = tcp_state::CLOSING;        //  the FINs crossed
            return {};

        case tcp_state::FIN_WAIT_2:
            return time_wait(now);

        default:
            return {};
        }
    }

    //  The segment's urgent pointer, text and FIN.  Returns 'taken' with what came of them added.

    step tcp_connection_block::take_data(const tcp_segment &segment, stack_time now, step taken) noexcept
    {
        const bool had_news = has_news();

        if (receiving())
        {
            take_urgent(segment);
        }

        measure(segment);

        if (receiving() && !take_text(segment))
        {
            taken.counts_.add(stack_counters::TCP_OUT_OF_ORDER);
        }

        if (take_fin(segment))
        {
            if (const step closed = close_peers_side(now); closed.event_)
            {
                taken.event_ = closed.event_;
            }
        }

        if (!taken.event_ && !had_news && has_news())
        {
            taken.event_ = completion_event::RECEIVED;
        }

        return taken;
    }

    bool tcp_connection_block::has_news() const noexcept
    {
        return (receive_buffer_.length() > 0) || fin_received_;
    }

    //  An ACK older than SND.UNA changes nothing.  SND.WL1 and SND.WL2 keep an older segment's window from replacing a
    //      newer one's.  True if a segment went again at once, on duplicate or partial ACKs.

    bool tcp_connection_block::take_acknowledgment(const tcp_segment &segment, stack_time now, control_block_sender &sender)
    {
        const tcp_sequence acknowledged = segment.acknowledgment();
        const bool news = take_sack(segment);
        bool resent = false;

        if (acknowledged < snd_una_)
        {
            return false;
        }

        if (acknowledged > snd_una_)
        {
            const uint32_t newly = acknowledged - snd_una_;

            send_buffer_.acknowledge(newly);
            snd_una_ = acknowledged;
            board_.acknowledge(snd_una_);
            resend_first_ = false;
            duplicate_acks_ = 0;

            if (resend_from_ && (*resend_from_ < snd_una_))
            {
                resend_from_ = snd_una_;        //  before recover(), which asks flight()
            }

            resent = recover(newly, now, sender);

            if (recover_ && (snd_una_ > *recover_))
            {
                recover_.reset();
            }
        }
        else if (sack_ ? news : duplicate(segment))
        {
            resent = take_duplicate(now, sender);
        }

        if ((snd_wl1_ < segment.sequence()) || ((snd_wl1_ == segment.sequence()) && (snd_wl2_ <= acknowledged)))
        {
            take_window(segment);
        }

        return resent;
    }

    //  RFC 5681 2's duplicate ACK: of SND.UNA, with something outstanding, no text or FIN, and the same window.  A SYN
    //      never gets this far.

    bool tcp_connection_block::duplicate(const tcp_segment &segment) const noexcept
    {
        return (snd_nxt_ != snd_una_) && segment.payload().empty() && !segment.control().fin_ && (peers_window(segment) == snd_wnd_);
    }

    //  Adds the ranges the peer says it holds to the scoreboard: true if that is news.  One that isn't within what is
    //      outstanding is from an old ACK, or forged.

    bool tcp_connection_block::take_sack(const tcp_segment &segment) noexcept
    {
        if (!sack_)
        {
            return false;
        }

        const tcp_sack_blocks blocks = segment.sack();
        const tcp_sequence acknowledged = minstd::max(segment.acknowledgment(), snd_una_);
        bool news = false;

        for (size_t i = 0; i < blocks.size(); i++)
        {
            if ((blocks[i].begin_ > acknowledged) && (blocks[i].begin_ < blocks[i].end_) && (blocks[i].end_ <= snd_nxt_))
            {
                news = board_.add(blocks[i]) || news;
            }
        }

        return news;
    }

    //  RFC 5681 3.2 with RFC 6582: the third duplicate ACK starts fast recovery, unless an RTO or an earlier recovery
    //      already covers what is in flight.  Each further one means a segment has left the network, so another may go.
    //
    //      With SACK, RFC 6675 5: one that reports anything new counts, and recovery starts as soon as what is held past
    //      the oldest segment says it was lost.  The scoreboard then says what is in the network, not the window.

    bool tcp_connection_block::take_duplicate(stack_time now, control_block_sender &sender)
    {
        duplicate_acks_++;

        if (fast_recovery_)
        {
            cwnd_ += sack_ ? 0 : send_mss_;

            return false;
        }

        const minstd::optional<tcp_scoreboard::gap> missing = board_.first_gap(snd_una_, snd_una_, send_mss_);

        if (((duplicate_acks_ < DUPLICATE_ACKS) && (!missing || !missing->lost_)) || (!sack_ && (duplicate_acks_ > DUPLICATE_ACKS)) || recover_)
        {
            return false;
        }

        ssthresh_ = threshold_after_loss();
        cwnd_ = ssthresh_ + (sack_ ? 0 : DUPLICATE_ACKS * send_mss_);
        recover_ = tcp_sequence(snd_nxt_.value() - 1);
        fast_recovery_ = true;
        partly_recovered_ = false;
        resent_to_ = snd_una_;
        resend_first_ = true;
        timed_.reset();

        return resend_oldest(now, sender);
    }

    //  New data acknowledged.  Outside fast recovery the window grows.  In it, RFC 6582 3.2: an ACK of everything sent
    //      before the loss ends it, with the window no larger than what is still in flight allows, and a partial ACK
    //      sends the next segment the peer is missing.  Only the first partial ACK restarts the timer, as RFC 6582 4's
    //      Impatient variant does, so a long recovery gives way to an RTO.
    //
    //      With SACK a partial ACK sends nothing itself: transmit() sends what is missing.

    bool tcp_connection_block::recover(uint32_t acknowledged, stack_time now, control_block_sender &sender)
    {
        const stack_time deadline = retransmit_at_;

        progressed(now);

        if (!fast_recovery_)
        {
            grow_window(acknowledged);

            return false;
        }

        if (snd_una_ > *recover_)
        {
            const uint32_t least = minstd::max<uint32_t>(flight(), send_mss_) + send_mss_;

            cwnd_ = minstd::min(ssthresh_, least);
            fast_recovery_ = false;

            return false;
        }

        if (sack_)
        {
            return false;
        }

        if (partly_recovered_)
        {
            retransmit_at_ = deadline;
        }

        const uint32_t deflated = ((cwnd_ > acknowledged) ? cwnd_ - acknowledged : 0) + ((acknowledged >= send_mss_) ? send_mss_ : 0);

        partly_recovered_ = true;
        cwnd_ = minstd::max<uint32_t>(deflated, send_mss_);         //  RFC 6582 allows less, which holds back a resend until an RTO
        resend_first_ = true;

        return resend_oldest(now, sender);
    }

    //  Takes the text from RCV.NXT on, as much as the window offered holds.  False for text past a gap, which is kept
    //      in the window until the gap fills, as far as the receive buffer has ranges for it.

    bool tcp_connection_block::take_text(const tcp_segment &segment) noexcept
    {
        if (segment.payload().empty())
        {
            return true;
        }

        const tcp_sequence first = segment.sequence() + (segment.control().syn_ ? 1 : 0);
        const uint32_t offset = (first > rcv_nxt_) ? (first - rcv_nxt_) : 0;
        const uint32_t skipped = (first > rcv_nxt_) ? 0 : (rcv_nxt_ - first);

        if (offset >= rcv_wnd_)
        {
            return false;
        }

        const size_t written = receive_buffer_.write(segment.payload().subview(skipped, rcv_wnd_ - offset), offset);

        rcv_nxt_ = rcv_nxt_ + static_cast<uint32_t>(written);
        rcv_wnd_ -= static_cast<uint32_t>(written);
        unacknowledged_ += static_cast<uint32_t>(written);

        return offset == 0;
    }

    //  True once everything before the FIN has arrived, with this segment or an earlier one.  One past a gap is
    //      remembered, as its text is, unless the window ends before it.

    bool tcp_connection_block::take_fin(const tcp_segment &segment) noexcept
    {
        if (fin_received_)
        {
            return false;
        }

        if (segment.control().fin_)
        {
            const tcp_sequence fin = segment.sequence() + (segment.control().syn_ ? 1 : 0) + static_cast<uint32_t>(segment.payload().length());

            if ((fin >= rcv_nxt_) && ((fin - rcv_nxt_) <= rcv_wnd_))
            {
                fin_at_ = fin;
            }
        }

        if (!fin_at_ || (*fin_at_ != rcv_nxt_))
        {
            return false;
        }

        rcv_nxt_ = rcv_nxt_ + 1;
        fin_received_ = true;
        receive_buffer_.finish();

        return true;
    }

    //  Urgent data stays in the stream, as RFC 6093 advises, and RCV.UP marks where it ends (MUST-30, 31): the octet
    //      after it (MUST-62).

    void tcp_connection_block::take_urgent(const tcp_segment &segment) noexcept
    {
        const tcp_sequence pointer = segment.sequence() + segment.urgent_pointer();

        if (segment.control().urg_ && (!rcv_up_ || (pointer > *rcv_up_)))
        {
            rcv_up_ = pointer;
        }
    }

    //  The sequence number of the next byte read() gives.

    tcp_sequence tcp_connection_block::read_point() const noexcept
    {
        return tcp_sequence(rcv_nxt_.value() - static_cast<uint32_t>(receive_buffer_.length()) - (fin_received_ ? 1U : 0U));
    }

    size_t tcp_connection_block::urgent() const noexcept
    {
        return (rcv_up_ && (*rcv_up_ > read_point())) ? (*rcv_up_ - read_point()) : 0;
    }

    bool tcp_connection_block::fin_acknowledged() const noexcept
    {
        return fin_sent_ && (snd_una_ == snd_nxt_);
    }

    //  The size of the peer's full segments, which can be less than it was offered: the largest text so far, or, as the
    //      path's MTU may have fallen, that of two segments in a row.

    void tcp_connection_block::measure(const tcp_segment &segment) noexcept
    {
        const size_t length = segment.payload().length();

        if (length == 0)
        {
            return;
        }

        if ((length > peer_segment_) || ((length == last_text_) && (length >= DEFAULT_MSS)))
        {
            peer_segment_ = static_cast<uint32_t>(minstd::min<size_t>(length, setup_.receive_mss_));
        }

        last_text_ = length;
    }

    //  Text taken in order can wait for more (RFC 9293 3.8.6.3, SHLD-18), but not past two full segments (SHLD-19).  A FIN,
    //      anything not taken in order, and text that fills all or part of a gap (RFC 5681 4.2) are answered at once.

    tcp_connection_block::owed_ack tcp_connection_block::owed(const tcp_segment &segment) const noexcept
    {
        if (segment.length() == 0)
        {
            return owed_ack::NONE;
        }

        if (segment.control().fin_ || (rcv_nxt_ != (segment.sequence() + segment.length())) || (receive_buffer_.ranges_past_a_gap() > 0))
        {
            return owed_ack::NOW;
        }

        return (unacknowledged_ >= 2U * peer_segment_) ? owed_ack::NOW : owed_ack::LATER;
    }

    //  The peer acknowledged the SYN.  If the SYN had to be sent again, data starts from a longer RTO than it would, and
    //      from a congestion window of one segment (RFC 5681 3.1).

    void tcp_connection_block::synchronize(tcp_sequence acknowledged, stack_time now) noexcept
    {
        const bool syn_timed_out = (retransmissions_ > 0);

        snd_una_ = acknowledged;
        progressed(now);
        cwnd_ = syn_timed_out ? send_mss_ : initial_window();

        if (syn_timed_out)
        {
            rto_ = RTO_AFTER_SYN_TIMEOUT;
        }
    }

    //  SND.UNA moved on: the timer restarts for what is still unacknowledged, or stops (RFC 6298 5.2, 5.3).

    void tcp_connection_block::progressed(stack_time now) noexcept
    {
        if (timed_ && (snd_una_ >= timed_->end_))
        {
            sample(now - timed_->sent_);
            timed_.reset();
        }

        retransmissions_ = 0;
        waiting_since_ = now;
        retransmit_at_ = (snd_una_ == snd_nxt_) ? NO_DEADLINE : now + rto_;
    }

    //  RFC 6298 2.2 and 2.3, in milliseconds, which is the clock's granularity.

    void tcp_connection_block::sample(milliseconds rtt) noexcept
    {
        if (!srtt_)
        {
            srtt_ = rtt;
            rttvar_ = rtt / 2;
        }
        else
        {
            const milliseconds error = (*srtt_ > rtt) ? (*srtt_ - rtt) : (rtt - *srtt_);

            rttvar_ = (3 * rttvar_ + error) / 4;
            srtt_ = (7 * *srtt_ + rtt) / 8;
        }

        const milliseconds variance = minstd::max(4 * rttvar_, milliseconds(1));
        const milliseconds rto = *srtt_ + variance;

        rto_ = minstd::min(minstd::max(rto, MIN_RTO), MAX_RTO);
    }

    //  After a SYN, FIN or data is sent for the first time: times it if nothing else is being timed, and starts the
    //      timer if it isn't running (RFC 6298 5.1).

    void tcp_connection_block::sent_new(stack_time now) noexcept
    {
        if (!timed_)
        {
            timed_ = timed_segment{.end_ = snd_nxt_, .sent_ = now};
        }

        if (retransmit_at_ == NO_DEADLINE)
        {
            retransmit_at_ = now + rto_;
            waiting_since_ = now;
        }
    }

    //  RFC 6928 2: ten segments, or about 14 KB of larger ones.

    uint32_t tcp_connection_block::initial_window() const noexcept
    {
        constexpr uint32_t MOST = 14600;

        const uint32_t largest = minstd::max<uint32_t>(2 * send_mss_, MOST);

        return minstd::min<uint32_t>(10 * send_mss_, largest);
    }

    //  RFC 5681 3.1: slow start adds a segment for each ACK of a segment's worth, and congestion avoidance a segment for
    //      each congestion window's worth acknowledged, counting bytes as RFC 3465 does.  Only while the window is what
    //      limits sending: one that isn't used says nothing about what the network carries (RFC 7661 3).

    void tcp_connection_block::grow_window(uint32_t acknowledged) noexcept
    {
        const uint32_t used = (snd_nxt_ - snd_una_) + acknowledged;

        if ((cwnd_ < ssthresh_) ? (2 * used < cwnd_) : (used + send_mss_ < cwnd_))
        {
            return;
        }

        if (cwnd_ < ssthresh_)
        {
            cwnd_ += minstd::min<uint32_t>(acknowledged, send_mss_);
        }
        else
        {
            acked_bytes_ += acknowledged;

            if (acked_bytes_ >= cwnd_)
            {
                acked_bytes_ -= cwnd_;
                cwnd_ += send_mss_;
            }
        }

        cwnd_ = minstd::min(cwnd_, largest_in_flight());
    }

    //  RFC 6298 5.4 to 5.6.  A retransmission isn't timed, so its ACK can't be mistaken for the first one's (Karn).  For
    //      data and a FIN, RFC 5681 3.1: the threshold falls to half what is in flight and the congestion window to one
    //      segment.  What was in flight after the segment is presumed lost, as the peer may have dropped even what it
    //      selectively acknowledged (RFC 2018 8), and goes again as ACKs open the window.

    step tcp_connection_block::retransmit(stack_time now, control_block_sender &sender)
    {
        const bool window_closed = (snd_wnd_ == 0) && !in_handshake();

        if (window_closed ? window_shut_too_long(now) : ((now - waiting_since_) >= give_up_after()))        //  SHLD-17
        {
            return time_out(sender);
        }

        if (in_handshake())
        {
            send_syn(sender);
        }
        else
        {
            const uint32_t length = send_again(snd_una_, UINT32_MAX, now, sender);

            if (length == 0)
            {
                retransmit_at_ = busy_until_;

                return {};
            }

            const tcp_sequence resent = snd_una_ + length;

            //  Once per loss: after the first RTO, what is in flight is only what it sent again (RFC 5681 3.1).

            if (retransmissions_ == 0)
            {
                ssthresh_ = threshold_after_loss();
            }

            cwnd_ = send_mss_;
            acked_bytes_ = 0;
            fast_recovery_ = false;
            resend_first_ = false;
            board_.clear();
            recover_ = tcp_sequence(snd_nxt_.value() - 1);
            resend_from_ = (resent < snd_nxt_) ? minstd::optional<tcp_sequence>(resent) : minstd::nullopt;
        }

        timed_.reset();
        rto_ = minstd::min(2 * rto_, MAX_RTO);
        retransmit_at_ = now + rto_;
        retransmissions_++;

        step resent;

        resent.counts_.add(stack_counters::TCP_RETRANSMITTED);

        if (retransmissions_ == R1)
        {
            error_ = tcp_error{.reason_ = tcp_error_reason::RETRANSMITTING};
            resent.event_ = completion_event::ERROR_REPORTED;
        }

        resent.negative_advice_ = (retransmissions_ >= R1);

        return resent;
    }

    //  A zero-window probe (RFC 9293 3.8.6.1): as Linux sends it, an ACK at SND.UNA - 1, which carries no data and which
    //      the peer must answer.  The first goes after the RTO, then each after twice as long, up to MAX_RTO (SHLD-29,
    //      30).  The connection waits as long as the peer answers (MUST-37), or, once its owner has gone, takes something.

    step tcp_connection_block::probe(stack_time now, control_block_sender &sender)
    {
        if (window_shut_too_long(now))
        {
            return time_out(sender);
        }

        (void)send_segment(tcp_sequence(snd_una_.value() - 1), {.ack_ = true}, byte_view(), sender);
        persist_interval_ = minstd::min(2 * persist_interval_, MAX_RTO);
        persist_at_ = now + persist_interval_;

        return {};
    }

    bool tcp_connection_block::window_shut_too_long(stack_time now) const noexcept
    {
        if (!abandoned_at_)
        {
            return (now - last_heard_) >= give_up_after();
        }

        return (now - minstd::max(waiting_since_, *abandoned_at_)) >= give_up_after();
    }

    //  A peer that keeps the window of an abandoned connection shut may still be there, so it is told.

    step tcp_connection_block::time_out(control_block_sender &sender)
    {
        if (abandoned_at_ && (snd_wnd_ == 0))
        {
            send_reset(snd_nxt_, sender);
        }

        step timed_out = end(tcp_ending::TIMED_OUT);

        timed_out.counts_.add(stack_counters::TCP_TIMEOUTS);

        return timed_out;
    }

    milliseconds tcp_connection_block::give_up_after() const noexcept
    {
        return (in_handshake() && (setup_.give_up_after_ < network_stack_limits::TCP_SYN_R2)) ? network_stack_limits::TCP_SYN_R2 : setup_.give_up_after_;
    }

    bool tcp_connection_block::in_flight(tcp_sequence sequence) const noexcept
    {
        return (snd_una_ <= sequence) && (sequence < snd_nxt_);
    }

    //  In a synchronized state a hard error is soft, as anyone can forge one (RFC 5927 4.2, RFC 5461 4).

    step tcp_connection_block::on_icmp_error(const icmp_report &report)
    {
        const bool not_served = (report.kind_ == icmp_error_kind::PROTOCOL_UNREACHABLE) || (report.kind_ == icmp_error_kind::PORT_UNREACHABLE);

        if (report.kind_ == icmp_error_kind::PACKET_TOO_BIG)
        {
            return {};
        }

        if (not_served && in_handshake())
        {
            return end(tcp_ending::UNREACHABLE);
        }

        error_ = tcp_error{.reason_ = tcp_error_reason::ICMP_ERROR, .reporter_ = report.reporter_, .kind_ = report.kind_,
                           .type_ = report.type_, .code_ = report.code_};

        return {.event_ = completion_event::ERROR_REPORTED};
    }

    //  Not a sign of congestion: the window and the threshold stay as they are.

    void tcp_connection_block::path_mss_fell(uint16_t path_mss, stack_time now, control_block_sender &sender)
    {
        setup_.path_mss_ = minstd::min(path_mss, setup_.path_mss_);

        if (path_mss >= send_mss_)
        {
            return;
        }

        send_mss_ = path_mss;

        if (in_handshake())
        {
            return;
        }

        now_ = now;
        timed_.reset();
        resend_from_ = snd_una_;
        (void)transmit(owed_ack::NONE, now, sender);
    }

    step tcp_connection_block::on_deadline(stack_time now, control_block_sender &sender)
    {
        now_ = now;

        if (state_ == tcp_state::TIME_WAIT)
        {
            state_ = (now >= time_wait_end_) ? tcp_state::CLOSED : state_;

            return {};
        }

        if (state_ == tcp_state::CLOSED)
        {
            return {};
        }

        if (now >= retransmit_at_)
        {
            return retransmit(now, sender);
        }

        if (now >= persist_at_)
        {
            return probe(now, sender);
        }

        if (now >= override_at_)
        {
            send_held(now, sender);
        }

        if (now >= busy_until_)
        {
            if (in_handshake())
            {
                busy_until_ = NO_DEADLINE;
                send_syn(sender);
            }
            else
            {
                (void)transmit(owed_ack::NONE, now, sender);
            }
        }

        if (now >= ack_due_)
        {
            send_ack(sender);
        }

        return {};
    }

    stack_time tcp_connection_block::next_deadline() const noexcept
    {
        switch (state_)
        {
        case tcp_state::CLOSED:
            return NO_DEADLINE;

        case tcp_state::TIME_WAIT:
            return time_wait_end_;

        default:
        {
            const stack_time sending = minstd::min(override_at_, retransmit_at_);
            const stack_time waiting = minstd::min(persist_at_, ack_due_);

            return minstd::min(busy_until_, minstd::min(waiting, sending));
        }
        }
    }

    tcp_status tcp_connection_block::status() const noexcept
    {
        return {.endpoints_ = endpoints(),
                .state_ = state_,
                .ending_ = ending_,
                .passive_ = passive_,
                .peer_finished_ = fin_received_,
                .send_mss_ = send_mss_,
                .queued_ = send_buffer_.length(),
                .readable_ = receive_buffer_.length(),
                .urgent_ = urgent(),
                .congestion_window_ = cwnd_,
                .slow_start_threshold_ = ssthresh_};
    }

    tcp_connection_block::send_result tcp_connection_block::write(byte_view data) noexcept
    {
        if (send_buffer_.sealed())
        {
            return minstd::unexpected(tcp_connection_result_code::CLOSING);
        }

        const size_t taken = send_buffer_.append(data);

        if ((taken == 0) && !data.empty())
        {
            return minstd::unexpected(send_buffer_.sealed() ? tcp_connection_result_code::CLOSING : tcp_connection_result_code::FULL);
        }

        return taken;
    }

    //  The FIN is looked at before the bytes, so none before it is missed, and again after a read that found none, which
    //      left the flag that has the stack say RECEIVED: either the stack sees the flag or this sees the FIN.

    tcp_connection_block::receive_result tcp_connection_block::read(size_t most) noexcept
    {
        for (;;)
        {
            const bool finished = receive_buffer_.finished();
            const byte_view bytes = receive_buffer_.read(most);

            if (bytes.length() > 0)
            {
                return bytes;
            }

            if (finished)
            {
                (void)receive_buffer_.take_reader_waiting();       //  nothing more can come to be read

                return minstd::unexpected(tcp_connection_result_code::END);
            }

            if (!receive_buffer_.finished())
            {
                return minstd::unexpected(tcp_connection_result_code::EMPTY);
            }
        }
    }

    bool tcp_connection_block::window_update_due() const noexcept
    {
        return receive_buffer_.window_update_due();
    }

    void tcp_connection_block::send_written(stack_time now, control_block_sender &sender)
    {
        now_ = now;

        if (unsent() > 0)
        {
            (void)transmit(owed_ack::NONE, now, sender);
        }
    }

    bool tcp_connection_block::take_wants_room() noexcept
    {
        return send_buffer_.take_wants_room();
    }

    bool tcp_connection_block::take_reader_waiting() noexcept
    {
        return receive_buffer_.take_reader_waiting();
    }

    //  As Linux does: a closed window opens, and a reader doesn't send an ACK per read.  The reader may free more while
    //      this runs, so the threshold it checks is set before the window is looked at again.

    void tcp_connection_block::offer_window(control_block_sender &sender)
    {
        do
        {
            if (urgent() == 0)
            {
                rcv_up_.reset();        //  so it can't seem ahead again once sequence numbers wrap
            }

            const uint32_t known = (rcv_adv_ > rcv_nxt_) ? (rcv_adv_ - rcv_nxt_) : 0;

            open_window();

            if (receiving() && (rcv_wnd_ > known) && (rcv_wnd_ >= 2 * known))
            {
                send_ack(sender);
            }

            receive_buffer_.set_window_update_at(window_update_at());
        } while (receive_buffer_.window_update_due());
    }

    //  The free space at which offer_window() would tell the peer, which sending the ACK moves past what is free.  None
    //      is enough for a window larger than the field can offer, which a buffer may have room for.

    size_t tcp_connection_block::window_update_at() const noexcept
    {
        if (!receiving())
        {
            return SIZE_MAX;
        }

        const size_t least = minstd::min<size_t>(receive_buffer_.capacity() / 2, send_mss_);
        const size_t known = (rcv_adv_ > rcv_nxt_) ? (rcv_adv_ - rcv_nxt_) : 0;
        const size_t opened = rcv_wnd_ + least;
        const size_t larger = minstd::max(known + 1, 2 * known);

        const size_t due = minstd::max(opened, larger);

        return (due <= largest_window()) ? due : SIZE_MAX;
    }

    tcp_connection_block::shutdown_result tcp_connection_block::shutdown(stack_time now, control_block_sender &sender)
    {
        if (state_ == tcp_state::CLOSED)
        {
            return minstd::unexpected(tcp_connection_result_code::CLOSED);
        }

        if (fin_queued_)
        {
            return minstd::unexpected(tcp_connection_result_code::CLOSING);
        }

        if (state_ == tcp_state::SYN_SENT)
        {
            (void)end(tcp_ending::CLOSED);

            return {};
        }

        //  In SYN-RECEIVED, the FIN waits for the handshake to finish.

        now_ = now;
        fin_queued_ = true;
        send_buffer_.seal();

        if (state_ == tcp_state::ESTABLISHED)
        {
            state_ = tcp_state::FIN_WAIT_1;
        }
        else if (state_ == tcp_state::CLOSE_WAIT)
        {
            state_ = tcp_state::LAST_ACK;
        }

        (void)transmit(owed_ack::NONE, now, sender);

        return {};
    }

    void tcp_connection_block::abandon(stack_time now) noexcept
    {
        abandoned_at_ = now;
    }

    void tcp_connection_block::abort(control_block_sender &sender)
    {
        switch (state_)
        {
        case tcp_state::CLOSED:
            return;

        case tcp_state::SYN_RECEIVED:
        case tcp_state::ESTABLISHED:
        case tcp_state::FIN_WAIT_1:
        case tcp_state::FIN_WAIT_2:
        case tcp_state::CLOSE_WAIT:
            send_reset(snd_nxt_, sender);
            break;

        default:
            break;
        }

        state_ = tcp_state::CLOSED;
        ending_ = (ending_ == tcp_ending::OPEN) ? tcp_ending::ABORTED : ending_;
    }

    tcp_connection_block::error_result tcp_connection_block::take_error()
    {
        if (!error_)
        {
            return minstd::unexpected(tcp_connection_result_code::EMPTY);
        }

        const tcp_error error = *error_;

        error_.reset();

        return error;
    }

    step tcp_connection_block::lose_address() noexcept
    {
        if ((state_ == tcp_state::CLOSED) || (state_ == tcp_state::TIME_WAIT))
        {
            return {};
        }

        return end(tcp_ending::ADDRESS_LOST);
    }

    tcp_time_wait_entry tcp_connection_block::time_wait_entry(uint32_t link) const noexcept
    {
        return {.link_ = link, .endpoints_ = endpoints(), .snd_nxt_ = snd_nxt_, .rcv_nxt_ = rcv_nxt_, .expires_ = time_wait_end_};
    }

    //  RFC 9293 3.10.7.4's table: some of it must lie in the window.  With the window closed, a segment at RCV.NXT is
    //      still taken for its ACK, RST and URG (MUST-66), though its text can't be.
    //
    //      An empty segment at the window's right edge is taken too, which the table would refuse: it is what a peer that
    //      has filled the window sends, and its ACK counts.  Were it refused, two such peers would each answer the
    //      other's ACKs with another.

    bool tcp_connection_block::acceptable(const tcp_segment &segment) const noexcept
    {
        const uint32_t length = segment.length();
        const uint32_t open = rcv_wnd_;
        const auto in_window = [this, open](tcp_sequence sequence) { return (sequence - rcv_nxt_) < open; };

        if (open == 0)
        {
            return segment.sequence() == rcv_nxt_;
        }

        if ((length == 0) && !segment.control().rst_ && ((segment.sequence() - rcv_nxt_) == open))
        {
            return true;
        }

        return in_window(segment.sequence()) || ((length > 0) && in_window(segment.sequence() + (length - 1)));
    }

    //  The MSS is never more than the path carries (RFC 9293 3.7.1).  Ours is in every SYN we send, so scaling and SACK
    //      are on if the peer's SYN has them.

    void tcp_connection_block::learn_options(const tcp_segment &syn) noexcept
    {
        const uint16_t offered = syn.mss().value_or(default_mss());
        const uint16_t mss = minstd::max(offered, MIN_SEND_MSS);

        send_mss_ = minstd::min(mss, setup_.path_mss_);
        sack_ = syn.sack_permitted();
        scaling_ = syn.window_shift().has_value();

        if (scaling_)
        {
            send_shift_ = minstd::min(*syn.window_shift(), MAX_WINDOW_SHIFT);
            receive_shift_ = offered_shift();
        }

        rcv_wnd_ = largest_window();        //  nothing has arrived yet
    }

    //  A SYN's own is never scaled (RFC 7323 2.2).

    uint32_t tcp_connection_block::peers_window(const tcp_segment &segment) const noexcept
    {
        return static_cast<uint32_t>(segment.window()) << (segment.control().syn_ ? 0 : send_shift_);
    }

    void tcp_connection_block::take_window(const tcp_segment &segment) noexcept
    {
        snd_wnd_ = peers_window(segment);
        max_snd_wnd_ = minstd::max(snd_wnd_, max_snd_wnd_);
        snd_wl1_ = segment.sequence();
        snd_wl2_ = segment.acknowledgment();
    }

    //  In SYN-RECEIVED it refuses only an active open: opened by a listener, the connection goes as if it had never
    //      been, and the listener answers the next SYN (RFC 9293 3.10.7.4).

    step tcp_connection_block::reset() noexcept
    {
        if (state_ == tcp_state::TIME_WAIT)
        {
            step closed;        //  it settled on entering TIME-WAIT

            state_ = tcp_state::CLOSED;
            closed.counts_.add(stack_counters::TCP_RESETS_RECEIVED);

            return closed;
        }

        const bool refused = (state_ == tcp_state::SYN_RECEIVED) && !passive_;
        step ended = end(refused ? tcp_ending::REFUSED : tcp_ending::RESET);

        ended.counts_.add(stack_counters::TCP_RESETS_RECEIVED);

        return ended;
    }

    //  A peer that is really there answers with what it should have sent; one that isn't can't (RFC 5961 3.2).

    step tcp_connection_block::challenge(stack_time now, control_block_sender &sender)
    {
        if (now < next_challenge_)
        {
            return {};
        }

        next_challenge_ = now + CHALLENGE_ACK_INTERVAL;
        send_ack(sender);

        step challenged;

        challenged.counts_.add(stack_counters::TCP_CHALLENGE_ACKS);

        return challenged;
    }

    //  Tells the peer what was expected instead.  Text or a FIN always hears back, as the ACK of it may have been lost.
    //      The rest could be answering us, so it doesn't each time, or two ends that disagree would never stop.

    void tcp_connection_block::correct(const tcp_segment &segment, stack_time now, control_block_sender &sender)
    {
        const bool sent_again = !segment.payload().empty() || segment.control().fin_;

        if (!sent_again)
        {
            if (now < next_correction_)
            {
                return;
            }

            next_correction_ = now + CHALLENGE_ACK_INTERVAL;
        }

        send_ack(sender);
    }

    step tcp_connection_block::end(tcp_ending ending) noexcept
    {
        state_ = tcp_state::CLOSED;
        ending_ = ending;

        return {.event_ = completion_event::SETTLED};
    }

    step tcp_connection_block::time_wait(stack_time now) noexcept
    {
        state_ = tcp_state::TIME_WAIT;
        ending_ = tcp_ending::CLOSED;
        time_wait_end_ = now + TIME_WAIT_DURATION;

        return {.event_ = completion_event::SETTLED};
    }

    tcp_endpoints tcp_connection_block::endpoints() const noexcept
    {
        return {.local_ = {.ip_address_ = setup_.addresses_.source_, .port_ = setup_.ports_.source_},
                .remote_ = {.ip_address_ = setup_.addresses_.destination_, .port_ = setup_.ports_.destination_}};
    }

    uint16_t tcp_connection_block::default_mss() const noexcept
    {
        return setup_.addresses_.source_.is_ipv6() ? DEFAULT_IPV6_MSS : DEFAULT_MSS;
    }

    bool tcp_connection_block::in_handshake() const noexcept
    {
        return (state_ == tcp_state::SYN_SENT) || (state_ == tcp_state::SYN_RECEIVED);
    }

    //  Data can go out until the FIN does.  The peer's FIN can bring CLOSING while ours still waits behind data.

    bool tcp_connection_block::sending() const noexcept
    {
        const bool open = (state_ == tcp_state::ESTABLISHED) || (state_ == tcp_state::CLOSE_WAIT) || (state_ == tcp_state::FIN_WAIT_1) ||
                          (state_ == tcp_state::CLOSING) || (state_ == tcp_state::LAST_ACK);

        return open && !fin_sent_;
    }

    bool tcp_connection_block::receiving() const noexcept
    {
        return (state_ == tcp_state::ESTABLISHED) || (state_ == tcp_state::FIN_WAIT_1) || (state_ == tcp_state::FIN_WAIT_2);
    }

    //  That the window field can offer.

    uint32_t tcp_connection_block::largest_window() const noexcept
    {
        const uint32_t most = static_cast<uint32_t>(UINT16_MAX) << receive_shift_;

        return static_cast<uint32_t>(minstd::min<size_t>(receive_buffer_.capacity(), most));
    }

    //  More could never be in flight, whatever the peer offers.

    uint32_t tcp_connection_block::largest_in_flight() const noexcept
    {
        return static_cast<uint32_t>(minstd::max<size_t>(send_buffer_.capacity(), UINT16_MAX));
    }

    uint8_t tcp_connection_block::offered_shift() const noexcept
    {
        return tcp_window_shift_for(receive_buffer_.capacity());
    }

    //  Rounded down, so it never offers more than there is.  That can move the right edge the peer sees left by less than
    //      one unit of the shift, which is why what arrives is checked against RCV.WND itself (RFC 7323 2.4).

    uint16_t tcp_connection_block::window_field(bool syn) const noexcept
    {
        const uint32_t scaled = rcv_wnd_ >> (syn ? 0 : receive_shift_);

        return static_cast<uint16_t>(minstd::min<uint32_t>(scaled, UINT16_MAX));
    }

    tcp_sack_blocks tcp_connection_block::blocks_to_report() const noexcept
    {
        tcp_sack_blocks blocks;

        if (!sack_ || (receive_buffer_.ranges_past_a_gap() == 0))
        {
            return blocks;
        }

        for (const minstd::optional<tcp_receive_buffer<>::held_range> &held : receive_buffer_.latest_ranges())
        {
            if (held)
            {
                blocks.push_back({.begin_ = rcv_nxt_ + static_cast<uint32_t>(held->begin_), .end_ = rcv_nxt_ + static_cast<uint32_t>(held->end_)});
            }
        }

        return blocks;
    }

    //  The text a segment can carry now: the MSS, less the options, as it doesn't count them (RFC 9293 3.7.1).  Every
    //      segment that acknowledges reports the ranges held past a gap (RFC 2018 4).

    uint32_t tcp_connection_block::segment_room() const noexcept
    {
        const size_t options = tcp_segment_fields{.sack_ = blocks_to_report()}.header_length() - tcp_segment::HEADER_SIZE;

        return (send_mss_ > 2 * options) ? static_cast<uint32_t>(send_mss_ - options) : send_mss_;
    }

    //  Receiver silly window avoidance (RFC 9293 3.8.6.2.2, MUST-39): the window opens by at least a segment or half
    //      the buffer, so the peer isn't asked for a few bytes at a time.  Text only arrives within it, so its right
    //      edge never moves left (SHLD-14).

    void tcp_connection_block::open_window() noexcept
    {
        const size_t free = minstd::min<size_t>(receive_buffer_.window(), largest_window());
        const size_t least = minstd::min<size_t>(receive_buffer_.capacity() / 2, send_mss_);

        if ((free - rcv_wnd_) >= least)
        {
            rcv_wnd_ = static_cast<uint32_t>(free);
        }
    }

    //  While sending(), everything from SND.UNA to SND.NXT is data.  The application may queue more at any time, so a
    //      bound checked against one call doesn't hold for the next.

    size_t tcp_connection_block::unsent() const noexcept
    {
        return send_buffer_.length() - (snd_nxt_ - snd_una_);
    }

    //  Sent and not yet acknowledged, less what an RTO or a smaller path MTU presumed lost: RFC 5681's FlightSize.

    uint32_t tcp_connection_block::flight() const noexcept
    {
        return (resend_from_ ? *resend_from_ : snd_nxt_) - snd_una_;
    }

    //  RFC 5681 3.1's equation 4.  What limited transmit sent past the congestion window doesn't count (3.2).

    uint32_t tcp_connection_block::threshold_after_loss() const noexcept
    {
        const uint32_t within = minstd::min(flight(), cwnd_);

        return minstd::max<uint32_t>(within / 2, 2 * send_mss_);
    }

    //  Limited transmit (RFC 3042): each of the first two duplicate ACKs lets a segment of new data go past the
    //      congestion window.  With few in flight, the peer's answers to those are what makes up the third.

    uint32_t tcp_connection_block::limited_transmit() const noexcept
    {
        const uint32_t duplicates = (duplicate_acks_ < DUPLICATE_ACKS) ? duplicate_acks_ : (DUPLICATE_ACKS - 1);

        return (fast_recovery_ || recover_) ? 0 : duplicates * send_mss_;
    }

    bool tcp_connection_block::sack_recovery() const noexcept
    {
        return sack_ && fast_recovery_;
    }

    //  What the congestion window is spent on: in a recovery with SACK, RFC 6675's pipe, else all that is outstanding.

    uint32_t tcp_connection_block::in_network() const noexcept
    {
        return sack_recovery() ? board_.pipe({.snd_una_ = snd_una_, .snd_nxt_ = snd_nxt_, .resent_to_ = resent_to_}, send_mss_) : (snd_nxt_ - snd_una_);
    }

    //  What is queued and not yet sent, within the peer's window and the congestion window.  None beyond the peer's when
    //      it shrinks (SHLD-15).

    size_t tcp_connection_block::usable() const noexcept
    {
        if (!sending())
        {
            return 0;
        }

        const uint32_t outstanding = snd_nxt_ - snd_una_;
        const uint32_t network = in_network();
        const uint32_t peers = (snd_wnd_ > outstanding) ? (snd_wnd_ - outstanding) : 0;
        const uint32_t allowed = cwnd_ + limited_transmit();
        const uint32_t networks = (allowed > network) ? (allowed - network) : 0;
        const size_t open = minstd::min(peers, networks);

        const size_t waiting = unsent();

        return minstd::min(waiting, open);
    }

    //  The next segment's length, or 0 to wait (RFC 9293 3.7.4, 3.8.6.2.1).  A full-sized one goes when it can (SHLD-28).
    //      A smaller one waits for everything sent to be acknowledged, unless Nagle is off (SHLD-7), and then goes if it
    //      holds everything queued, as every write pushes, or half the largest window the peer has offered.

    size_t tcp_connection_block::sendable() const noexcept
    {
        const size_t room = segment_room();
        const size_t within = usable();
        const size_t length = minstd::min(within, room);
        const bool idle = (snd_nxt_ == snd_una_) || setup_.no_delay_;
        const bool worth_sending = (length == unsent()) || (2 * length >= max_snd_wnd_);

        return ((length == room) || (idle && worth_sending)) ? length : 0;
    }

    //  Sends what sendable() allows, then a queued FIN once nothing is left to send, and the ACK owed if no segment
    //      carried one.
    //
    //      What a recovery is missing goes first (RFC 6675 4's NextSeg()): what is known lost, then new data, then, if
    //      there was none to send, what may only be late.  An interface that is full ends it, to go on after BUSY_RETRY.
    //      True if a recovery sent anything again.
    //
    //      A closed connection sends nothing, whatever is still queued.

    bool tcp_connection_block::transmit(owed_ack ack, stack_time now, control_block_sender &sender)
    {
        if (state_ == tcp_state::CLOSED)
        {
            return false;
        }

        restart_after_idle(now);
        busy_until_ = NO_DEADLINE;

        const bool sent_lost = resend_lost(now, sender);
        const bool sent_oldest = resend_oldest(now, sender);
        const bool sent_missing = resend_missing(true, now, sender);
        const bool sent_unsent = send_unsent(now, sender);
        const bool sent_late = !sent_unsent && (usable() == 0) && resend_missing(false, now, sender);
        const bool sent_fin = send_fin(now, sender);
        const bool recovered = sent_oldest || sent_missing || sent_late;

        if (!sent_lost && !recovered && !sent_unsent && !sent_fin)
        {
            acknowledge(ack, now, sender);
        }

        set_window_timers(now);

        return recovered;
    }

    //  RFC 5681 4.1: after an RTO with nothing sent, the window the network was known to take may no longer hold.

    void tcp_connection_block::restart_after_idle(stack_time now) noexcept
    {
        if ((snd_nxt_ == snd_una_) && ((now - last_sent_) > rto_))
        {
            cwnd_ = minstd::min(cwnd_, initial_window());
        }
    }

    //  True if it sent anything.

    bool tcp_connection_block::send_unsent(stack_time now, control_block_sender &sender)
    {
        bool sent = false;

        for (size_t length = sendable(); (length > 0) && (busy_until_ == NO_DEADLINE) && send_data(length, now, sender); length = sendable())
        {
            sent = true;
        }

        return sent;
    }

    //  The FIN doesn't wait for the window: the peer acknowledges it when it can.

    bool tcp_connection_block::send_fin(stack_time now, control_block_sender &sender)
    {
        const bool due = fin_queued_ && sending() && (unsent() == 0) && (busy_until_ == NO_DEADLINE);

        if (!due || !send_segment(snd_nxt_, {.ack_ = true, .fin_ = true}, byte_view(), sender))
        {
            return false;
        }

        snd_nxt_ = snd_nxt_ + 1;
        fin_sent_ = true;
        sent_new(now);

        return true;
    }

    void tcp_connection_block::acknowledge(owed_ack ack, stack_time now, control_block_sender &sender)
    {
        if (ack == owed_ack::NOW)
        {
            send_ack(sender);
        }
        else if ((ack == owed_ack::LATER) && (ack_due_ == NO_DEADLINE))
        {
            ack_due_ = now + DELAYED_ACK;
        }
    }

    //  With nothing in flight, what a small window allows waits no longer than SWS_OVERRIDE (MUST-60), and a closed
    //      window is probed (MUST-35, 36).

    void tcp_connection_block::set_window_timers(stack_time now) noexcept
    {
        const bool stalled = (snd_nxt_ == snd_una_) && sending() && (unsent() > 0);
        const bool held = stalled && (usable() > 0) && (busy_until_ == NO_DEADLINE);
        const bool closed = stalled && (usable() == 0);

        override_at_ = !held ? NO_DEADLINE : ((override_at_ == NO_DEADLINE) ? now + SWS_OVERRIDE : override_at_);

        if (!closed)
        {
            persist_at_ = NO_DEADLINE;
        }
        else if (persist_at_ == NO_DEADLINE)
        {
            persist_interval_ = rto_;
            persist_at_ = now + persist_interval_;
        }
    }

    void tcp_connection_block::send_held(stack_time now, control_block_sender &sender)
    {
        override_at_ = NO_DEADLINE;

        const size_t room = segment_room();
        const size_t within = usable();

        (void)send_data(minstd::min(within, room), now, sender);
        (void)transmit(owed_ack::NONE, now, sender);
    }

    //  Sends again what an RTO or a smaller path MTU presumed lost, but what the peer has since said it holds, which
    //      isn't in the network either, so doesn't count against the congestion window.  True if it sent anything.

    bool tcp_connection_block::resend_lost(stack_time now, control_block_sender &sender)
    {
        bool sent = false;

        while (resend_from_ && (*resend_from_ < snd_nxt_))
        {
            if (const minstd::optional<tcp_sequence> held = board_.held_to(*resend_from_))
            {
                resend_from_ = *held;
                continue;
            }

            const uint32_t data = (snd_nxt_ - snd_una_) - (fin_sent_ ? 1 : 0);
            const uint32_t offset = flight();
            const minstd::optional<tcp_scoreboard::gap> missing = board_.first_gap(snd_una_, *resend_from_, send_mss_);
            const uint32_t to_held = missing ? (missing->missing_.end_ - *resend_from_) : UINT32_MAX;
            const uint32_t left = (offset < data) ? (data - offset) : 0;
            const uint32_t room = minstd::min(to_held, segment_room());
            const uint32_t length = minstd::min(left, room);
            const uint32_t in_network = offset - board_.held_before(*resend_from_);

            if ((length > 0) && (((offset + length) > snd_wnd_) || ((in_network + length) > cwnd_)))
            {
                return sent;
            }

            const uint32_t again = send_again(*resend_from_, to_held, now, sender);

            if (again == 0)
            {
                return sent;
            }

            resend_from_ = *resend_from_ + again;
            sent = true;
        }

        resend_from_.reset();

        return sent;
    }

    //  In a recovery with SACK, sends what the scoreboard says is missing, oldest first, as far as the congestion window
    //      has room past what is in the network.  What has been sent again once in this recovery waits for an RTO.

    bool tcp_connection_block::resend_missing(bool only_lost, stack_time now, control_block_sender &sender)
    {
        bool sent = false;

        while (sack_recovery() && !resend_from_ && !resend_first_ && (cwnd_ >= in_network() + send_mss_))
        {
            const tcp_sequence from = minstd::max(resent_to_, snd_una_);
            const minstd::optional<tcp_scoreboard::gap> missing = board_.first_gap(snd_una_, from, send_mss_);

            if (!missing || (only_lost && !missing->lost_))
            {
                break;
            }

            const uint32_t again = send_again(missing->missing_.begin_, missing->missing_.end_ - missing->missing_.begin_, now, sender);

            if (again == 0)
            {
                break;
            }

            resent_to_ = missing->missing_.begin_ + again;
            sent = true;
        }

        return sent;
    }

    //  A recovery's first segment goes whatever the window says.

    bool tcp_connection_block::resend_oldest(stack_time now, control_block_sender &sender)
    {
        if (!resend_first_)
        {
            return false;
        }

        const minstd::optional<tcp_scoreboard::gap> missing = board_.first_gap(snd_una_, snd_una_, send_mss_);
        const uint32_t again = send_again(snd_una_, missing ? (missing->missing_.end_ - snd_una_) : UINT32_MAX, now, sender);

        if (again == 0)
        {
            return false;
        }

        resend_first_ = false;
        resent_to_ = snd_una_ + again;

        return true;
    }

    //  The segment that starts at 'from', which was sent before: a segment's worth of data, no more than 'most', or the
    //      FIN.  The FIN rides on the last of the data, so that a peer in TIME-WAIT restarts it (RFC 9293 3.10.7.4).
    //      Returns how much sequence space it covers: none if the interface was full.

    uint32_t tcp_connection_block::send_again(tcp_sequence from, uint32_t most, stack_time now, control_block_sender &sender)
    {
        const uint32_t data = (snd_nxt_ - snd_una_) - (fin_sent_ ? 1 : 0);
        const uint32_t offset = from - snd_una_;

        if (offset >= data)
        {
            return send_segment(from, {.ack_ = true, .fin_ = true}, byte_view(), sender) ? 1 : 0;
        }

        const uint32_t left = data - offset;
        const uint32_t room = segment_room();
        const uint32_t wanted = minstd::min(most, room);
        const byte_pieces payload = send_buffer_.payload(offset, minstd::min(left, wanted));
        const bool last = (payload.length() == left) && (fin_sent_ || (unsent() == 0));
        const bool fin = fin_sent_ && (payload.length() == left);

        if (!send_segment(from, {.ack_ = true, .psh_ = last, .fin_ = fin}, payload, sender))
        {
            return 0;
        }

        last_sent_ = now;

        return static_cast<uint32_t>(payload.length()) + (fin ? 1 : 0);
    }

    //  PSH marks the segment that leaves nothing queued (MUST-61).

    bool tcp_connection_block::send_data(size_t length, stack_time now, control_block_sender &sender)
    {
        const byte_pieces payload = send_buffer_.payload(snd_nxt_ - snd_una_, length);

        if (!send_segment(snd_nxt_, {.ack_ = true, .psh_ = (length == unsent())}, payload, sender))
        {
            return false;
        }

        snd_nxt_ = snd_nxt_ + static_cast<uint32_t>(payload.length());
        last_sent_ = now;
        sent_new(now);

        return true;
    }

    //  False if the interface was full, and nothing else is as if it had gone: busy_until_ says when to try again.

    bool tcp_connection_block::send_segment(tcp_sequence sequence, tcp_control control, const byte_pieces &payload, control_block_sender &sender)
    {
        //  An answer to a SYN offers only what that SYN did.

        const bool first = (state_ == tcp_state::SYN_SENT);
        const bool offers_scaling = first || scaling_;
        const bool offers_sack = first || sack_;
        const tcp_segment_fields fields = {.ports_ = setup_.ports_,
                                           .sequence_ = sequence,
                                           .acknowledgment_ = control.ack_ ? rcv_nxt_ : tcp_sequence(),
                                           .control_ = control,
                                           .window_ = window_field(control.syn_),
                                           .mss_ = control.syn_ ? minstd::optional<uint16_t>(setup_.receive_mss_) : minstd::nullopt,
                                           .window_shift_ = (control.syn_ && offers_scaling) ? minstd::optional<uint8_t>(offered_shift()) : minstd::nullopt,
                                           .sack_permitted_ = control.syn_ && offers_sack,
                                           .sack_ = control.ack_ ? blocks_to_report() : tcp_sack_blocks()};

        //  One that fails any other way is as if lost on the way.

        if (sender.send_tcp(setup_.addresses_, fields, payload).result_code() == control_block_sender::send_result_code::BUSY)
        {
            busy_until_ = now_ + BUSY_RETRY;

            return false;
        }

        if (control.ack_)
        {
            rcv_adv_ = rcv_nxt_ + (static_cast<uint32_t>(fields.window_) << (control.syn_ ? 0 : receive_shift_));
            ack_due_ = NO_DEADLINE;
            unacknowledged_ = 0;
        }

        return true;
    }

    void tcp_connection_block::send_syn(control_block_sender &sender)
    {
        (void)send_segment(setup_.initial_sequence_, {.ack_ = (state_ == tcp_state::SYN_RECEIVED), .syn_ = true}, byte_view(), sender);
    }

    void tcp_connection_block::send_ack(control_block_sender &sender)
    {
        if (!send_segment(snd_nxt_, {.ack_ = true}, byte_view(), sender))
        {
            ack_due_ = busy_until_;
        }
    }

    void tcp_connection_block::send_reset(tcp_sequence sequence, control_block_sender &sender)
    {
        (void)send_segment(sequence, {.rst_ = true}, byte_view(), sender);
    }

    void tcp_connection_block::transfer(state_writer &archive, const tcp_connection_block &self)
    {
        transfer_fields(archive, self);
    }

    void tcp_connection_block::transfer(state_reader &archive, tcp_connection_block &self)
    {
        transfer_fields(archive, self);
        archive.require(self.is_consistent());

        if (archive.ok())
        {
            self.receive_buffer_.set_window_update_at(self.window_update_at());
        }
    }

    template <typename Archive, typename Self>
    void tcp_connection_block::transfer_fields(Archive &archive, Self &self)
    {
        archive(self.send_buffer_, self.receive_buffer_);
        archive.enumeration(self.state_, tcp_state::TIME_WAIT);
        archive.enumeration(self.ending_, tcp_ending::UNREACHABLE);
        archive(self.passive_, self.fin_queued_, self.fin_sent_, self.fin_received_, self.send_mss_, self.time_wait_end_);

        archive(self.rto_, self.srtt_, self.rttvar_, self.timed_, self.retransmit_at_, self.override_at_, self.persist_at_, self.persist_interval_);
        archive(self.last_heard_, self.ack_due_, self.unacknowledged_, self.peer_segment_, self.last_text_, self.waiting_since_, self.retransmissions_);
        archive(self.abandoned_at_, self.error_);

        archive(self.cwnd_, self.ssthresh_, self.acked_bytes_, self.last_sent_, self.resend_from_, self.duplicate_acks_, self.fast_recovery_);
        archive(self.resend_first_, self.partly_recovered_, self.recover_, self.board_, self.resent_to_, self.now_, self.busy_until_);

        archive(self.scaling_, self.sack_, self.send_shift_, self.receive_shift_);

        archive(self.snd_una_, self.snd_nxt_, self.snd_wnd_, self.max_snd_wnd_, self.snd_wl1_, self.snd_wl2_);
        archive(self.rcv_nxt_, self.rcv_wnd_, self.rcv_adv_, self.rcv_up_, self.fin_at_, self.next_challenge_, self.next_correction_);
    }

    bool tcp_connection_block::is_consistent() const noexcept
    {
        const uint32_t outstanding = snd_nxt_ - snd_una_;
        const uint32_t sent = ((outstanding > 0) && fin_sent_) ? (outstanding - 1) : outstanding;
        const bool sent_is_held = in_handshake() ? (outstanding <= 1) : ((state_ == tcp_state::CLOSED) || (sent <= send_buffer_.length()));
        const bool resends_what_was_sent = (!resend_from_ || ((*resend_from_ - snd_una_) <= outstanding)) && (!resend_first_ || (outstanding > 0));
        const bool finishes_in_order = (!fin_sent_ || fin_queued_) && (!fin_queued_ || send_buffer_.sealed()) && (fin_received_ == receive_buffer_.finished());

        const bool shifts_fit = (send_shift_ <= MAX_WINDOW_SHIFT) && (receive_shift_ <= MAX_WINDOW_SHIFT);
        const bool window_fits = shifts_fit && (rcv_wnd_ <= largest_window()) && (rcv_wnd_ <= receive_buffer_.window());

        const bool intervals_fit = (rto_ >= milliseconds(1)) && (rto_ <= MAX_RTO) && ((persist_at_ == NO_DEADLINE) || (persist_interval_ >= milliseconds(1)));
        const bool times_are_past = (last_heard_ != NO_DEADLINE) && (waiting_since_ != NO_DEADLINE) && (last_sent_ != NO_DEADLINE) && (now_ != NO_DEADLINE) &&
                                    (!abandoned_at_ || (*abandoned_at_ != NO_DEADLINE));

        return sent_is_held && resends_what_was_sent && finishes_in_order && window_fits && intervals_fit && times_are_past && (send_mss_ > 0) &&
               board_.is_within(snd_una_, snd_nxt_);
    }
} // namespace minimaltcpip
