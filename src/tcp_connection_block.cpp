// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "tcp_connection_block.h"

namespace minimaltcpip
{
    static_assert(tcp_connection_block::RECEIVE_BUFFER <= UINT16_MAX, "a larger window needs window scaling");

    tcp_connection_block::tcp_connection_block(const tcp_connection_setup &setup) noexcept
        : setup_(setup),
          snd_una_(setup.initial_sequence_),
          snd_nxt_(setup.initial_sequence_)
    {
    }

    step tcp_connection_block::connect(stack_time now, control_block_sender &sender)
    {
        snd_nxt_ = setup_.initial_sequence_ + 1;
        state_ = tcp_state::SYN_SENT;
        send_syn(sender);
        sent_new(now);

        return {};
    }

    step tcp_connection_block::accept(const tcp_segment &syn, stack_time now, control_block_sender &sender)
    {
        passive_ = true;
        rcv_nxt_ = syn.sequence() + 1;
        learn_mss(syn);
        snd_nxt_ = setup_.initial_sequence_ + 1;
        state_ = tcp_state::SYN_RECEIVED;
        send_syn(sender);
        sent_new(now);

        return {};
    }

    step tcp_connection_block::on_input(const tcp_input &input, control_block_sender &sender)
    {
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
        learn_mss(segment);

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

            transmit(owed_ack::NOW, input.now_, sender);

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
            if (!control.rst_)
            {
                if ((state_ == tcp_state::TIME_WAIT) && control.fin_)
                {
                    time_wait_end_ = input.now_ + TIME_WAIT_DURATION;
                }

                send_ack(sender);
            }

            return {};
        }

        last_heard_ = input.now_;

        if (control.rst_)
        {
            return (segment.sequence() == rcv_nxt_) ? reset() : challenge(input.now_, sender);
        }

        if (control.syn_)
        {
            if (passive_ && (state_ == tcp_state::SYN_RECEIVED))
            {
                return end(tcp_ending::RESET);
            }

            return challenge(input.now_, sender);
        }

        if (!control.ack_)
        {
            return {};
        }

        step taken;

        if (state_ == tcp_state::SYN_RECEIVED)
        {
            if ((segment.acknowledgment() <= snd_una_) || (segment.acknowledgment() > snd_nxt_))
            {
                send_reset(segment.acknowledgment(), sender);

                return {};
            }

            synchronize(segment.acknowledgment(), input.now_);
            take_window(segment);
            state_ = fin_queued_ ? tcp_state::FIN_WAIT_1 : tcp_state::ESTABLISHED;
            taken.event_ = completion_event::CONNECTED;
        }

        const tcp_sequence acknowledged = segment.acknowledgment();

        if ((acknowledged > snd_nxt_) || ((acknowledged < snd_una_) && ((snd_una_ - acknowledged) > max_snd_wnd_)))
        {
            return challenge(input.now_, sender);
        }

        if (take_acknowledgment(segment, input.now_, sender))
        {
            taken.counts_.add(stack_counters::TCP_FAST_RETRANSMITS);
        }

        if (fin_acknowledged())
        {
            switch (state_)
            {
            case tcp_state::FIN_WAIT_1:
                state_ = tcp_state::FIN_WAIT_2;
                break;

            case tcp_state::CLOSING:
                return time_wait(input.now_);

            case tcp_state::LAST_ACK:
                return end(tcp_ending::CLOSED);

            default:
                break;
            }
        }

        const bool had_news = (receive_buffer_.length() > 0) || fin_received_;

        if (receiving())
        {
            take_urgent(segment);
        }

        if (receiving() && !take_text(segment))
        {
            taken.counts_.add(stack_counters::TCP_OUT_OF_ORDER);
        }

        if (take_fin(segment))
        {
            switch (state_)
            {
            case tcp_state::ESTABLISHED:
                state_ = tcp_state::CLOSE_WAIT;
                break;

            case tcp_state::FIN_WAIT_1:
                state_ = tcp_state::CLOSING;        //  the FINs crossed
                break;

            case tcp_state::FIN_WAIT_2:
                taken.event_ = time_wait(input.now_).event_;
                break;

            default:
                break;
            }
        }

        if (!taken.event_ && !had_news && ((receive_buffer_.length() > 0) || fin_received_))
        {
            taken.event_ = completion_event::RECEIVED;
        }

        transmit(owed(segment), input.now_, sender);

        return taken;
    }

    //  An ACK older than SND.UNA changes nothing.  SND.WL1 and SND.WL2 keep an older segment's window from replacing a
    //      newer one's.  True if a segment went again at once, on duplicate or partial ACKs.

    bool tcp_connection_block::take_acknowledgment(const tcp_segment &segment, stack_time now, control_block_sender &sender)
    {
        const tcp_sequence acknowledged = segment.acknowledgment();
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
            duplicate_acks_ = 0;
            resent = recover(newly, now, sender);

            if (recover_ && (snd_una_ > *recover_))
            {
                recover_.reset();
            }

            if (resend_from_ && (*resend_from_ < snd_una_))
            {
                resend_from_ = snd_una_;
            }
        }
        else if (duplicate(segment))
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
        return (snd_nxt_ != snd_una_) && segment.payload().empty() && !segment.control().fin_ && (segment.window() == snd_wnd_);
    }

    //  RFC 5681 3.2 with RFC 6582: the third duplicate ACK starts fast recovery, unless an RTO or an earlier recovery
    //      already covers what is in flight.  Each further one means a segment has left the network, so another may go.

    bool tcp_connection_block::take_duplicate(stack_time now, control_block_sender &sender)
    {
        duplicate_acks_++;

        if (fast_recovery_)
        {
            cwnd_ += send_mss_;

            return false;
        }

        if ((duplicate_acks_ != DUPLICATE_ACKS) || recover_)
        {
            return false;
        }

        const uint32_t half = flight() / 2;

        ssthresh_ = (half > 2U * send_mss_) ? half : 2U * send_mss_;
        cwnd_ = ssthresh_ + DUPLICATE_ACKS * send_mss_;
        recover_ = tcp_sequence(snd_nxt_.value() - 1);
        fast_recovery_ = true;
        partly_recovered_ = false;
        timed_.reset();
        (void)send_again(snd_una_, now, sender);

        return true;
    }

    //  New data acknowledged.  Outside fast recovery the window grows.  In it, RFC 6582 3.2: an ACK of everything sent
    //      before the loss ends it, with the window no larger than what is still in flight allows, and a partial ACK
    //      sends the next segment the peer is missing.  Only the first partial ACK restarts the timer, as RFC 6582 4's
    //      Impatient variant does, so a long recovery gives way to an RTO.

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
            const uint32_t least = ((flight() > send_mss_) ? flight() : send_mss_) + send_mss_;

            cwnd_ = (ssthresh_ < least) ? ssthresh_ : least;
            fast_recovery_ = false;

            return false;
        }

        if (partly_recovered_)
        {
            retransmit_at_ = deadline;
        }

        partly_recovered_ = true;
        cwnd_ = ((cwnd_ > acknowledged) ? cwnd_ - acknowledged : 0) + ((acknowledged >= send_mss_) ? send_mss_ : 0);
        (void)send_again(snd_una_, now, sender);

        return true;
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

    //  Only a FIN that follows everything before it, so not one whose text the window cut off.

    bool tcp_connection_block::take_fin(const tcp_segment &segment) noexcept
    {
        const tcp_sequence fin = segment.sequence() + (segment.control().syn_ ? 1 : 0) + static_cast<uint32_t>(segment.payload().length());

        if (!segment.control().fin_ || fin_received_ || (fin != rcv_nxt_))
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

    //  Text taken in order can wait for more (RFC 9293 3.8.6.3, SHLD-18), but not past 2 * RMSS bytes (SHLD-19).  A FIN,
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

        return (unacknowledged_ >= 2U * setup_.receive_mss_) ? owed_ack::NOW : owed_ack::LATER;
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

        const milliseconds variance = (4 * rttvar_ > milliseconds(1)) ? 4 * rttvar_ : milliseconds(1);
        const milliseconds rto = *srtt_ + variance;

        rto_ = (rto < MIN_RTO) ? MIN_RTO : ((rto > MAX_RTO) ? MAX_RTO : rto);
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

    //  RFC 5681 3.1's IW: about 4 KB, in two to four segments.

    uint32_t tcp_connection_block::initial_window() const noexcept
    {
        const uint32_t segments = (send_mss_ > 2190) ? 2 : ((send_mss_ > 1095) ? 3 : 4);

        return segments * send_mss_;
    }

    //  RFC 5681 3.1: slow start adds a segment for each ACK of a segment's worth, and congestion avoidance a segment for
    //      each congestion window's worth acknowledged, counting bytes as RFC 3465 does.

    void tcp_connection_block::grow_window(uint32_t acknowledged) noexcept
    {
        if (cwnd_ < ssthresh_)
        {
            cwnd_ += (acknowledged < send_mss_) ? acknowledged : send_mss_;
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

        cwnd_ = (cwnd_ < LARGEST_WINDOW) ? cwnd_ : LARGEST_WINDOW;
    }

    //  RFC 6298 5.4 to 5.6.  A retransmission isn't timed, so its ACK can't be mistaken for the first one's (Karn).  For
    //      data and a FIN, RFC 5681 3.1: the threshold falls to half what is in flight and the congestion window to one
    //      segment.  What was in flight after the segment is presumed lost, as without SACK there is no knowing what the
    //      peer kept, and goes again as ACKs open the window.

    step tcp_connection_block::retransmit(stack_time now, control_block_sender &sender)
    {
        const bool window_closed = (snd_wnd_ == 0) && (state_ != tcp_state::SYN_SENT) && (state_ != tcp_state::SYN_RECEIVED);

        if ((now - (window_closed ? last_heard_ : waiting_since_)) >= give_up_after())      //  SHLD-17, MUST-37
        {
            return time_out();
        }

        if ((state_ == tcp_state::SYN_SENT) || (state_ == tcp_state::SYN_RECEIVED))
        {
            send_syn(sender);
        }
        else
        {
            const uint32_t half = flight() / 2;

            ssthresh_ = (half > 2U * send_mss_) ? half : 2U * send_mss_;
            cwnd_ = send_mss_;
            acked_bytes_ = 0;
            fast_recovery_ = false;
            recover_ = tcp_sequence(snd_nxt_.value() - 1);

            const tcp_sequence resent = snd_una_ + send_again(snd_una_, now, sender);

            resend_from_ = (resent < snd_nxt_) ? minstd::optional<tcp_sequence>(resent) : minstd::nullopt;
        }

        timed_.reset();
        rto_ = (2 * rto_ < MAX_RTO) ? 2 * rto_ : MAX_RTO;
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
    //      30).  The connection waits as long as the peer answers (MUST-37).

    step tcp_connection_block::probe(stack_time now, control_block_sender &sender)
    {
        if ((now - last_heard_) >= give_up_after())
        {
            return time_out();
        }

        send_segment(tcp_sequence(snd_una_.value() - 1), {.ack_ = true}, byte_view(), sender);
        persist_interval_ = (2 * persist_interval_ < MAX_RTO) ? 2 * persist_interval_ : MAX_RTO;
        persist_at_ = now + persist_interval_;

        return {};
    }

    step tcp_connection_block::time_out() noexcept
    {
        step timed_out = end(tcp_ending::TIMED_OUT);

        timed_out.counts_.add(stack_counters::TCP_TIMEOUTS);

        return timed_out;
    }

    milliseconds tcp_connection_block::give_up_after() const noexcept
    {
        const bool syn = (state_ == tcp_state::SYN_SENT) || (state_ == tcp_state::SYN_RECEIVED);

        return (syn && (setup_.give_up_after_ < network_stack_limits::TCP_SYN_R2)) ? network_stack_limits::TCP_SYN_R2 : setup_.give_up_after_;
    }

    bool tcp_connection_block::in_flight(tcp_sequence sequence) const noexcept
    {
        return (snd_una_ <= sequence) && (sequence < snd_nxt_);
    }

    //  In a synchronized state a hard error is soft, as anyone can forge one (RFC 5927 4.2, RFC 5461 4).

    step tcp_connection_block::on_icmp_error(const icmp_report &report)
    {
        const bool unreachable = (report.type_ == icmp_message::DESTINATION_UNREACHABLE);

        if (unreachable && (report.code_ == icmp_message::CODE_FRAGMENTATION_NEEDED))
        {
            return {};
        }

        if (unreachable && ((report.code_ == icmp_message::CODE_PROTOCOL_UNREACHABLE) || (report.code_ == icmp_message::CODE_PORT_UNREACHABLE)) &&
            ((state_ == tcp_state::SYN_SENT) || (state_ == tcp_state::SYN_RECEIVED)))
        {
            return end(tcp_ending::UNREACHABLE);
        }

        error_ = tcp_error{.reason_ = tcp_error_reason::ICMP_ERROR, .reporter_ = report.reporter_, .type_ = report.type_, .code_ = report.code_};

        return {.event_ = completion_event::ERROR_REPORTED};
    }

    //  Not a sign of congestion: the window and the threshold stay as they are.

    void tcp_connection_block::path_mss_fell(uint16_t path_mss, stack_time now, control_block_sender &sender)
    {
        setup_.path_mss_ = (path_mss < setup_.path_mss_) ? path_mss : setup_.path_mss_;

        if (path_mss >= send_mss_)
        {
            return;
        }

        send_mss_ = path_mss;

        if ((state_ == tcp_state::SYN_SENT) || (state_ == tcp_state::SYN_RECEIVED))
        {
            return;
        }

        timed_.reset();
        resend_from_ = snd_una_;
        transmit(owed_ack::NONE, now, sender);
    }

    step tcp_connection_block::on_deadline(stack_time now, control_block_sender &sender)
    {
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

        if (now >= ack_due_)
        {
            send_ack(sender);
        }

        return {};
    }

    step tcp_connection_block::on_send_failed(send_failure)
    {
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
            const stack_time sending = (override_at_ < retransmit_at_) ? override_at_ : retransmit_at_;
            const stack_time waiting = (persist_at_ < ack_due_) ? persist_at_ : ack_due_;

            return (waiting < sending) ? waiting : sending;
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

    tcp_connection_block::receive_result tcp_connection_block::read() noexcept
    {
        for (;;)
        {
            const bool finished = receive_buffer_.finished();
            tcp_receive_buffer<RECEIVE_BUFFER>::read_type bytes = receive_buffer_.read();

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
        if (unsent() > 0)
        {
            transmit(owed_ack::NONE, now, sender);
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

    //  The free space at which offer_window() would tell the peer, which sending the ACK moves past what is free.

    size_t tcp_connection_block::window_update_at() const noexcept
    {
        if (!receiving())
        {
            return SIZE_MAX;
        }

        const size_t least = (RECEIVE_BUFFER / 2 < send_mss_) ? RECEIVE_BUFFER / 2 : send_mss_;
        const size_t known = (rcv_adv_ > rcv_nxt_) ? (rcv_adv_ - rcv_nxt_) : 0;
        const size_t opened = rcv_wnd_ + least;
        const size_t larger = (known + 1 > 2 * known) ? known + 1 : 2 * known;

        return (opened > larger) ? opened : larger;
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

        transmit(owed_ack::NONE, now, sender);

        return {};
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

    tcp_time_wait_entry tcp_connection_block::time_wait_entry() const noexcept
    {
        return {.endpoints_ = endpoints(), .snd_nxt_ = snd_nxt_, .rcv_nxt_ = rcv_nxt_, .ends_ = time_wait_end_};
    }

    //  RFC 9293 3.10.7.4's table: some of it must lie in the window.  With the window closed, a segment at RCV.NXT is
    //      still taken for its ACK, RST and URG (MUST-66), though its text can't be.

    bool tcp_connection_block::acceptable(const tcp_segment &segment) const noexcept
    {
        const uint32_t length = segment.length();
        const uint32_t open = window();
        const auto in_window = [this, open](tcp_sequence sequence) { return (sequence - rcv_nxt_) < open; };

        if (open == 0)
        {
            return segment.sequence() == rcv_nxt_;
        }

        return in_window(segment.sequence()) || ((length > 0) && in_window(segment.sequence() + (length - 1)));
    }

    //  Never more than the path carries (RFC 9293 3.7.1).

    void tcp_connection_block::learn_mss(const tcp_segment &syn) noexcept
    {
        const uint16_t offered = syn.mss().value_or(DEFAULT_MSS);
        const uint16_t mss = (offered < setup_.path_mss_) ? offered : setup_.path_mss_;

        send_mss_ = (mss < MIN_SEND_MSS) ? MIN_SEND_MSS : mss;
    }

    void tcp_connection_block::take_window(const tcp_segment &segment) noexcept
    {
        snd_wnd_ = segment.window();
        max_snd_wnd_ = (snd_wnd_ > max_snd_wnd_) ? snd_wnd_ : max_snd_wnd_;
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

    bool tcp_connection_block::failed() const noexcept
    {
        return (ending_ != tcp_ending::OPEN) && (ending_ != tcp_ending::CLOSED);
    }

    uint16_t tcp_connection_block::window() const noexcept
    {
        return static_cast<uint16_t>(rcv_wnd_);
    }

    //  Receiver silly window avoidance (RFC 9293 3.8.6.2.2, MUST-39): the window opens by at least a segment or half
    //      the buffer, so the peer isn't asked for a few bytes at a time.  Text only arrives within it, so its right
    //      edge never moves left (SHLD-14).

    void tcp_connection_block::open_window() noexcept
    {
        const size_t free = receive_buffer_.window();
        const size_t least = (RECEIVE_BUFFER / 2 < send_mss_) ? RECEIVE_BUFFER / 2 : send_mss_;

        if ((free - rcv_wnd_) >= least)
        {
            rcv_wnd_ = static_cast<uint32_t>(free);
        }
    }

    //  While sending(), everything from SND.UNA to SND.NXT is data.

    size_t tcp_connection_block::unsent() const noexcept
    {
        return send_buffer_.length() - (snd_nxt_ - snd_una_);
    }

    //  Sent and not yet acknowledged, less what an RTO or a smaller path MTU presumed lost: RFC 5681's FlightSize.

    uint32_t tcp_connection_block::flight() const noexcept
    {
        return (resend_from_ ? *resend_from_ : snd_nxt_) - snd_una_;
    }

    //  What is queued and not yet sent, within the peer's window and the congestion window.  None beyond the peer's when
    //      it shrinks (SHLD-15).

    size_t tcp_connection_block::usable() const noexcept
    {
        if (!sending())
        {
            return 0;
        }

        const tcp_sequence window_end = snd_una_ + ((snd_wnd_ < cwnd_) ? snd_wnd_ : cwnd_);
        const size_t open = (window_end > snd_nxt_) ? (window_end - snd_nxt_) : 0;

        return (unsent() < open) ? unsent() : open;
    }

    //  The next segment's length, or 0 to wait (RFC 9293 3.7.4, 3.8.6.2.1).  A full-sized one goes when it can (SHLD-28).
    //      A smaller one waits for everything sent to be acknowledged, unless Nagle is off (SHLD-7), and then goes if it
    //      holds everything queued, as every write pushes, or half the largest window the peer has offered.

    size_t tcp_connection_block::sendable() const noexcept
    {
        const size_t length = (usable() < send_mss_) ? usable() : send_mss_;
        const bool idle = (snd_nxt_ == snd_una_) || setup_.no_delay_;
        const bool worth_sending = (length == unsent()) || (2 * length >= max_snd_wnd_);

        return ((length == send_mss_) || (idle && worth_sending)) ? length : 0;
    }

    //  Sends what sendable() allows, then a queued FIN once nothing is left to send, and the ACK owed if no segment
    //      carried one.  The FIN doesn't wait for the window: the peer acknowledges it when it can.  With nothing in
    //      flight, what a small window allows waits no longer than SWS_OVERRIDE (MUST-60), and a closed window is
    //      probed (MUST-35, 36).

    void tcp_connection_block::transmit(owed_ack ack, stack_time now, control_block_sender &sender)
    {
        //  RFC 5681 4.1: after an RTO with nothing sent, the window the network was known to take may no longer hold.

        if ((snd_nxt_ == snd_una_) && ((now - last_sent_) > rto_))
        {
            cwnd_ = (cwnd_ < initial_window()) ? cwnd_ : initial_window();
        }

        if (resend_lost(now, sender))
        {
            ack = owed_ack::NONE;
        }

        for (size_t length = sendable(); length > 0; length = sendable())
        {
            send_data(length, now, sender);
            ack = owed_ack::NONE;
        }

        if (fin_queued_ && sending() && (unsent() == 0))
        {
            send_segment(snd_nxt_, {.ack_ = true, .fin_ = true}, byte_view(), sender);
            snd_nxt_ = snd_nxt_ + 1;
            fin_sent_ = true;
            sent_new(now);
            ack = owed_ack::NONE;
        }

        if (ack == owed_ack::NOW)
        {
            send_ack(sender);
        }
        else if ((ack == owed_ack::LATER) && (ack_due_ == NO_DEADLINE))
        {
            ack_due_ = now + DELAYED_ACK;
        }

        const bool stalled = (snd_nxt_ == snd_una_) && sending() && (unsent() > 0);
        const bool held = stalled && (usable() > 0);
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
        send_data((usable() < send_mss_) ? usable() : send_mss_, now, sender);
        transmit(owed_ack::NONE, now, sender);
    }

    //  Sends again, within the congestion window, what an RTO or a smaller path MTU presumed lost.  True if it sent
    //      anything.

    bool tcp_connection_block::resend_lost(stack_time now, control_block_sender &sender)
    {
        bool sent = false;

        while (resend_from_ && (*resend_from_ < snd_nxt_))
        {
            const uint32_t data = (snd_nxt_ - snd_una_) - (fin_sent_ ? 1 : 0);
            const uint32_t offset = flight();
            const uint32_t length = (offset < data) ? (((data - offset) < send_mss_) ? (data - offset) : send_mss_) : 0;
            const uint32_t allowed = (snd_wnd_ < cwnd_) ? snd_wnd_ : cwnd_;

            if ((length > 0) && ((offset + length) > allowed))
            {
                return sent;
            }

            resend_from_ = *resend_from_ + send_again(*resend_from_, now, sender);
            sent = true;
        }

        resend_from_.reset();

        return sent;
    }

    //  The segment that starts at 'from', which was sent before: a segment's worth of data, or the FIN.  Returns how much
    //      sequence space it covers.

    uint32_t tcp_connection_block::send_again(tcp_sequence from, stack_time now, control_block_sender &sender)
    {
        const uint32_t data = (snd_nxt_ - snd_una_) - (fin_sent_ ? 1 : 0);
        const uint32_t offset = from - snd_una_;

        if (offset >= data)
        {
            send_segment(from, {.ack_ = true, .fin_ = true}, byte_view(), sender);

            return 1;
        }

        const uint32_t left = data - offset;
        const tcp_send_buffer<SEND_BUFFER>::payload_type payload = send_buffer_.copy(offset, (left < send_mss_) ? left : send_mss_);
        const bool last = (payload.length() == left) && (fin_sent_ || (unsent() == 0));

        send_segment(from, {.ack_ = true, .psh_ = last}, payload.view(), sender);
        last_sent_ = now;

        return static_cast<uint32_t>(payload.length());
    }

    //  PSH marks the segment that leaves nothing queued (MUST-61).

    void tcp_connection_block::send_data(size_t length, stack_time now, control_block_sender &sender)
    {
        const tcp_send_buffer<SEND_BUFFER>::payload_type payload = send_buffer_.copy(snd_nxt_ - snd_una_, length);

        send_segment(snd_nxt_, {.ack_ = true, .psh_ = (length == unsent())}, payload.view(), sender);
        snd_nxt_ = snd_nxt_ + static_cast<uint32_t>(payload.length());
        last_sent_ = now;
        sent_new(now);
    }

    void tcp_connection_block::send_segment(tcp_sequence sequence, tcp_control control, byte_view payload, control_block_sender &sender)
    {
        const tcp_segment_fields fields = {.ports_ = setup_.ports_,
                                           .sequence_ = sequence,
                                           .acknowledgment_ = control.ack_ ? rcv_nxt_ : tcp_sequence(),
                                           .control_ = control,
                                           .window_ = window(),
                                           .mss_ = control.syn_ ? minstd::optional<uint16_t>(setup_.receive_mss_) : minstd::nullopt};

        if (control.ack_)
        {
            rcv_adv_ = rcv_nxt_ + rcv_wnd_;
            ack_due_ = NO_DEADLINE;
            unacknowledged_ = 0;
        }

        (void)sender.send_tcp(setup_.addresses_, fields, payload);      //  one that isn't sent is as if lost on the way
    }

    void tcp_connection_block::send_syn(control_block_sender &sender)
    {
        send_segment(setup_.initial_sequence_, {.ack_ = (state_ == tcp_state::SYN_RECEIVED), .syn_ = true}, byte_view(), sender);
    }

    void tcp_connection_block::send_ack(control_block_sender &sender)
    {
        send_segment(snd_nxt_, {.ack_ = true}, byte_view(), sender);
    }

    void tcp_connection_block::send_reset(tcp_sequence sequence, control_block_sender &sender)
    {
        send_segment(sequence, {.rst_ = true}, byte_view(), sender);
    }
} // namespace minimaltcpip
