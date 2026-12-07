// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "tcp_connection_block.h"

namespace minimaltcpip
{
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
            state_ = tcp_state::ESTABLISHED;
            (void)take_text(segment);          //  it starts at RCV.NXT

            if (take_fin(segment))
            {
                state_ = tcp_state::CLOSE_WAIT;
            }

            transmit(true, input.now_, sender);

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

        take_acknowledgment(segment, input.now_);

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

        transmit(segment.length() > 0, input.now_, sender);     //  one ACK for whatever took sequence numbers

        return taken;
    }

    //  An ACK older than SND.UNA is a duplicate, which changes nothing.  SND.WL1 and SND.WL2 keep an older segment's
    //      window from replacing a newer one's.

    void tcp_connection_block::take_acknowledgment(const tcp_segment &segment, stack_time now) noexcept
    {
        const tcp_sequence acknowledged = segment.acknowledgment();

        if (acknowledged < snd_una_)
        {
            return;
        }

        if (acknowledged > snd_una_)
        {
            send_buffer_.acknowledge(acknowledged - snd_una_);
            snd_una_ = acknowledged;
            progressed(now);
        }

        if ((snd_wl1_ < segment.sequence()) || ((snd_wl1_ == segment.sequence()) && (snd_wl2_ <= acknowledged)))
        {
            take_window(segment);
        }
    }

    //  Takes the text from RCV.NXT on, as much as the window holds.  False for text past a gap, which is dropped: the
    //      peer sends it again.

    bool tcp_connection_block::take_text(const tcp_segment &segment) noexcept
    {
        if (segment.payload().empty())
        {
            return true;
        }

        const tcp_sequence first = segment.sequence() + (segment.control().syn_ ? 1 : 0);

        if (first > rcv_nxt_)
        {
            return false;
        }

        const size_t written = receive_buffer_.write(segment.payload().subview(rcv_nxt_ - first));

        rcv_nxt_ = rcv_nxt_ + static_cast<uint32_t>(written);

        return true;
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

        return true;
    }

    bool tcp_connection_block::fin_acknowledged() const noexcept
    {
        return fin_sent_ && (snd_una_ == snd_nxt_);
    }

    //  The peer acknowledged the SYN.  If the SYN had to be sent again, data starts from a longer RTO than it would.

    void tcp_connection_block::synchronize(tcp_sequence acknowledged, stack_time now) noexcept
    {
        const bool syn_timed_out = (retransmissions_ > 0);

        snd_una_ = acknowledged;
        progressed(now);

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

    //  RFC 6298 5.4 to 5.6.  A retransmission isn't timed, so its ACK can't be mistaken for the first one's (Karn).

    step tcp_connection_block::retransmit(stack_time now, control_block_sender &sender)
    {
        if ((now - waiting_since_) >= give_up_after())
        {
            step timed_out = end(tcp_ending::TIMED_OUT);

            timed_out.counts_.add(stack_counters::TCP_TIMEOUTS);

            return timed_out;
        }

        const uint32_t data = (snd_nxt_ - snd_una_) - (fin_sent_ ? 1 : 0);

        if ((state_ == tcp_state::SYN_SENT) || (state_ == tcp_state::SYN_RECEIVED))
        {
            send_syn(sender);
        }
        else if (data > 0)
        {
            const tcp_send_buffer<SEND_BUFFER>::payload_type payload = send_buffer_.copy(0, (data < send_mss_) ? data : send_mss_);

            send_segment(snd_una_, {.ack_ = true}, payload.view(), sender);
        }
        else
        {
            send_segment(snd_una_, {.ack_ = true, .fin_ = true}, byte_view(), sender);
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

        return resent;
    }

    milliseconds tcp_connection_block::give_up_after() const noexcept
    {
        const bool syn = (state_ == tcp_state::SYN_SENT) || (state_ == tcp_state::SYN_RECEIVED);

        return (syn && (setup_.give_up_after_ < network_stack_limits::TCP_SYN_R2)) ? network_stack_limits::TCP_SYN_R2 : setup_.give_up_after_;
    }

    step tcp_connection_block::on_icmp_error(const icmp_report &)
    {
        return {};
    }

    step tcp_connection_block::on_deadline(stack_time now, control_block_sender &sender)
    {
        if (state_ == tcp_state::TIME_WAIT)
        {
            state_ = (now >= time_wait_end_) ? tcp_state::CLOSED : state_;

            return {};
        }

        if ((state_ == tcp_state::CLOSED) || (now < retransmit_at_))
        {
            return {};
        }

        return retransmit(now, sender);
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
            return retransmit_at_;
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
                .readable_ = receive_buffer_.length()};
    }

    tcp_connection_block::send_result tcp_connection_block::send(byte_view data, stack_time now, control_block_sender &sender)
    {
        if (state_ == tcp_state::CLOSED)
        {
            return minstd::unexpected(tcp_connection_result_code::CLOSED);
        }

        if (fin_queued_)
        {
            return minstd::unexpected(tcp_connection_result_code::CLOSING);
        }

        const size_t taken = send_buffer_.append(data);

        if ((taken == 0) && !data.empty())
        {
            return minstd::unexpected(tcp_connection_result_code::FULL);
        }

        transmit(false, now, sender);

        return taken;
    }

    //  A reset flushes what was received (RFC 9293 3.10.7.4).

    tcp_connection_block::receive_result tcp_connection_block::receive(control_block_sender &sender)
    {
        if (failed())
        {
            return minstd::unexpected(tcp_connection_result_code::CLOSED);
        }

        if (receive_buffer_.length() == 0)
        {
            return minstd::unexpected(fin_received_ ? tcp_connection_result_code::END : tcp_connection_result_code::EMPTY);
        }

        const bool window_was_closed = (window() == 0);
        const receive_result bytes = receive_buffer_.read();

        if (window_was_closed && receiving())
        {
            send_ack(sender);
        }

        return bytes;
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

        if (state_ == tcp_state::ESTABLISHED)
        {
            state_ = tcp_state::FIN_WAIT_1;
        }
        else if (state_ == tcp_state::CLOSE_WAIT)
        {
            state_ = tcp_state::LAST_ACK;
        }

        transmit(false, now, sender);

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

    //  RFC 9293 3.10.7.4's table: some of it must lie in the window, or be at RCV.NXT when the window is closed.

    bool tcp_connection_block::acceptable(const tcp_segment &segment) const noexcept
    {
        const uint32_t length = segment.length();
        const uint32_t open = window();
        const auto in_window = [this, open](tcp_sequence sequence) { return (sequence - rcv_nxt_) < open; };

        if (length == 0)
        {
            return (open == 0) ? (segment.sequence() == rcv_nxt_) : in_window(segment.sequence());
        }

        return (open > 0) && (in_window(segment.sequence()) || in_window(segment.sequence() + (length - 1)));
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

    //  Data can go out until the FIN does.

    bool tcp_connection_block::sending() const noexcept
    {
        const bool open = (state_ == tcp_state::ESTABLISHED) || (state_ == tcp_state::CLOSE_WAIT) || (state_ == tcp_state::FIN_WAIT_1) ||
                          (state_ == tcp_state::LAST_ACK);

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
        const size_t open = receive_buffer_.window();

        return (open < UINT16_MAX) ? static_cast<uint16_t>(open) : UINT16_MAX;
    }

    //  While sending(), everything from SND.UNA to SND.NXT is data.

    size_t tcp_connection_block::unsent() const noexcept
    {
        return send_buffer_.length() - (snd_nxt_ - snd_una_);
    }

    //  The next segment's length: what is queued and not yet sent, within the peer's window and the send MSS.

    size_t tcp_connection_block::sendable() const noexcept
    {
        if (!sending())
        {
            return 0;
        }

        const tcp_sequence window_end = snd_una_ + snd_wnd_;
        const size_t open = (window_end > snd_nxt_) ? (window_end - snd_nxt_) : 0;
        const size_t length = (unsent() < open) ? unsent() : open;

        return (length < send_mss_) ? length : send_mss_;
    }

    //  Sends what the window allows, then a queued FIN once nothing is left to send, and an ACK if 'ack_owed' and no
    //      segment carried one.  The FIN doesn't wait for the window: the peer acknowledges it when it can.

    void tcp_connection_block::transmit(bool ack_owed, stack_time now, control_block_sender &sender)
    {
        for (size_t length = sendable(); length > 0; length = sendable())
        {
            const tcp_send_buffer<SEND_BUFFER>::payload_type payload = send_buffer_.copy(snd_nxt_ - snd_una_, length);

            send_segment(snd_nxt_, {.ack_ = true}, payload.view(), sender);
            snd_nxt_ = snd_nxt_ + static_cast<uint32_t>(payload.length());
            sent_new(now);
            ack_owed = false;
        }

        if (fin_queued_ && sending() && (unsent() == 0))
        {
            send_segment(snd_nxt_, {.ack_ = true, .fin_ = true}, byte_view(), sender);
            snd_nxt_ = snd_nxt_ + 1;
            fin_sent_ = true;
            sent_new(now);
            ack_owed = false;
        }

        if (ack_owed)
        {
            send_ack(sender);
        }
    }

    void tcp_connection_block::send_segment(tcp_sequence sequence, tcp_control control, byte_view payload, control_block_sender &sender)
    {
        const tcp_segment_fields fields = {.ports_ = setup_.ports_,
                                           .sequence_ = sequence,
                                           .acknowledgment_ = control.ack_ ? rcv_nxt_ : tcp_sequence(),
                                           .control_ = control,
                                           .window_ = window(),
                                           .mss_ = control.syn_ ? minstd::optional<uint16_t>(setup_.receive_mss_) : minstd::nullopt};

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
