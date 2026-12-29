// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <algorithm>
#include <optional>
#include <result>

#include "control_block.h"
#include "control_block_sender.h"
#include "icmp_error_kind.h"
#include "ip_address.h"
#include "ip_endpoints.h"
#include "ipv4.h"
#include "network_stack_limits.h"
#include "stack_time.h"
#include "tcp.h"
#include "tcp_buffers.h"
#include "tcp_scoreboard.h"
#include "tcp_time_wait_table.h"

namespace minimaltcpip
{
    //  RFC 9293 3.3.2's states, but LISTEN, which a listener has instead.

    enum class tcp_state : uint32_t
    {
        CLOSED = 0,
        SYN_SENT,
        SYN_RECEIVED,
        ESTABLISHED,
        FIN_WAIT_1,
        FIN_WAIT_2,
        CLOSE_WAIT,
        CLOSING,
        LAST_ACK,
        TIME_WAIT,
    };

    //  How a connection ended.  One in TIME-WAIT has ended: it only answers what its peer sends again.

    enum class tcp_ending : uint32_t
    {
        OPEN = 0,                   //  it hasn't
        CLOSED,                     //  both ways, each FIN acknowledged, or by shutdown() before the peer answered
        REFUSED,                    //  a RST answered the SYN this end sent
        RESET,
        TIMED_OUT,                  //  nothing new was acknowledged for R2
        ABORTED,                    //  by this end
        ADDRESS_LOST,               //  its local address went out of use
        UNREACHABLE,                //  protocol or port unreachable, before it was synchronized
    };

    enum class tcp_connection_result_code : uint32_t
    {
        SUCCESS = 0,
        FULL,                       //  the send buffer has no room
        EMPTY,                      //  nothing to read yet
        END,                        //  the peer has finished, and everything it sent has been read
        CLOSING,                    //  shutdown() was called
        CLOSED,                     //  not open; from a read, only once it ended other than by closing both ways
    };

    //  What a connection starts with.  Each pair is this end's, then the peer's.

    struct tcp_connection_setup
    {
        ip_endpoints            addresses_;
        tcp_ports               ports_;
        tcp_sequence            initial_sequence_;
        uint16_t                receive_mss_ = 0;           //  the largest segment this end takes, which its SYN offers
        uint16_t                path_mss_ = 0;              //  the largest the path to the peer carries now
        milliseconds            give_up_after_ = network_stack_limits::TCP_R2;  //  R2: for a SYN, never under TCP_SYN_R2
        bool                    no_delay_ = false;          //  Nagle off (RFC 9293 MUST-17)

        template <typename Archive, typename Self>
        static void transfer(Archive &archive, Self &self)
        {
            archive(self.addresses_, self.ports_, self.initial_sequence_, self.receive_mss_, self.path_mss_, self.give_up_after_, self.no_delay_);
            archive.require((self.receive_mss_ > 0) && (self.path_mss_ > 0) && (self.give_up_after_ > milliseconds(0)));
        }
    };

    //  Where a connection keeps what it has to send and what it has received: someone else's, outliving it.  Their
    //      lengths are the buffers' sizes.

    struct tcp_buffer_regions
    {
        byte_region             send_;
        byte_region             receive_;
    };

    struct tcp_input
    {
        tcp_segment             segment_;                   //  its payload is borrowed: valid only during the call
        stack_time              now_;
    };

    enum class tcp_error_reason : uint32_t
    {
        RETRANSMITTING = 0,         //  a segment has been sent R1 times again, unacknowledged
        ICMP_ERROR,
    };

    //  Something the application should hear of, though the connection goes on (RFC 9293 3.8.3, MUST-56).

    struct tcp_error
    {
        tcp_error_reason        reason_ = tcp_error_reason::RETRANSMITTING;
        ip_address              reporter_;                  //  the rest for an ICMP error only
        icmp_error_kind         kind_ = icmp_error_kind::NONE;
        uint8_t                 type_ = 0;                  //  this and the code as received, to show
        uint8_t                 code_ = 0;

        template <typename Archive, typename Self>
        static void transfer(Archive &archive, Self &self)
        {
            archive.enumeration(self.reason_, tcp_error_reason::ICMP_ERROR);
            archive.enumeration(self.kind_, icmp_error_kind::PARAMETER_PROBLEM);
            archive(self.reporter_, self.type_, self.code_);
        }
    };

    struct tcp_status
    {
        tcp_endpoints           endpoints_;
        tcp_state               state_ = tcp_state::CLOSED;
        tcp_ending              ending_ = tcp_ending::OPEN;
        bool                    passive_ = false;           //  opened by accept(), not connect()
        bool                    peer_finished_ = false;     //  its FIN arrived, so END follows what is readable
        uint16_t                send_mss_ = 0;
        size_t                  queued_ = 0;                //  to send, or sent and not yet acknowledged
        size_t                  readable_ = 0;
        size_t                  urgent_ = 0;                //  to read before the urgent pointer: more than readable_ until it all arrives
        uint32_t                congestion_window_ = 0;     //  0 until the handshake finishes
        uint32_t                slow_start_threshold_ = 0;
    };

    //  A connection's state and how it ended, the part of its tcp_status read without the lock.

    struct tcp_progress
    {
        tcp_state               state_ = tcp_state::CLOSED;
        tcp_ending              ending_ = tcp_ending::OPEN;
    };

    //  One connection, as RFC 9293 3.10 runs it.  The stack gives it what arrives and the time, and sends what it asks.
    //
    //      A step reports one event: SETTLED before CONNECTED before RECEIVED.  status() tells what else has changed.

    class tcp_connection_block
    {
    private:
        static constexpr uint16_t DEFAULT_MSS = 536;        //  when the peer's SYN offers none (RFC 9293 3.7.1)
        static constexpr uint16_t DEFAULT_IPV6_MSS = 1220;
        static constexpr uint16_t MIN_SEND_MSS = 64;        //  a peer that offers less would get a segment every few bytes
        static constexpr milliseconds CHALLENGE_ACK_INTERVAL = network_stack_limits::TCP_CHALLENGE_ACK_INTERVAL;
        static constexpr milliseconds TIME_WAIT_DURATION = network_stack_limits::TCP_TIME_WAIT;
        static constexpr milliseconds MIN_RTO = network_stack_limits::TCP_MIN_RTO;
        static constexpr milliseconds MAX_RTO = network_stack_limits::TCP_MAX_RTO;
        static constexpr milliseconds INITIAL_RTO{1000};                //  RFC 6298 2.1
        static constexpr milliseconds RTO_AFTER_SYN_TIMEOUT{3000};      //  RFC 6298 5.7
        static constexpr uint32_t R1 = network_stack_limits::TCP_R1;
        static constexpr milliseconds SWS_OVERRIDE = network_stack_limits::TCP_SWS_OVERRIDE;
        static constexpr milliseconds DELAYED_ACK = network_stack_limits::TCP_DELAYED_ACK;
        static constexpr uint32_t DUPLICATE_ACKS = 3;                   //  that mean a segment was lost (RFC 5681 3.2)
        static constexpr uint8_t MAX_WINDOW_SHIFT = 14;                 //  RFC 7323 2.3
        static constexpr milliseconds BUSY_RETRY{1};                    //  how soon to try a full interface again

        enum class owed_ack : uint32_t
        {
            NONE = 0,
            LATER,
            NOW,
        };

        //  The first segment sent and not yet acknowledged that is being timed (RFC 6298 3).

        struct timed_segment
        {
            tcp_sequence        end_;                       //  the sequence number after it
            stack_time          sent_;

            template <typename Archive, typename Self>
            static void transfer(Archive &archive, Self &self)
            {
                archive(self.end_, self.sent_);
                archive.require(self.sent_ != NO_DEADLINE);
            }
        };

    public:
        //  The largest receive buffer a window can offer all of (RFC 7323 2.3).

        static constexpr size_t MAX_RECEIVE_BUFFER = size_t{UINT16_MAX} << MAX_WINDOW_SHIFT;

        using send_result = minstd::value_result<tcp_connection_result_code, size_t>;
        using receive_result = minstd::value_result<tcp_connection_result_code, byte_view>;
        using shutdown_result = minstd::status_result<tcp_connection_result_code>;
        using error_result = minstd::value_result<tcp_connection_result_code, tcp_error>;

        //  CLOSED, with nothing sent until connect() or accept().  A receive buffer past MAX_RECEIVE_BUFFER is used only
        //      up to it.

        tcp_connection_block(const tcp_connection_setup &setup, tcp_buffer_regions buffers) noexcept;

        //  Sends a SYN: SYN-SENT.

        step connect(stack_time now, control_block_sender &sender);

        //  Answers a SYN that reached a listener with a SYN-ACK: SYN-RECEIVED.  A RST then ends it quietly, as the
        //      listener goes on listening (RFC 9293 3.10.7.4).

        step accept(const tcp_segment &syn, stack_time now, control_block_sender &sender);

        //  REFUSED once CLOSED, so the stack answers as if there were no connection.  SETTLED on entering TIME-WAIT,
        //      which then only acknowledges a FIN sent again because its ACK was lost.

        step on_input(const tcp_input &input, control_block_sender &sender);

        //  True if 'sequence' is sent and not yet acknowledged, as an ICMP error's quoted segment must be (RFC 5927 4.1).

        bool in_flight(tcp_sequence sequence) const noexcept;

        //  ERROR_REPORTED for an error it should hear of (MUST-56, SHLD-25), or SETTLED, UNREACHABLE, for a host or port
        //      unreachable before it is synchronized (SHLD-26).  Nothing for PACKET_TOO_BIG: the stack lowers the
        //      MSS.  Only for an error whose quote is in_flight().

        step on_icmp_error(const icmp_report &report);

        //  The path to the peer now carries segments of no more than 'path_mss' (RFC 1191 6.1).  Segments are no larger
        //      from now on, the peer's SYN included, and what is in flight goes again at once, as segments of the old size
        //      were too large.

        void path_mss_fell(uint16_t path_mss, stack_time now, control_block_sender &sender);

        //  Runs the timers that are due: retransmission, which sends the oldest unacknowledged segment again (RFC 6298
        //      5), ERROR_REPORTED the R1th time and negative advice from then on (MUST-20), and SETTLED, TIMED_OUT, once nothing new has been acknowledged for R2 or,
        //      while the peer's window is closed, once the peer has sent nothing for R2; the zero-window probe, which
        //      times out the same way; the override, which sends what a small window held back; and a delayed ACK.

        step on_deadline(stack_time now, control_block_sender &sender);

        stack_time next_deadline() const noexcept;

        tcp_status status() const noexcept;

        //  The application's task calls write() and read() without the stack's lock: one task writing and one reading,
        //      while the stack runs on another.  write() queues as much of 'data' as fits and returns how much that was,
        //      or FULL; send_written() sends it, after the handshake if queued before.  read() gives the oldest bytes
        //      received, EMPTY, or END, and leaves the window to offer_window(), which window_update_due() says is worth
        //      calling.  read() gives CLOSED only through the stack, which checks how the connection ended.

        send_result write(byte_view data) noexcept;
        receive_result read(size_t most = network_stack_limits::MAX_TCP_READ) noexcept;
        bool window_update_due() const noexcept;

        //  Offers the window read() freed, telling the peer once the window it knows of would at least double.

        void offer_window(control_block_sender &sender);
        void send_written(stack_time now, control_block_sender &sender);

        //  Whether the application should hear SENDABLE or RECEIVED: a write found too little room and now there is
        //      some, or it is shut down, or a read found nothing and now there is something to read.  Each is true once
        //      per such read or write, and clears it.

        bool take_wants_room() noexcept;
        bool take_reader_waiting() noexcept;

        //  A FIN after what is queued: this end sends no more, but still reads.  In SYN-SENT, with nothing to say
        //      goodbye to, the connection just ends.

        shutdown_result shutdown(stack_time now, control_block_sender &sender);

        //  Its owner has gone, so nobody can end it: from now on a peer that keeps its window shut must take something
        //      within R2, not only answer, or it ends, TIMED_OUT, with a RST (RFC 6429).

        void abandon(stack_time now) noexcept;

        //  Ends it at once, with a RST if RFC 9293 3.10.4 says to send one: ABORTED.

        void abort(control_block_sender &sender);

        //  The latest error, once, or EMPTY.

        error_result take_error();

        //  Ends it without sending anything, as its local address went out of use: SETTLED, ADDRESS_LOST.  Nothing once
        //      it has ended, in TIME-WAIT too.

        step lose_address() noexcept;

        //  What TIME-WAIT needs once the connection, which was on 'link', is gone.  Meaningful only in TIME-WAIT.

        tcp_time_wait_entry time_wait_entry(uint32_t link) const noexcept;

        const tcp_connection_setup &setup() const noexcept
        {
            return setup_;
        }

        //  All but the setup, which the one that is read into was made with.  It must be as it was made.

        static void transfer(state_writer &archive, const tcp_connection_block &self);
        static void transfer(state_reader &archive, tcp_connection_block &self);

    private:
        tcp_send_buffer                         send_buffer_;               //  first: what follows is sized from them
        tcp_receive_buffer<>                    receive_buffer_;
        tcp_connection_setup                    setup_;
        tcp_state                               state_ = tcp_state::CLOSED;
        tcp_ending                              ending_ = tcp_ending::OPEN;
        bool                                    passive_ = false;
        bool                                    fin_queued_ = false;
        bool                                    fin_sent_ = false;
        bool                                    fin_received_ = false;
        uint16_t                                send_mss_;
        stack_time                              time_wait_end_ = NO_DEADLINE;

        milliseconds                            rto_ = INITIAL_RTO;
        minstd::optional<milliseconds>          srtt_;
        milliseconds                            rttvar_{0};
        minstd::optional<timed_segment>         timed_;
        stack_time                              retransmit_at_ = NO_DEADLINE;
        stack_time                              override_at_ = NO_DEADLINE;
        stack_time                              persist_at_ = NO_DEADLINE;
        milliseconds                            persist_interval_{0};
        stack_time                              last_heard_;                //  an acceptable segment last arrived
        stack_time                              ack_due_ = NO_DEADLINE;
        uint32_t                                unacknowledged_ = 0;        //  bytes taken since the last ACK
        uint32_t                                peer_segment_;              //  a full one, as far as is known
        size_t                                  last_text_ = 0;             //  the length of the last segment with any
        stack_time                              waiting_since_;             //  for an ACK of something new
        uint32_t                                retransmissions_ = 0;       //  of the oldest segment
        minstd::optional<stack_time>            abandoned_at_;
        minstd::optional<tcp_error>             error_;

        uint32_t                                cwnd_ = 0;
        uint32_t                                ssthresh_;                  //  RFC 5681 3.1: at first, as high as a window can be
        uint32_t                                acked_bytes_ = 0;           //  in congestion avoidance, toward the next segment
        stack_time                              last_sent_;                 //  data, for the restart after idle
        minstd::optional<tcp_sequence>          resend_from_;               //  after an RTO or a smaller path MTU, the next
                                                                            //      byte to send again
        uint32_t                                duplicate_acks_ = 0;
        bool                                    fast_recovery_ = false;
        bool                                    resend_first_ = false;      //  the oldest segment, and it hasn't gone yet
        bool                                    partly_recovered_ = false;  //  a partial ACK came in this fast recovery
        minstd::optional<tcp_sequence>          recover_;                   //  RFC 6582's, until an ACK covers it
        tcp_scoreboard                          board_;
        tcp_sequence                            resent_to_;                 //  in a recovery with SACK, RFC 6675's HighRxt
        stack_time                              now_;                       //  as of the last call that was given the time
        stack_time                              busy_until_ = NO_DEADLINE;  //  when to try an interface that was full again

        //  What both SYNs agreed to: the shifts are 0 without scaling (RFC 7323 2.2).

        bool                                    scaling_ = false;
        bool                                    sack_ = false;
        uint8_t                                 send_shift_ = 0;
        uint8_t                                 receive_shift_ = 0;

        tcp_sequence                            snd_una_;
        tcp_sequence                            snd_nxt_;
        uint32_t                                snd_wnd_ = 0;
        uint32_t                                max_snd_wnd_ = 0;           //  the largest the peer has offered
        tcp_sequence                            snd_wl1_;
        tcp_sequence                            snd_wl2_;
        tcp_sequence                            rcv_nxt_;
        uint32_t                                rcv_wnd_;
        tcp_sequence                            rcv_adv_;                   //  the right edge of the window last sent
        minstd::optional<tcp_sequence>          rcv_up_;                    //  RCV.UP, while it is ahead of what is read
        minstd::optional<tcp_sequence>          fin_at_;                    //  the peer's FIN, which may be past a gap
        stack_time                              next_challenge_;
        stack_time                              next_correction_;

        template <typename Archive, typename Self>
        static void transfer_fields(Archive &archive, Self &self);

        //  Whether everything the arithmetic here relies on holds, of a block that was read.

        bool is_consistent() const noexcept;

        step on_syn_sent(const tcp_input &input, control_block_sender &sender);
        step on_synchronized(const tcp_input &input, control_block_sender &sender);
        void refuse(const tcp_segment &segment, stack_time now, control_block_sender &sender);
        bool finish_handshake(const tcp_segment &segment, stack_time now, control_block_sender &sender);
        bool acknowledges_in_range(const tcp_segment &segment) const noexcept;
        step close_our_side(stack_time now) noexcept;
        step close_peers_side(stack_time now) noexcept;
        step take_data(const tcp_segment &segment, stack_time now, step taken) noexcept;
        bool has_news() const noexcept;
        bool take_acknowledgment(const tcp_segment &segment, stack_time now, control_block_sender &sender);
        bool duplicate(const tcp_segment &segment) const noexcept;
        bool take_duplicate(stack_time now, control_block_sender &sender);
        bool recover(uint32_t acknowledged, stack_time now, control_block_sender &sender);
        bool sack_recovery() const noexcept;
        bool resend_missing(bool only_lost, stack_time now, control_block_sender &sender);
        bool resend_oldest(stack_time now, control_block_sender &sender);
        uint32_t in_network() const noexcept;
        bool take_sack(const tcp_segment &segment) noexcept;
        void synchronize(tcp_sequence acknowledged, stack_time now) noexcept;
        void progressed(stack_time now) noexcept;
        void sample(milliseconds rtt) noexcept;
        void sent_new(stack_time now) noexcept;
        uint32_t initial_window() const noexcept;
        void grow_window(uint32_t acknowledged) noexcept;
        step retransmit(stack_time now, control_block_sender &sender);
        step probe(stack_time now, control_block_sender &sender);
        bool window_shut_too_long(stack_time now) const noexcept;
        step time_out(control_block_sender &sender);
        milliseconds give_up_after() const noexcept;
        bool take_text(const tcp_segment &segment) noexcept;
        bool take_fin(const tcp_segment &segment) noexcept;
        void measure(const tcp_segment &segment) noexcept;
        void take_urgent(const tcp_segment &segment) noexcept;
        tcp_sequence read_point() const noexcept;
        size_t urgent() const noexcept;
        bool fin_acknowledged() const noexcept;
        owed_ack owed(const tcp_segment &segment) const noexcept;

        bool acceptable(const tcp_segment &segment) const noexcept;
        void learn_options(const tcp_segment &syn) noexcept;
        uint32_t peers_window(const tcp_segment &segment) const noexcept;
        void take_window(const tcp_segment &segment) noexcept;
        step reset() noexcept;
        step challenge(stack_time now, control_block_sender &sender);
        void correct(const tcp_segment &segment, stack_time now, control_block_sender &sender);
        step end(tcp_ending ending) noexcept;
        step time_wait(stack_time now) noexcept;

        tcp_endpoints endpoints() const noexcept;
        uint16_t default_mss() const noexcept;
        bool in_handshake() const noexcept;
        bool sending() const noexcept;
        bool receiving() const noexcept;
        uint32_t largest_window() const noexcept;
        uint32_t largest_in_flight() const noexcept;
        uint8_t offered_shift() const noexcept;
        uint16_t window_field(bool syn) const noexcept;
        tcp_sack_blocks blocks_to_report() const noexcept;
        uint32_t segment_room() const noexcept;
        void open_window() noexcept;
        size_t window_update_at() const noexcept;
        size_t unsent() const noexcept;
        uint32_t flight() const noexcept;
        uint32_t threshold_after_loss() const noexcept;
        uint32_t limited_transmit() const noexcept;
        size_t usable() const noexcept;
        size_t sendable() const noexcept;
        bool transmit(owed_ack ack, stack_time now, control_block_sender &sender);
        void restart_after_idle(stack_time now) noexcept;
        bool send_unsent(stack_time now, control_block_sender &sender);
        bool send_fin(stack_time now, control_block_sender &sender);
        void acknowledge(owed_ack ack, stack_time now, control_block_sender &sender);
        void set_window_timers(stack_time now) noexcept;
        void send_held(stack_time now, control_block_sender &sender);
        bool resend_lost(stack_time now, control_block_sender &sender);
        uint32_t send_again(tcp_sequence from, uint32_t most, stack_time now, control_block_sender &sender);
        bool send_data(size_t length, stack_time now, control_block_sender &sender);
        bool send_segment(tcp_sequence sequence, tcp_control control, const byte_pieces &payload, control_block_sender &sender);
        void send_syn(control_block_sender &sender);
        void send_ack(control_block_sender &sender);
        void send_reset(tcp_sequence sequence, control_block_sender &sender);
    };
} // namespace minimaltcpip
