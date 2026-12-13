// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "udp_socket_block.h"

namespace minimaltcpip
{
    step udp_socket_block::on_input(const udp_input &input, control_block_sender &)
    {
        const size_t waiting_already = queue_.size() - __atomic_load_n(&reading_, __ATOMIC_SEQ_CST);
        const ring_queue<received_datagram, QUEUE_DEPTH + 1>::claim_result queued = queue_.claim_back();

        if (!queued || (waiting_already >= QUEUE_DEPTH))
        {
            return {.counts_ = counter_set().add(stack_counters::UDP_QUEUE_DROPS)};
        }

        queued->source_ = input.source_;
        queued->destination_ = input.destination_;
        queued->binding_ = input.binding_;
        queued->payload_.clear();
        queued->payload_.append(input.payload_);

        (void)queue_.commit_back();         //  can't fail: claim_back() found room, and only this adds

        const bool waiting = (__atomic_load_n(&receiver_waiting_, __ATOMIC_SEQ_CST) != 0) && (__atomic_exchange_n(&receiver_waiting_, 0U, __ATOMIC_SEQ_CST) != 0);

        return waiting ? step{.event_ = completion_event::RECEIVED} : step{};
    }

    step udp_socket_block::on_icmp_error(const icmp_report &report)
    {
        error_.put(udp_error{.destination_ = report.destination_, .reporter_ = report.reporter_, .type_ = report.type_, .code_ = report.code_,
                             .path_mtu_ = report.path_mtu_});

        return {.event_ = completion_event::ERROR_REPORTED};
    }

    step udp_socket_block::on_deadline(stack_time, control_block_sender &)
    {
        return {};
    }

    step udp_socket_block::on_send_failed(send_failure)
    {
        return {};
    }

    //  A datagram the stack adds after the flag is set gets a RECEIVED; one added before is taken here.  Either the
    //      stack sees the flag or this sees the datagram.

    udp_socket_block::receive_result udp_socket_block::receive() noexcept
    {
        //  Cleared first, so the stack never counts fewer waiting than there are.

        if (__atomic_exchange_n(&reading_, 0U, __ATOMIC_SEQ_CST) != 0)
        {
            (void)queue_.pop_front();         //  can't fail: it was found, and only this takes
        }

        if (queue_.size() <= 1)
        {
            __atomic_store_n(&receiver_waiting_, 1U, __ATOMIC_SEQ_CST);
        }

        const ring_queue<received_datagram, QUEUE_DEPTH + 1>::front_result oldest = queue_.front();

        if (!oldest)
        {
            return minstd::unexpected(receive_udp_result_code::EMPTY);
        }

        __atomic_store_n(&reading_, 1U, __ATOMIC_SEQ_CST);

        return *oldest;
    }

    udp_socket_block::error_result udp_socket_block::take_error() noexcept
    {
        const minstd::optional<udp_error> error = error_.take();

        if (!error)
        {
            return minstd::unexpected(receive_udp_result_code::EMPTY);
        }

        return *error;
    }
} // namespace minimaltcpip
