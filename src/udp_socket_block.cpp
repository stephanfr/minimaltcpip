// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "udp_socket_block.h"

namespace minimaltcpip
{
    step udp_socket_block::on_input(const udp_input &input, control_block_sender &)
    {
        const bool was_empty = queue_.empty();
        const ring_queue<received_datagram, QUEUE_DEPTH>::claim_result queued = queue_.claim_back();

        if (!queued)
        {
            return {.counts_ = counter_set().add(stack_counters::UDP_QUEUE_DROPS)};
        }

        queued->source_ = input.source_;
        queued->destination_ = input.destination_;
        queued->binding_ = input.binding_;
        queued->payload_.clear();
        queued->payload_.append(input.payload_);

        if (!was_empty)
        {
            return {};
        }

        return {.event_ = completion_event::RECEIVED};
    }

    step udp_socket_block::on_icmp_error(const icmp_report &report)
    {
        error_ = udp_error{.destination_ = report.destination_, .reporter_ = report.reporter_, .type_ = report.type_, .code_ = report.code_,
                           .path_mtu_ = report.path_mtu_};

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

    udp_socket_block::receive_result udp_socket_block::receive()
    {
        const ring_queue<received_datagram, QUEUE_DEPTH>::front_result oldest = queue_.front();

        if (!oldest)
        {
            return minstd::unexpected(receive_udp_result_code::EMPTY);
        }

        const receive_result received = *oldest;

        (void)queue_.pop_front();         //  can't fail: front() found it

        return received;
    }

    udp_socket_block::error_result udp_socket_block::take_error()
    {
        if (!error_)
        {
            return minstd::unexpected(receive_udp_result_code::EMPTY);
        }

        const udp_error error = *error_;

        error_.reset();

        return error;
    }
} // namespace minimaltcpip
