// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "icmp_echo.h"

namespace minimaltcpip
{
    icmp_echo::icmp_echo(ipv4_address destination, const icmp_echo_fields &request, size_t payload_length, uint64_t now_ms) noexcept
        : request_(request),
          payload_length_(payload_length)
    {
        status_.state_ = echo_state::WAITING;
        status_.destination_ = destination;
        status_.sent_ms_ = now_ms;
    }

    step icmp_echo::start(control_block_sender &sender)
    {
        switch (sender.send_echo_request(status_.destination_, request_, payload_length_).result_code())
        {
        case control_block_sender::send_result_code::SUCCESS:
            break;

        case control_block_sender::send_result_code::BAD_DESTINATION:
            return settle(echo_state::BAD_DESTINATION);

        case control_block_sender::send_result_code::NO_ROUTE:
            return settle(echo_state::NO_ROUTE);

        case control_block_sender::send_result_code::TOO_LONG:
        case control_block_sender::send_result_code::NOT_SENT:
            return settle(echo_state::NOT_SENT);
        }

        return {};
    }

    step icmp_echo::on_input(const echo_input &input, control_block_sender &)
    {
        if ((status_.state_ != echo_state::WAITING) || (input.sequence_ != request_.sequence_) || (input.source_ != status_.destination_) ||
            (input.payload_length_ != payload_length_))
        {
            return {};
        }

        status_.responder_ = input.source_;
        status_.answered_ms_ = input.now_ms_;

        step taken = settle(echo_state::REPLIED);

        taken.counts_.add(stack_counters::ICMP_ECHO_REPLIES);

        return taken;
    }

    step icmp_echo::on_icmp_error(const icmp_report &report)
    {
        if ((status_.state_ != echo_state::WAITING) || (report.sequence_ != request_.sequence_) ||
            (report.destination_.ip_address_ != status_.destination_))
        {
            return {};
        }

        status_.responder_ = report.reporter_;
        status_.error_type_ = report.type_;
        status_.error_code_ = report.code_;
        status_.answered_ms_ = report.now_ms_;

        return settle(echo_state::UNREACHABLE);
    }

    step icmp_echo::on_deadline(uint64_t, control_block_sender &)
    {
        return {};
    }

    step icmp_echo::on_send_failed(send_failure failure)
    {
        switch (failure)
        {
        case send_failure::NO_ROUTE:
            return settle(echo_state::NO_ROUTE);

        case send_failure::UNRESOLVED:
            return settle(echo_state::UNRESOLVED);

        case send_failure::NOT_SENT:
            return settle(echo_state::NOT_SENT);
        }

        return {};
    }

    step icmp_echo::settle(echo_state state)
    {
        if (status_.state_ != echo_state::WAITING)
        {
            return {};
        }

        status_.state_ = state;

        return {.event_ = completion_event::SETTLED};
    }
} // namespace minimaltcpip
