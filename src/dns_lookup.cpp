// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "dns_lookup.h"

namespace minimaltcpip
{
    dns_lookup::dns_lookup(const dns_name &name, const dns_source &source, uint16_t id, uint16_t port) noexcept
        : name_(name),
          source_(source),
          id_(id),
          port_(port)
    {
        status_.state_ = lookup_state::WAITING;
    }

    dns_lookup::dns_lookup(lookup_state settled, const minstd::optional<ipv4_address> &cached) noexcept
    {
        status_.state_ = settled;

        if (cached)
        {
            status_.ip_address_ = *cached;
            status_.cached_ = true;
        }
    }

    step dns_lookup::start(uint64_t now_ms, control_block_sender &sender)
    {
        return send_query(now_ms, sender);
    }

    step dns_lookup::on_input(const udp_input &input, control_block_sender &)
    {
        //  A settled lookup keeps its port, so that nobody else gets it, but no longer listens on it.

        if (status_.state_ != lookup_state::WAITING)
        {
            return {.delivery_ = delivery::REFUSED};
        }

        if ((input.source_.ip_address_ != source_.server_) || (input.source_.port_ != DNS_SERVER_PORT))
        {
            return {.delivery_ = delivery::IGNORED, .counts_ = counter_set().add(stack_counters::DNS_RESPONSES_IGNORED)};
        }

        const dns_response::parse_result response = dns_response::parse(input.payload_, id_, name_);

        if (response)
        {
            status_.ip_address_ = response->address();
            result_ = answer{.ip_address_ = response->address(), .ttl_seconds_ = response->ttl_seconds(), .received_ms_ = input.now_ms_};
            return settle_with_response(lookup_state::RESOLVED);
        }

        switch (response.result_code())
        {
        case dns_response::parse_result_code::SUCCESS: //  answered above
            break;

        case dns_response::parse_result_code::NO_ADDRESS:
            return settle_with_response(lookup_state::NOT_FOUND);

        case dns_response::parse_result_code::SERVER_FAILED:
            return settle_with_response(lookup_state::SERVER_FAILED);

        case dns_response::parse_result_code::TRUNCATED:
            return settle_with_response(lookup_state::TRUNCATED);

        //  Anyone can send a datagram to the port: only a matching response ends the lookup.

        case dns_response::parse_result_code::NOT_OURS:
        case dns_response::parse_result_code::MALFORMED:
            break;
        }

        return {.counts_ = counter_set().add(stack_counters::DNS_RESPONSES_IGNORED)};
    }

    //  Only the server itself saying nobody serves the port ends a lookup: a router's error may pass, and the retries ride
    //      it out.

    step dns_lookup::on_icmp_error(const icmp_report &report)
    {
        const bool about_a_query = (status_.state_ == lookup_state::WAITING) && (report.destination_.ip_address_ == source_.server_) &&
                                   (report.destination_.port_ == DNS_SERVER_PORT);
        const bool not_served = (report.type_ == icmp_message::DESTINATION_UNREACHABLE) &&
                                ((report.code_ == icmp_message::CODE_PORT_UNREACHABLE) || (report.code_ == icmp_message::CODE_PROTOCOL_UNREACHABLE));

        if (!about_a_query || !not_served || (report.reporter_ != source_.server_))
        {
            return {};
        }

        return settle(lookup_state::SERVER_UNREACHABLE);
    }

    step dns_lookup::on_deadline(uint64_t now_ms, control_block_sender &sender)
    {
        if (status_.state_ != lookup_state::WAITING)
        {
            return {};
        }

        return (status_.queries_ >= ATTEMPTS) ? settle(lookup_state::TIMED_OUT) : send_query(now_ms, sender);
    }

    step dns_lookup::on_send_failed(send_failure)
    {
        return {};
    }

    uint64_t dns_lookup::next_deadline() const noexcept
    {
        return deadline_ms_;
    }

    //  Whether it was sent doesn't matter: a retry covers it.

    step dns_lookup::send_query(uint64_t now_ms, control_block_sender &sender)
    {
        const dns_query::bytes_type query = dns_query{id_, name_}.to_bytes();

        status_.queries_++;
        deadline_ms_ = now_ms + RETRY_MS;
        sender.send_udp(port_, {.ip_address_ = source_.server_, .port_ = DNS_SERVER_PORT}, query.view());

        return {.counts_ = counter_set().add(stack_counters::DNS_QUERIES_SENT)};
    }

    step dns_lookup::settle(lookup_state state)
    {
        status_.state_ = state;
        deadline_ms_ = NO_DEADLINE;

        return {.event_ = completion_event::SETTLED};
    }

    step dns_lookup::settle_with_response(lookup_state state)
    {
        step taken = settle(state);

        taken.counts_.add(stack_counters::DNS_RESPONSES);

        return taken;
    }
} // namespace minimaltcpip
