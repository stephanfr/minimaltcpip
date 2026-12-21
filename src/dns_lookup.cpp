// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "dns_lookup.h"

#include <algorithm>

namespace minimaltcpip
{
    namespace
    {
        //  The prefixes RFC 6724 2.1's table ranks below IPv4's precedence of 35.

        bool ranks_below_ipv4(const ipv6_address &address)
        {
            return address.is_unique_local() || address.in_prefix(ipv6_address(0x2002, 0, 0, 0, 0, 0, 0, 0), 16) ||    //  6to4
                   address.in_prefix(ipv6_address(0x2001, 0, 0, 0, 0, 0, 0, 0), 32) ||                                 //  Teredo
                   address.in_prefix(ipv6_address(0xFEC0, 0, 0, 0, 0, 0, 0, 0), 10) ||                                 //  site-local
                   address.in_prefix(ipv6_address(0x3FFE, 0, 0, 0, 0, 0, 0, 0), 16);                                   //  6bone
        }

        //  0 goes first.

        uint32_t rank_of(const ip_address &address)
        {
            const minstd::optional<ipv6_address> ipv6 = address.as_ipv6();

            return !ipv6 ? 1 : (ranks_below_ipv4(*ipv6) ? 2 : 0);
        }
    } // namespace

    minstd::optional<ipv4_address> lookup_status::ipv4() const noexcept
    {
        for (const ip_address &address : addresses_)
        {
            if (address.is_ipv4())
            {
                return address.as_ipv4();
            }
        }

        return minstd::nullopt;
    }

    minstd::optional<ipv6_address> lookup_status::ipv6() const noexcept
    {
        for (const ip_address &address : addresses_)
        {
            if (address.is_ipv6())
            {
                return address.as_ipv6();
            }
        }

        return minstd::nullopt;
    }

    dns_lookup::dns_lookup(const dns_name &name, const dns_source &source, const questions &asked, udp_port port) noexcept
        : name_(name),
          source_(source),
          port_(port)
    {
        for (const question &each : asked)
        {
            queries_[query_count_++] = {.question_ = each};
        }

        status_.state_ = lookup_state::WAITING;
    }

    dns_lookup::dns_lookup(const lookup_status &settled) noexcept
        : status_(settled)
    {
    }

    lookup_addresses dns_lookup::in_order_to_try(const lookup_addresses &found) noexcept
    {
        lookup_addresses ordered;

        for (uint32_t rank = 0; rank <= 2; rank++)
        {
            for (const ip_address &address : found)
            {
                if (rank_of(address) == rank)
                {
                    ordered.push_back(address);
                }
            }
        }

        return ordered;
    }

    step dns_lookup::start(stack_time now, control_block_sender &sender)
    {
        return send_queries(now, sender);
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

        for (uint32_t i = 0; i < query_count_; i++)
        {
            query &asked = queries_[i];

            if (asked.outcome_ != lookup_state::WAITING)
            {
                continue;
            }

            const dns_response::parse_result response = dns_response::parse(input.payload_, asked.question_.id_, name_, asked.question_.family_);

            if (response)
            {
                const minstd::optional<ip_address> &address = response->address();

                answered_.push_back({.family_ = asked.question_.family_, .ip_address_ = address, .ttl_seconds_ = response->ttl_seconds(), .received_ = input.now_});

                if (address)
                {
                    found_.push_back(*address);
                    settle_at_ = minstd::min(input.now_ + RESOLUTION_DELAY, settle_at_);
                }

                return answer(asked, address ? lookup_state::RESOLVED : lookup_state::NOT_FOUND);
            }

            switch (response.result_code())
            {
            case dns_response::parse_result_code::SUCCESS: //  answered above
                break;

            case dns_response::parse_result_code::SERVER_FAILED:
                return answer(asked, lookup_state::SERVER_FAILED);

            case dns_response::parse_result_code::TRUNCATED:
                return answer(asked, lookup_state::TRUNCATED);

            //  Anyone can send a datagram to the port: only a matching response answers a query.

            case dns_response::parse_result_code::NOT_OURS:
            case dns_response::parse_result_code::MALFORMED:
                break;
            }
        }

        return {.counts_ = counter_set().add(stack_counters::DNS_RESPONSES_IGNORED)};
    }

    //  Only the server itself saying nobody serves the port ends a lookup: a router's error may pass, and the retries ride
    //      it out.

    step dns_lookup::on_icmp_error(const icmp_report &report)
    {
        const bool about_a_query = (status_.state_ == lookup_state::WAITING) && (report.destination_.ip_address_ == source_.server_) &&
                                   (report.destination_.port_ == DNS_SERVER_PORT);
        const bool not_served = (report.kind_ == icmp_error_kind::PORT_UNREACHABLE) || (report.kind_ == icmp_error_kind::PROTOCOL_UNREACHABLE);

        if (!about_a_query || !not_served || (report.reporter_ != source_.server_))
        {
            return {};
        }

        return settle(found_.empty() ? lookup_state::SERVER_UNREACHABLE : lookup_state::RESOLVED);
    }

    step dns_lookup::on_deadline(stack_time now, control_block_sender &sender)
    {
        if (status_.state_ != lookup_state::WAITING)
        {
            return {};
        }

        if (now >= settle_at_)
        {
            return settle(lookup_state::RESOLVED);
        }

        if (now < retry_at_)
        {
            return {};
        }

        return (rounds_ >= ATTEMPTS) ? settle(lookup_state::TIMED_OUT) : send_queries(now, sender);
    }

    step dns_lookup::on_send_failed(send_failure)
    {
        return {};
    }

    stack_time dns_lookup::next_deadline() const noexcept
    {
        return minstd::min(retry_at_, settle_at_);
    }

    //  Whether each was sent doesn't matter: a retry covers it.

    step dns_lookup::send_queries(stack_time now, control_block_sender &sender)
    {
        for (uint32_t i = 0; i < query_count_; i++)
        {
            const question &asked = queries_[i].question_;

            if (queries_[i].outcome_ == lookup_state::WAITING)
            {
                const dns_query::bytes_type query = dns_query{asked.id_, name_, asked.family_}.to_bytes();

                status_.queries_++;
                (void)sender.send_udp(port_, {.ip_address_ = source_.server_, .port_ = DNS_SERVER_PORT}, query.view());
            }
        }

        rounds_++;
        retry_at_ = now + RETRY_INTERVAL;

        return {};
    }

    //  Settled once every query is answered: by the addresses found, else by the first error, else as NOT_FOUND.

    step dns_lookup::answer(query &answering, lookup_state outcome)
    {
        answering.outcome_ = outcome;

        lookup_state state = found_.empty() ? lookup_state::NOT_FOUND : lookup_state::RESOLVED;

        for (uint32_t i = 0; i < query_count_; i++)
        {
            if (queries_[i].outcome_ == lookup_state::WAITING)
            {
                return {.counts_ = counter_set().add(stack_counters::DNS_RESPONSES)};
            }

            state = ((state == lookup_state::NOT_FOUND) && (queries_[i].outcome_ != lookup_state::RESOLVED)) ? queries_[i].outcome_ : state;
        }

        step taken = settle(state);

        taken.counts_.add(stack_counters::DNS_RESPONSES);

        return taken;
    }

    step dns_lookup::settle(lookup_state state)
    {
        status_.state_ = state;
        status_.addresses_ = in_order_to_try(found_);
        retry_at_ = NO_DEADLINE;
        settle_at_ = NO_DEADLINE;

        return {.event_ = completion_event::SETTLED};
    }
} // namespace minimaltcpip
