// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include <array>
#include <inplace_vector>
#include <optional>

#include "control_block.h"
#include "control_block_sender.h"
#include "dns.h"
#include "ip_address.h"
#include "network_stack_limits.h"
#include "stack_time.h"

namespace minimaltcpip
{
    enum class lookup_state : uint32_t
    {
        CLOSED = 0,                 //  its owner was closed, or moved from
        WAITING,
        RESOLVED,
        NOT_FOUND,                  //  no such name, or no address for it that a host can have
        SERVER_FAILED,
        TRUNCATED,                  //  the answer needs TCP, which this resolver doesn't have
        SERVER_UNREACHABLE,         //  the server answered port or protocol unreachable
        TIMED_OUT,                  //  no answer after dns_lookup::ATTEMPTS queries
        NO_SERVER,                  //  no member that is up has a DNS server it can reach
        BAD_NAME,                   //  not a host name dns_name::parse() accepts
    };

    //  At most one of each family.

    using lookup_addresses = minstd::inplace_vector<ip_address, 2>;

    struct lookup_status
    {
        lookup_state                        state_ = lookup_state::CLOSED;
        lookup_addresses                    addresses_;               //  only once RESOLVED, the one to try first in front
        bool                                cached_ = false;          //  the cache knew every answer
        uint32_t                            queries_ = 0;             //  each family's counted

        minstd::optional<ipv4_address>      ipv4() const noexcept;
        minstd::optional<ipv6_address>      ipv6() const noexcept;
    };

    //  One name being resolved, for one family or both: a query for each, with an id of its own, and their retries.  It
    //      settles once each is answered, or RESOLUTION_DELAY after the first address (RFC 8305 3), so that one family's
    //      answer never waits long for the other's.

    class dns_lookup
    {
    public:

        using input_type = udp_input;

        static constexpr milliseconds        RETRY_INTERVAL = network_stack_limits::DNS_RETRY_INTERVAL;
        static constexpr uint32_t            ATTEMPTS = network_stack_limits::DNS_ATTEMPTS;
        static constexpr milliseconds        RESOLUTION_DELAY = network_stack_limits::DNS_RESOLUTION_DELAY;
        static constexpr uint32_t            MAX_QUESTIONS = 2;

        struct question
        {
            ip_family           family_ = ip_family::IPV4;
            uint16_t            id_ = 0;
        };

        using questions = minstd::inplace_vector<question, MAX_QUESTIONS>;
        using answer_list = minstd::inplace_vector<dns_answer, MAX_QUESTIONS>;

        //  WAITING, and nothing sent until start().

        dns_lookup( const dns_name &name, const dns_source &source, const questions &asked, udp_port port ) noexcept;

        //  Settled from the start, with no port: a bad name, no server to ask, or addresses known without asking.

        explicit dns_lookup( const lookup_status &settled ) noexcept;

        step                                        start( stack_time now, control_block_sender &sender );

        step                                        on_input( const udp_input &input, control_block_sender &sender );
        step                                        on_icmp_error( const icmp_report &report );
        step                                        on_deadline( stack_time now, control_block_sender &sender );

        //  Nothing: a retry covers it.

        step                                        on_send_failed( send_failure failure );

        stack_time                                  next_deadline() const noexcept;

        const lookup_status                         &status() const noexcept
        {
            return status_;
        }

        //  What the server answered, for the cache: for each family, an address or that there is none.

        const answer_list                           &answered() const noexcept
        {
            return answered_;
        }

        const dns_name                              &name() const noexcept
        {
            return name_;
        }

        const dns_source                            &source() const noexcept
        {
            return source_;
        }

        //  0 if it has none.

        udp_port                                    port() const noexcept
        {
            return port_;
        }

        //  RFC 6724's precedence (its rule 6): IPv6 first, unless it is of a kind ranked below IPv4, as a unique local, 6to4
        //      or Teredo address is.

        static lookup_addresses                     in_order_to_try( const lookup_addresses &found ) noexcept;

    private:

        struct query
        {
            question                                question_;
            lookup_state                            outcome_ = lookup_state::WAITING;      //  RESOLVED or NOT_FOUND, else the error
        };

        dns_name                                    name_;
        dns_source                                  source_;
        minstd::array<query, MAX_QUESTIONS>         queries_ = {};
        uint32_t                                    query_count_ = 0;
        udp_port                                    port_;
        uint32_t                                    rounds_ = 0;
        stack_time                                  retry_at_ = NO_DEADLINE;
        stack_time                                  settle_at_ = NO_DEADLINE;
        lookup_addresses                            found_;
        answer_list                                 answered_;
        lookup_status                               status_;

        step                                        send_queries( stack_time now, control_block_sender &sender );
        step                                        answer( query &answering, lookup_state outcome );
        step                                        settle( lookup_state state );
    };

    static_assert(control_block<dns_lookup>);
} // namespace minimaltcpip
