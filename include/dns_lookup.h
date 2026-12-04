// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include <optional>

#include "control_block.h"
#include "control_block_sender.h"
#include "dns.h"
#include "ipv4_address.h"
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
        NO_SERVER,                  //  no interface that is up has a DNS server
        BAD_NAME,                   //  not a host name dns_name::parse() accepts
    };

    struct lookup_status
    {
        lookup_state                        state_ = lookup_state::CLOSED;
        minstd::optional<ipv4_address>      address_;                 //  only once RESOLVED
        bool                                cached_ = false;
        uint32_t                            queries_ = 0;
    };

    //  One name being resolved: its queries, their retries, and the answer.

    class dns_lookup
    {
    public:

        using input_type = udp_input;

        static constexpr milliseconds        RETRY_INTERVAL = network_stack_limits::DNS_RETRY_INTERVAL;
        static constexpr uint32_t        ATTEMPTS = network_stack_limits::DNS_ATTEMPTS;

        struct answer
        {
            ipv4_address        ip_address_;
            uint32_t            ttl_seconds_ = 0;
            stack_time          received_;
        };

        //  WAITING, and nothing sent until start().

        dns_lookup( const dns_name &name, const dns_source &source, uint16_t id, udp_port port ) noexcept;

        //  Settled from the start, with no port: a bad name, no server to ask, or an address known without asking.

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

        //  What the server answered, for the cache.  A cached address isn't one.

        const minstd::optional<answer>              &result() const noexcept
        {
            return result_;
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

    private:

        dns_name                                    name_;
        dns_source                                  source_;
        uint16_t                                    id_ = 0;
        udp_port                                    port_;
        stack_time                                  deadline_ = NO_DEADLINE;
        lookup_status                               status_;
        minstd::optional<answer>                    result_;

        step                                        send_query( stack_time now, control_block_sender &sender );
        step                                        settle( lookup_state state );
        step                                        settle_with_response( lookup_state state );
    };

    static_assert(control_block<dns_lookup>);
} // namespace minimaltcpip
