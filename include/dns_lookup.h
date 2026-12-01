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

namespace minimaltcpip
{
    enum class lookup_state : uint32_t
    {
        FREE = 0,
        WAITING,
        RESOLVED,
        NOT_FOUND,                  //  no such name, or no address for it
        SERVER_FAILED,
        TRUNCATED,                  //  the answer needs TCP, which this resolver doesn't have
        SERVER_UNREACHABLE,         //  the server answered port or protocol unreachable
        TIMED_OUT,                  //  no answer after dns_lookup::ATTEMPTS queries
        NO_SERVER,                  //  no interface that is up has a DNS server
        BAD_NAME,                   //  not a host name dns_name::parse() accepts
    };

    struct lookup_status
    {
        lookup_state        state_ = lookup_state::FREE;
        ipv4_address        ip_address_;
        bool                cached_ = false;
        uint32_t            queries_ = 0;
    };

    //  One name being resolved: its queries, their retries, and the answer.

    class dns_lookup
    {
    public:

        using input_type = udp_input;

        static constexpr uint64_t        RETRY_MS = network_stack_limits::DNS_RETRY_MS;
        static constexpr uint32_t        ATTEMPTS = network_stack_limits::DNS_ATTEMPTS;
        static constexpr uint64_t        NO_DEADLINE = ~0ULL;

        struct answer
        {
            ipv4_address        ip_address_;
            uint32_t            ttl_seconds_ = 0;
            uint64_t            received_ms_ = 0;
        };

        //  WAITING, and nothing sent until start().

        dns_lookup( const dns_name &name, const dns_source &source, uint16_t id, uint16_t port ) noexcept;

        //  Settled from the start, with no port: a bad name, no server to ask, or the cached address.

        explicit dns_lookup( lookup_state settled, const minstd::optional<ipv4_address> &cached = minstd::nullopt ) noexcept;

        step                                        start( uint64_t now_ms, control_block_sender &sender );

        step                                        on_input( const udp_input &input, control_block_sender &sender );
        step                                        on_icmp_error( const icmp_report &report );
        step                                        on_deadline( uint64_t now_ms, control_block_sender &sender );

        //  Nothing: a retry covers it.

        step                                        on_send_failed( send_failure failure );

        uint64_t                                    next_deadline() const noexcept;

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

        uint16_t                                    port() const noexcept
        {
            return port_;
        }

    private:

        dns_name                                    name_;
        dns_source                                  source_;
        uint16_t                                    id_ = 0;
        uint16_t                                    port_ = 0;
        uint64_t                                    deadline_ms_ = NO_DEADLINE;
        lookup_status                               status_;
        minstd::optional<answer>                    result_;

        step                                        send_query( uint64_t now_ms, control_block_sender &sender );
        step                                        settle( lookup_state state );
        step                                        settle_with_response( lookup_state state );
    };

    static_assert(control_block<dns_lookup>);
} // namespace minimaltcpip
