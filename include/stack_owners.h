// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include <functional>
#include <optional>
#include <result>

#include "control_block.h"
#include "dns_lookup.h"
#include "icmp_echo.h"
#include "net_bytes.h"
#include "stack_time.h"
#include "udp.h"
#include "udp_port.h"
#include "udp_socket_block.h"

namespace minimaltcpip
{
    class network_stack;

#ifdef INCLUDE_TEST_HELPERS
    class network_stack_test_access;
#endif

    enum class send_udp_result_code : uint32_t
    {
        SUCCESS = 0,                //  handed to the interface, or held while ARP resolves the next hop
        CLOSED,
        BAD_PORT,
        TOO_LONG,                   //  past MAX_UDP_PAYLOAD, or the MTU of the interface it would leave by
        BAD_DESTINATION,            //  one no host can have, other than a broadcast, or one of our addresses or networks
        NO_ROUTE,
        NOT_SENT,                   //  the interface refused it
    };

    //  What every owner shares: its stack and its control block, which it frees when closed or destroyed.  That calls
    //      the stack, so destroy or close() an owner where the stack's other calls are serialised, and before the stack.
    //      Moving one hands both on, and leaves the one moved from closed.

    class control_block_owner
    {
    public:
        control_block_owner( const control_block_owner & ) = delete;
        control_block_owner &operator=( const control_block_owner & ) = delete;

        //  What its completions name, until it is closed.

        control_block_id                    id() const noexcept
        {
            return id_;
        }

        //  Closing it again, or one moved from, does nothing.

        void                                close();

    protected:
#ifdef INCLUDE_TEST_HELPERS
        friend class network_stack_test_access;
#endif

        control_block_owner( network_stack &stack, control_block_id id ) noexcept;
        control_block_owner( control_block_owner &&other ) noexcept;
        control_block_owner &operator=( control_block_owner &&other ) noexcept;
        ~control_block_owner();

        //  Empty once closed.

        minstd::optional<minstd::reference_wrapper<network_stack>>        stack_;
        control_block_id                                                  id_;
    };

    //  An open UDP port, from network_stack::open_udp().
    //
    //      network_stack::open_udp_result opened = stack.open_udp(udp_port());
    //
    //      if (opened)
    //      {
    //          (void)opened->send({.ip_address_ = server, .port_ = udp_port(7)}, payload, now);
    //      }

    class [[nodiscard]] udp_socket : public control_block_owner
    {
    public:
        using send_result = minstd::status_result<send_udp_result_code>;
        using receive_result = udp_socket_block::receive_result;
        using error_result = udp_socket_block::error_result;

        udp_socket( udp_socket && ) noexcept = default;
        udp_socket &operator=( udp_socket && ) noexcept = default;

        //  The port it was opened on, still given once it is closed.

        udp_port                            port() const noexcept
        {
            return port_;
        }

        //  SUCCESS once the datagram is handed to the interface, or held while ARP resolves the next hop; holding it can
        //      drop one this socket sent earlier to the same hop.  NOT_SENT when the interface refused it.

        send_result                         send( const udp_endpoint        &destination,
                                                  byte_view                 payload,
                                                  stack_time                now );

        //  The oldest datagram.  A read that leaves some behind reports RECEIVED again, so one read per RECEIVED reads
        //      them all.

        receive_result                      receive();

        //  The latest ICMP error about what the socket sent, once.  EMPTY when there is none.

        error_result                        take_error();

    private:
        friend class network_stack;

        udp_socket( network_stack &stack, control_block_id id, udp_port port ) noexcept
            : control_block_owner(stack, id),
              port_(port)
        {
        }

        udp_port                            port_;
    };

    //  A name being resolved, from network_stack::start_lookup().  It settles by itself, and keeps what it found until
    //      it is closed.  Once its SETTLED completion comes:
    //
    //      const minstd::optional<ipv4_address> address = started->status().address_;      //  empty unless RESOLVED

    class [[nodiscard]] lookup : public control_block_owner
    {
    public:
        lookup( lookup && ) noexcept = default;
        lookup &operator=( lookup && ) noexcept = default;

        //  CLOSED once it is closed.

        lookup_status                       status() const;

    private:
        friend class network_stack;

        lookup( network_stack &stack, control_block_id id ) noexcept
            : control_block_owner(stack, id)
        {
        }
    };

    //  An echo request, from network_stack::start_echo(), and what came of it, kept until it is closed.

    class [[nodiscard]] echo : public control_block_owner
    {
    public:
        echo( echo && ) noexcept = default;
        echo &operator=( echo && ) noexcept = default;

        //  CLOSED once it is closed.

        echo_status                         status() const;

    private:
        friend class network_stack;

        echo( network_stack &stack, control_block_id id ) noexcept
            : control_block_owner(stack, id)
        {
        }
    };
} // namespace minimaltcpip
