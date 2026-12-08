// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include <functional>
#include <optional>
#include <result>

#include "arp.h"
#include "control_block.h"
#include "dhcp.h"
#include "dns_lookup.h"
#include "icmp_echo.h"
#include "interface_configuration.h"
#include "net_bytes.h"
#include "port_number.h"
#include "stack_time.h"
#include "tcp_connection_block.h"
#include "udp.h"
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

    enum class accept_tcp_result_code : uint32_t
    {
        SUCCESS = 0,
        EMPTY,                      //  no connection has finished its handshake
        CLOSED,
    };

    enum class address_state : uint32_t
    {
        NONE = 0,                   //  DHCP has no address to check yet
        CHECKING,                   //  confirming it with ARP, or a lease with a DHCP server: the address isn't used yet
        IN_USE,
        CONFLICT,                   //  another host has the static address: unused until bound again
    };

    struct dhcp_status
    {
        dhcp_client::client_state        state_ = dhcp_client::client_state::STOPPED;
        dhcp_client::lease               lease_;
        dhcp_client::statistics          statistics_;
    };

    enum class binding_result_code : uint32_t
    {
        SUCCESS = 0,
        UNBOUND,                    //  the interface isn't bound through it: it was closed, moved from or released
        NO_ADDRESS,                 //  none in use: still being checked, taken by another host, or no lease yet
        NOT_DHCP,                   //  a static binding
        RELEASING,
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

        //  To the request's source, from the address it was sent to, out of the binding it came in on, whatever the
        //      routes say.  NO_ROUTE once that binding is closed or has lost that address, or has no way to the source.

        send_result                         reply( const received_datagram  &request,
                                                   byte_view                payload,
                                                   stack_time               now );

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

    //  A TCP connection, from network_stack::connect_tcp() or tcp_listener::accept().  Closing it hands it to the stack,
    //      which sends what is queued and a FIN, or a RST if something received was never read, and finishes alone.
    //
    //      network_stack::connect_tcp_result opened = stack.connect_tcp({.ip_address_ = server, .port_ = tcp_port(80)}, {}, now);
    //
    //      if (opened)
    //      {
    //          (void)opened->send(request, now);      //  sent once the handshake finishes
    //      }

    class [[nodiscard]] tcp_connection : public control_block_owner
    {
    public:
        using send_result = tcp_connection_block::send_result;
        using receive_result = tcp_connection_block::receive_result;
        using shutdown_result = tcp_connection_block::shutdown_result;
        using error_result = tcp_connection_block::error_result;

        tcp_connection( tcp_connection && ) noexcept = default;
        tcp_connection &operator=( tcp_connection && ) noexcept = default;

        //  How much of 'data' it queued, which may be less than all, or FULL.  Either way, SENDABLE comes once there is
        //      room again.

        send_result                         send( byte_view         data,
                                                  stack_time        now );

        //  The oldest bytes received, up to MAX_TCP_READ, EMPTY, or END once the peer has finished and all it sent has
        //      been read.  A read that leaves something to read reports RECEIVED again.  One that opens the window tells
        //      the peer once the window it knows of would at least double.

        receive_result                      receive( stack_time        now );

        //  A FIN after what is queued: this end sends no more, and can still read.

        shutdown_result                     shutdown( stack_time        now );

        //  Ends it at once, with a RST if the peer expects more from it.

        void                                abort( stack_time        now );

        //  A closed state once it is closed.

        tcp_status                          status() const;

        //  The latest error, once.  EMPTY when there is none.

        error_result                        take_error();

    private:
        friend class network_stack;

        tcp_connection( network_stack &stack, control_block_id id ) noexcept
            : control_block_owner(stack, id)
        {
        }
    };

    //  A TCP port listened on, from network_stack::listen_tcp().  Its ACCEPTABLE completion means a connection has
    //      finished its handshake.  Closing it resets the connections it hasn't handed out.

    class [[nodiscard]] tcp_listener : public control_block_owner
    {
    public:
        using accept_result = minstd::value_result<accept_tcp_result_code, tcp_connection>;

        tcp_listener( tcp_listener && ) noexcept = default;
        tcp_listener &operator=( tcp_listener && ) noexcept = default;

        //  The port it was opened on, still given once it is closed.

        tcp_port                            port() const noexcept
        {
            return port_;
        }

        //  The connection whose handshake finished first.  One that leaves another reports ACCEPTABLE again.

        accept_result                       accept();

    private:
        friend class network_stack;

        tcp_listener( network_stack &stack, control_block_id id, tcp_port port ) noexcept
            : control_block_owner(stack, id),
              port_(port)
        {
        }

        tcp_port                            port_;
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

    //  An interface bound to the stack, from network_stack::bind() or start_dhcp().  The stack keeps a reference to the
    //      interface while it is bound, so the interface must outlive the binding.  Closing it unbinds the interface at
    //      once and sends nothing.  Its id() is what its ADDRESS_CHANGED and RELEASED completions name.
    //
    //      const binding::configuration_result in_use = bound->configuration();      //  NO_ADDRESS until checked

    class [[nodiscard]] binding : public control_block_owner
    {
    public:
        using configuration_result = minstd::value_result<binding_result_code, interface_configuration>;
        using address_status_result = minstd::value_result<binding_result_code, address_state>;
        using dhcp_status_result = minstd::value_result<binding_result_code, dhcp_status>;
        using neighbours_result = minstd::reference_result<binding_result_code, const arp_cache>;
        using begin_release_result = minstd::status_result<binding_result_code>;

        binding( binding && ) noexcept = default;
        binding &operator=( binding && ) noexcept = default;

        //  The configuration in use.

        configuration_result                configuration() const;

        address_status_result               address_status() const;

        dhcp_status_result                  dhcp() const;

        //  Valid until the next call into the stack.

        neighbours_result                   neighbours() const;

        //  Gives a DHCP lease back, then unbinds the interface and completes RELEASED.  A RELEASE is unicast (RFC 2131
        //      4.4.4), so it waits up to network_stack::MAX_RELEASE_WAIT for ARP to find the server, and isn't sent when
        //      there is no lease, no route to the server, the link is down, or ARP never answers.  Until then the binding
        //      reads as before.

        begin_release_result                begin_release( stack_time        now );

    private:
        friend class network_stack;

        binding( network_stack &stack, control_block_id id ) noexcept
            : control_block_owner(stack, id)
        {
        }
    };
} // namespace minimaltcpip
