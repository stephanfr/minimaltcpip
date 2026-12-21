// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <functional>

#include "network_stack.h"

namespace minimaltcpip
{
    //  Where operations happen: a list of attached interfaces, from network_stack::interfaces() or group().  It is a
    //      value that owns nothing, and it must not outlive its stack.  What it opens keeps what it needs, so dropping
    //      the group changes nothing.
    //
    //      An operation that sends picks one member that is up and has its address in use: the one whose subnet holds the
    //      destination, the most specific first and then in member order, else the first with a gateway.  It selects;
    //      it doesn't spread traffic, and an open connection never moves to another member.  A socket or a listener
    //      receives on every member.
    //
    //      A link-local address is another host's on each link, so only a group with one member that has IPv6 on can send
    //      to it.  With more it is AMBIGUOUS_LINK, even while the others are down.
    //
    //      network_stack::group_result wired_only = stack.group({wired});
    //      network_stack::start_echo_result probe = wired_only->start_echo(gateway, {.sequence_ = 1}, timeout);

    class interface_group
    {
    public:
        using member = group_member;

        //  Sends an echo request.  It is WAITING until a reply or an error comes back, or TIMED_OUT once 'timeout' has
        //      passed.  It holds its slot until it is closed: there are only network_stack::MAX_ECHOES.

        network_stack::start_echo_result        start_echo( const ip_address                          &destination,
                                                            const network_stack::echo_request&         request,
                                                            milliseconds                               timeout ) const;

        //  Resolves a name to an address of each family the members reach past their links with, the one to try first in
        //      front.  It asks a server configured before one learned from DHCP or a router, IPv4's before IPv6's, through
        //      the member that has it, or answers from what that server said before, unless the member's address or
        //      network may have changed since.  localhost, and any name under it, is always 127.0.0.1, which nothing can be
        //      sent to.  A lookup that localhost, the cache, a bad name or having no server settles is done at once.  One
        //      sent to a server ends by itself, TIMED_OUT after dns_lookup::ATTEMPTS queries.  It holds its slot until it
        //      is closed.

        network_stack::start_lookup_result      start_lookup( minstd::string_view        name ) const;

        //  A UDP port on every member, open until the socket is closed or destroyed.  open_udp(udp_port()) takes an
        //      ephemeral port.  PORT_IN_USE only when another socket on the port shares a member.  A socket queues up to
        //      udp_socket_block::QUEUE_DEPTH datagrams and drops the rest.

        network_stack::open_udp_result          open_udp( udp_port        port ) const;

        //  Sends a SYN to 'remote' from an ephemeral port: CONNECTED once the peer answers, SETTLED if it refuses or never
        //      does.  What is sent before then waits for the handshake.  It keeps the member it chose, and ends
        //      ADDRESS_LOST if that member's address goes out of use (RFC 9293 MUST-43).

        network_stack::connect_tcp_result       connect_tcp( const tcp_endpoint&                         remote,
                                                             const network_stack::connect_options&       options ) const;

        //  Listens on 'port' on every member.  PORT_IN_USE only when another listener on the port shares a member.  Each
        //      connection a SYN opens takes one of the MAX_TCP_CONNECTIONS slots until it has been accepted and closed.
        //      When none is free, a SYN takes the slot of the oldest connection a listener has not finished its handshake
        //      with, or is dropped (RFC 4987 3.4).

        network_stack::listen_tcp_result        listen_tcp( tcp_port                               port,
                                                            const network_stack::listen_options&   options ) const;

    private:
        friend class network_stack;

        interface_group( network_stack &stack, const group_members &members ) noexcept
            : stack_(stack),
              members_(members)
        {
        }

        minstd::reference_wrapper<network_stack>        stack_;
        group_members                                   members_;
    };
} // namespace minimaltcpip
