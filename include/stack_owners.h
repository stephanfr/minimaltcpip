// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include <array>
#include <functional>
#include <optional>
#include <result>

#include "arp.h"
#include "completion_signals.h"
#include "control_block.h"
#include "dhcp.h"
#include "dns_lookup.h"
#include "icmp_echo.h"
#include "interface_configuration.h"
#include "ipv6_interface.h"
#include "neighbour_cache.h"
#include "net_bytes.h"
#include "network_stack_limits.h"
#include "port_number.h"
#include "stack_platform.h"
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
        SUCCESS = 0,                //  handed to the interface, or held while the next hop is looked for
        CLOSED,
        BAD_PORT,
        TOO_LONG,                   //  past MAX_UDP_PAYLOAD, or the MTU of the interface it would leave by
        BAD_DESTINATION,            //  one no host can have, other than a broadcast, or one of our addresses or networks
        NO_ROUTE,
        AMBIGUOUS_LINK,             //  a link-local address, on a group with several members it could be on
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
        CONFLICT,                   //  another host has the static address: unused until configured again
    };

    struct dhcp_status
    {
        dhcp_client::client_state        state_ = dhcp_client::client_state::STOPPED;
        dhcp_client::lease               lease_;
        dhcp_client::statistics          statistics_;
    };

    //  Whether an interface is still attached, and how far each family is, read without the lock.

    struct interface_progress
    {
        bool                    attached_ = false;        //  false once closed or moved from
        address_state           address_ = address_state::NONE;        //  IPv4's
        ipv6_state              ipv6_ = ipv6_state::OFF;
    };

    enum class interface_result_code : uint32_t
    {
        SUCCESS = 0,
        DETACHED,                   //  closed or moved from
        NO_ADDRESS,                 //  none in use: not configured, still being checked, taken by another host, or no lease
        NOT_DHCP,
        RELEASING,
    };

    enum class configure_result_code : uint32_t
    {
        SUCCESS = 0,
        BAD_PREFIX,                 //  outside 1-32
        BAD_ADDRESS,                //  no host can have it, or it is the subnet's own address or broadcast
        BAD_GATEWAY,                //  not another host on the subnet, or any other host for a /32
        BAD_DNS_SERVER,             //  not another host
        DETACHED,
        RELEASING,
    };

    //  What every owner shares: its stack and its control block, which it frees when closed or destroyed, from any task.
    //      Destroy it before the stack.  Moving one hands both on, and leaves the one moved from closed.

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

        //  The next three, the state() of an echo or lookup, and the progress() of a connection or interface, take no
        //      lock and are safe from any task or core.  Another owner of the same slot can move completions() too, so
        //      a waiter may wake for nothing.  0 once closed.

        uint32_t                            completions() const noexcept;

        //  What was completed for this owner since its last take, as a set: repeats collapse, so nothing is lost to an
        //      overflow.  Empty once closed.

        completion_events                   take_events() noexcept;

        //  Sleeps until something is completed for it, and takes it: empty once 'deadline' passes first, or at once
        //      when it is closed.

        completion_events                   wait( stack_time        deadline );

        //  Calls ready() until it returns true, sleeping until this owner completes something between tries.  False once
        //      'deadline' passes with ready() never true, or at once when it is closed.  ready() runs without the lock, so
        //      it may call anything.

        template <typename Ready>
        bool                                wait_until( stack_time        deadline,
                                                        Ready&&           ready )
        {
            const callable_condition<Ready> condition(ready);

            return wait_until_condition(deadline, condition);
        }

        //  Below network_stack::MAX_OWNERS, and no other open owner has it: the stack_platform queue its waits sleep on.

        uint32_t                            signal_index() const noexcept
        {
            return signal_index_;
        }

    protected:
#ifdef INCLUDE_TEST_HELPERS
        friend class network_stack_test_access;
#endif

        control_block_owner( network_stack &stack, control_block_id id ) noexcept;
        control_block_owner( control_block_owner &&other ) noexcept;
        control_block_owner &operator=( control_block_owner &&other ) noexcept;
        ~control_block_owner();

        //  The state the stack published for this owner: 0, which is each kind's CLOSED, once closed.

        uint32_t                                                          published_state() const noexcept;

        bool                                                              wait_until_condition( stack_time                deadline,
                                                                                                const wait_condition&     ready );

        minstd::optional<minstd::reference_wrapper<network_stack>>        stack_;        //  empty once closed
        control_block_id                                                  id_;
        uint32_t                                                          signal_index_ = 0;
    };

    //  An open UDP port, from interface_group::open_udp().
    //
    //      network_stack::open_udp_result opened = stack.interfaces().open_udp(udp_port());
    //
    //      if (opened)
    //      {
    //          (void)opened->send({.ip_address_ = server, .port_ = udp_port(7)}, payload);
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

        //  SUCCESS once the datagram is handed to the interface, or held while the next hop is looked for; holding it can
        //      drop one this socket sent earlier to the same hop.  NOT_SENT when the interface refused it.

        send_result                         send( const udp_endpoint        &destination,
                                                  byte_view                 payload );

        //  To the request's source, from the address it was sent to, out of the interface it came in on, whatever the
        //      routes say.  NO_ROUTE once that interface is detached or has lost that address, or has no way to the source.

        send_result                         reply( const received_datagram  &request,
                                                   byte_view                payload );

        //  Neither takes the stack's lock, so one task may receive while the network task runs.  A socket has at most
        //      one receiving task, and neither call may race close().

        //  The oldest datagram, or EMPTY, valid until the next receive() or close().  RECEIVED comes once a receive has
        //      found or left nothing, not after one that left some, so receive until EMPTY.

        receive_result                      receive() noexcept;

        //  The latest ICMP error about what the socket sent, once.  EMPTY when there is none.

        error_result                        take_error() noexcept;

    private:
        friend class network_stack;

        udp_socket( network_stack &stack, control_block_id id, udp_port port ) noexcept
            : control_block_owner(stack, id),
              port_(port)
        {
        }

        udp_port                            port_;
    };

    //  A TCP connection, from interface_group::connect_tcp() or tcp_listener::accept().  Closing it hands it to the stack,
    //      which sends what is queued and a FIN, or a RST if something received was never read, and finishes alone.
    //
    //      network_stack::connect_tcp_result opened = stack.interfaces().connect_tcp({.ip_address_ = server, .port_ = tcp_port(80)}, {});
    //
    //      if (opened)
    //      {
    //          (void)opened->send(request);      //  sent once the handshake finishes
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

        //  Neither takes the stack's lock, so one task may send while another receives and the network task runs.  Each
        //      connection has at most one sending task and one receiving task, and neither call may race close().

        //  How much of 'data' it queued, which may be less than all, or FULL.  Either way, SENDABLE comes once there is
        //      room again, or shutdown() means there never will be, and SETTLED instead if the connection ends.  The
        //      network task sends it next time it runs.

        send_result                         send( byte_view         data ) noexcept;

        //  The oldest bytes received, up to 'most' (at least 1) and MAX_TCP_READ, EMPTY, or END once the peer has finished
        //      and all it sent has been read.  The bytes lie in the connection's buffer, valid until the next receive() or
        //      close(): the next one frees them, and the network task offers the peer their room.  RECEIVED comes once a
        //      receive has found nothing, not after one that left something, so receive until EMPTY.

        receive_result                      receive( size_t         most = network_stack_limits::MAX_TCP_READ ) noexcept;

        //  A FIN after what is queued: this end sends no more, and can still read.  In SYN-SENT, before the peer has
        //      answered, it ends the connection instead: SETTLED.

        shutdown_result                     shutdown();

        //  Ends it at once, with a RST if the peer expects more from it: SETTLED, as another task may be waiting on it.

        void                                abort();

        //  A closed state once it is closed.

        tcp_status                          status() const;

        //  The state and ending of status(), without the lock.

        tcp_progress                        progress() const noexcept;

        //  The latest error, once.  EMPTY when there is none.

        error_result                        take_error();

    private:
        friend class network_stack;

        tcp_connection( network_stack &stack, control_block_id id ) noexcept
            : control_block_owner(stack, id)
        {
        }
    };

    //  A TCP port listened on, from interface_group::listen_tcp().  Its ACCEPTABLE completion means a connection has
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

    //  A name being resolved, from interface_group::start_lookup().  It settles by itself, and keeps what it found until
    //      it is closed.  Once its SETTLED completion comes:
    //
    //      const minstd::optional<ipv4_address> address = started->status().ipv4();         //  empty unless RESOLVED

    class [[nodiscard]] lookup : public control_block_owner
    {
    public:
        lookup( lookup && ) noexcept = default;
        lookup &operator=( lookup && ) noexcept = default;

        //  CLOSED once it is closed.

        lookup_status                       status() const;

        //  The state of status(), without the lock.

        lookup_state                        state() const noexcept
        {
            return static_cast<lookup_state>(published_state());
        }

    private:
        friend class network_stack;

        lookup( network_stack &stack, control_block_id id ) noexcept
            : control_block_owner(stack, id)
        {
        }
    };

    //  An echo request, from interface_group::start_echo(), and what came of it, kept until it is closed.

    class [[nodiscard]] echo : public control_block_owner
    {
    public:
        echo( echo && ) noexcept = default;
        echo &operator=( echo && ) noexcept = default;

        //  CLOSED once it is closed.

        echo_status                         status() const;

        //  The state of status(), without the lock.

        echo_state                          state() const noexcept
        {
            return static_cast<echo_state>(published_state());
        }

    private:
        friend class network_stack;

        echo( network_stack &stack, control_block_id id ) noexcept
            : control_block_owner(stack, id)
        {
        }
    };

    //  An interface attached to the stack, from network_stack::attach(), and how it gets its addresses.  Each family is
    //      started, changed and stopped without touching the other.  The stack keeps a reference to the interface until
    //      this is closed, so the interface must outlive it.  Closing it detaches the interface at once and sends nothing.
    //      Its id() is what its ADDRESS_CHANGED and RELEASED completions name.
    //
    //      (void)wlan0->start_dhcp();
    //      (void)wlan0->start_ipv6({});
    //      const attached_interface::configuration_result in_use = wlan0->configuration();     //  NO_ADDRESS until leased

    class [[nodiscard]] attached_interface : public control_block_owner
    {
    public:
        using configure_result = minstd::status_result<configure_result_code>;
        using start_dhcp_result = minstd::status_result<interface_result_code>;
        using configuration_result = minstd::value_result<interface_result_code, interface_configuration>;
        using address_status_result = minstd::value_result<interface_result_code, address_state>;
        using dhcp_status_result = minstd::value_result<interface_result_code, dhcp_status>;
        using neighbours_result = minstd::value_result<interface_result_code, arp_cache>;
        using begin_release_result = minstd::status_result<interface_result_code>;

        using start_ipv6_result = minstd::status_result<start_ipv6_result_code>;
        using stop_ipv6_result = minstd::status_result<interface_result_code>;
        using ipv6_status_result = minstd::value_result<interface_result_code, ipv6_status>;
        using ipv6_neighbours_result = minstd::value_result<interface_result_code, neighbour_cache>;

        attached_interface( attached_interface && ) noexcept = default;
        attached_interface &operator=( attached_interface && ) noexcept = default;

        //  These are IPv4's.

        //  A static address, in place of what it had, with an empty ARP cache.  The address is used only once ARP finds
        //      no other host on it (RFC 5227), up to address_claim::MAX_CHECK_TIME later; address_status() tells when.

        configure_result                    configure( const interface_configuration        &configuration );

        //  Drops what it had and starts its DHCP client; the configuration follows the lease.

        start_dhcp_result                   start_dhcp();

        //  The configuration in use.

        configuration_result                configuration() const;

        address_status_result               address_status() const;

        //  Without the lock.

        interface_progress                  progress() const noexcept;

        dhcp_status_result                  dhcp() const;

        //  A copy of the interface's ARP cache.

        neighbours_result                   neighbours() const;

        //  Gives a DHCP lease back, then drops the address and completes RELEASED; the interface stays attached.  A RELEASE
        //      is unicast (RFC 2131 4.4.4), so it waits up to network_stack::MAX_RELEASE_WAIT for ARP to find the server,
        //      and isn't sent when there is no lease, no route to the server, the link is down, or ARP never answers.
        //      Until then the interface reads as before.

        begin_release_result                begin_release();

        //  In place of any IPv6 it had.  Each address is used only once no other host is found to have it, up to two
        //      seconds later.  ADDRESS_CHANGED comes each time one is made, comes into use or goes; ipv6() tells the rest.
        //      When the link comes up again, which may be on another network, it starts again by itself.

        start_ipv6_result                   start_ipv6( const ipv6_settings                  &settings );

        //  At once, sending only a DHCPv6 RELEASE, when there is a lease.

        stop_ipv6_result                    stop_ipv6();

        ipv6_status_result                  ipv6() const;

        //  A copy of the interface's neighbour cache: empty with IPv6 off.

        ipv6_neighbours_result              ipv6_neighbours() const;

    private:
        friend class network_stack;

        attached_interface( network_stack &stack, control_block_id id ) noexcept
            : control_block_owner(stack, id)
        {
        }
    };

    //  An attached interface in an interface_group, optionally pinned to one of its addresses, of either family.  A pinned
    //      member is used only while its interface has that address in use, and only for its family: what it sends comes
    //      from there, and it receives what is sent there or to everyone on the link.

    struct group_member
    {
        group_member( const attached_interface &interface ) noexcept
            : interface_(interface.id())
        {
        }

        group_member( const attached_interface &interface, const ip_address &address ) noexcept
            : interface_(interface.id()),
              address_(address)
        {
        }

        control_block_id                    interface_;
        minstd::optional<ip_address>        address_;

    private:
        friend class network_stack;

        group_member( control_block_id interface, const ip_address &address ) noexcept
            : interface_(interface),
              address_(address)
        {
        }
    };

    //  The members of an interface_group, in order, or every attached interface.

    struct group_members
    {
        bool                                                                         every_ = true;
        minstd::array<minstd::optional<group_member>, network_stack_limits::MAX_NETWORK_INTERFACES>   members_;
    };

    //  Who gets the owners of what network_stack::restore() read, each with the id it had, which control_block_owner::id()
    //      tells.  One that is given and not kept is closed.

    class restored_owners
    {
    public:
        virtual void take( tcp_listener &&listener ) = 0;
        virtual void take( tcp_connection &&connection ) = 0;

    protected:
        ~restored_owners() = default;
    };
} // namespace minimaltcpip
