// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <concepts>
#include <optional>

#include "icmp_error_kind.h"
#include "ip_address.h"
#include "net_bytes.h"
#include "stack_counters.h"
#include "stack_time.h"
#include "tcp.h"
#include "udp.h"

namespace minimaltcpip
{
    enum class control_block_kind : uint8_t
    {
        NONE = 0,                   //  a reserved key, or a reply, which nobody waits on
        ECHO,
        LOOKUP,
        UDP_SOCKET,
        BINDING,                    //  an interface's address: its DHCP client and address claim
        TCP_CONNECTION,
        TCP_LISTENER,
    };

    struct control_block_id
    {
        control_block_kind       kind_ = control_block_kind::NONE;
        uint32_t                 slot_ = 0;
        uint32_t                 generation_ = 0;           //  0: never issued

        bool operator==( const control_block_id & ) const noexcept = default;
    };

    //  Never 0, which no id is issued with.

    constexpr uint32_t next_generation( uint32_t generation ) noexcept
    {
        return (generation == UINT32_MAX) ? 1 : generation + 1;
    }

    enum class completion_event : uint32_t
    {
        SETTLED = 0,                //  an echo or lookup reached a final state, or a TCP connection ended
        RECEIVED,                   //  a socket or TCP connection has something to read: it had none, or a read left some
        ERROR_REPORTED,
        ADDRESS_CHANGED,            //  a binding's addresses, or whether one is in use, changed
        RELEASED,                   //  a binding's release was sent or given up, or it was closed: the interface is unbound
        CONNECTED,                  //  a TCP connection's handshake finished
        SENDABLE,                   //  after a send() found too little room, a TCP connection has more, or was shut down
        ACCEPTABLE,                 //  a TCP listener has a connection to accept: it had none, or accept() left some
    };

    struct completion
    {
        control_block_id         which_;
        completion_event         event_ = completion_event::SETTLED;
    };

    //  What a control block did with a packet that reached its key.

    enum class delivery : uint32_t
    {
        ACCEPTED = 0,
        IGNORED,                    //  not for it, but not answered
        REFUSED,                    //  answered as if nobody had the key
    };

    //  What a control block did, for the stack to act on: it never calls the stack back.

    struct step
    {
        delivery                                    delivery_ = delivery::ACCEPTED;
        minstd::optional<completion_event>          event_;
        counter_set                                 counts_;
        bool                                        negative_advice_ = false;   //  the path to the peer may have failed
    };

    //  Its payload is borrowed: valid only during the call.

    struct udp_input
    {
        control_block_id         binding_;                  //  it came in on
        ip_address               destination_;              //  ours, a broadcast or a group
        udp_endpoint             source_{};
        byte_view                payload_;
        stack_time               now_;
    };

    struct echo_input
    {
        ip_address               source_;
        uint16_t                 sequence_ = 0;
        size_t                   payload_length_ = 0;
        stack_time               now_;
    };

    //  An ICMP error about something a control block sent.

    struct icmp_report
    {
        udp_endpoint             destination_{};            //  of the quoted datagram; port 0 for an echo
        ip_address               reporter_;
        icmp_error_kind          kind_ = icmp_error_kind::NONE;
        uint8_t                  type_ = 0;                 //  this and the code as received, to show
        uint8_t                  code_ = 0;
        uint16_t                 sequence_ = 0;             //  of a quoted echo request
        tcp_sequence             tcp_sequence_;             //  of a quoted TCP segment
        minstd::optional<uint32_t> path_mtu_;               //  for PACKET_TOO_BIG: the largest datagram now sent to
                                                            //      destination_
        stack_time               now_;
    };

    //  Why a datagram that was held for its next hop was never sent.

    enum class send_failure : uint32_t
    {
        UNRESOLVED = 0,             //  the next hop never answered
        NOT_SENT,                   //  refused by the interface, over its MTU, dropped to make room for a newer one, or its
                                    //      address or link went away
    };

    class control_block_sender;

    template <typename T>
    concept control_block = requires( T &block, const typename T::input_type &input, const icmp_report &report,
                                      control_block_sender &sender, stack_time now, send_failure failure )
    {
        { block.on_input(input, sender) } -> minstd::same_as<step>;
        { block.on_icmp_error(report) } -> minstd::same_as<step>;
        { block.on_deadline(now, sender) } -> minstd::same_as<step>;
        { block.on_send_failed(failure) } -> minstd::same_as<step>;
        { block.next_deadline() } -> minstd::same_as<stack_time>;
    };
} // namespace minimaltcpip
