// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <optional>
#include <result>
#include <string_view>

#include "control_block.h"
#include "ethernet.h"
#include "interface_set.h"
#include "ip_address.h"
#include "ipv4.h"
#include "ipv6.h"
#include "network_stack_limits.h"
#include "port_number.h"
#include "tcp.h"

namespace minimaltcpip
{
    //  Identifies what a control block listens for, and what a received packet is looked up by.  A TCP connection's key
    //      names both ends, and a listener's only its port.

    struct dispatch_key
    {
        uint8_t                         protocol_ = 0;
        uint16_t                        local_ = 0;             //  UDP or TCP port, or ICMP echo identifier
        interface_set                   interfaces_ = interface_set::every();       //  a received packet's: only its own
        minstd::optional<tcp_endpoints> connection_;            //  a TCP connection's, or a received segment's

        static dispatch_key for_udp( udp_port port, interface_set interfaces = interface_set::every() ) noexcept
        {
            return {.protocol_ = ipv4_header::PROTOCOL_UDP, .local_ = port.value(), .interfaces_ = interfaces};
        }

        //  Each family has its own echo.

        static dispatch_key for_echo( uint16_t identifier, interface_set interfaces = interface_set::every(), ip_family family = ip_family::IPV4 ) noexcept
        {
            return {.protocol_ = (family == ip_family::IPV4) ? ipv4_header::PROTOCOL_ICMP : ipv6_header::PROTOCOL_ICMPV6,
                    .local_ = identifier,
                    .interfaces_ = interfaces};
        }

        static dispatch_key for_tcp_listener( tcp_port port, interface_set interfaces = interface_set::every() ) noexcept
        {
            return {.protocol_ = ipv4_header::PROTOCOL_TCP, .local_ = port.value(), .interfaces_ = interfaces};
        }

        static dispatch_key for_tcp( const tcp_endpoints &connection, interface_set interfaces = interface_set::every() ) noexcept
        {
            return {.protocol_ = ipv4_header::PROTOCOL_TCP,
                    .local_ = connection.local_.port_.value(),
                    .interfaces_ = interfaces,
                    .connection_ = connection};
        }

        bool operator==( const dispatch_key & ) const noexcept = default;
    };

    //  Records which control block owns each key.  Owners bind their keys when they start listening, and each packet to
    //      be dispatched is looked up with find().

    class frame_dispatcher
    {
    private:
        struct entry
        {
            dispatch_key             key_;
            control_block_id         owner_;
        };

    public:

        //  One for each control block, a second for each binding's DHCPv6 client, and the reserved DHCP client ports.

        static constexpr size_t ENTRIES = network_stack_limits::MAX_CONTROL_BLOCKS + network_stack_limits::MAX_NETWORK_INTERFACE_BINDINGS + 2;

        enum class bind_result_code : uint32_t
        {
            SUCCESS = 0,
            IN_USE,
            FULL,
        };

        using bind_result = minstd::status_result<bind_result_code>;
        using find_result = minstd::value_result<minstd::simple_success_or_failure, control_block_id>;

        static minstd::string_view to_string( bind_result_code code ) noexcept;

        //  A default-constructed owner reserves the key for good.  IN_USE for the same local value on an interface it is
        //      already bound on, except that a key for some interfaces may be bound over one reserved for every one, and
        //      wins.  A connection's key clashes only with the same connection's, so a listener and its connections share a
        //      port.

        bind_result     bind( const dispatch_key &key, control_block_id owner );

        //  Every key it owns.  Reserved keys have no owner, so they stay.

        void            unbind( control_block_id owner );

        //  The entry bound with exactly this key, whoever owns it.

        void            unbind( const dispatch_key &key );

        //  A detached interface, taken out of every key that names it.  A key for every interface keeps it, for the next.

        void            forget_interface( uint32_t index );

        //  key.interfaces_ is the packet's interface: the entry for the segment's connection there, else the one for the
        //      fewest interfaces that holds it.

        find_result     find( const dispatch_key &key ) const;

        //  Whether the local value is bound on any of the key's interfaces.

        bool            in_use( const dispatch_key &key ) const;

        size_t          size() const noexcept;

    private:

        //  Few enough that a linear search is the quickest.

        minstd::array<minstd::optional<entry>, ENTRIES>        entries_;

        //  The same protocol and local value, and the same connection or none.

        static bool     same_local( const dispatch_key &first, const dispatch_key &second ) noexcept;
    };
} // namespace minimaltcpip
