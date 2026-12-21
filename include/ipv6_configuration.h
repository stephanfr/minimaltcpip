// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>

#include "ipv6_address.h"
#include "network_stack_limits.h"

namespace minimaltcpip
{
    //  One interface's IPv6 addresses, from which follows what it receives.  With none, IPv6 is off.

    struct ipv6_configuration
    {
        struct own_address
        {
            ipv6_address        ip_address_;                        //  unspecified: none
            bool                usable_ = false;                    //  once checked that no other host has it (RFC 4862 5.4)

            bool operator==( const own_address & ) const noexcept = default;
        };

        minstd::array<own_address, network_stack_limits::IPV6_ADDRESSES>        addresses_{};

        bool is_on() const noexcept
        {
            for (const own_address &ours : addresses_)
            {
                if (!ours.ip_address_.is_unspecified())
                {
                    return true;
                }
            }

            return false;
        }

        //  A usable address of ours.

        bool has( const ipv6_address &address ) const noexcept
        {
            for (const own_address &ours : addresses_)
            {
                if (ours.usable_ && (ours.ip_address_ == address))
                {
                    return true;
                }
            }

            return false;
        }

        //  A usable address of ours, or a group we are in: every node's, and each address's solicited-node group.  That
        //      of one being checked is included, as whoever else has or wants it is heard there.

        bool receives( const ipv6_address &destination ) const noexcept
        {
            if (!destination.is_multicast())
            {
                return has(destination);
            }

            for (const own_address &ours : addresses_)
            {
                if (!ours.ip_address_.is_unspecified() && ((destination == ipv6_address::all_nodes()) || (destination == ours.ip_address_.solicited_node())))
                {
                    return true;
                }
            }

            return false;
        }

        bool operator==( const ipv6_configuration & ) const noexcept = default;
    };

    //  By binding.

    using ipv6_configurations = minstd::array<ipv6_configuration, network_stack_limits::MAX_NETWORK_INTERFACE_BINDINGS>;

    inline constexpr ipv6_configurations NO_IPV6{};
} // namespace minimaltcpip
