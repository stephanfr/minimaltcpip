// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include <inplace_vector>
#include <optional>

#include "dhcpv6.h"
#include "ipv6_address.h"
#include "ipv6_addresses.h"
#include "router_list.h"
#include "stack_key.h"

namespace minimaltcpip
{
    //  What attached_interface::start_ipv6() is to do.  With no field set, the interface makes a link-local address and
    //      follows what routers advertise.
    //
    //      {.address_ = *ipv6_address::from_prefix_string("2001:db8::50/64"), .gateway_ = *ipv6_address::from_string("fe80::1")}

    struct ipv6_settings
    {
        bool                                            autoconfigure_ = true;      //  follow routers' advertisements
        minstd::optional<ipv6_prefix>                   address_;                   //  a static one, besides any made here
        minstd::optional<ipv6_address>                  gateway_;                   //  tried beside the routers that advertise
        minstd::optional<ipv6_address>                  dns_server_;                //  before any server that a router advertises

        //  Addresses are made from it: the same ones after each start with the same secret, new ones each time without.
        //      Whoever knows it can work them out.

        minstd::optional<stack_key::bytes_type>         identifier_secret_;

        template <typename Archive, typename Self>
        static void transfer(Archive &archive, Self &self)
        {
            archive(self.autoconfigure_, self.address_, self.gateway_, self.dns_server_, self.identifier_secret_);
        }
    };

    enum class start_ipv6_result_code : uint32_t
    {
        SUCCESS = 0,
        BAD_PREFIX,                 //  outside 1-128
        BAD_ADDRESS,                //  no host can have it, it is the prefix itself, or it is link-local, which is made here
        BAD_GATEWAY,                //  neither link-local nor another host in the static address's prefix
        BAD_DNS_SERVER,             //  not another host
        MTU_TOO_SMALL,              //  the link carries less than IPv6 needs, 1280 bytes
        DETACHED,
    };

    //  How far an interface's IPv6 reaches.

    enum class ipv6_state : uint32_t
    {
        OFF = 0,
        CHECKING,                   //  nowhere yet: no address has been checked
        LINK_LOCAL,                 //  hosts on the link
        GLOBAL,                     //  past it, if there is a router
        CONFLICT,                   //  nowhere: other hosts have every address it tried
    };

    struct ipv6_status
    {
        ipv6_state                                                                  state_ = ipv6_state::OFF;
        minstd::inplace_vector<ipv6_addresses::entry, ipv6_addresses::ENTRIES>      addresses_;
        minstd::inplace_vector<router_list::router, router_list::ROUTERS>           routers_;
        minstd::optional<ipv6_address>                                              dns_server_;

        //  A router says that addresses, or the rest, come from DHCPv6.

        bool                                                                        managed_ = false;
        bool                                                                        other_configuration_ = false;

        dhcpv6_client::client_state                                                 dhcpv6_state_ = dhcpv6_client::client_state::STOPPED;
        dhcpv6_client::lease                                                        lease_;
    };
} // namespace minimaltcpip
