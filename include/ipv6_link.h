// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include <algorithm>
#include <array>
#include <functional>
#include <optional>

#include "ipv6.h"
#include "ipv6_addresses.h"
#include "link_device.h"
#include "network_stack_limits.h"
#include "router_list.h"

namespace minimaltcpip
{
    //  A device, and what it has for IPv6.  With no device, IPv6 is off there.

    struct ipv6_link
    {
        minstd::optional<minstd::reference_wrapper<link_device>>              device_;
        ipv6_addresses                                                        addresses_;
        router_list                                                           routers_;

        bool is_on() const noexcept
        {
            return device_.has_value();
        }

        //  Only while it is on.

        link_device &device() const noexcept
        {
            return device_->get();
        }

        //  Its device's, or a smaller one that a router gave; what every link carries until the device reports one.  Only
        //      while it is on.

        uint32_t mtu() const noexcept
        {
            const uint32_t own = device().mtu().value_or(ipv6_header::MINIMUM_MTU);

            return minstd::min(routers_.mtu().value_or(own), own);
        }
    };

    //  By binding, as ipv4_links is.

    using ipv6_links = minstd::array<ipv6_link, network_stack_limits::MAX_NETWORK_INTERFACE_BINDINGS>;
} // namespace minimaltcpip
