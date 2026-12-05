// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <array>
#include <functional>
#include <optional>

#include "interface_configuration.h"
#include "link_device.h"
#include "network_stack_limits.h"

namespace minimaltcpip
{
    //  A device and the configuration it is using.  With no device, it is free.

    struct ipv4_link
    {
        //  What every host must take (RFC 1122 3.3.3).

        static constexpr uint32_t DEFAULT_MTU = 576;

        minstd::optional<minstd::reference_wrapper<link_device>>              device_;
        interface_configuration                                               config_;

        bool bound() const noexcept
        {
            return device_.has_value();
        }

        bool has_address() const noexcept
        {
            return bound() && !config_.ip_address_.is_unspecified();
        }

        bool can_send() const noexcept
        {
            return has_address() && device().link_up();
        }

        //  Only for a bound link.

        link_device &device() const noexcept
        {
            return device_->get();
        }

        //  Its device's, or DEFAULT_MTU until the device reports one.  Only for a bound link.

        uint32_t mtu() const noexcept
        {
            return device().mtu().value_or(DEFAULT_MTU);
        }
    };

    using ipv4_links = minstd::array<ipv4_link, network_stack_limits::MAX_NETWORK_INTERFACE_BINDINGS>;
} // namespace minimaltcpip
