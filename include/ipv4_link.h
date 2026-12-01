// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <array>
#include <functional>
#include <optional>

#include "interface_configuration.h"
#include "network_interface.h"
#include "network_stack_limits.h"

namespace minimaltcpip
{
    //  An interface and the configuration it is using.  With no interface, it is free.

    struct ipv4_link
    {
        minstd::optional<minstd::reference_wrapper<network_interface>>        interface_;
        interface_configuration                                               config_;

        bool bound() const noexcept
        {
            return interface_.has_value();
        }

        bool has_address() const noexcept
        {
            return bound() && !config_.ip_address_.is_unspecified();
        }

        bool can_send() const noexcept
        {
            return has_address() && nic().link_up();
        }

        //  Only for a bound link.

        network_interface &nic() const noexcept
        {
            return interface_->get();
        }
    };

    using ipv4_links = minstd::array<ipv4_link, network_stack_limits::MAX_NETWORK_INTERFACE_BINDINGS>;
} // namespace minimaltcpip
