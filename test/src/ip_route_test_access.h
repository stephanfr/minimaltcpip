// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include "ip_address.h"
#include "ip_route.h"

namespace minimaltcpip
{
    //  Routes that no output has checked.

    class ip_route_test_access
    {
    public:
        static ip_route make(uint32_t link, const ip_address &next_hop, const minstd::optional<ip_address> &pinned_source = minstd::nullopt)
        {
            return ip_route(link, next_hop, pinned_source);
        }
    };
} // namespace minimaltcpip
