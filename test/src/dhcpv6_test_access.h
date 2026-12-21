// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include "dhcpv6.h"

namespace minimaltcpip
{
    class dhcpv6_client_test_access
    {
    public:
        static constexpr milliseconds MAX_FIRST_DELAY = dhcpv6_client::MAX_FIRST_DELAY;
        static constexpr milliseconds DEFAULT_MAX_RETRY = dhcpv6_client::DEFAULT_MAX_RETRY;
        static constexpr seconds MIN_MAX_RETRY = dhcpv6_client::MIN_MAX_RETRY;
        static constexpr seconds MAX_MAX_RETRY = dhcpv6_client::MAX_MAX_RETRY;
        static constexpr seconds DEFAULT_REFRESH = dhcpv6_client::DEFAULT_REFRESH;
        static constexpr seconds MIN_REFRESH = dhcpv6_client::MIN_REFRESH;
    };
} // namespace minimaltcpip
