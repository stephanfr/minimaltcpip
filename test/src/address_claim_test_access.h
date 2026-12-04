// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include "address_claim.h"

namespace minimaltcpip
{
    class address_claim_test_access
    {
    public:
        static constexpr milliseconds MAX_CHECK_TIME = address_claim::MAX_CHECK_TIME;
        static constexpr milliseconds PROBE_WAIT = address_claim::PROBE_WAIT;
        static constexpr uint32_t PROBE_NUM = address_claim::PROBE_NUM;
        static constexpr milliseconds PROBE_MIN = address_claim::PROBE_MIN;
        static constexpr milliseconds PROBE_MAX = address_claim::PROBE_MAX;
        static constexpr milliseconds ANNOUNCE_WAIT = address_claim::ANNOUNCE_WAIT;
        static constexpr uint32_t ANNOUNCE_NUM = address_claim::ANNOUNCE_NUM;
        static constexpr milliseconds ANNOUNCE_INTERVAL = address_claim::ANNOUNCE_INTERVAL;
        static constexpr milliseconds DEFEND_INTERVAL = address_claim::DEFEND_INTERVAL;
    };
} // namespace minimaltcpip
