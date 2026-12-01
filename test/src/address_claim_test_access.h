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
        static constexpr uint64_t MAX_CHECK_MS = address_claim::MAX_CHECK_MS;
        static constexpr uint64_t PROBE_WAIT_MS = address_claim::PROBE_WAIT_MS;
        static constexpr uint32_t PROBE_NUM = address_claim::PROBE_NUM;
        static constexpr uint64_t PROBE_MIN_MS = address_claim::PROBE_MIN_MS;
        static constexpr uint64_t PROBE_MAX_MS = address_claim::PROBE_MAX_MS;
        static constexpr uint64_t ANNOUNCE_WAIT_MS = address_claim::ANNOUNCE_WAIT_MS;
        static constexpr uint32_t ANNOUNCE_NUM = address_claim::ANNOUNCE_NUM;
        static constexpr uint64_t ANNOUNCE_INTERVAL_MS = address_claim::ANNOUNCE_INTERVAL_MS;
        static constexpr uint64_t DEFEND_INTERVAL_MS = address_claim::DEFEND_INTERVAL_MS;
        static constexpr uint64_t NO_DEADLINE = address_claim::NO_DEADLINE;
    };
} // namespace minimaltcpip
