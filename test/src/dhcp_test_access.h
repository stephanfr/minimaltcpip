// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include "dhcp.h"

namespace minimaltcpip
{
    class dhcp_message_test_access
    {
    public:
        static constexpr size_t FIXED_SIZE = dhcp_message::FIXED_SIZE;
        static constexpr size_t MIN_SIZE = dhcp_message::MIN_SIZE;
        static constexpr size_t MAX_SIZE = dhcp_message::MAX_SIZE;
        static constexpr uint8_t BOOTREQUEST = dhcp_message::BOOTREQUEST;
        static constexpr uint8_t BOOTREPLY = dhcp_message::BOOTREPLY;
        static constexpr uint16_t FLAG_BROADCAST = dhcp_message::FLAG_BROADCAST;
        static constexpr uint32_t INFINITE_LEASE = dhcp_message::INFINITE_LEASE;
    };

    class dhcp_client_test_access
    {
    public:
        static constexpr uint64_t FIRST_RETRY_MS = dhcp_client::FIRST_RETRY_MS;
        static constexpr uint64_t MAX_RETRY_MS = dhcp_client::MAX_RETRY_MS;
        static constexpr uint64_t RETRY_JITTER_MS = dhcp_client::RETRY_JITTER_MS;
        static constexpr uint32_t MAX_REQUESTS = dhcp_client::MAX_REQUESTS;
        static constexpr uint32_t MAX_REBOOT_REQUESTS = dhcp_client::MAX_REBOOT_REQUESTS;
        static constexpr uint64_t MIN_RENEW_RETRY_MS = dhcp_client::MIN_RENEW_RETRY_MS;
        static constexpr uint64_t NO_DEADLINE = dhcp_client::NO_DEADLINE;
        static constexpr uint32_t MAX_CONFLICTS = dhcp_client::MAX_CONFLICTS;
        static constexpr uint64_t RATE_LIMIT_INTERVAL_MS = dhcp_client::RATE_LIMIT_INTERVAL_MS;
        static constexpr uint64_t DECLINE_WAIT_MS = dhcp_client::DECLINE_WAIT_MS;
    };
} // namespace minimaltcpip
