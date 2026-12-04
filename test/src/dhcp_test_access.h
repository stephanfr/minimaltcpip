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
        static constexpr milliseconds FIRST_RETRY = dhcp_client::FIRST_RETRY;
        static constexpr milliseconds MAX_RETRY = dhcp_client::MAX_RETRY;
        static constexpr milliseconds RETRY_JITTER = dhcp_client::RETRY_JITTER;
        static constexpr uint32_t MAX_REQUESTS = dhcp_client::MAX_REQUESTS;
        static constexpr uint32_t MAX_REBOOT_REQUESTS = dhcp_client::MAX_REBOOT_REQUESTS;
        static constexpr milliseconds MIN_RENEW_RETRY = dhcp_client::MIN_RENEW_RETRY;
        static constexpr uint32_t MAX_CONFLICTS = dhcp_client::MAX_CONFLICTS;
        static constexpr milliseconds RATE_LIMIT_INTERVAL = dhcp_client::RATE_LIMIT_INTERVAL;
        static constexpr milliseconds DECLINE_WAIT = dhcp_client::DECLINE_WAIT;
    };
} // namespace minimaltcpip
