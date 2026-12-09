// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include "arp.h"

namespace minimaltcpip
{
    class arp_packet_test_access
    {
    public:
        static constexpr size_t SIZE = arp_packet::SIZE;
        static constexpr uint16_t REQUEST = arp_packet::REQUEST;
        static constexpr uint16_t REPLY = arp_packet::REPLY;
    };

    class arp_cache_test_access
    {
    public:
        static constexpr uint32_t ENTRIES = arp_cache::ENTRIES;
        static constexpr milliseconds LIFETIME = arp_cache::LIFETIME;
        static constexpr milliseconds RETRY_INTERVAL = arp_cache::RETRY_INTERVAL;
        static constexpr uint32_t MAX_REQUESTS = arp_cache::MAX_REQUESTS;
    };
} // namespace minimaltcpip
