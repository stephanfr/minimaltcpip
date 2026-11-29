// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include "net/network_stack.h"

class network_stack_test_access
{
public:
    static constexpr uint32_t MAX_ECHOES = network_stack::MAX_ECHOES;
    static constexpr uint32_t MAX_HELD_FRAMES = network_stack::MAX_HELD_FRAMES;
    static constexpr uint32_t MAX_UDP_SOCKETS = network_stack::MAX_UDP_SOCKETS;
    static constexpr uint32_t UDP_QUEUE_DEPTH = network_stack::UDP_QUEUE_DEPTH;
    static constexpr uint16_t FIRST_EPHEMERAL_PORT = network_stack::FIRST_EPHEMERAL_PORT;
    static constexpr uint32_t MAX_LOOKUPS = network_stack::MAX_LOOKUPS;
    static constexpr uint64_t DNS_RETRY_MS = network_stack::DNS_RETRY_MS;
    static constexpr uint32_t DNS_ATTEMPTS = network_stack::DNS_ATTEMPTS;
};
