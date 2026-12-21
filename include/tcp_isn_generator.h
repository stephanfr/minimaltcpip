// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include "ip_endpoints.h"
#include "ipv4.h"
#include "stack_key.h"
#include "stack_time.h"
#include "tcp.h"

namespace minimaltcpip
{
    //  Initial sequence numbers as RFC 6528 makes them: M + F(four-tuple, key).  M counts 4-microsecond ticks, 250 a
    //      millisecond, and F is the first 32 bits of a ChaCha20 block whose nonce is the four-tuple.  An IPv6 four-tuple
    //      takes three blocks, each keyed by the one before.  One four-tuple's numbers rise with the clock for as long as
    //      the generator lives, and they show nothing of another's.

    class tcp_isn_generator
    {
    private:
        static constexpr uint32_t TICKS_PER_MILLISECOND = 250;

    public:
        explicit tcp_isn_generator(const stack_key &key) noexcept;

        //  For a connection from 'addresses.source_' and 'ports.source_', ours, to the destinations.

        tcp_sequence initial_sequence(const ip_endpoints &addresses, const tcp_ports &ports, stack_time now) const noexcept;

    private:
        stack_key::bytes_type       ipv4_key_{};
        stack_key::bytes_type       ipv6_key_{};
    };
} // namespace minimaltcpip
