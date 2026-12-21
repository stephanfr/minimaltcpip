// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include "ipv6_address.h"
#include "mac_address.h"
#include "stack_key.h"

namespace minimaltcpip
{
    struct stable_address_source
    {
        ipv6_address        network_;
        mac_address         hardware_;
        uint8_t             conflicts_ = 0;         //  of the addresses made before this one, so each is another
    };

    //  The network's first 64 bits, then an interface identifier as RFC 7217 makes them: the same each time on one
    //      network, unrelated on another, and showing nothing of the hardware address.  Whoever knows the secret can tell
    //      the addresses it makes.  The few identifiers that are reserved (RFC 5453) aren't looked for, as fewer than one
    //      in 2^50 is.

    ipv6_address stable_address_for( const stack_key::bytes_type &secret, const stable_address_source &source ) noexcept;
} // namespace minimaltcpip
