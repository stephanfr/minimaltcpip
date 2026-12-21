// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

namespace minimaltcpip
{
    //  What an ICMP error says, whichever family's it is.  The two number their types and codes differently, so decide by
    //      this, and keep the type and code to show.

    enum class icmp_error_kind : uint8_t
    {
        NONE = 0,                   //  not an error, or one nothing is to act on
        PORT_UNREACHABLE,
        PROTOCOL_UNREACHABLE,
        OTHER_UNREACHABLE,
        PACKET_TOO_BIG,             //  IPv4's fragmentation needed
        TIME_EXCEEDED,
        PARAMETER_PROBLEM,
    };
} // namespace minimaltcpip
