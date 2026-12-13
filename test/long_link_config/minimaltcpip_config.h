// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

//  Buffers for a fast link with a long round trip, whose windows don't fit a header's 16 bits unscaled: what `make test`
//      builds the stack with a third time, to measure it on such a link.

namespace minimaltcpip
{
    struct configured_limits : default_limits
    {
        static constexpr uint32_t MAX_TCP_CONNECTIONS = 2;
        static constexpr size_t   MAX_TCP_READ = 16384;
        static constexpr size_t   TCP_SEND_BUFFER = 262144;
        static constexpr size_t   TCP_RECEIVE_BUFFER = 262144;
        static constexpr size_t   TCP_OUT_OF_ORDER_RANGES = 16;
    };
} // namespace minimaltcpip
