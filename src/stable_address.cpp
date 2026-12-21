// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "stable_address.h"

#include "chacha20.h"
#include "net_bytes.h"

namespace minimaltcpip
{
    ipv6_address stable_address_for(const stack_key::bytes_type &secret, const stable_address_source &source) noexcept
    {
        constexpr size_t HALF = ipv6_address::LENGTH / 2;

        const byte_view network = source.network_.bytes().first(HALF);
        chacha20_data data;

        data.append(network);
        data.append(source.hardware_.bytes());
        data.append(source.conflicts_);

        const chacha20_output identifier = chacha20_block(secret, data);
        byte_buffer<ipv6_address::LENGTH> address(network);

        address.append(byte_view(identifier).first(HALF));

        return ipv6_address(address.view());
    }
} // namespace minimaltcpip
