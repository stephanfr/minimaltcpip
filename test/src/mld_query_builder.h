// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include "icmp.h"
#include "icmpv6.h"
#include "ip_datagram.h"
#include "ip_packet.h"
#include "ipv6.h"
#include "ipv6_address.h"
#include "mld_messages.h"
#include "net_bytes.h"

namespace minimaltcpip
{
    struct mld_query_fields
    {
        ipv6_address router_;
        ipv6_address group_;                //  unspecified: every group
        uint16_t delay_code_ = 1000;
        bool is_version_1_ = false;
    };

    inline ip_datagram mld_query_datagram_for(const mld_query_fields &fields)
    {
        byte_buffer<ipv6_address::LENGTH + 4> body(fields.group_.bytes());

        if (!fields.is_version_1_)
        {
            body.append_zeros(4);
        }

        return icmpv6_datagram_for({.source_ = fields.router_, .destination_ = fields.group_.is_unspecified() ? ipv6_address::all_nodes() : fields.group_},
                                   {.type_ = icmpv6::LISTENER_QUERY, .rest_ = static_cast<uint32_t>(fields.delay_code_) << 16, .hop_limit_ = mld_query::HOP_LIMIT},
                                   body.view());
    }

    inline mld_query::parse_result read_mld_query(byte_view bytes)
    {
        const ip_packet packet = ipv6_packet::parse(ipv6_header::parse(bytes).value()).value();

        return mld_query::parse(packet, icmp_message::parse(packet).value());
    }

    inline mld_query mld_query_for(const mld_query_fields &fields)
    {
        const ip_datagram datagram = mld_query_datagram_for(fields);

        return read_mld_query(datagram.bytes()).value();
    }
} // namespace minimaltcpip
