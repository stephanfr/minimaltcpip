// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "mld_messages.h"

#include <array>

#include "icmpv6.h"
#include "ip_endpoints.h"

namespace minimaltcpip
{
    namespace
    {
        constexpr size_t GROUP_OFFSET = 8;
        constexpr size_t VERSION_1_SIZE = GROUP_OFFSET + ipv6_address::LENGTH;
        constexpr size_t VERSION_2_QUERY_SIZE = VERSION_1_SIZE + 4;

        constexpr ipv6_address VERSION_2_ROUTERS(0xFF02, 0, 0, 0, 0, 0, 0, 0x16);

        //  RFC 3810 5.1.3: past 15 bits it is a floating-point number, of a 3-bit exponent and a 12-bit mantissa.

        constexpr milliseconds delay_of(uint16_t code) noexcept
        {
            return milliseconds((code < 0x8000) ? code : ((code & 0xFFFU) | 0x1000U) << (((code >> 12) & 7U) + 3));
        }

        //  Behind a Router Alert (RFC 2711), so that a router looks at a message to a group it isn't in.

        ip_datagram datagram_for(const ipv6_endpoints &endpoints, uint8_t type, uint32_t rest, byte_view body) noexcept
        {
            constexpr minstd::array<uint8_t, 8> ROUTER_ALERT = {ipv6_header::PROTOCOL_ICMPV6, 0, 5, 2, 0, 0, 1, 0};
            constexpr uint8_t HOP_BY_HOP = 0;

            const ip_datagram message = icmpv6_datagram_for(endpoints, {.type_ = type, .rest_ = rest}, body);

            return ip_datagram(HOP_BY_HOP, endpoints, 0, {.header_ = byte_view(ROUTER_ALERT), .data_ = message.bytes().subview(ipv6_header::SIZE)},
                               mld_query::HOP_LIMIT);
        }
    } // namespace

    mld_query::parse_result mld_query::parse(const ip_packet &packet, const icmp_message &message) noexcept
    {
        const ipv6_header::parse_result header = ipv6_header::parse(packet.bytes());
        const byte_view bytes = packet.payload();
        const ipv6_address group(bytes.subview(GROUP_OFFSET));

        if (!header || (message.type() != icmpv6::LISTENER_QUERY))
        {
            return minstd::unexpected(parse_result_code::OTHER_TYPE);
        }

        if (header->hop_limit() != HOP_LIMIT)
        {
            return minstd::unexpected(parse_result_code::BAD_HOP_LIMIT);
        }

        if ((bytes.length() != VERSION_1_SIZE) && (bytes.length() < VERSION_2_QUERY_SIZE))
        {
            return minstd::unexpected(parse_result_code::BAD_LENGTH);
        }

        //  A hop limit of 1 can have been higher, but no router forwards a link-local source.

        if (!header->source().is_link_local() || !(group.is_unspecified() || group.is_multicast()))
        {
            return minstd::unexpected(parse_result_code::BAD_ADDRESS);
        }

        const bool is_version_1 = (bytes.length() == VERSION_1_SIZE);

        return mld_query(group, is_version_1 ? milliseconds(bytes.be16(4)) : delay_of(bytes.be16(4)), is_version_1);
    }

    minstd::string_view mld_query::to_string(parse_result_code code) noexcept
    {
        switch (code)
        {
        case parse_result_code::SUCCESS:
            return "success";
        case parse_result_code::OTHER_TYPE:
            return "another type";
        case parse_result_code::BAD_HOP_LIMIT:
            return "bad hop limit";
        case parse_result_code::BAD_ADDRESS:
            return "bad address";
        case parse_result_code::BAD_LENGTH:
            return "bad length";
        }

        return "unknown";
    }

    void mld_report::add(mld_record_type type, const ipv6_address &group) noexcept
    {
        if (count_ < MAX_RECORDS)
        {
            records_.append(static_cast<uint8_t>(type));
            records_.append_zeros(3);                                   //  no auxiliary data, and no sources
            records_.append(group.bytes());
            count_++;
        }
    }

    ip_datagram mld_report::to_datagram(const ipv6_address &source) const noexcept
    {
        return datagram_for({.source_ = source, .destination_ = VERSION_2_ROUTERS}, icmpv6::LISTENER_REPORT_2, count_, records_.view());
    }

    //  RFC 2710 8: a report goes to its group, where others in it would hear it, and the end of listening to the routers.

    ip_datagram mld_version_1_datagram_for(const mld_version_1_message &message) noexcept
    {
        return datagram_for({.source_ = message.source_, .destination_ = message.listening_ ? message.group_ : ipv6_address::all_routers()},
                            message.listening_ ? icmpv6::LISTENER_REPORT : icmpv6::LISTENER_DONE, 0, message.group_.bytes());
    }
} // namespace minimaltcpip
