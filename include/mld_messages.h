// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <result>
#include <string_view>

#include "icmp.h"
#include "ip_datagram.h"
#include "ip_packet.h"
#include "ipv6.h"
#include "ipv6_address.h"
#include "net_bytes.h"
#include "network_stack_limits.h"
#include "stack_time.h"

namespace minimaltcpip
{
    //  Multicast Listener Discovery's messages (RFC 3810, and RFC 2710 for version 1), as a host sends and receives them.

    //  Which groups have listeners, asked by a router or a switch.  The sources a query names aren't given: we listen to
    //      a group from anyone.  Nor is it refused for having no Router Alert option, as answering it does no harm.

    class mld_query
    {
    public:
        static constexpr uint8_t HOP_LIMIT = 1;

        enum class parse_result_code : uint32_t
        {
            SUCCESS = 0,
            OTHER_TYPE,
            BAD_HOP_LIMIT,
            BAD_ADDRESS,
            BAD_LENGTH,         //  neither version's
        };

        using parse_result = minstd::value_result<parse_result_code, mld_query>;

        //  'message' is the one read from 'packet', which shows that its checksum is right.

        static parse_result parse(const ip_packet &packet, const icmp_message &message) noexcept;

        static minstd::string_view to_string(parse_result_code code) noexcept;

        bool asks_about(const ipv6_address &group) const noexcept
        {
            return group_.is_unspecified() || (group_ == group);
        }

        //  An answer is due at a random time within this.

        milliseconds max_delay() const noexcept
        {
            return max_delay_;
        }

        //  From one that may not understand version 2's reports.

        bool is_version_1() const noexcept
        {
            return is_version_1_;
        }

    private:
        ipv6_address group_;                //  unspecified: every group
        milliseconds max_delay_;
        bool is_version_1_;

        mld_query(const ipv6_address &group, milliseconds max_delay, bool is_version_1) noexcept
            : group_(group),
              max_delay_(max_delay),
              is_version_1_(is_version_1)
        {
        }
    };

    //  RFC 3810 5.2.12.  We name no sources, so EXCLUDE is listening to everyone and INCLUDE to no one.

    enum class mld_record_type : uint8_t
    {
        MODE_IS_EXCLUDE = 2,
        CHANGE_TO_INCLUDE = 3,
        CHANGE_TO_EXCLUDE = 4,
    };

    //  Version 2's report, of any number of groups up to MAX_RECORDS.
    //
    //      mld_report report;
    //      report.add(mld_record_type::CHANGE_TO_EXCLUDE, address.solicited_node());
    //      send(report.to_datagram(link_local));

    class mld_report
    {
    public:
        static constexpr uint32_t MAX_RECORDS = 2 * network_stack_limits::IPV6_ADDRESSES;

        //  Any past MAX_RECORDS are ignored.

        void add(mld_record_type type, const ipv6_address &group) noexcept;

        bool is_empty() const noexcept
        {
            return count_ == 0;
        }

        //  To every router that speaks version 2.  'source' is link-local, or unspecified while we have no such address.

        ip_datagram to_datagram(const ipv6_address &source) const noexcept;

    private:
        static constexpr size_t RECORD_SIZE = 4 + ipv6_address::LENGTH;

        byte_buffer<MAX_RECORDS * RECORD_SIZE> records_;
        uint16_t count_ = 0;

        static_assert(ipv6_header::SIZE + 8 + icmp_message::HEADER_SIZE + (MAX_RECORDS * RECORD_SIZE) <= ipv6_header::MINIMUM_MTU,
                      "IPV6_ADDRESSES is too many for one report on a link of the least MTU");
    };

    struct mld_version_1_message
    {
        ipv6_address source_;               //  as for mld_report::to_datagram()
        ipv6_address group_;
        bool listening_;                    //  or done with it
    };

    ip_datagram mld_version_1_datagram_for(const mld_version_1_message &message) noexcept;
} // namespace minimaltcpip
