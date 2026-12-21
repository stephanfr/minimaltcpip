// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <optional>
#include <result>
#include <string_view>

#include "icmp.h"
#include "ip_datagram.h"
#include "ip_packet.h"
#include "ipv6_address.h"
#include "mac_address.h"
#include "net_bytes.h"
#include "stack_time.h"

namespace minimaltcpip
{
    //  Neighbour Discovery's messages (RFC 4861), as a host sends and receives them.

    inline constexpr seconds INFINITE_LIFETIME{0xFFFFFFFF};

    //  When a lifetime a message gave runs out: NO_DEADLINE for INFINITE_LIFETIME.

    constexpr stack_time lifetime_end(stack_time now, seconds lifetime) noexcept
    {
        return (lifetime >= INFINITE_LIFETIME) ? NO_DEADLINE : now + lifetime;
    }

    struct ipv6_lifetimes
    {
        seconds valid_ = INFINITE_LIFETIME;
        seconds preferred_ = INFINITE_LIFETIME;
    };

    struct neighbour_solicitation
    {
        ipv6_address source_;                                       //  unspecified: a check whether anyone has the target
        ipv6_address target_;
        minstd::optional<mac_address> source_hardware_;
        minstd::optional<uint64_t> nonce_;                          //  48 bits, to know our own again (RFC 7527)
    };

    struct neighbour_advertisement
    {
        ipv6_address source_;
        ipv6_address target_;
        minstd::optional<mac_address> target_hardware_;
        bool router_ = false;
        bool solicited_ = false;
        bool override_ = false;
    };

    struct router_solicitation
    {
        ipv6_address source_;                                       //  unspecified before we have an address
        minstd::optional<mac_address> source_hardware_;
    };

    //  A better first hop for one destination.  The target is the destination itself when it is on the link.

    struct ipv6_redirect
    {
        ipv6_address router_;                                       //  that sent it
        ipv6_address target_;
        ipv6_address destination_;
        minstd::optional<mac_address> target_hardware_;
    };

    struct advertised_prefix
    {
        ipv6_prefix prefix_;                                        //  without the bits past its length
        bool on_link_;
        bool autonomous_;                                           //  for addresses we make ourselves
        ipv6_lifetimes lifetimes_;
    };

    struct advertised_dns_server
    {
        ipv6_address ip_address_;
        seconds lifetime_;
    };

    //  The options at a message's end (RFC 4861 4.6).  One of a type or length we don't know is passed over.

    class neighbour_options
    {
    public:
        static constexpr uint8_t SOURCE_HARDWARE = 1;
        static constexpr uint8_t TARGET_HARDWARE = 2;
        static constexpr uint8_t PREFIX = 3;
        static constexpr uint8_t MTU = 5;
        static constexpr uint8_t NONCE = 14;
        static constexpr uint8_t DNS_SERVERS = 25;                  //  RFC 8106

        static constexpr size_t UNIT = 8;                           //  an option's length is in these

        explicit neighbour_options(byte_view bytes) noexcept
            : bytes_(bytes)
        {
        }

        //  Each has a length, and ends within the message.

        bool are_whole() const noexcept;

        //  visit(option) for each of this type, its type and length included.

        template <typename Visit>
        void for_each(uint8_t type, Visit &&visit) const
        {
            size_t length = 0;

            for (size_t at = 0; at < bytes_.length(); at += length)
            {
                length = bytes_[at + 1] * UNIT;

                if (length == 0)
                {
                    return;
                }

                if (bytes_[at] == type)
                {
                    visit(bytes_.subview(at, length));
                }
            }
        }

        //  The first of this type and length.  Empty if there is none.

        byte_view find(uint8_t type, size_t length) const noexcept;

        //  Absent too if it is a group's, which no host has.

        minstd::optional<mac_address> hardware(uint8_t type) const noexcept;

    private:
        byte_view bytes_;
    };

    //  Valid while the packet it came in is.

    class router_advertisement
    {
    public:
        const ipv6_address &router() const noexcept
        {
            return router_;
        }

        //  As a default router.  None: it may still give prefixes and servers.

        seconds lifetime() const noexcept
        {
            return seconds(message_.be16(6));
        }

        bool managed() const noexcept
        {
            return (message_[5] & 0x80) != 0;
        }

        bool other_configuration() const noexcept
        {
            return (message_[5] & 0x40) != 0;
        }

        //  None: not specified.

        milliseconds reachable_time() const noexcept
        {
            return milliseconds(message_.be32(8));
        }

        //  None: not specified.

        milliseconds retransmit_interval() const noexcept
        {
            return milliseconds(message_.be32(12));
        }

        minstd::optional<mac_address> source_hardware() const noexcept
        {
            return options().hardware(neighbour_options::SOURCE_HARDWARE);
        }

        minstd::optional<uint32_t> mtu() const noexcept;

        //  visit(advertised_prefix)

        template <typename Visit>
        void for_each_prefix(Visit &&visit) const
        {
            options().for_each(neighbour_options::PREFIX, [&](byte_view option)
                               {
                                   if (const minstd::optional<advertised_prefix> prefix = prefix_in(option))
                                   {
                                       visit(*prefix);
                                   }
                               });
        }

        //  visit(advertised_dns_server)

        template <typename Visit>
        void for_each_dns_server(Visit &&visit) const
        {
            options().for_each(neighbour_options::DNS_SERVERS, [&](byte_view option)
                               {
                                   for (size_t at = 8; at + ipv6_address::LENGTH <= option.length(); at += ipv6_address::LENGTH)
                                   {
                                       visit(advertised_dns_server{.ip_address_ = ipv6_address(option.subview(at)), .lifetime_ = seconds(option.be32(4))});
                                   }
                               });
        }

    private:
        friend class neighbour_message;

        static constexpr size_t SIZE = 16;

        ipv6_address router_;
        byte_view message_;

        router_advertisement(const ipv6_address &router, byte_view message) noexcept
            : router_(router),
              message_(message)
        {
        }

        neighbour_options options() const noexcept
        {
            return neighbour_options(message_.subview(SIZE));
        }

        static minstd::optional<advertised_prefix> prefix_in(byte_view option) noexcept;
    };

    //  A received message of the kinds a host acts on, once it has passed RFC 4861's checks: above all that its hop
    //      limit is 255, so no router has forwarded it and its sender is on our link.  Valid while its packet is.
    //
    //      if (const minstd::optional<neighbour_advertisement> advertisement = message.advertisement()) { ... }

    class neighbour_message
    {
    public:
        static constexpr uint8_t HOP_LIMIT = 255;

        enum class parse_result_code : uint32_t
        {
            SUCCESS = 0,
            OTHER_TYPE,         //  a router solicitation included, which only routers answer
            BAD_HOP_LIMIT,
            BAD_CODE,
            FRAGMENTED,         //  RFC 6980
            TOO_SHORT,
            BAD_OPTION,
            BAD_ADDRESS,        //  or a flag or option that its addresses rule out
        };

        using parse_result = minstd::value_result<parse_result_code, neighbour_message>;

        //  'message' is the one read from 'packet', which shows that its checksum is right.

        static parse_result parse(const ip_packet &packet, const icmp_message &message) noexcept;

        static minstd::string_view to_string(parse_result_code code) noexcept;

        //  Exactly one of these four is there.

        minstd::optional<neighbour_solicitation> solicitation() const noexcept;
        minstd::optional<neighbour_advertisement> advertisement() const noexcept;
        minstd::optional<router_advertisement> router() const noexcept;
        minstd::optional<ipv6_redirect> redirect() const noexcept;

    private:
        static constexpr size_t TARGET_OFFSET = 8;
        static constexpr size_t TARGETED_SIZE = TARGET_OFFSET + ipv6_address::LENGTH;           //  a solicitation or an advertisement
        static constexpr size_t REDIRECT_SIZE = TARGETED_SIZE + ipv6_address::LENGTH;

        ipv6_address source_;
        byte_view bytes_;           //  from the ICMPv6 header on

        neighbour_message(const ipv6_address &source, byte_view bytes) noexcept
            : source_(source),
              bytes_(bytes)
        {
        }

        static size_t size_of(uint8_t type) noexcept;

        bool has_valid_addresses(const ipv6_address &destination) const noexcept;
    };

    //  To one host, or to the target's solicited-node group.

    ip_datagram neighbour_solicitation_datagram_for(const neighbour_solicitation &solicitation, const ipv6_address &destination) noexcept;

    ip_datagram neighbour_advertisement_datagram_for(const neighbour_advertisement &advertisement, const ipv6_address &destination) noexcept;

    //  To every router.

    ip_datagram router_solicitation_datagram_for(const router_solicitation &solicitation) noexcept;
} // namespace minimaltcpip
