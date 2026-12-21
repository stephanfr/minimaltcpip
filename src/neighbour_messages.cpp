// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "neighbour_messages.h"

#include "icmpv6.h"
#include "ipv6.h"

namespace minimaltcpip
{
    namespace
    {
        constexpr size_t HARDWARE_OPTION = 8;
        constexpr size_t PREFIX_OPTION = 32;
        constexpr size_t MTU_OPTION = 8;
        constexpr size_t NONCE_OPTION = 8;

        constexpr uint32_t ROUTER_FLAG = 1U << 31;
        constexpr uint32_t SOLICITED_FLAG = 1U << 30;
        constexpr uint32_t OVERRIDE_FLAG = 1U << 29;

        using message_body = byte_buffer<ipv6_address::LENGTH + HARDWARE_OPTION + NONCE_OPTION>;

        void append_option(message_body &body, uint8_t type) noexcept
        {
            body.append(type);
            body.append(1);         //  in units of 8 bytes
        }

        void append_hardware(message_body &body, uint8_t type, const minstd::optional<mac_address> &hardware) noexcept
        {
            if (hardware)
            {
                append_option(body, type);
                body.append(hardware->bytes());
            }
        }

        ip_datagram datagram_for(const ipv6_endpoints &endpoints, uint8_t type, uint32_t rest, const message_body &body) noexcept
        {
            return icmpv6_datagram_for(endpoints, {.type_ = type, .rest_ = rest, .hop_limit_ = neighbour_message::HOP_LIMIT}, body.view());
        }
    } // namespace

    bool neighbour_options::are_whole() const noexcept
    {
        size_t at = 0;

        while (at < bytes_.length())
        {
            const size_t length = bytes_[at + 1] * UNIT;

            if ((length == 0) || (length > bytes_.length() - at))
            {
                return false;
            }

            at += length;
        }

        return true;
    }

    byte_view neighbour_options::find(uint8_t type, size_t length) const noexcept
    {
        byte_view found;

        for_each(type, [&](byte_view option)
                 {
                     if (found.empty() && (option.length() == length))
                     {
                         found = option;
                     }
                 });

        return found;
    }

    minstd::optional<mac_address> neighbour_options::hardware(uint8_t type) const noexcept
    {
        const byte_view option = find(type, HARDWARE_OPTION);
        const mac_address address(option.subview(2));

        if (option.empty() || is_group_address(address))
        {
            return minstd::nullopt;
        }

        return address;
    }

    minstd::optional<uint32_t> router_advertisement::mtu() const noexcept
    {
        const byte_view option = options().find(neighbour_options::MTU, MTU_OPTION);

        if (option.empty())
        {
            return minstd::nullopt;
        }

        return option.be32(4);
    }

    minstd::optional<advertised_prefix> router_advertisement::prefix_in(byte_view option) noexcept
    {
        const uint32_t length = option[2];

        if ((option.length() != PREFIX_OPTION) || (length > ipv6_address::BITS))
        {
            return minstd::nullopt;
        }

        return advertised_prefix{.prefix_ = {.ip_address_ = ipv6_address(option.subview(16)).network(length), .length_ = length},
                                 .on_link_ = (option[3] & 0x80) != 0,
                                 .autonomous_ = (option[3] & 0x40) != 0,
                                 .lifetimes_ = {.valid_ = seconds(option.be32(4)), .preferred_ = seconds(option.be32(8))}};
    }

    //  None for a type a host doesn't act on.

    size_t neighbour_message::size_of(uint8_t type) noexcept
    {
        switch (type)
        {
        case icmpv6::ROUTER_ADVERTISEMENT:
            return router_advertisement::SIZE;

        case icmpv6::NEIGHBOUR_SOLICITATION:
        case icmpv6::NEIGHBOUR_ADVERTISEMENT:
            return TARGETED_SIZE;

        case icmpv6::REDIRECT:
            return REDIRECT_SIZE;

        default:
            return 0;
        }
    }

    neighbour_message::parse_result neighbour_message::parse(const ip_packet &packet, const icmp_message &message) noexcept
    {
        const ipv6_header::parse_result header = ipv6_header::parse(packet.bytes());
        const size_t size = size_of(message.type());

        if (!header || (size == 0))
        {
            return minstd::unexpected(parse_result_code::OTHER_TYPE);
        }

        if (header->hop_limit() != HOP_LIMIT)
        {
            return minstd::unexpected(parse_result_code::BAD_HOP_LIMIT);
        }

        if (message.code() != 0)
        {
            return minstd::unexpected(parse_result_code::BAD_CODE);
        }

        const minstd::optional<ipv6_upper_layer> carried = header->upper_layer();

        if (!carried || carried->fragmented_)
        {
            return minstd::unexpected(parse_result_code::FRAGMENTED);
        }

        if (packet.payload().length() < size)
        {
            return minstd::unexpected(parse_result_code::TOO_SHORT);
        }

        if (!neighbour_options(packet.payload().subview(size)).are_whole())
        {
            return minstd::unexpected(parse_result_code::BAD_OPTION);
        }

        const neighbour_message parsed(header->source(), packet.payload());

        if (!parsed.has_valid_addresses(header->destination()))
        {
            return minstd::unexpected(parse_result_code::BAD_ADDRESS);
        }

        return parsed;
    }

    //  RFC 4861 6.1.2, 7.1.1, 7.1.2 and 8.1.

    bool neighbour_message::has_valid_addresses(const ipv6_address &destination) const noexcept
    {
        if (const minstd::optional<neighbour_solicitation> asked = solicitation())
        {
            const bool is_check = asked->source_.is_unspecified();

            return !asked->target_.is_multicast() &&
                   (!is_check || ((destination == asked->target_.solicited_node()) && !asked->source_hardware_));
        }

        if (const minstd::optional<neighbour_advertisement> told = advertisement())
        {
            return !told->target_.is_multicast() && !(destination.is_multicast() && told->solicited_);
        }

        if (const minstd::optional<ipv6_redirect> sent = redirect())
        {
            return source_.is_link_local() && !sent->destination_.is_multicast() &&
                   (sent->target_.is_link_local() || (sent->target_ == sent->destination_));
        }

        return source_.is_link_local();
    }

    minstd::optional<neighbour_solicitation> neighbour_message::solicitation() const noexcept
    {
        if (bytes_[0] != icmpv6::NEIGHBOUR_SOLICITATION)
        {
            return minstd::nullopt;
        }

        const neighbour_options options(bytes_.subview(TARGETED_SIZE));
        const byte_view nonce = options.find(neighbour_options::NONCE, NONCE_OPTION);

        neighbour_solicitation asked{.source_ = source_,
                                     .target_ = ipv6_address(bytes_.subview(TARGET_OFFSET)),
                                     .source_hardware_ = options.hardware(neighbour_options::SOURCE_HARDWARE),
                                     .nonce_ = minstd::nullopt};

        if (!nonce.empty())
        {
            asked.nonce_ = (static_cast<uint64_t>(nonce.be16(2)) << 32) | nonce.be32(4);
        }

        return asked;
    }

    minstd::optional<neighbour_advertisement> neighbour_message::advertisement() const noexcept
    {
        if (bytes_[0] != icmpv6::NEIGHBOUR_ADVERTISEMENT)
        {
            return minstd::nullopt;
        }

        const uint32_t flags = bytes_.be32(4);

        return neighbour_advertisement{.source_ = source_,
                                       .target_ = ipv6_address(bytes_.subview(TARGET_OFFSET)),
                                       .target_hardware_ = neighbour_options(bytes_.subview(TARGETED_SIZE)).hardware(neighbour_options::TARGET_HARDWARE),
                                       .router_ = (flags & ROUTER_FLAG) != 0,
                                       .solicited_ = (flags & SOLICITED_FLAG) != 0,
                                       .override_ = (flags & OVERRIDE_FLAG) != 0};
    }

    minstd::optional<router_advertisement> neighbour_message::router() const noexcept
    {
        if (bytes_[0] != icmpv6::ROUTER_ADVERTISEMENT)
        {
            return minstd::nullopt;
        }

        return router_advertisement(source_, bytes_);
    }

    minstd::optional<ipv6_redirect> neighbour_message::redirect() const noexcept
    {
        if (bytes_[0] != icmpv6::REDIRECT)
        {
            return minstd::nullopt;
        }

        return ipv6_redirect{.router_ = source_,
                             .target_ = ipv6_address(bytes_.subview(TARGET_OFFSET)),
                             .destination_ = ipv6_address(bytes_.subview(TARGETED_SIZE)),
                             .target_hardware_ = neighbour_options(bytes_.subview(REDIRECT_SIZE)).hardware(neighbour_options::TARGET_HARDWARE)};
    }

    minstd::string_view neighbour_message::to_string(parse_result_code code) noexcept
    {
        switch (code)
        {
        case parse_result_code::SUCCESS:
            return "success";
        case parse_result_code::OTHER_TYPE:
            return "another type";
        case parse_result_code::BAD_HOP_LIMIT:
            return "bad hop limit";
        case parse_result_code::BAD_CODE:
            return "bad code";
        case parse_result_code::FRAGMENTED:
            return "fragmented";
        case parse_result_code::TOO_SHORT:
            return "too short";
        case parse_result_code::BAD_OPTION:
            return "bad option";
        case parse_result_code::BAD_ADDRESS:
            return "bad address";
        }

        return "unknown";
    }

    ip_datagram neighbour_solicitation_datagram_for(const neighbour_solicitation &solicitation, const ipv6_address &destination) noexcept
    {
        message_body body(solicitation.target_.bytes());

        append_hardware(body, neighbour_options::SOURCE_HARDWARE, solicitation.source_hardware_);

        if (solicitation.nonce_)
        {
            append_option(body, neighbour_options::NONCE);
            body.append_be16(static_cast<uint16_t>(*solicitation.nonce_ >> 32));
            body.append_be32(static_cast<uint32_t>(*solicitation.nonce_));
        }

        return datagram_for({.source_ = solicitation.source_, .destination_ = destination}, icmpv6::NEIGHBOUR_SOLICITATION, 0, body);
    }

    ip_datagram neighbour_advertisement_datagram_for(const neighbour_advertisement &advertisement, const ipv6_address &destination) noexcept
    {
        const uint32_t flags = (advertisement.router_ ? ROUTER_FLAG : 0) | (advertisement.solicited_ ? SOLICITED_FLAG : 0) |
                               (advertisement.override_ ? OVERRIDE_FLAG : 0);
        message_body body(advertisement.target_.bytes());

        append_hardware(body, neighbour_options::TARGET_HARDWARE, advertisement.target_hardware_);

        return datagram_for({.source_ = advertisement.source_, .destination_ = destination}, icmpv6::NEIGHBOUR_ADVERTISEMENT, flags, body);
    }

    ip_datagram router_solicitation_datagram_for(const router_solicitation &solicitation) noexcept
    {
        message_body body;

        append_hardware(body, neighbour_options::SOURCE_HARDWARE, solicitation.source_hardware_);

        return datagram_for({.source_ = solicitation.source_, .destination_ = ipv6_address::all_routers()}, icmpv6::ROUTER_SOLICITATION, 0, body);
    }
} // namespace minimaltcpip
