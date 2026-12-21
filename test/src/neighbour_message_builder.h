// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <initializer_list>
#include <optional>

#include "icmp.h"
#include "icmpv6.h"
#include "ip_datagram.h"
#include "ip_packet.h"
#include "ipv6.h"
#include "ipv6_address.h"
#include "mac_address.h"
#include "neighbour_messages.h"
#include "net_bytes.h"
#include "stack_time.h"

namespace minimaltcpip
{
    //  What a packet's bytes are read as.  Valid while they are.

    inline neighbour_message::parse_result read_neighbour_message(byte_view bytes)
    {
        const ip_packet packet = ipv6_packet::parse(ipv6_header::parse(bytes).value()).value();

        return neighbour_message::parse(packet, icmp_message::parse(packet).value());
    }

    //  A router advertisement with its packet, so it can be given to what reads one:
    //
    //      routers.input(router_advertisement_builder(ROUTER).mtu(1400).received(), now);

    class received_router_advertisement
    {
    public:
        explicit received_router_advertisement(const ip_datagram &datagram)
            : datagram_(datagram),
              advertisement_(read_neighbour_message(datagram_.bytes()).value().router())
        {
        }

        received_router_advertisement(const received_router_advertisement &) = delete;
        received_router_advertisement &operator=(const received_router_advertisement &) = delete;

        operator const router_advertisement &() const
        {
            return *advertisement_;
        }

    private:
        const ip_datagram datagram_;
        const minstd::optional<router_advertisement> advertisement_;
    };

    class router_advertisement_builder
    {
    public:
        static constexpr uint8_t MANAGED = 0x80;
        static constexpr uint8_t OTHER_CONFIGURATION = 0x40;

        static constexpr uint8_t ON_LINK = 0x80;
        static constexpr uint8_t AUTONOMOUS = 0x40;

        explicit router_advertisement_builder(const ipv6_address &router)
            : router_(router)
        {
        }

        router_advertisement_builder &lifetime(seconds lifetime)
        {
            lifetime_ = static_cast<uint16_t>(lifetime.count());

            return *this;
        }

        router_advertisement_builder &flags(uint8_t flags)
        {
            flags_ = flags;

            return *this;
        }

        router_advertisement_builder &timing(milliseconds reachable, milliseconds retransmit)
        {
            reachable_ = static_cast<uint32_t>(reachable.count());
            retransmit_ = static_cast<uint32_t>(retransmit.count());

            return *this;
        }

        //  Any option, right or wrong.

        router_advertisement_builder &option(byte_view bytes)
        {
            options_.append(bytes);

            return *this;
        }

        router_advertisement_builder &hardware(const mac_address &address)
        {
            begin(neighbour_options::SOURCE_HARDWARE, 1);

            return option(address.bytes());
        }

        router_advertisement_builder &mtu(uint32_t mtu)
        {
            begin(neighbour_options::MTU, 1);
            options_.append_be16(0);
            options_.append_be32(mtu);

            return *this;
        }

        router_advertisement_builder &prefix(const ipv6_prefix &prefix, const ipv6_lifetimes &lifetimes = {}, uint8_t flags = ON_LINK | AUTONOMOUS)
        {
            begin(neighbour_options::PREFIX, 4);
            options_.append(static_cast<uint8_t>(prefix.length_));
            options_.append(flags);
            options_.append_be32(static_cast<uint32_t>(lifetimes.valid_.count()));
            options_.append_be32(static_cast<uint32_t>(lifetimes.preferred_.count()));
            options_.append_be32(0);

            return option(prefix.ip_address_.bytes());
        }

        router_advertisement_builder &dns_servers(std::initializer_list<ipv6_address> servers, seconds lifetime = INFINITE_LIFETIME)
        {
            begin(neighbour_options::DNS_SERVERS, static_cast<uint8_t>(1 + (2 * servers.size())));
            options_.append_be16(0);
            options_.append_be32(static_cast<uint32_t>(lifetime.count()));

            for (const ipv6_address &server : servers)
            {
                options_.append(server.bytes());
            }

            return *this;
        }

        ip_datagram datagram() const
        {
            byte_buffer<1200> body;

            body.append_be32(reachable_);
            body.append_be32(retransmit_);
            body.append(options_.view());

            return icmpv6_datagram_for({.source_ = router_, .destination_ = ipv6_address::all_nodes()},
                                       {.type_ = icmpv6::ROUTER_ADVERTISEMENT,
                                        .rest_ = (64U << 24) | (static_cast<uint32_t>(flags_) << 16) | lifetime_,
                                        .hop_limit_ = neighbour_message::HOP_LIMIT},
                                       body.view());
        }

        received_router_advertisement received() const
        {
            return received_router_advertisement(datagram());
        }

    private:
        ipv6_address router_;
        uint16_t lifetime_ = 1800;
        uint8_t flags_ = 0;
        uint32_t reachable_ = 0;
        uint32_t retransmit_ = 0;
        byte_buffer<1100> options_;

        void begin(uint8_t type, uint8_t units)
        {
            options_.append(type);
            options_.append(units);
        }
    };
} // namespace minimaltcpip
