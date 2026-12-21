// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <initializer_list>

#include "dhcpv6.h"
#include "ip_datagram.h"
#include "net_bytes.h"
#include "udp.h"

namespace minimaltcpip
{
    //  A DHCPv6 server's ADVERTISE or REPLY to what a client sent, as a server builds it, options in the order added.
    //
    //      dhcpv6_server_builder(type::REPLY, asked).lease(address).dns_servers({server}).datagram(from, to)

    class dhcpv6_server_builder
    {
    public:
        using type = dhcpv6_message::message_type;
        using status = dhcpv6_message::status;

        static constexpr uint8_t SERVER_DUID[] = {0x00, 0x03, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x35};

        dhcpv6_server_builder(type kind, const dhcpv6_message &asked)
        {
            bytes_.append_be32((static_cast<uint32_t>(kind) << 24) | asked.transaction_id_);
            option(CLIENTID, asked.client_id_.view());
            option(SERVERID, byte_view(SERVER_DUID));
        }

        //  An IA_NA giving 'address', with an IAID of 1.

        dhcpv6_server_builder &lease(const ipv6_address &address, uint32_t t1 = 3600, uint32_t t2 = 5760, uint32_t preferred = 7200,
                                     uint32_t valid = 10800)
        {
            byte_buffer<40> ia;

            ia.append_be32(dhcpv6_client::IAID);
            ia.append_be32(t1);
            ia.append_be32(t2);
            ia.append_be16(IAADDR);
            ia.append_be16(24);
            ia.append(address.bytes());
            ia.append_be32(preferred);
            ia.append_be32(valid);

            return option(IA_NA, ia.view());
        }

        //  An IA_NA giving no address, for this reason.

        dhcpv6_server_builder &ia_status(status reason)
        {
            byte_buffer<18> ia;

            ia.append_be32(dhcpv6_client::IAID);
            ia.append_be32(0);
            ia.append_be32(0);
            ia.append_be16(STATUS_CODE);
            ia.append_be16(2);
            ia.append_be16(static_cast<uint16_t>(reason));

            return option(IA_NA, ia.view());
        }

        dhcpv6_server_builder &message_status(status reason)
        {
            byte_buffer<2> code;

            code.append_be16(static_cast<uint16_t>(reason));

            return option(STATUS_CODE, code.view());
        }

        dhcpv6_server_builder &preference(uint8_t value)
        {
            const uint8_t data[] = {value};

            return option(PREFERENCE, byte_view(data));
        }

        dhcpv6_server_builder &dns_servers(std::initializer_list<ipv6_address> servers)
        {
            byte_buffer<4 * ipv6_address::LENGTH> data;

            for (const ipv6_address &server : servers)
            {
                data.append(server.bytes());
            }

            return option(DNS_SERVERS, data.view());
        }

        dhcpv6_server_builder &refresh(uint32_t seconds_from_now)
        {
            byte_buffer<4> data;

            data.append_be32(seconds_from_now);

            return option(INFORMATION_REFRESH_TIME, data.view());
        }

        //  Any option, right or wrong.

        dhcpv6_server_builder &option(uint16_t code, byte_view data)
        {
            bytes_.append_be16(code);
            bytes_.append_be16(static_cast<uint16_t>(data.length()));
            bytes_.append(data);

            return *this;
        }

        byte_view bytes() const
        {
            return bytes_.view();
        }

        ip_datagram datagram(const ipv6_address &server, const ipv6_address &client) const
        {
            return udp_datagram_for({.source_ = server, .destination_ = client}, 0, {.source_ = DHCPV6_SERVER_PORT, .destination_ = DHCPV6_CLIENT_PORT},
                                    bytes_.view());
        }

    private:
        static constexpr uint16_t CLIENTID = 1;
        static constexpr uint16_t SERVERID = 2;
        static constexpr uint16_t IA_NA = 3;
        static constexpr uint16_t IAADDR = 5;
        static constexpr uint16_t PREFERENCE = 7;
        static constexpr uint16_t STATUS_CODE = 13;
        static constexpr uint16_t DNS_SERVERS = 23;
        static constexpr uint16_t INFORMATION_REFRESH_TIME = 32;

        byte_buffer<512> bytes_;
    };
} // namespace minimaltcpip
