// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include "cpputest_support.h"

#include <stdint.h>

#include <optional>

#include "arp.h"
#include "arp_test_access.h"
#include "ethernet.h"
#include "icmp.h"
#include "icmp_error_kind.h"
#include "icmpv6.h"
#include "interface_group.h"
#include "ip_address.h"
#include "ip_datagram.h"
#include "ip_packet.h"
#include "ipv4.h"
#include "ipv6.h"
#include "mac_address.h"
#include "neighbour_messages.h"
#include "network_stack.h"
#include "stack_test_support.h"
#include "tcp.h"

//  A test of what both families do, run once for each.  GROUP is a fixture constructed from an ip_family; IPv6's run is in
//      the group GROUPIpv6:
//
//      TEST_EACH_FAMILY(TcpStackTests, BytesFlowBothWays)
//      {
//          ...
//      }

#define TEST_FAMILY_INSTALL(GROUP, NAME, FAMILY, SUFFIX)                                                              \
    class GROUP##_##NAME##_##FAMILY##_Shell : public UtestShell                                                       \
    {                                                                                                                 \
        Utest *createTest() override                                                                                  \
        {                                                                                                             \
            return new GROUP##_##NAME##_Test(ip_family::FAMILY);                                                      \
        }                                                                                                             \
    } GROUP##_##NAME##_##FAMILY##_shell;                                                                              \
    TestInstaller GROUP##_##NAME##_##FAMILY##_installer(GROUP##_##NAME##_##FAMILY##_shell, #GROUP SUFFIX, #NAME, __FILE__, __LINE__);

#define TEST_FAMILY_BODY(GROUP, NAME)                                                                                 \
    class GROUP##_##NAME##_Test : public GROUP                                                                        \
    {                                                                                                                 \
    public:                                                                                                           \
        using GROUP::GROUP;                                                                                           \
        void testBody() override;                                                                                     \
    };

#define TEST_EACH_FAMILY(GROUP, NAME)                                                                                 \
    TEST_FAMILY_BODY(GROUP, NAME)                                                                                     \
    TEST_FAMILY_INSTALL(GROUP, NAME, IPV4, "")                                                                        \
    TEST_FAMILY_INSTALL(GROUP, NAME, IPV6, "Ipv6")                                                                    \
    void GROUP##_##NAME##_Test::testBody()

//  One of what only IPv4 has, in the same fixture.

#define TEST_IPV4_ONLY(GROUP, NAME)                                                                                   \
    TEST_FAMILY_BODY(GROUP, NAME)                                                                                     \
    TEST_FAMILY_INSTALL(GROUP, NAME, IPV4, "")                                                                        \
    void GROUP##_##NAME##_Test::testBody()

namespace minimaltcpip
{
    //  10.0.2.host or 2001:db8:2::host, all on one link.

    inline ip_address host_address(ip_family family, uint8_t host)
    {
        return (family == ip_family::IPV4) ? ip_address(ipv4_address(10, 0, 2, host)) : ip_address(ipv6_address(0x2001, 0xDB8, 2, 0, 0, 0, 0, host));
    }

    //  On no link of theirs.

    inline ip_address remote_address(ip_family family)
    {
        return (family == ip_family::IPV4) ? ip_address(ipv4_address(198, 51, 100, 7)) : ip_address(ipv6_address(0x2001, 0xDB8, 0xFF, 0, 0, 0, 0, 7));
    }

    //  'device' attached and given 'address' alone, without a router; has_address() once its check is over.

    template <typename DEVICE>
    attached_interface attach_host(network_stack &stack, DEVICE &device, const ip_address &address)
    {
        if (const minstd::optional<ipv4_address> ipv4 = address.as_ipv4())
        {
            return attach_static(stack, device, {.ip_address_ = *ipv4, .prefix_length_ = 24});
        }

        network_stack::attach_result attached = attach(stack, device);

        CHECK_TRUE(attached.has_value());
        CHECK_TRUE(attached->start_ipv6({.autoconfigure_ = false, .address_ = ipv6_prefix{.ip_address_ = *address.as_ipv6(), .length_ = 64}}).has_value());

        return minstd::move(*attached);
    }

    inline bool has_address(const attached_interface &bound, ip_family family)
    {
        if (family == ip_family::IPV6)
        {
            return bound.progress().ipv6_ == network_stack::ipv6_state::GLOBAL;
        }

        const attached_interface::address_status_result status = bound.address_status();

        return status && (*status == network_stack::address_state::IN_USE);
    }

    //  The IP packet in 'frame', if it holds one.  Valid while the frame is.

    inline minstd::optional<ip_packet> packet_in(const ethernet_frame &frame)
    {
        if (const ipv4_header::parse_result ipv4 = ipv4_header::parse(frame))
        {
            return ip_packet(*ipv4);
        }

        const ipv6_header::parse_result header = ipv6_header::parse(frame);

        if (!header)
        {
            return minstd::nullopt;
        }

        const ipv6_packet::parse_result ipv6 = ipv6_packet::parse(*header);

        return ipv6 ? minstd::optional<ip_packet>(ip_packet(*ipv6)) : minstd::nullopt;
    }

    inline bool holds_tcp(const ethernet_frame &frame)
    {
        const minstd::optional<ip_packet> packet = packet_in(frame);

        return packet && (packet->protocol() == ipv4_header::PROTOCOL_TCP);
    }

    //  The TCP segment in 'frame', if it holds one that is well formed.

    inline minstd::optional<tcp_segment> segment_in(const ethernet_frame &frame)
    {
        if (!holds_tcp(frame))
        {
            return minstd::nullopt;
        }

        const tcp_segment::parse_result segment = tcp_segment::parse(*packet_in(frame));

        return segment ? minstd::optional<tcp_segment>(*segment) : minstd::nullopt;
    }

    struct reported_error
    {
        icmp_error_kind kind_;
        uint32_t mtu_ = 0;                  //  for PACKET_TOO_BIG
    };

    //  'reporter''s error about the packet in 'original', to its sender, as its family says it.

    inline ip_datagram error_about(const ethernet_frame &original, const reported_error &error, const ip_address &reporter)
    {
        const ip_packet packet = packet_in(original).value();

        if (const minstd::optional<ipv4_address> source = reporter.as_ipv4())
        {
            const uint8_t code = (error.kind_ == icmp_error_kind::PROTOCOL_UNREACHABLE) ? icmp_message::CODE_PROTOCOL_UNREACHABLE
                                 : (error.kind_ == icmp_error_kind::PORT_UNREACHABLE)   ? icmp_message::CODE_PORT_UNREACHABLE
                                 : (error.kind_ == icmp_error_kind::PACKET_TOO_BIG)     ? icmp_message::CODE_FRAGMENTATION_NEEDED
                                                                                        : 0;

            return icmp_error_datagram_for({.source_ = *source, .destination_ = *packet.source().as_ipv4()}, 78,
                                           {.type_ = (error.kind_ == icmp_error_kind::TIME_EXCEEDED) ? icmp_message::TIME_EXCEEDED : icmp_message::DESTINATION_UNREACHABLE,
                                            .code_ = code,
                                            .parameter_ = error.mtu_},
                                           packet.bytes().first(ipv4_header::SIZE + icmp_message::HEADER_SIZE));
        }

        const uint8_t type = (error.kind_ == icmp_error_kind::TIME_EXCEEDED)    ? icmpv6::TIME_EXCEEDED
                             : (error.kind_ == icmp_error_kind::PACKET_TOO_BIG) ? icmpv6::PACKET_TOO_BIG
                                                                                : icmpv6::DESTINATION_UNREACHABLE;

        return icmpv6_error_datagram_for({.source_ = *reporter.as_ipv6(), .destination_ = *packet.source().as_ipv6()},
                                         {.type_ = type,
                                          .code_ = (error.kind_ == icmp_error_kind::PORT_UNREACHABLE) ? icmpv6::CODE_PORT_UNREACHABLE : uint8_t(0),
                                          .parameter_ = error.mtu_},
                                         packet.bytes());
    }

    //  Whose hardware address 'frame' asks for, if it asks: ARP's question or a neighbour solicitation.

    inline minstd::optional<ip_address> asked_for(const ethernet_frame &frame)
    {
        if (const arp_packet::parse_result arp = arp_packet::parse(frame))
        {
            return (arp->operation() == arp_packet_test_access::REQUEST) ? minstd::optional<ip_address>(arp->target_address()) : minstd::nullopt;
        }

        const minstd::optional<ip_packet> packet = packet_in(frame);

        if (!packet || (packet->protocol() != ipv6_header::PROTOCOL_ICMPV6) || (packet->payload()[0] != icmpv6::NEIGHBOUR_SOLICITATION))
        {
            return minstd::nullopt;
        }

        return ip_address(neighbour_message::parse(*packet, *icmp_message::parse(*packet))->solicitation()->target_);
    }

    struct known_host
    {
        mac_address hardware_;
        ip_address address_;
    };

    //  'from' asking for the hardware address of 'to', who learns from it where 'from' is.

    inline ethernet_frame question(const known_host &from, const known_host &to)
    {
        if (from.address_.family() == ip_family::IPV4)
        {
            return arp_packet{arp_packet_test_access::REQUEST, {.sender_mac_address_ = from.hardware_, .sender_ip_address_ = *from.address_.as_ipv4(), .target_mac_address_ = mac_address(), .target_ip_address_ = *to.address_.as_ipv4()}}.to_frame();
        }

        return neighbour_solicitation_datagram_for({.source_ = *from.address_.as_ipv6(), .target_ = *to.address_.as_ipv6(), .source_hardware_ = from.hardware_}, *to.address_.as_ipv6())
            .to_frame({.source_ = from.hardware_, .destination_ = to.hardware_});
    }
} // namespace minimaltcpip
