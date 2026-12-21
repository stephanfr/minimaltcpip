// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include <array>
#include <optional>

#include "arp.h"
#include "ethernet.h"
#include "frame_dispatcher.h"
#include "icmp.h"
#include "interface_configuration.h"
#include "ip_datagram.h"
#include "ip_endpoints.h"
#include "ip_fragment.h"
#include "ip_packet.h"
#include "ipv4.h"
#include "ipv6.h"
#include "ipv6_configuration.h"
#include "mld_messages.h"
#include "neighbour_messages.h"
#include "network_stack_limits.h"
#include "stack_counters.h"
#include "tcp.h"
#include "udp.h"

namespace minimaltcpip
{
    //  By binding.  One with no interface has no address.

    using interface_configurations = minstd::array<interface_configuration, network_stack_limits::MAX_NETWORK_INTERFACE_BINDINGS>;

    //  What the classifier knows besides the frame.

    struct classify_context
    {
        const uint32_t                         binding_ = 0;          //  the frame's
        const mac_address                      hardware_;
        const uint32_t                         mtu_;
        const interface_configurations         configurations_;
        const ipv6_configurations              &ipv6_configurations_ = NO_IPV6;        //  too large to copy for each frame
        const uint32_t                         ipv6_mtu_ = ipv6_header::MINIMUM_MTU;

        //  A binding past the table has no address.

        const interface_configuration &ours() const noexcept
        {
            static constexpr interface_configuration NONE{};

            return (binding_ < configurations_.size()) ? configurations_[binding_] : NONE;
        }

        const ipv6_configuration &our_ipv6() const noexcept
        {
            static constexpr ipv6_configuration NONE{};

            return (binding_ < ipv6_configurations_.size()) ? ipv6_configurations_[binding_] : NONE;
        }

        //  An address of the frame's interface, and not a broadcast or a group.

        bool is_our_address( const ip_address &address ) const noexcept
        {
            const minstd::optional<ipv6_address> ipv6 = address.as_ipv6();

            return ipv6 ? our_ipv6().has(*ipv6) : (address == ours().ip_address_);
        }
    };

    enum class disposition : uint32_t
    {
        DROP = 0,
        REPLY,                      //  answer at once, with no state
        REASSEMBLE,
        OBSERVE_ARP,                //  for the parts of the stack that act on ARP, which own no key
        OBSERVE_REDIRECT,           //  for the route cache, which owns no key
        OBSERVE_NEIGHBOUR,          //  for the parts of the stack that act on Neighbour Discovery, IPv6's redirects included
        OBSERVE_LISTENER_QUERY,     //  for the part of the stack that reports the groups we are in
        DISPATCH,                   //  for whoever owns the key
    };

    enum class dispatch_event : uint32_t
    {
        DATA = 0,                   //  a UDP datagram, or an echo reply
        ERROR,                      //  an ICMP error quoting what the owner sent
    };

    //  An answer built from the packet alone.  It borrows data() from the packet.

    class immediate_reply
    {
    public:

        enum class reply_kind : uint32_t
        {
            ECHO_REPLY = 0,
            ICMP_ERROR,
            ARP_REPLY,
            TCP_RESET,
        };

        static immediate_reply      echo_reply( const ip_packet             &packet,
                                                const icmp_message          &request ) noexcept;

        //  Of the family of what it quotes: an IPv6 packet, whole, or the start of an IPv4 one.

        static immediate_reply      icmp_error( const icmp_error_fields     &error,
                                                byte_view                   quote ) noexcept;

        static immediate_reply      arp_reply( const arp_packet             &request ) noexcept;

        //  The RST RFC 9293 3.10.7.1 answers a segment with when no connection takes it.  Not for a RST, which is never
        //      answered.

        static immediate_reply      tcp_reset( const ip_packet              &packet,
                                               const tcp_segment            &segment ) noexcept;

        reply_kind kind() const noexcept
        {
            return kind_;
        }

        //  ECHO_REPLY and TCP_RESET

        const ip_endpoints &addresses() const noexcept
        {
            return addresses_;
        }

        //  ECHO_REPLY

        const icmp_echo_fields &echo() const noexcept
        {
            return echo_;
        }

        //  ICMP_ERROR

        const icmp_error_fields &error() const noexcept
        {
            return error_;
        }

        //  ECHO_REPLY's payload, or ICMP_ERROR's quote

        byte_view data() const noexcept
        {
            return data_;
        }

        //  ARP_REPLY

        const mac_address &target_hardware() const noexcept
        {
            return target_hardware_;
        }

        //  ARP_REPLY

        ipv4_address target() const noexcept
        {
            return target_;
        }

        //  TCP_RESET

        const tcp_segment_fields &segment() const noexcept
        {
            return segment_;
        }

    private:

        reply_kind               kind_;
        ip_endpoints             addresses_{};
        icmp_echo_fields         echo_{};
        icmp_error_fields        error_{};
        byte_view                data_;
        mac_address              target_hardware_;
        ipv4_address             target_;
        tcp_segment_fields       segment_{};

        explicit immediate_reply( reply_kind kind ) noexcept
            : kind_(kind)
        {
        }
    };

    //  The headers that whoever acts on a decision needs.  They borrow from the packet.

    struct parsed_packet
    {
        minstd::optional<arp_packet>         arp_;
        minstd::optional<ip_fragment>        fragment_;
        minstd::optional<ip_packet>          ip_;
        minstd::optional<icmp_message>       icmp_;
        minstd::optional<icmp_quote>         quote_;
        minstd::optional<neighbour_message>  neighbour_;
        minstd::optional<mld_query>          listener_query_;
        minstd::optional<udp_datagram>       udp_;
        minstd::optional<tcp_segment>        tcp_;
    };

    //  What to do with a frame or datagram, and what to count.  Each factory takes everything its action needs, and sets
    //      nothing else.  A classification borrows from the packet, so it must not outlive it.

    class classification
    {
    public:

        static classification       drop( const counter_set                 &counts ) noexcept;

        static classification       reply( const counter_set                &counts,
                                           const immediate_reply            &answer ) noexcept;

        static classification       reassemble( const counter_set           &counts,
                                                const ip_fragment           &fragment ) noexcept;

        static classification       observe_arp( const counter_set          &counts,
                                                 const arp_packet           &packet ) noexcept;

        static classification       observe_redirect( const counter_set     &counts,
                                                      const ip_packet       &packet,
                                                      const icmp_message    &redirect ) noexcept;

        static classification       observe_neighbour( const counter_set    &counts,
                                                       const neighbour_message &message ) noexcept;

        static classification       observe_listener_query( const counter_set   &counts,
                                                            const mld_query     &query ) noexcept;

        //  These three make the key, which always names the interface.

        static classification       dispatch_udp( const counter_set         &counts,
                                                  uint32_t                  binding,
                                                  const ip_packet           &packet,
                                                  const udp_datagram        &datagram,
                                                  const immediate_reply     &if_unclaimed ) noexcept;

        static classification       dispatch_echo( const counter_set        &counts,
                                                   uint32_t                 binding,
                                                   const ip_packet          &packet,
                                                   const icmp_message       &echo_reply ) noexcept;

        static classification       dispatch_tcp( const counter_set                         &counts,
                                                  uint32_t                                  binding,
                                                  const ip_packet                           &packet,
                                                  const tcp_segment                         &segment,
                                                  const minstd::optional<immediate_reply>   &if_unclaimed ) noexcept;

        //  The key is that of whoever sent what the error quotes.

        static classification       dispatch_error( const counter_set       &counts,
                                                    const dispatch_key      &key,
                                                    const ip_packet         &packet,
                                                    const icmp_message      &error,
                                                    const icmp_quote        &quote ) noexcept;

        disposition action() const noexcept
        {
            return action_;
        }

        const counter_set &counts() const noexcept
        {
            return counts_;
        }

        //  REPLY

        const minstd::optional<immediate_reply> &reply_now() const noexcept
        {
            return reply_now_;
        }

        //  DISPATCH, for a UDP datagram or a TCP segment that isn't a RST: sent when no owner takes it.

        const minstd::optional<immediate_reply> &reply_if_unclaimed() const noexcept
        {
            return reply_if_unclaimed_;
        }

        //  DISPATCH

        const dispatch_key &key() const noexcept
        {
            return key_;
        }

        //  DISPATCH

        dispatch_event event() const noexcept
        {
            return event_;
        }

        //  Empty for DROP and REPLY.

        const parsed_packet &parsed() const noexcept
        {
            return parsed_;
        }

    private:

        disposition                             action_;
        counter_set                             counts_;
        minstd::optional<immediate_reply>       reply_now_;
        minstd::optional<immediate_reply>       reply_if_unclaimed_;
        dispatch_key                            key_;
        dispatch_event                          event_ = dispatch_event::DATA;
        parsed_packet                           parsed_;

        classification( disposition action, const counter_set &counts ) noexcept
            : action_(action),
              counts_(counts)
        {}
    };

    struct arp_decision
    {
        const bool                                    learn_ = false;
        const bool                                    for_us_ = false;
        const minstd::optional<immediate_reply>       reply_;
    };

    //  Decides what to do with a frame from the frame and the addresses in use, and changes nothing.  Counters that
    //      depend on state (sends, rate limits, reassembly) are left to whoever acts on the decision.

    class frame_classifier
    {
    public:

        static classification       classify( const classify_context                &context,
                                              const ethernet_frame                  &frame ) noexcept;

        //  Each of these adds to 'counts', which holds what was counted on the way to it.  Called directly, none of the
        //      first three counts FRAMES_RECEIVED.

        static classification       classify_arp( const ethernet_frame              &frame,
                                                  counter_set                       counts = counter_set() ) noexcept;

        static classification       classify_ipv4( const classify_context           &context,
                                                   const ethernet_frame             &frame,
                                                   bool                             link_broadcast,
                                                   counter_set                      counts = counter_set() ) noexcept;

        //  'to_group' is whether the frame was sent to a link-layer group.

        static classification       classify_ipv6( const classify_context           &context,
                                                   const ethernet_frame             &frame,
                                                   bool                             to_group,
                                                   counter_set                      counts = counter_set() ) noexcept;

        //  A reassembled packet, which is never a fragment again.  Neighbour Discovery never sends a fragment, so a
        //      message of its own here is malformed (RFC 6980).  Doesn't count IP_RECEIVED.

        static classification       classify_ipv6_packet( const classify_context    &context,
                                                          const ipv6_header         &header,
                                                          counter_set               counts = counter_set() ) noexcept;

        //  A datagram already accepted, whole or reassembled.  Doesn't count IP_RECEIVED.

        static classification       classify_datagram( const classify_context       &context,
                                                       const ip_packet              &packet,
                                                       counter_set                  counts = counter_set() ) noexcept;

        //  Separate from classify_arp() because the DHCP client and the address claim see the packet first, and either
        //      can give up the address: call it after them, with the configuration they left.

        static arp_decision         decide_arp( const interface_configuration       &ours,
                                                const arp_packet                    &packet ) noexcept;

        //  Without an address yet, only the limited broadcast reaches us: DHCP's servers broadcast to a client that asks.

        static bool                 is_ours( const interface_configuration          &ours,
                                             ipv4_address                           destination ) noexcept;

        //  A broadcast, network or loopback source, or one of ours, is forged or looped: an answer to it would go to a
        //      whole subnet, or back to us.

        static bool                 is_valid_source( const interface_configurations &configurations, ipv4_address source ) noexcept;

        //  The same for IPv6.  One of ours not yet usable may be another host's, so it is valid.

        static bool                 is_valid_source( const ipv6_configurations &configurations, const ipv6_address &source ) noexcept;

    private:

        //  A packet already accepted.

        static classification       classify_ipv6_headers( const classify_context   &context,
                                                           const ipv6_header        &header,
                                                           counter_set              counts ) noexcept;

        static classification       classify_icmp( const classify_context           &context,
                                                   const ip_packet                  &packet,
                                                   counter_set                      counts ) noexcept;

        static classification       classify_icmpv6( const classify_context         &context,
                                                     const ip_packet                &packet,
                                                     const icmp_message             &message,
                                                     counter_set                    counts ) noexcept;

        static classification       classify_echo_request( const classify_context   &context,
                                                           const ip_packet          &packet,
                                                           const icmp_message       &request,
                                                           counter_set              counts ) noexcept;

        static classification       classify_icmp_error( const classify_context     &context,
                                                         const ip_packet            &packet,
                                                         const icmp_message         &error,
                                                         counter_set                counts ) noexcept;

        static classification       classify_udp( const classify_context            &context,
                                                  const ip_packet                   &packet,
                                                  counter_set                       counts ) noexcept;

        static classification       classify_tcp( const classify_context            &context,
                                                  const ip_packet                   &packet,
                                                  counter_set                       counts ) noexcept;

        static immediate_reply      protocol_unreachable( const ip_packet           &packet ) noexcept;

        static immediate_reply      port_unreachable( const ip_packet               &packet ) noexcept;
    };
} // namespace minimaltcpip
