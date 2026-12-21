// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "frame_classifier.h"

#include "icmpv6.h"

namespace minimaltcpip
{
    namespace
    {
        constexpr size_t ICMP_QUOTED_DATA = 8;      //  of the offending datagram, after its header (RFC 792)

        bool is_ipv6_group(const mac_address &address) noexcept
        {
            return (address[0] == 0x33) && (address[1] == 0x33);        //  RFC 2464 7
        }

        bool carries_neighbour_discovery(const minstd::optional<ipv6_upper_layer> &carried) noexcept
        {
            return carried && (carried->protocol_ == ipv6_header::PROTOCOL_ICMPV6) && (carried->bytes_[0] >= icmpv6::ROUTER_SOLICITATION) &&
                   (carried->bytes_[0] <= icmpv6::REDIRECT);
        }

        //  About a packet for us whose source is no other host's: whether it is the one message that may come from there.
        //      From no address, that is a check whether an address is free, and from one of ours, another host's claim
        //      to it (RFC 4862 5.4.2 and 5.4.4).

        bool is_about_our_address(const ipv6_header &header) noexcept
        {
            const ipv6_address &source = header.source();
            const minstd::optional<ipv6_upper_layer> carried = header.upper_layer();
            const uint8_t type = source.is_unspecified() ? icmpv6::NEIGHBOUR_SOLICITATION : icmpv6::NEIGHBOUR_ADVERTISEMENT;

            return (source.is_unspecified() || source.is_assignable_host()) && carries_neighbour_discovery(carried) && (carried->bytes_[0] == type) &&
                   !carried->fragmented_;
        }
    } // namespace


    //
    //  Factories for creating individual, mostly immutable replies follow:
    //

    immediate_reply immediate_reply::echo_reply(const ip_packet &packet, const icmp_message &request) noexcept
    {
        immediate_reply reply(reply_kind::ECHO_REPLY);

        reply.addresses_ = {.source_ = packet.destination(), .destination_ = packet.source()};
        reply.echo_ = {.type_ = (request.family() == ip_family::IPV4) ? icmp_message::ECHO_REPLY : icmpv6::ECHO_REPLY, .identifier_ = request.identifier(), .sequence_ = request.sequence()};
        reply.data_ = request.payload();

        return reply;
    }

    immediate_reply immediate_reply::icmp_error(const icmp_error_fields &error, byte_view quote) noexcept
    {
        immediate_reply reply(reply_kind::ICMP_ERROR);

        reply.error_ = error;
        reply.data_ = quote;

        return reply;
    }

    immediate_reply immediate_reply::arp_reply(const arp_packet &request) noexcept
    {
        immediate_reply reply(reply_kind::ARP_REPLY);

        reply.target_hardware_ = request.sender_hardware();
        reply.target_ = request.sender_address();

        return reply;
    }

    //  It takes the segment's acknowledgment number if it has one, else acknowledges all of it.

    immediate_reply immediate_reply::tcp_reset(const ip_packet &packet, const tcp_segment &segment) noexcept
    {
        immediate_reply reply(reply_kind::TCP_RESET);
        const tcp_ports ports = {.source_ = segment.destination_port(), .destination_ = segment.source_port()};

        reply.addresses_ = {.source_ = packet.destination(), .destination_ = packet.source()};

        if (segment.control().ack_)
        {
            reply.segment_ = {.ports_ = ports, .sequence_ = segment.acknowledgment(), .control_ = {.rst_ = true}};
        }
        else
        {
            reply.segment_ = {.ports_ = ports, .acknowledgment_ = segment.sequence() + segment.length(), .control_ = {.ack_ = true, .rst_ = true}};
        }

        return reply;
    }

    //
    //  Factories for creating immutable classifications for different conditions follow:
    //

    classification classification::drop(const counter_set &counts) noexcept
    {
        return classification(disposition::DROP, counts);
    }

    classification classification::reply(const counter_set &counts, const immediate_reply &answer) noexcept
    {
        classification decided(disposition::REPLY, counts);

        decided.reply_now_ = answer;

        return decided;
    }

    classification classification::reassemble(const counter_set &counts, const ip_fragment &fragment) noexcept
    {
        classification decided(disposition::REASSEMBLE, counts);

        decided.parsed_.fragment_ = fragment;

        return decided;
    }

    classification classification::observe_arp(const counter_set &counts, const arp_packet &packet) noexcept
    {
        classification decided(disposition::OBSERVE_ARP, counts);

        decided.parsed_.arp_ = packet;

        return decided;
    }

    classification classification::observe_redirect(const counter_set &counts, const ip_packet &packet, const icmp_message &redirect) noexcept
    {
        classification decided(disposition::OBSERVE_REDIRECT, counts);

        decided.parsed_.ip_ = packet;
        decided.parsed_.icmp_ = redirect;

        return decided;
    }

    classification classification::observe_neighbour(const counter_set &counts, const neighbour_message &message) noexcept
    {
        classification decided(disposition::OBSERVE_NEIGHBOUR, counts);

        decided.parsed_.neighbour_ = message;

        return decided;
    }

    classification classification::observe_listener_query(const counter_set &counts, const mld_query &query) noexcept
    {
        classification decided(disposition::OBSERVE_LISTENER_QUERY, counts);

        decided.parsed_.listener_query_ = query;

        return decided;
    }

    classification classification::dispatch_udp(const counter_set &counts, uint32_t binding, const ip_packet &packet,
                                                const udp_datagram &datagram, const immediate_reply &if_unclaimed) noexcept
    {
        classification decided(disposition::DISPATCH, counts);

        decided.reply_if_unclaimed_ = if_unclaimed;
        decided.key_ = dispatch_key::for_udp(datagram.destination_port(), interface_set::only(binding));
        decided.parsed_.ip_ = packet;
        decided.parsed_.udp_ = datagram;

        return decided;
    }

    classification classification::dispatch_echo(const counter_set &counts, uint32_t binding, const ip_packet &packet,
                                                 const icmp_message &echo_reply) noexcept
    {
        classification decided(disposition::DISPATCH, counts);

        decided.key_ = dispatch_key::for_echo(echo_reply.identifier(), interface_set::only(binding), echo_reply.family());
        decided.parsed_.ip_ = packet;
        decided.parsed_.icmp_ = echo_reply;

        return decided;
    }

    classification classification::dispatch_tcp(const counter_set &counts, uint32_t binding, const ip_packet &packet, const tcp_segment &segment,
                                                const minstd::optional<immediate_reply> &if_unclaimed) noexcept
    {
        classification decided(disposition::DISPATCH, counts);

        decided.reply_if_unclaimed_ = if_unclaimed;
        decided.key_ = dispatch_key::for_tcp({.local_ = {.ip_address_ = packet.destination(), .port_ = segment.destination_port()},
                                              .remote_ = {.ip_address_ = packet.source(), .port_ = segment.source_port()}},
                                             interface_set::only(binding));
        decided.parsed_.ip_ = packet;
        decided.parsed_.tcp_ = segment;

        return decided;
    }

    classification classification::dispatch_error(const counter_set &counts, const dispatch_key &key, const ip_packet &packet,
                                                  const icmp_message &error, const icmp_quote &quote) noexcept
    {
        classification decided(disposition::DISPATCH, counts);

        decided.key_ = key;
        decided.event_ = dispatch_event::ERROR;
        decided.parsed_.ip_ = packet;
        decided.parsed_.icmp_ = error;
        decided.parsed_.quote_ = quote;

        return decided;
    }

    classification frame_classifier::classify(const classify_context &context, const ethernet_frame &frame) noexcept
    {
        const ethernet_header::parse_result header = ethernet_header::parse(frame);
        counter_set counts;

        counts.add(stack_counters::FRAMES_RECEIVED);

        const bool ipv6 = header && (header->ethertype() == ethernet_header::ETHERTYPE_IPV6) && context.our_ipv6().is_on();
        const bool to_us = header && ((header->destination() == context.hardware_) || (header->destination() == ETHERNET_BROADCAST) ||
                                      (ipv6 && is_ipv6_group(header->destination())));

        if (!to_us)
        {
            return classification::drop(counts.add(stack_counters::FRAMES_NOT_FOR_US));
        }

        if (ipv6)
        {
            return classify_ipv6(context, frame, is_group_address(header->destination()), counts);
        }

        switch (header->ethertype())
        {
        case ethernet_header::ETHERTYPE_ARP:
            return classify_arp(frame, counts);

        case ethernet_header::ETHERTYPE_IPV4:
            return classify_ipv4(context, frame, header->destination() == ETHERNET_BROADCAST, counts);

        default:
            return classification::drop(counts.add(stack_counters::UNKNOWN_ETHERTYPES));
        }
    }

    classification frame_classifier::classify_arp(const ethernet_frame &frame, counter_set counts) noexcept
    {
        const arp_packet::parse_result packet = arp_packet::parse(frame);

        counts.add(stack_counters::ARP_RECEIVED);

        if (!packet)
        {
            return classification::drop(counts.add(stack_counters::ARP_MALFORMED));
        }

        return classification::observe_arp(counts, *packet);
    }

    classification frame_classifier::classify_ipv4(const classify_context &context, const ethernet_frame &frame, bool link_broadcast,
                                                   counter_set counts) noexcept
    {
        const ipv4_header::parse_result header = ipv4_header::parse(frame);

        counts.add(stack_counters::IP_RECEIVED);

        if (!header || !is_valid_source(context.configurations_, header->source()))
        {
            return classification::drop(counts.add(stack_counters::IP_MALFORMED));
        }

        //  A link-layer broadcast must carry an IP broadcast (RFC 1122 3.3.6), not our unicast address.

        if (!is_ours(context.ours(), header->destination()) || (link_broadcast && (header->destination() == context.ours().ip_address_)))
        {
            return classification::drop(counts.add(stack_counters::IP_NOT_FOR_US));
        }

        if (header->is_fragment())
        {
            return classification::reassemble(counts, *header);
        }

        return classify_datagram(context, *header, counts);
    }

    classification frame_classifier::classify_ipv6(const classify_context &context, const ethernet_frame &frame, bool to_group,
                                                   counter_set counts) noexcept
    {
        const ipv6_header::parse_result header = ipv6_header::parse(frame);

        counts.add(stack_counters::IP_RECEIVED);

        if (!header)
        {
            return classification::drop(counts.add(stack_counters::IP_MALFORMED));
        }

        //  As for IPv4, a frame to a link-layer group must carry a packet to one, not to our address.

        if (!context.our_ipv6().receives(header->destination()) || (to_group && !header->destination().is_multicast()))
        {
            return classification::drop(counts.add(stack_counters::IP_NOT_FOR_US));
        }

        //  Only now, as other hosts send packets from no address to groups we aren't in.

        if (!is_valid_source(context.ipv6_configurations_, header->source()) && !is_about_our_address(*header))
        {
            return classification::drop(counts.add(stack_counters::IP_MALFORMED));
        }

        return classify_ipv6_headers(context, *header, counts);
    }

    classification frame_classifier::classify_ipv6_packet(const classify_context &context, const ipv6_header &header, counter_set counts) noexcept
    {
        if (carries_neighbour_discovery(header.upper_layer()))
        {
            return classification::drop(counts.add(stack_counters::ICMP_RECEIVED).add(stack_counters::ICMP_MALFORMED));
        }

        return classify_ipv6_headers(context, header, counts);
    }

    classification frame_classifier::classify_ipv6_headers(const classify_context &context, const ipv6_header &header, counter_set counts) noexcept
    {
        const ipv6_packet::parse_result packet = ipv6_packet::parse(header);

        if (packet)
        {
            return packet->fragment() ? classification::reassemble(counts, *packet) : classify_datagram(context, *packet, counts);
        }

        if (packet.result_code() == ipv6_packet::parse_result_code::NOTHING_CARRIED)
        {
            return classification::drop(counts);
        }

        const minstd::optional<ipv6_parameter_problem> problem = packet.error_info();
        const bool unknown_protocol = problem && (problem->code_ == ipv6_problem_code::NEXT_HEADER);

        counts.add(unknown_protocol ? stack_counters::IP_UNKNOWN_PROTOCOLS : stack_counters::IP_MALFORMED);

        if (!problem)
        {
            return classification::drop(counts);
        }

        return classification::reply(counts, immediate_reply::icmp_error({.type_ = icmpv6::PARAMETER_PROBLEM,
                                                                          .code_ = static_cast<uint8_t>(problem->code_),
                                                                          .parameter_ = problem->pointer_},
                                                                         header.bytes()));
    }

    classification frame_classifier::classify_datagram(const classify_context &context, const ip_packet &packet, counter_set counts) noexcept
    {
        //  Each family's own, so ICMPv6 over IPv4 is an unknown protocol.

        const bool ipv6 = (packet.endpoints().family() == ip_family::IPV6);

        if (packet.protocol() == (ipv6 ? ipv6_header::PROTOCOL_ICMPV6 : ipv4_header::PROTOCOL_ICMP))
        {
            return classify_icmp(context, packet, counts);
        }

        switch (packet.protocol())
        {
        case ipv4_header::PROTOCOL_UDP:
            return classify_udp(context, packet, counts);

        case ipv4_header::PROTOCOL_TCP:
            return classify_tcp(context, packet, counts);

        default:
            return classification::reply(counts.add(stack_counters::IP_UNKNOWN_PROTOCOLS), protocol_unreachable(packet));
        }
    }

    classification frame_classifier::classify_icmp(const classify_context &context, const ip_packet &packet, counter_set counts) noexcept
    {
        const icmp_message::parse_result message = icmp_message::parse(packet);

        counts.add(stack_counters::ICMP_RECEIVED);

        if (!message)
        {
            return classification::drop(counts.add(stack_counters::ICMP_MALFORMED));
        }

        if (message->family() == ip_family::IPV6)
        {
            return classify_icmpv6(context, packet, *message, counts);
        }

        switch (message->type())
        {
        case icmp_message::ECHO_REQUEST:
            return classify_echo_request(context, packet, *message, counts);

        case icmp_message::ECHO_REPLY:
            return classification::dispatch_echo(counts, context.binding_, packet, *message);

        case icmp_message::REDIRECT:
            return classification::observe_redirect(counts, packet, *message);

        case icmp_message::DESTINATION_UNREACHABLE:
        case icmp_message::TIME_EXCEEDED:
        case icmp_message::PARAMETER_PROBLEM:
            return classify_icmp_error(context, packet, *message, counts);

        default:
            return classification::drop(counts);
        }
    }

    classification frame_classifier::classify_icmpv6(const classify_context &context, const ip_packet &packet, const icmp_message &message,
                                                     counter_set counts) noexcept
    {
        switch (message.type())
        {
        case icmpv6::ECHO_REQUEST:
            return classify_echo_request(context, packet, message, counts);

        case icmpv6::ECHO_REPLY:
            return classification::dispatch_echo(counts, context.binding_, packet, message);

        case icmpv6::DESTINATION_UNREACHABLE:
        case icmpv6::PACKET_TOO_BIG:
        case icmpv6::TIME_EXCEEDED:
        case icmpv6::PARAMETER_PROBLEM:
            return classify_icmp_error(context, packet, message, counts);

        case icmpv6::LISTENER_QUERY:
            if (const mld_query::parse_result query = mld_query::parse(packet, message))
            {
                return classification::observe_listener_query(counts, *query);
            }

            return classification::drop(counts.add(stack_counters::ICMP_MALFORMED));

        default:
            break;
        }

        const neighbour_message::parse_result neighbour = neighbour_message::parse(packet, message);

        if (neighbour)
        {
            return classification::observe_neighbour(counts, *neighbour);
        }

        return classification::drop((neighbour.error() == neighbour_message::parse_result_code::OTHER_TYPE) ? counts
                                                                                                           : counts.add(stack_counters::ICMP_MALFORMED));
    }

    classification frame_classifier::classify_echo_request(const classify_context &context, const ip_packet &packet,
                                                           const icmp_message &request, counter_set counts) noexcept
    {
        const ip_family family = packet.endpoints().family();
        const size_t length = icmp_message::HEADER_SIZE + request.payload().length();
        const uint32_t mtu = (family == ip_family::IPV4) ? context.mtu_ : context.ipv6_mtu_;

        //  Not to a broadcast or a group: a whole subnet answering one ping is an amplifier.

        if (!context.is_our_address(packet.destination()) || (length > ip_datagram::max_contents(family)))
        {
            return classification::drop(counts);
        }

        //  A reply carries all of the request's data (RFC 1122 3.2.2.6), or isn't sent.

        if (length + ip_datagram::header_size(family) > mtu)
        {
            return classification::drop(counts.add(stack_counters::IP_OVER_MTU));
        }

        return classification::reply(counts.add(stack_counters::ICMP_ECHOES_ANSWERED), immediate_reply::echo_reply(packet, request));
    }

    //  The key comes from the quote, which is what we sent, and not from the error's own addresses.

    classification frame_classifier::classify_icmp_error(const classify_context &context, const ip_packet &packet,
                                                         const icmp_message &error, counter_set counts) noexcept
    {
        const icmp_quote::parse_result quote = icmp_quote::parse(error);

        counts.add(stack_counters::ICMP_ERRORS_RECEIVED);

        if (!quote || !context.is_our_address(quote->source()))
        {
            return classification::drop(counts);
        }

        if (quote->protocol() == ipv4_header::PROTOCOL_UDP)
        {
            return classification::dispatch_error(counts, dispatch_key::for_udp(quote->source_port(), interface_set::only(context.binding_)), packet, error, *quote);
        }

        if (quote->echo_request())
        {
            return classification::dispatch_error(counts, dispatch_key::for_echo(quote->identifier(), interface_set::only(context.binding_), error.family()), packet, error, *quote);
        }

        if (quote->protocol() == ipv4_header::PROTOCOL_TCP)
        {
            const tcp_endpoints connection = {.local_ = {.ip_address_ = quote->source(), .port_ = quote->tcp_source_port()},
                                              .remote_ = {.ip_address_ = quote->destination(), .port_ = quote->tcp_destination_port()}};

            return classification::dispatch_error(counts, dispatch_key::for_tcp(connection, interface_set::only(context.binding_)), packet, error, *quote);
        }

        return classification::drop(counts);
    }

    classification frame_classifier::classify_udp(const classify_context &context, const ip_packet &packet, counter_set counts) noexcept
    {
        const udp_datagram::parse_result datagram = udp_datagram::parse(packet);

        counts.add(stack_counters::UDP_RECEIVED);

        if (!datagram)
        {
            return classification::drop(counts.add(stack_counters::UDP_MALFORMED));
        }

        return classification::dispatch_udp(counts, context.binding_, packet, *datagram, port_unreachable(packet));
    }

    //  One that nothing takes is answered as RFC 9293 3.10.7.1 says for the CLOSED state.

    classification frame_classifier::classify_tcp(const classify_context &context, const ip_packet &packet, counter_set counts) noexcept
    {
        const tcp_segment::parse_result segment = tcp_segment::parse(packet);

        counts.add(stack_counters::TCP_RECEIVED);

        if (!segment)
        {
            return classification::drop(counts.add(stack_counters::TCP_MALFORMED));
        }

        //  A segment sent to a broadcast or a group is dropped (RFC 9293 MUST-57), and a RST is never answered.

        if (!context.is_our_address(packet.destination()))
        {
            return classification::drop(counts);
        }

        const minstd::optional<immediate_reply> reset =
            segment->control().rst_ ? minstd::nullopt : minstd::optional<immediate_reply>(immediate_reply::tcp_reset(packet, *segment));

        return classification::dispatch_tcp(counts, context.binding_, packet, *segment, reset);
    }

    //
    //  Other method implementations
    //

    arp_decision frame_classifier::decide_arp(const interface_configuration &ours, const arp_packet &packet) noexcept
    {
        //  With no address there is nothing to answer, and nobody to resolve.

        if (ours.ip_address_.is_unspecified())
        {
            return {};
        }

        const bool from_one_host = !is_group_address(packet.sender_hardware());
        const bool for_us = (packet.target_address() == ours.ip_address_);

        //  Only a host we could send to directly: on the subnet, or the gateway, which a /32 has off it.  A probe (sender
        //      0.0.0.0) and a claim on our own address teach nothing.

        const bool is_next_hop = packet.sender_address().is_another_host_from(ours.ip_address_, ours.prefix_length_) &&
                                 (packet.sender_address().in_subnet(ours.ip_address_, ours.prefix_length_) || (packet.sender_address() == ours.gateway_ip_address_));
        const bool learn = is_next_hop && from_one_host;

        if (for_us && (packet.operation() == arp_packet::REQUEST) && from_one_host)
        {
            return {.learn_ = learn, .for_us_ = for_us, .reply_ = immediate_reply::arp_reply(packet)};
        }

        return {.learn_ = learn, .for_us_ = for_us, .reply_ = minstd::nullopt};
    }

    bool frame_classifier::is_ours(const interface_configuration &ours, ipv4_address destination) noexcept
    {
        if (ours.ip_address_.is_unspecified())
        {
            return destination.is_broadcast();
        }

        return (destination == ours.ip_address_) || destination.is_broadcast() ||
               destination.is_subnet_broadcast_of(ours.ip_address_, ours.prefix_length_);
    }

    bool frame_classifier::is_valid_source(const interface_configurations &configurations, ipv4_address source) noexcept
    {
        if (!source.is_assignable_host())
        {
            return false;
        }

        for (const interface_configuration &configuration : configurations)
        {
            if (configuration.ip_address_.is_unspecified())
            {
                continue;
            }

            if (!source.is_another_host_from(configuration.ip_address_, configuration.prefix_length_))
            {
                return false;
            }
        }

        return true;
    }

    bool frame_classifier::is_valid_source(const ipv6_configurations &configurations, const ipv6_address &source) noexcept
    {
        if (!source.is_assignable_host())
        {
            return false;
        }

        for (const ipv6_configuration &configuration : configurations)
        {
            if (configuration.has(source))
            {
                return false;
            }
        }

        return true;
    }

    //  IPv4's only: an IPv6 packet of a protocol we don't have is a parameter problem, found before this.

    immediate_reply frame_classifier::protocol_unreachable(const ip_packet &packet) noexcept
    {
        return immediate_reply::icmp_error({.type_ = icmp_message::DESTINATION_UNREACHABLE, .code_ = icmp_message::CODE_PROTOCOL_UNREACHABLE},
                                           packet.bytes().first(packet.header_length() + ICMP_QUOTED_DATA));
    }

    immediate_reply frame_classifier::port_unreachable(const ip_packet &packet) noexcept
    {
        if (packet.endpoints().family() == ip_family::IPV6)
        {
            return immediate_reply::icmp_error({.type_ = icmpv6::DESTINATION_UNREACHABLE, .code_ = icmpv6::CODE_PORT_UNREACHABLE},
                                               packet.bytes());
        }

        return immediate_reply::icmp_error({.type_ = icmp_message::DESTINATION_UNREACHABLE, .code_ = icmp_message::CODE_PORT_UNREACHABLE},
                                           packet.bytes().first(packet.header_length() + ICMP_QUOTED_DATA));
    }
} // namespace minimaltcpip
