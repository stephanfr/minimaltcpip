// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "net/network_stack.h"

#include <array>

namespace
{
    constexpr uint32_t MIN_PREFIX = 1;
    constexpr uint32_t MAX_PREFIX = 32;
    constexpr size_t ICMP_QUOTED_DATA = 8;      //  of the offending datagram, after its header (RFC 792)

    //  What an echo request carries: byte i is i, cut to the requested length.

    struct echo_data
    {
        minstd::array<uint8_t, network_stack::MAX_ECHO_PAYLOAD> bytes_;

        constexpr echo_data() noexcept
            : bytes_()
        {
            for (size_t i = 0; i < network_stack::MAX_ECHO_PAYLOAD; i++)
            {
                bytes_[i] = static_cast<uint8_t>(i);
            }
        }
    };

    constexpr echo_data ECHO_DATA;

    bool is_unicast(ipv4_address address)
    {
        return !address.is_unspecified() && !address.is_broadcast() && !address.is_multicast();
    }
} // namespace

static_assert(dhcp_message::MAX_SIZE <= network_stack::MAX_UDP_PAYLOAD);
static_assert(dns_query::MAX_SIZE <= network_stack::MAX_UDP_PAYLOAD);

network_stack::network_stack()
{
    //  No socket gets the DHCP client's port.  On an interface whose client runs, start_dhcp() binds it to the client.

    dispatcher_.bind(dispatch_key::for_udp(DHCP_CLIENT_PORT), control_block_id());
}

void network_stack::seed(uint64_t seed)
{
    random_ = (seed != 0) ? seed : 0x9E3779B97F4A7C15ULL;
}

//  xorshift64*: what must be hard to guess takes its high bits, as each low bit of the product shows a low bit of the
//      state.

uint64_t network_stack::random()
{

    random_ ^= random_ >> 12;
    random_ ^= random_ << 25;
    random_ ^= random_ >> 27;

    return random_ * 2685821657736338717ULL;
}

network_stack::index_result network_stack::find(const network_interface &interface) const
{
    for (uint32_t i = 0; i < MAX_BINDINGS; i++)
    {
        if (bindings_[i].bound() && (&bindings_[i].nic() == &interface))
        {
            return i;
        }
    }

    return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
}

//  The interface's binding, or a free one for it, emptied of what it held.
//      This fails if the table is full.

network_stack::index_result network_stack::claim(network_interface &interface)
{
    index_result index = find(interface);

    for (uint32_t i = 0; !index && (i < MAX_BINDINGS); i++)
    {
        if (!bindings_[i].bound())
        {
            index = i;
        }
    }

    if (!index)
    {
        return index;
    }

    forget_link_state(*index);
    dispatcher_.unbind(binding_id(*index));

    binding_record &binding = bindings_[*index];

    binding.interface_ = minstd::reference_wrapper<network_interface>(interface);
    binding.config_ = configuration();
    binding.requested_ = configuration();
    binding.claim_.stop();
    binding.dhcp_.stop();
    binding.link_ups_ = interface.link_ups();
    binding.generation_ = next_generation(binding.generation_);

    return index;
}

bool network_stack::bind(network_interface &interface, const configuration &configuration, uint64_t now_ms)
{
    if (!is_unicast(configuration.ip_address_) || (configuration.prefix_length_ < MIN_PREFIX) || (configuration.prefix_length_ > MAX_PREFIX) ||
        configuration.ip_address_.is_network_or_broadcast_of(configuration.ip_address_, configuration.prefix_length_) ||
        (!configuration.gateway_ip_address_.is_unspecified() &&
         (!is_unicast(configuration.gateway_ip_address_) || !configuration.gateway_ip_address_.is_gateway_for(configuration.ip_address_, configuration.prefix_length_))) ||
        (!configuration.dns_server_ip_address_.is_unspecified() && !is_unicast(configuration.dns_server_ip_address_)))
    {
        return false;
    }

    const index_result index = claim(interface);

    if (!index)
    {
        return false;
    }

    binding_record &binding = bindings_[*index];

    binding.requested_ = configuration;
    binding.claim_.start(interface.address(), configuration.ip_address_, random(), now_ms);

    return true;
}

bool network_stack::start_dhcp(network_interface &interface, uint64_t now_ms)
{
    const index_result index = claim(interface);

    if (!index)
    {
        return false;
    }

    binding_sender sender(*this, *index, now_ms);

    bindings_[*index].dhcp_.start(interface.address(), random(), now_ms, sender);
    dispatcher_.bind(dispatch_key::for_udp(DHCP_CLIENT_PORT, *index), binding_id(*index));

    return true;
}

bool network_stack::prepare_release(network_interface &interface, uint64_t now_ms)
{
    const index_result found = find(interface);

    if (!found || !bindings_[*found].dhcp_.has_lease())
    {
        return true;
    }

    binding_record &binding = bindings_[*found];
    const route_result way = route_from(*found, binding.dhcp_.current_lease().server_);

    if (!way || !binding.nic().link_up() || hop_is_known(*way, now_ms))
    {
        return true;
    }

    if (binding.neighbours_.resolve(way->next_hop_, now_ms))
    {
        send_arp(*found, arp_packet::REQUEST, mac_address(), way->next_hop_);
    }

    return false;
}

bool network_stack::unbind(network_interface &interface, uint64_t now_ms)
{
    const index_result found = find(interface);

    if (!found)
    {
        return false;
    }

    const uint32_t index = *found;
    binding_record &binding = bindings_[index];
    const route_result way = route_from(index, binding.dhcp_.current_lease().server_);

    //  The RELEASE goes out while the binding still has its address.

    if (binding.dhcp_.has_lease() && way && hop_is_known(*way, now_ms))
    {
        binding_sender sender(*this, index, now_ms);

        binding.dhcp_.release(sender);
    }
    else
    {
        binding.dhcp_.stop();
    }

    forget_link_state(index);
    dispatcher_.unbind(binding_id(index));

    binding.interface_.reset();
    binding.config_ = configuration();
    binding.requested_ = configuration();
    binding.claim_.stop();
    binding.generation_ = next_generation(binding.generation_);

    return true;
}

network_stack::configuration_result network_stack::configured(const network_interface &interface) const
{
    const index_result index = find(interface);

    if (!index)
    {
        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
    }

    return bindings_[*index].config_;
}

network_stack::address_status_result network_stack::address_status(const network_interface &interface) const
{
    const index_result index = find(interface);

    if (!index)
    {
        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
    }

    const binding_record &binding = bindings_[*index];

    if (!binding.config_.ip_address_.is_unspecified())
    {
        return address_state::IN_USE;
    }

    if ((binding.claim_.state() == address_claim::claim_state::PROBING) || (binding.dhcp_.state() == dhcp_client::client_state::CHECKING) ||
        (binding.dhcp_.state() == dhcp_client::client_state::REBOOTING))
    {
        return address_state::CHECKING;
    }

    return (binding.dhcp_.state() == dhcp_client::client_state::STOPPED) ? address_state::CONFLICT : address_state::NONE;
}

network_stack::dhcp_status_result network_stack::dhcp(const network_interface &interface) const
{
    const index_result index = find(interface);

    if (!index)
    {
        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
    }

    const dhcp_client &client = bindings_[*index].dhcp_;

    return dhcp_status{client.state(), client.current_lease(), client.counts()};
}

network_stack::interface_result network_stack::bound_interface(uint32_t index) const
{
    if ((index >= MAX_BINDINGS) || !bindings_[index].bound())
    {
        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
    }

    return bindings_[index].nic();
}

network_stack::neighbours_result network_stack::neighbours(const network_interface &interface) const
{
    const index_result index = find(interface);

    if (!index)
    {
        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
    }

    return bindings_[*index].neighbours_;
}

//  Without an address yet, only the limited broadcast reaches us: DHCP's servers broadcast to a client that asks.

bool network_stack::is_ours(const binding_record &binding, ipv4_address destination) const
{
    const configuration &configuration = binding.config_;

    if (configuration.ip_address_.is_unspecified())
    {
        return destination.is_broadcast();
    }

    return (destination == configuration.ip_address_) || destination.is_broadcast() ||
           destination.is_subnet_broadcast_of(configuration.ip_address_, configuration.prefix_length_);
}

//  A broadcast, network or loopback source, or one of ours, is forged or looped: an answer to it would go to a whole
//      subnet, or back to us.

bool network_stack::is_valid_source(ipv4_address source) const
{
    if (!is_unicast(source) || ((source.value() >> 24) == 127))
    {
        return false;
    }

    for (const binding_record &binding : bindings_)
    {
        const configuration &configuration = binding.config_;

        if (!binding.bound() || configuration.ip_address_.is_unspecified())
        {
            continue;
        }

        if ((source == configuration.ip_address_) || source.is_network_or_broadcast_of(configuration.ip_address_, configuration.prefix_length_))
        {
            return false;
        }
    }

    return true;
}

//  A host this stack can reach: not unspecified, multicast or loopback, nor one of ours, as there is no loopback
//      here.  A broadcast, limited or a subnet's, only if 'broadcasts'; a subnet's own address never.

bool network_stack::is_sendable_destination(ipv4_address destination, bool broadcasts) const
{
    if (destination.is_unspecified() || destination.is_multicast() || ((destination.value() >> 24) == 127))
    {
        return false;
    }

    if (destination.is_broadcast())
    {
        return broadcasts;
    }

    for (const binding_record &binding : bindings_)
    {
        const configuration &configuration = binding.config_;

        if (!binding.bound() || configuration.ip_address_.is_unspecified())
        {
            continue;
        }

        if (destination.is_subnet_broadcast_of(configuration.ip_address_, configuration.prefix_length_))
        {
            return broadcasts;
        }

        if ((destination == configuration.ip_address_) || destination.is_network_or_broadcast_of(configuration.ip_address_, configuration.prefix_length_))
        {
            return false;
        }
    }

    return true;
}

//  On-link first, then the first gateway.  The limited broadcast leaves by the first interface with an address.

network_stack::route_result network_stack::route(ipv4_address destination) const
{
    for (uint32_t i = 0; i < MAX_BINDINGS; i++)
    {
        const binding_record &candidate = bindings_[i];

        if (candidate.bound() && !candidate.config_.ip_address_.is_unspecified() &&
            (destination.is_broadcast() || destination.in_subnet(candidate.config_.ip_address_, candidate.config_.prefix_length_)))
        {
            return route_entry{i, destination};
        }
    }

    for (uint32_t i = 0; i < MAX_BINDINGS; i++)
    {
        const binding_record &candidate = bindings_[i];

        if (candidate.bound() && !candidate.config_.ip_address_.is_unspecified() &&
            !candidate.config_.gateway_ip_address_.is_unspecified())
        {
            return route_entry{i, gateway_for(i, destination)};
        }
    }

    return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
}

ipv4_address network_stack::gateway_for(uint32_t index, ipv4_address destination) const
{
    const route_cache::gateway_result redirected = routes_.gateway_for(index, destination);

    return redirected ? *redirected : bindings_[index].config_.gateway_ip_address_;
}

network_stack::route_result network_stack::route_from(uint32_t index, ipv4_address destination) const
{
    const configuration &configuration = bindings_[index].config_;

    if (configuration.ip_address_.is_unspecified())
    {
        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
    }

    if (destination.is_broadcast() || destination.in_subnet(configuration.ip_address_, configuration.prefix_length_))
    {
        return route_entry{index, destination};
    }

    if (configuration.gateway_ip_address_.is_unspecified())
    {
        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
    }

    return route_entry{index, gateway_for(index, destination)};
}

bool network_stack::over_mtu(uint32_t index, size_t datagram_length) const
{
    const uint32_t mtu = bindings_[index].nic().mtu();

    return (mtu != 0) && (datagram_length > mtu);
}

bool network_stack::is_broadcast_hop(const route_entry &way) const
{
    const configuration &configuration = bindings_[way.binding_].config_;

    return way.next_hop_.is_broadcast() ||
           (!configuration.ip_address_.is_unspecified() && way.next_hop_.is_subnet_broadcast_of(configuration.ip_address_, configuration.prefix_length_));
}

bool network_stack::hop_is_known(const route_entry &way, uint64_t now_ms)
{
    return is_broadcast_hop(way) || bindings_[way.binding_].neighbours_.lookup(way.next_hop_, now_ms).has_value();
}

void network_stack::input(network_interface &interface, const ethernet_frame &frame, uint64_t now_ms)
{
    const index_result found = find(interface);

    if (!found)
    {
        return;
    }

    increment(counter::FRAMES_RECEIVED);

    const ethernet_header::parse_result header = ethernet_header::parse(frame);

    if (!header || ((header->destination() != interface.address()) && (header->destination() != ETHERNET_BROADCAST)))
    {
        increment(counter::FRAMES_NOT_FOR_US);
        return;
    }

    const uint32_t index = *found;

    switch (header->ethertype())
    {
    case ethernet_header::ETHERTYPE_ARP:
        input_arp(index, frame, now_ms);
        break;

    case ethernet_header::ETHERTYPE_IPV4:
        input_ipv4(index, frame, header->destination() == ETHERNET_BROADCAST, now_ms);
        break;

    default:
        increment(counter::UNKNOWN_ETHERTYPES);
        break;
    }
}

void network_stack::input_arp(uint32_t index, const ethernet_frame &frame, uint64_t now_ms)
{
    binding_record &binding = bindings_[index];

    increment(counter::ARP_RECEIVED);

    const arp_packet::parse_result packet = arp_packet::parse(frame);

    if (!packet)
    {
        increment(counter::ARP_MALFORMED);
        return;
    }

    binding_sender sender(*this, index, now_ms);

    if (binding.dhcp_.state() != dhcp_client::client_state::STOPPED)
    {
        apply_dhcp(index, binding.dhcp_.input(*packet, now_ms, sender));
    }

    apply_claim(index, binding.claim_.input(*packet, now_ms, sender));

    const ipv4_address ours = binding.config_.ip_address_;

    //  With no address there is nothing to answer, and nobody to resolve.

    if (ours.is_unspecified())
    {
        return;
    }

    const bool for_us = (packet->target_address() == ours);

    //  A probe (sender 0.0.0.0) and a claim on our own address teach nothing.

    if (is_unicast(packet->sender_address()) && (packet->sender_address() != ours) && !is_group_address(packet->sender_hardware()))
    {
        if (binding.neighbours_.update(packet->sender_address(), packet->sender_hardware(), now_ms, for_us))
        {
            release(index, packet->sender_address(), now_ms);
        }
    }

    if (for_us && (packet->operation() == arp_packet::REQUEST) && !is_group_address(packet->sender_hardware()))
    {
        send_arp(index, arp_packet::REPLY, packet->sender_hardware(), packet->sender_address());
    }
}

void network_stack::input_ipv4(uint32_t index, const ethernet_frame &frame, bool link_broadcast, uint64_t now_ms)
{
    increment(counter::IP_RECEIVED);

    const ipv4_header::parse_result header = ipv4_header::parse(frame);

    if (!header || !is_valid_source(header->source()))
    {
        increment(counter::IP_MALFORMED);
        return;
    }

    //  A link-layer broadcast must carry an IP broadcast (RFC 1122 3.3.6), not our unicast address.

    if (!is_ours(bindings_[index], header->destination()) || (link_broadcast && (header->destination() == bindings_[index].config_.ip_address_)))
    {
        increment(counter::IP_NOT_FOR_US);
        return;
    }

    if (!header->is_fragment())
    {
        input_datagram(index, *header, now_ms);
        return;
    }

    const uint32_t evictions = reassembler_.evictions();
    const ipv4_reassembler::add_result whole = reassembler_.add(index, *header, now_ms);

    if (reassembler_.evictions() != evictions)
    {
        increment(counter::IP_REASSEMBLY_EVICTIONS);
    }

    if (!whole)
    {
        if (whole.result_code() != ipv4_reassembler::add_result_code::INCOMPLETE)
        {
            increment(counter::IP_FRAGMENTS_DROPPED);
        }

        return;
    }

    const ipv4_header::parse_result reassembled = ipv4_header::parse(*whole);

    if (!reassembled)
    {
        increment(counter::IP_MALFORMED);
        return;
    }

    increment(counter::IP_REASSEMBLED);
    input_datagram(index, *reassembled, now_ms);
}

void network_stack::input_datagram(uint32_t index, const ipv4_header &packet, uint64_t now_ms)
{
    switch (packet.protocol())
    {
    case ipv4_header::PROTOCOL_ICMP:
        input_icmp(index, packet, now_ms);
        break;

    case ipv4_header::PROTOCOL_UDP:
        input_udp(index, packet, now_ms);
        break;

    default:
        increment(counter::IP_UNKNOWN_PROTOCOLS);
        send_icmp_error(index, packet.bytes().first(packet.header_length() + ICMP_QUOTED_DATA),
                        {.type_ = icmp_message::DESTINATION_UNREACHABLE, .code_ = icmp_message::CODE_PROTOCOL_UNREACHABLE}, now_ms);
        break;
    }
}

void network_stack::send_icmp_error(uint32_t index, byte_view quote, const icmp_error_fields &error, uint64_t now_ms)
{
    const ipv4_address source(quote.be32(12));
    const ipv4_address destination(quote.be32(16));
    const size_t header_length = (quote[0] & 0x0FU) * 4U;
    const bool about_an_error = (quote[9] == ipv4_header::PROTOCOL_ICMP) && icmp_message::is_error(quote[header_length]);
    const bool source_is_one_host = is_valid_source(source) && ((source.value() >> 28) != 0xF);

    //  RFC 1122 3.2.2: never about an error, a broadcast or multicast, or a source that isn't a single host.

    if (quote.empty() || about_an_error || !source_is_one_host || (destination != bindings_[index].config_.ip_address_))
    {
        return;
    }

    const route_result way = route_from(index, source);

    if (!way)
    {
        return;
    }

    if ((now_ms < next_icmp_error_ms_) || !hop_is_known(*way, now_ms))
    {
        increment(counter::ICMP_ERRORS_SUPPRESSED);
        return;
    }

    next_icmp_error_ms_ = now_ms + ICMP_ERROR_INTERVAL_MS;
    increment(counter::ICMP_ERRORS_SENT);
    send_ipv4(*way, icmp_error_datagram_for({.source_ = destination, .destination_ = source}, next_identification_++, error, quote), now_ms,
              echo_handle());
}

void network_stack::input_icmp(uint32_t index, const ipv4_header &packet, uint64_t now_ms)
{
    const ipv4_address source = packet.source();

    increment(counter::ICMP_RECEIVED);

    const icmp_message::parse_result message = icmp_message::parse(packet);

    if (!message)
    {
        increment(counter::ICMP_MALFORMED);
        return;
    }

    switch (message->type())
    {
    case icmp_message::ECHO_REQUEST:
    {
        //  Not to a broadcast: a whole subnet answering one ping is an amplifier.

        if ((packet.destination() != bindings_[index].config_.ip_address_) || (message->payload().length() > MAX_ECHO_PAYLOAD))
        {
            break;
        }

        //  A reply carries all of the request's data (RFC 1122 3.2.2.6), or isn't sent.

        if (over_mtu(index, ipv4_header::SIZE + icmp_message::HEADER_SIZE + message->payload().length()))
        {
            increment(counter::IP_OVER_MTU);
            break;
        }

        increment(counter::ICMP_ECHOES_ANSWERED);

        const route_result way = route_from(index, source);

        if (!way)
        {
            no_route(echo_handle());
            break;
        }

        const ipv4_datagram reply =
            icmp_echo_datagram_for({.source_ = packet.destination(), .destination_ = source}, next_identification_++,
                                   {.type_ = icmp_message::ECHO_REPLY, .identifier_ = message->identifier(), .sequence_ = message->sequence()},
                                   message->payload());

        send_ipv4(*way, reply, now_ms, echo_handle());
        break;
    }

    case icmp_message::ECHO_REPLY:
    {
        const uint32_t slot = message->identifier() % MAX_ECHOES;
        echo_slot &echo = echoes_[slot];

        if ((echo.status_.state_ == echo_state::WAITING) && (echo.identifier_ == message->identifier()) && (echo.sequence_ == message->sequence()) &&
            (echo.status_.destination_ == source) && (echo.payload_length_ == message->payload().length()))
        {
            echo.status_.responder_ = source;
            echo.status_.answered_ms_ = now_ms;
            increment(counter::ICMP_ECHO_REPLIES);
            complete_echo(echo_handle(slot, echo.generation_), echo_state::REPLIED);
        }
        break;
    }

    case icmp_message::REDIRECT:
        input_redirect(index, packet, *message, now_ms);
        break;

    case icmp_message::DESTINATION_UNREACHABLE:
    case icmp_message::TIME_EXCEEDED:
    case icmp_message::PARAMETER_PROBLEM:
    {
        increment(counter::ICMP_ERRORS_RECEIVED);

        const icmp_quote::parse_result quote = icmp_quote::parse(*message);

        if (!quote || (quote->source() != bindings_[index].config_.ip_address_))
        {
            break;
        }

        if (quote->protocol() == ipv4_header::PROTOCOL_UDP)
        {
            input_udp_error(*quote, *message, source);
            break;
        }

        if (!quote->echo_request())
        {
            break;
        }

        const uint32_t slot = quote->identifier() % MAX_ECHOES;
        echo_slot &echo = echoes_[slot];

        if ((echo.status_.state_ == echo_state::WAITING) && (echo.identifier_ == quote->identifier()) && (echo.sequence_ == quote->sequence()) &&
            (echo.status_.destination_ == quote->destination()))
        {
            echo.status_.responder_ = source;
            echo.status_.error_type_ = message->type();
            echo.status_.error_code_ = message->code();
            echo.status_.answered_ms_ = now_ms;
            complete_echo(echo_handle(slot, echo.generation_), echo_state::UNREACHABLE);
        }
        break;
    }

    default:
        break;
    }
}

//  RFC 1122 3.2.2.2: taken only from the current first hop for the destination, about a datagram we sent, and naming
//      another gateway on the subnet it arrived through.  A network redirect moves only the host (3.3.1.2), as the
//      destination's mask isn't known.

void network_stack::input_redirect(uint32_t index, const ipv4_header &packet, const icmp_message &message, uint64_t now_ms)
{
    const configuration &configuration = bindings_[index].config_;
    const ipv4_address gateway = message.redirect_gateway();
    const icmp_quote::parse_result quote = icmp_quote::parse(message);

    const bool about_us = quote && (quote->source() == configuration.ip_address_) && (packet.destination() == configuration.ip_address_);
    const route_result way = about_us ? route_from(index, quote->destination()) : route_result(minstd::unexpected(minstd::simple_success_or_failure::FAILURE));

    const bool from_first_hop = way && (way->next_hop_ != quote->destination()) && (packet.source() == way->next_hop_);
    const bool usable_gateway = is_unicast(gateway) && gateway.in_subnet(configuration.ip_address_, configuration.prefix_length_) &&
                                gateway.is_gateway_for(configuration.ip_address_, configuration.prefix_length_);

    if (!from_first_hop || !usable_gateway || (message.code() > icmp_message::MAX_REDIRECT_CODE) || !is_sendable_destination(quote->destination(), false))
    {
        increment(counter::ICMP_REDIRECTS_IGNORED);
        return;
    }

    routes_.learn(index, quote->destination(), gateway, now_ms);
    increment(counter::ICMP_REDIRECTS_ACCEPTED);
}

//  Whoever sent the datagram, matched by its ports, which a forger off the path has to guess.  Only the server itself
//      saying nobody serves the port ends a lookup: a router's error may pass, and the lookup's retries ride it out.

void network_stack::input_udp_error(const icmp_quote &quote, const icmp_message &message, ipv4_address reporter)
{
    for (uint32_t i = 0; i < MAX_LOOKUPS; i++)
    {
        const lookup_slot &lookup = lookups_[i];

        if ((lookup.status_.state_ == lookup_state::WAITING) && (lookup.port_ == quote.source_port()) &&
            (lookup.server_ == quote.destination()) && (quote.destination_port() == DNS_SERVER_PORT))
        {
            if ((reporter == lookup.server_) && (message.type() == icmp_message::DESTINATION_UNREACHABLE) &&
                ((message.code() == icmp_message::CODE_PORT_UNREACHABLE) || (message.code() == icmp_message::CODE_PROTOCOL_UNREACHABLE)))
            {
                complete_lookup(i, lookup_state::SERVER_UNREACHABLE);
            }

            return;
        }
    }

    for (uint32_t i = 0; i < MAX_UDP_SOCKETS; i++)
    {
        udp_socket &socket = sockets_[i];

        if (socket.open_ && (socket.port_ == quote.source_port()))
        {
            socket.error_ = udp_error{.destination_ = {.ip_address_ = quote.destination(), .port_ = quote.destination_port()},
                                      .reporter_ = reporter,
                                      .type_ = message.type(),
                                      .code_ = message.code()};
            complete({.which_ = udp_socket_handle(i, socket.generation_).id(), .event_ = completion_event::ERROR_REPORTED});
            return;
        }
    }
}

//  DHCP replies go to the binding's client; DNS responses to the lookup whose port they reach, from its server; the
//      rest to an open socket.

void network_stack::input_udp(uint32_t index, const ipv4_header &packet, uint64_t now_ms)
{
    const ipv4_address source = packet.source();

    increment(counter::UDP_RECEIVED);

    const udp_datagram::parse_result datagram = udp_datagram::parse(packet);

    if (!datagram)
    {
        increment(counter::UDP_MALFORMED);
        return;
    }

    if (datagram->destination_port() == DHCP_CLIENT_PORT)
    {
        if ((datagram->source_port() == DHCP_SERVER_PORT) && (bindings_[index].dhcp_.state() != dhcp_client::client_state::STOPPED))
        {
            input_dhcp(index, datagram->payload(), now_ms);
        }
        else
        {
            increment(counter::UDP_NO_PORT);

            //  A running client is listening here, whatever this datagram's source.

            if (bindings_[index].dhcp_.state() == dhcp_client::client_state::STOPPED)
            {
                send_icmp_error(index, packet.bytes().first(packet.header_length() + ICMP_QUOTED_DATA),
                                {.type_ = icmp_message::DESTINATION_UNREACHABLE, .code_ = icmp_message::CODE_PORT_UNREACHABLE}, now_ms);
            }
        }

        return;
    }

    for (uint32_t i = 0; i < MAX_LOOKUPS; i++)
    {
        const lookup_slot &lookup = lookups_[i];

        if ((lookup.status_.state_ == lookup_state::WAITING) && (lookup.port_ == datagram->destination_port()))
        {
            if ((source == lookup.server_) && (datagram->source_port() == DNS_SERVER_PORT))
            {
                input_dns(i, datagram->payload(), now_ms);
            }
            else
            {
                increment(counter::DNS_RESPONSES_IGNORED);
            }

            return;
        }
    }

    for (uint32_t i = 0; i < MAX_UDP_SOCKETS; i++)
    {
        udp_socket &socket = sockets_[i];

        if (!socket.open_ || (socket.port_ != datagram->destination_port()))
        {
            continue;
        }

        const bool was_empty = socket.queue_.empty();
        const ring_queue<received_datagram, UDP_QUEUE_DEPTH>::claim_result queued = socket.queue_.claim_back();

        if (!queued)
        {
            increment(counter::UDP_QUEUE_DROPS);
            return;
        }

        queued->source_ = {.ip_address_ = source, .port_ = datagram->source_port()};
        queued->payload_.clear();
        queued->payload_.append(datagram->payload());

        //  Whoever reads the socket reads until it is empty, so only its first datagram is worth a wake.

        if (was_empty)
        {
            complete({.which_ = udp_socket_handle(i, socket.generation_).id(), .event_ = completion_event::RECEIVED});
        }

        return;
    }

    increment(counter::UDP_NO_PORT);
    send_icmp_error(index, packet.bytes().first(packet.header_length() + ICMP_QUOTED_DATA),
                    {.type_ = icmp_message::DESTINATION_UNREACHABLE, .code_ = icmp_message::CODE_PORT_UNREACHABLE}, now_ms);
}

void network_stack::input_dhcp(uint32_t index, byte_view data, uint64_t now_ms)
{
    const dhcp_message::parse_result message = dhcp_message::parse(data);

    if (!message)
    {
        increment(counter::DHCP_MALFORMED);
        return;
    }

    binding_sender sender(*this, index, now_ms);

    apply_dhcp(index, bindings_[index].dhcp_.input(*message, now_ms, sender));
}

void network_stack::apply_dhcp(uint32_t index, dhcp_client::event event)
{
    binding_record &binding = bindings_[index];
    const dhcp_client::lease &lease = binding.dhcp_.current_lease();

    switch (event)
    {
    case dhcp_client::event::LEASED:
    case dhcp_client::event::RENEWED:
    {
        const bool moved = !(binding.config_.ip_address_ == lease.ip_address_);

        if (moved)
        {
            forget_link_state(index);
        }
        else if ((binding.config_.gateway_ip_address_ != lease.gateway_ip_address_) || (binding.config_.prefix_length_ != lease.prefix_length_))
        {
            routes_.forget(index);
        }

        binding.config_.ip_address_ = lease.ip_address_;
        binding.config_.prefix_length_ = lease.prefix_length_;
        binding.config_.gateway_ip_address_ = lease.gateway_ip_address_;
        binding.config_.dns_server_ip_address_ = lease.dns_server_ip_address_;

        increment((event == dhcp_client::event::LEASED) ? counter::DHCP_LEASES : counter::DHCP_RENEWALS);
        complete({.which_ = binding_id(index), .event_ = completion_event::ADDRESS_CHANGED});
        break;
    }

    case dhcp_client::event::LOST:
        forget_link_state(index);
        binding.config_ = configuration();
        increment(counter::DHCP_LEASES_LOST);
        complete({.which_ = binding_id(index), .event_ = completion_event::ADDRESS_CHANGED});
        break;

    case dhcp_client::event::SUSPENDED:
        suspend_address(index);
        break;

    case dhcp_client::event::RESUMED:
        binding.config_ = {.ip_address_ = lease.ip_address_, .prefix_length_ = lease.prefix_length_, .gateway_ip_address_ = lease.gateway_ip_address_, .dns_server_ip_address_ = lease.dns_server_ip_address_};
        complete({.which_ = binding_id(index), .event_ = completion_event::ADDRESS_CHANGED});
        break;

    case dhcp_client::event::NONE:
        break;
    }
}

void network_stack::apply_claim(uint32_t index, address_claim::event event)
{
    binding_record &binding = bindings_[index];

    switch (event)
    {
    case address_claim::event::CLAIMED:
        binding.config_ = binding.requested_;
        complete({.which_ = binding_id(index), .event_ = completion_event::ADDRESS_CHANGED});
        break;

    case address_claim::event::LOST:
        forget_link_state(index);
        binding.config_ = configuration();
        [[fallthrough]];

    case address_claim::event::CONFLICT:
        increment(counter::ADDRESS_CONFLICTS);
        complete({.which_ = binding_id(index), .event_ = completion_event::ADDRESS_CHANGED});
        break;

    case address_claim::event::DEFENDED:
    case address_claim::event::NONE:
        break;
    }
}

//  Out of use until checked again: what waited on ARP goes, and the neighbours may be another network's.

void network_stack::suspend_address(uint32_t index)
{
    binding_record &binding = bindings_[index];

    forget_link_state(index);
    binding.config_ = configuration();
    increment(counter::ADDRESS_RECHECKS);
    complete({.which_ = binding_id(index), .event_ = completion_event::ADDRESS_CHANGED});
}

//  The link came up again.  A static address is checked afresh, whether it was in use or still being checked; one
//      another host had stays unused.

void network_stack::recheck(uint32_t index, uint64_t now_ms)
{
    binding_record &binding = bindings_[index];

    binding_sender sender(*this, index, now_ms);

    apply_dhcp(index, binding.dhcp_.link_up(now_ms, sender));

    if (binding.claim_.state() == address_claim::claim_state::IDLE)
    {
        return;
    }

    if (binding.claim_.state() == address_claim::claim_state::CLAIMED)
    {
        suspend_address(index);
    }

    binding.claim_.start(binding.nic().address(), binding.requested_.ip_address_, random(), now_ms);
}

void network_stack::binding_sender::send_dhcp(byte_view message, const ipv4_endpoints &endpoints)
{
    const ipv4_datagram datagram = udp_datagram_for(endpoints, stack_.next_identification_++,
                                                    {.source_ = DHCP_CLIENT_PORT, .destination_ = DHCP_SERVER_PORT}, message);

    stack_.increment(counter::UDP_SENT);

    //  A broadcast has no route: it goes out of this binding.

    if (endpoints.destination_.is_broadcast())
    {
        stack_.send_ipv4({.binding_ = binding_, .next_hop_ = endpoints.destination_}, datagram, now_ms_, echo_handle());
        return;
    }

    const route_result way = stack_.route_from(binding_, endpoints.destination_);

    if (!way)
    {
        stack_.no_route(echo_handle());
        return;
    }

    stack_.send_ipv4(*way, datagram, now_ms_, echo_handle());
}

minstd::simple_result network_stack::binding_sender::send_arp_probe(ipv4_address address)
{
    const minstd::simple_result sent = stack_.send_arp_request(binding_, ipv4_address(), address);

    if (sent)
    {
        stack_.increment(counter::ARP_PROBES_SENT);
    }

    return sent;
}

void network_stack::binding_sender::send_arp_announcement(ipv4_address address)
{
    stack_.increment(counter::ARP_ANNOUNCEMENTS_SENT);
    stack_.send_arp_request(binding_, address, address);
}

ipv4_address network_stack::source_for(const route_entry &way) const
{
    return bindings_[way.binding_].config_.ip_address_;
}

void network_stack::no_route(echo_handle echo)
{
    increment(counter::IP_NO_ROUTE);
    complete_echo(echo, echo_state::NO_ROUTE);
}

void network_stack::send_ipv4(const route_entry &way, const ipv4_datagram &datagram, uint64_t now_ms, echo_handle echo)
{
    binding_record &binding = bindings_[way.binding_];
    const mac_address our_mac = binding.nic().address();

    if (over_mtu(way.binding_, datagram.length()))
    {
        increment(counter::IP_OVER_MTU);
        complete_echo(echo, echo_state::NOT_SENT);
        return;
    }

    if (is_broadcast_hop(way))
    {
        send_frame(way.binding_, datagram.to_frame({.source_ = our_mac, .destination_ = ETHERNET_BROADCAST}), echo);
    }
    else if (const arp_cache::lookup_result hardware = binding.neighbours_.lookup(way.next_hop_, now_ms))
    {
        send_frame(way.binding_, datagram.to_frame({.source_ = our_mac, .destination_ = *hardware}), echo);
    }
    else
    {
        hold(way, datagram, now_ms, echo);

        if (binding.neighbours_.resolve(way.next_hop_, now_ms))
        {
            send_arp(way.binding_, arp_packet::REQUEST, mac_address(), way.next_hop_);
        }
    }
}

network_stack::send_udp_result network_stack::send_udp_datagram(uint16_t source_port, const udp_endpoint &destination, byte_view payload,
                                                                 uint64_t now_ms)
{
    const route_result way = route(destination.ip_address_);

    if (!way)
    {
        no_route(echo_handle());
        return minstd::unexpected(send_udp_result_code::NO_ROUTE);
    }

    if (over_mtu(way->binding_, ipv4_header::SIZE + udp_datagram::HEADER_SIZE + payload.length()))
    {
        increment(counter::IP_OVER_MTU);
        return minstd::unexpected(send_udp_result_code::TOO_LONG);
    }

    const ipv4_datagram datagram = udp_datagram_for({.source_ = source_for(*way), .destination_ = destination.ip_address_}, next_identification_++,
                                                    {.source_ = source_port, .destination_ = destination.port_}, payload);

    increment(counter::UDP_SENT);
    send_ipv4(*way, datagram, now_ms, echo_handle());

    return {};
}

minstd::simple_result network_stack::send_frame(uint32_t index, const ethernet_frame &frame, echo_handle echo)
{
    if (!bindings_[index].nic().transmit(frame))
    {
        increment(counter::TRANSMIT_FAILURES);
        complete_echo(echo, echo_state::NOT_SENT);
        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
    }

    if (frame.ethertype() == ethernet_header::ETHERTYPE_IPV4)
    {
        increment(counter::IP_SENT);
    }

    return {};
}

void network_stack::send_arp(uint32_t index, uint16_t operation, const mac_address &target_hardware, ipv4_address target)
{
    const binding_record &binding = bindings_[index];
    const arp_packet packet = {operation, {.sender_mac_address_ = binding.nic().address(),
                                           .sender_ip_address_ = binding.config_.ip_address_,
                                           .target_mac_address_ = target_hardware,
                                           .target_ip_address_ = target}};

    increment((operation == arp_packet::REQUEST) ? counter::ARP_REQUESTS_SENT : counter::ARP_REPLIES_SENT);
    send_frame(index, packet.to_frame(), echo_handle());
}

minstd::simple_result network_stack::send_arp_request(uint32_t index, ipv4_address sender_address, ipv4_address target)
{
    const arp_packet packet = {arp_packet::REQUEST, {.sender_mac_address_ = bindings_[index].nic().address(),
                                                     .sender_ip_address_ = sender_address,
                                                     .target_mac_address_ = mac_address(),
                                                     .target_ip_address_ = target}};

    return send_frame(index, packet.to_frame(), echo_handle());
}

void network_stack::hold(const route_entry &way, const ipv4_datagram &datagram, uint64_t now_ms, echo_handle echo)
{
    for (held_datagram &held : held_)
    {
        if (!held.used_)
        {
            held.used_ = true;
            held.binding_ = way.binding_;
            held.next_hop_ = way.next_hop_;
            held.expires_ms_ = now_ms + HOLD_MS;
            held.echo_ = echo;
            held.datagram_ = datagram;
            return;
        }
    }

    increment(counter::HELD_FRAMES_DROPPED);
    complete_echo(echo, echo_state::NOT_SENT);
}

//  The hop has just resolved, so each goes straight out, unless the MTU shrank while it was held.

void network_stack::release(uint32_t index, ipv4_address next_hop, uint64_t now_ms)
{
    for (held_datagram &held : held_)
    {
        if (held.used_ && (held.binding_ == index) && (held.next_hop_ == next_hop))
        {
            held.used_ = false;
            send_ipv4({.binding_ = index, .next_hop_ = next_hop}, held.datagram_, now_ms, held.echo_);
        }
    }
}

void network_stack::drop_held(uint32_t index, ipv4_address next_hop, echo_state echo_state)
{
    for (held_datagram &held : held_)
    {
        if (held.used_ && (held.binding_ == index) && (held.next_hop_ == next_hop))
        {
            held.used_ = false;
            increment(counter::HELD_FRAMES_DROPPED);
            complete_echo(held.echo_, echo_state);
        }
    }
}

void network_stack::drop_all_held(uint32_t index)
{
    for (held_datagram &held : held_)
    {
        if (held.used_ && (held.binding_ == index))
        {
            held.used_ = false;
            increment(counter::HELD_FRAMES_DROPPED);
            complete_echo(held.echo_, echo_state::NOT_SENT);
        }
    }
}

void network_stack::forget_link_state(uint32_t index)
{
    drop_all_held(index);
    bindings_[index].neighbours_.clear();
    reassembler_.forget(index);
    routes_.forget(index);
}

void network_stack::poll(uint64_t now_ms)
{
    for (uint32_t index = 0; index < MAX_BINDINGS; index++)
    {
        binding_record &binding = bindings_[index];

        if (!binding.bound())
        {
            continue;
        }

        if (const uint32_t link_ups = binding.nic().link_ups(); link_ups != binding.link_ups_)
        {
            binding.link_ups_ = link_ups;
            recheck(index, now_ms);
        }

        binding.neighbours_.poll(
            now_ms,
            [&](ipv4_address address)
            { send_arp(index, arp_packet::REQUEST, mac_address(), address); },
            [&](ipv4_address address)
            {
                increment(counter::ARP_FAILURES);
                drop_held(index, address, echo_state::UNRESOLVED);

                //  A redirected gateway that is gone: back to the configured one (RFC 1122 3.3.1.4).

                routes_.forget_gateway(index, address);
            });

        binding_sender sender(*this, index, now_ms);

        apply_dhcp(index, binding.dhcp_.poll(now_ms, sender));
        apply_claim(index, binding.claim_.poll(now_ms, sender));
    }

    routes_.poll(now_ms);

    reassembler_.poll(now_ms, [&](uint32_t index, byte_view quote)
                      {
                          increment(counter::IP_REASSEMBLY_TIMEOUTS);

                          if (!quote.empty())
                          {
                              send_icmp_error(index, quote, {.type_ = icmp_message::TIME_EXCEEDED, .code_ = icmp_message::CODE_REASSEMBLY_TIME_EXCEEDED}, now_ms);
                          } });

    //  A datagram whose resolution was evicted from a full cache, rather than failed, ends here.

    for (held_datagram &held : held_)
    {
        if (held.used_ && (now_ms >= held.expires_ms_))
        {
            drop_held(held.binding_, held.next_hop_, echo_state::UNRESOLVED);
        }
    }

    for (uint32_t i = 0; i < MAX_LOOKUPS; i++)
    {
        lookup_slot &lookup = lookups_[i];

        if ((lookup.status_.state_ != lookup_state::WAITING) || (now_ms < lookup.deadline_ms_))
        {
            continue;
        }

        if (lookup.status_.queries_ >= DNS_ATTEMPTS)
        {
            complete_lookup(i, lookup_state::TIMED_OUT);
        }
        else
        {
            send_query(i, now_ms);
        }
    }
}

uint64_t network_stack::next_deadline() const
{
    uint64_t next = NO_DEADLINE;

    for (const binding_record &binding : bindings_)
    {
        if (binding.bound())
        {
            const uint64_t arp = binding.neighbours_.next_deadline();
            const uint64_t dhcp = binding.dhcp_.next_deadline();
            const uint64_t claim = binding.claim_.next_deadline();

            next = (arp < next) ? arp : next;
            next = (dhcp < next) ? dhcp : next;
            next = (claim < next) ? claim : next;
        }
    }

    for (const held_datagram &held : held_)
    {
        if (held.used_ && (held.expires_ms_ < next))
        {
            next = held.expires_ms_;
        }
    }

    next = (reassembler_.next_deadline() < next) ? reassembler_.next_deadline() : next;
    next = (routes_.next_deadline() < next) ? routes_.next_deadline() : next;

    for (const lookup_slot &lookup : lookups_)
    {
        if ((lookup.status_.state_ == lookup_state::WAITING) && (lookup.deadline_ms_ < next))
        {
            next = lookup.deadline_ms_;
        }
    }

    return next;
}

network_stack::start_echo_result network_stack::start_echo( ipv4_address         destination,
                                                            uint16_t             sequence,
                                                            size_t               payload_length,
                                                            uint64_t             now_ms )
{
    if (payload_length > MAX_ECHO_PAYLOAD)
    {
        return minstd::unexpected(start_echo_result_code::TOO_LONG);
    }

    for (uint32_t slot = 0; slot < MAX_ECHOES; slot++)
    {
        echo_slot &echo = echoes_[slot];

        if (echo.status_.state_ != echo_state::FREE)
        {
            continue;
        }

        echo.generation_ = next_generation(echo.generation_);
        echo.identifier_ = static_cast<uint16_t>(echo.generation_ * MAX_ECHOES + slot);
        echo.status_ = echo_status();
        echo.status_.state_ = echo_state::WAITING;
        echo.status_.destination_ = destination;
        echo.status_.sent_ms_ = now_ms;
        echo.sequence_ = sequence;
        echo.payload_length_ = payload_length;

        const echo_handle started(slot, echo.generation_);

        dispatcher_.bind(dispatch_key::for_echo(echo.identifier_), started.id());

        //  A reply to an echo comes from the host it was sent to, so a broadcast's could never match.

        if (!is_sendable_destination(destination, false))
        {
            complete_echo(started, echo_state::BAD_DESTINATION);
            return started;
        }

        const route_result way = route(destination);

        if (!way)
        {
            no_route(started);
            return started;
        }

        const ipv4_datagram request =
            icmp_echo_datagram_for({.source_ = source_for(*way), .destination_ = destination}, next_identification_++,
                                   {.type_ = icmp_message::ECHO_REQUEST, .identifier_ = echo.identifier_, .sequence_ = sequence},
                                   byte_view(ECHO_DATA.bytes_).first(payload_length));

        send_ipv4(*way, request, now_ms, started);

        return started;
    }

    return minstd::unexpected(start_echo_result_code::NO_FREE_SLOT);
}

network_stack::echo_status network_stack::echo(echo_handle which) const
{
    return names(which, echoes_) ? echoes_[which.slot_].status_ : echo_status();
}

//  A datagram still held for ARP keeps the finished handle, which no longer names the slot.

void network_stack::finish_echo(echo_handle which)
{
    if (!names(which, echoes_))
    {
        return;
    }

    dispatcher_.unbind(which.id());

    echo_slot &echo = echoes_[which.slot_];
    const uint32_t generation = next_generation(echo.generation_);

    echo = echo_slot();
    echo.generation_ = generation;
}

void network_stack::complete_echo(echo_handle echo, echo_state state)
{
    if (!names(echo, echoes_) || (echoes_[echo.slot_].status_.state_ != echo_state::WAITING))
    {
        return;
    }

    echoes_[echo.slot_].status_.state_ = state;
    complete({.which_ = echo.id(), .event_ = completion_event::SETTLED});
}

network_stack::start_lookup_result network_stack::start_lookup(minstd::string_view name, uint64_t now_ms)
{
    uint32_t index = 0;

    while ((index < MAX_LOOKUPS) && (lookups_[index].status_.state_ != lookup_state::FREE))
    {
        index++;
    }

    if (index >= MAX_LOOKUPS)
    {
        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
    }

    lookup_slot &lookup = lookups_[index];

    lookup.generation_ = next_generation(lookup.generation_);

    const lookup_handle started(index, lookup.generation_);

    lookup.status_ = lookup_status();
    lookup.status_.state_ = lookup_state::WAITING;

    const dns_name::parse_result parsed = dns_name::parse(name);

    if (!parsed)
    {
        complete_lookup(index, lookup_state::BAD_NAME);
        return started;
    }

    lookup.name_ = *parsed;

    if (const dns_cache::lookup_result cached = dns_cache_.lookup(lookup.name_, now_ms))
    {
        lookup.status_.ip_address_ = *cached;
        lookup.status_.cached_ = true;
        increment(counter::DNS_CACHE_HITS);
        complete_lookup(index, lookup_state::RESOLVED);
        return started;
    }

    lookup.server_ = ipv4_address();

    for (const binding_record &binding : bindings_)
    {
        if (binding.bound() && !binding.config_.ip_address_.is_unspecified() && !binding.config_.dns_server_ip_address_.is_unspecified())
        {
            lookup.server_ = binding.config_.dns_server_ip_address_;
            break;
        }
    }

    if (lookup.server_.is_unspecified())
    {
        complete_lookup(index, lookup_state::NO_SERVER);
        return started;
    }

    lookup.id_ = static_cast<uint16_t>(random() >> 48);
    lookup.port_ = 0;                    //  so ephemeral_port() doesn't see this lookup's last port as in use
    lookup.port_ = ephemeral_port();
    dispatcher_.bind(dispatch_key::for_udp(lookup.port_), started.id());

    send_query(index, now_ms);

    return started;
}

void network_stack::send_query(uint32_t index, uint64_t now_ms)
{
    lookup_slot &lookup = lookups_[index];

    const dns_query::bytes_type query = dns_query{lookup.id_, lookup.name_}.to_bytes();

    lookup.status_.queries_++;
    lookup.deadline_ms_ = now_ms + DNS_RETRY_MS;
    increment(counter::DNS_QUERIES_SENT);

    send_udp_datagram(lookup.port_, {.ip_address_ = lookup.server_, .port_ = DNS_SERVER_PORT}, query.view(), now_ms);
}

void network_stack::input_dns(uint32_t index, byte_view data, uint64_t now_ms)
{
    lookup_slot &lookup = lookups_[index];
    const dns_response::parse_result answer = dns_response::parse(data, lookup.id_, lookup.name_);

    if (answer)
    {
        increment(counter::DNS_RESPONSES);
        dns_cache_.insert(lookup.name_, answer->address(), answer->ttl_seconds(), now_ms);
        lookup.status_.ip_address_ = answer->address();
        complete_lookup(index, lookup_state::RESOLVED);
        return;
    }

    switch (answer.result_code())
    {
    case dns_response::parse_result_code::SUCCESS: //  answered above
        break;

    case dns_response::parse_result_code::NO_ADDRESS:
        increment(counter::DNS_RESPONSES);
        complete_lookup(index, lookup_state::NOT_FOUND);
        break;

    case dns_response::parse_result_code::SERVER_FAILED:
        increment(counter::DNS_RESPONSES);
        complete_lookup(index, lookup_state::SERVER_FAILED);
        break;

    case dns_response::parse_result_code::TRUNCATED:
        increment(counter::DNS_RESPONSES);
        complete_lookup(index, lookup_state::TRUNCATED);
        break;

    //  Anyone can send a datagram to the port: only a matching response ends the lookup.

    case dns_response::parse_result_code::NOT_OURS:
    case dns_response::parse_result_code::MALFORMED:
        increment(counter::DNS_RESPONSES_IGNORED);
        break;
    }
}

network_stack::lookup_status network_stack::lookup(lookup_handle which) const
{
    return names(which, lookups_) ? lookups_[which.slot_].status_ : lookup_status();
}

void network_stack::finish_lookup(lookup_handle which)
{
    if (names(which, lookups_))
    {
        lookup_slot &lookup = lookups_[which.slot_];

        dispatcher_.unbind(which.id());

        lookup.generation_ = next_generation(lookup.generation_);
        lookup.status_ = lookup_status();
        lookup.port_ = 0;
    }
}

void network_stack::complete_lookup(uint32_t index, lookup_state state)
{
    lookups_[index].status_.state_ = state;
    complete({.which_ = lookup_handle(index, lookups_[index].generation_).id(), .event_ = completion_event::SETTLED});
}

bool network_stack::port_in_use(uint16_t port) const
{
    return dispatcher_.in_use(dispatch_key::for_udp(port));
}

//  At most MAX_UDP_SOCKETS + MAX_LOOKUPS of the 16,384 are taken, so a free one turns up at once.

uint16_t network_stack::ephemeral_port()
{
    uint16_t port;

    do
    {
        port = static_cast<uint16_t>(FIRST_EPHEMERAL_PORT + (random() >> 48) % EPHEMERAL_PORTS);
    } while (port_in_use(port));

    return port;
}

network_stack::open_udp_result network_stack::open_udp(uint16_t port)
{
    if ((port != 0) && port_in_use(port))
    {
        return minstd::unexpected(open_udp_result_code::PORT_IN_USE);
    }

    for (uint32_t i = 0; i < MAX_UDP_SOCKETS; i++)
    {
        udp_socket &socket = sockets_[i];

        if (!socket.open_)
        {
            socket.generation_ = next_generation(socket.generation_);
            socket.port_ = (port != 0) ? port : ephemeral_port();
            socket.open_ = true;
            socket.queue_.clear();
            socket.error_.reset();

            const udp_socket_handle opened(i, socket.generation_);

            dispatcher_.bind(dispatch_key::for_udp(socket.port_), opened.id());

            return opened;
        }
    }

    return minstd::unexpected(open_udp_result_code::NO_FREE_SOCKET);
}

void network_stack::close_udp(udp_socket_handle which)
{
    if (names(which, sockets_))
    {
        udp_socket &socket = sockets_[which.slot_];

        dispatcher_.unbind(which.id());

        socket.generation_ = next_generation(socket.generation_);
        socket.open_ = false;
        socket.port_ = 0;
        socket.queue_.clear();
    }
}

uint16_t network_stack::udp_port(udp_socket_handle which) const
{
    return names(which, sockets_) ? sockets_[which.slot_].port_ : 0;
}

network_stack::send_udp_result network_stack::send_udp(udp_socket_handle socket, const udp_endpoint &destination, byte_view payload,
                                                     uint64_t now_ms)
{
    if (!names(socket, sockets_))
    {
        return minstd::unexpected(send_udp_result_code::NO_SOCKET);
    }

    if (destination.port_ == 0)
    {
        return minstd::unexpected(send_udp_result_code::BAD_PORT);
    }

    if (payload.length() > MAX_UDP_PAYLOAD)
    {
        return minstd::unexpected(send_udp_result_code::TOO_LONG);
    }

    if (!is_sendable_destination(destination.ip_address_, true))
    {
        return minstd::unexpected(send_udp_result_code::BAD_DESTINATION);
    }

    return send_udp_datagram(sockets_[socket.slot_].port_, destination, payload, now_ms);
}

network_stack::receive_udp_result network_stack::receive_udp(udp_socket_handle socket)
{
    if (!names(socket, sockets_))
    {
        return minstd::unexpected(receive_udp_result_code::NO_SOCKET);
    }

    udp_socket &open = sockets_[socket.slot_];

    const ring_queue<received_datagram, UDP_QUEUE_DEPTH>::front_result oldest = open.queue_.front();

    if (!oldest)
    {
        return minstd::unexpected(receive_udp_result_code::EMPTY);
    }

    const receive_udp_result received = *oldest;

    open.queue_.pop_front();

    return received;
}

network_stack::udp_error_result network_stack::take_udp_error(udp_socket_handle socket)
{
    if (!names(socket, sockets_))
    {
        return minstd::unexpected(receive_udp_result_code::NO_SOCKET);
    }

    udp_socket &open = sockets_[socket.slot_];

    if (!open.error_)
    {
        return minstd::unexpected(receive_udp_result_code::EMPTY);
    }

    const udp_error error = *open.error_;

    open.error_.reset();

    return error;
}

network_stack::take_completion_result network_stack::take_completion()
{
    return completion_queue_.take();
}

minstd::string_view network_stack::to_string(start_echo_result_code code) noexcept
{
    switch (code)
    {
    case start_echo_result_code::SUCCESS:
        return "started";
    case start_echo_result_code::TOO_LONG:
        return "payload too long";
    case start_echo_result_code::NO_FREE_SLOT:
        return "no free echo slot";
    }

    return "unknown";
}

minstd::string_view network_stack::to_string(open_udp_result_code code) noexcept
{
    switch (code)
    {
    case open_udp_result_code::SUCCESS:
        return "opened";
    case open_udp_result_code::PORT_IN_USE:
        return "port in use";
    case open_udp_result_code::NO_FREE_SOCKET:
        return "no free socket";
    }

    return "unknown";
}

minstd::string_view network_stack::to_string(send_udp_result_code code) noexcept
{
    switch (code)
    {
    case send_udp_result_code::SUCCESS:
        return "sent";
    case send_udp_result_code::NO_SOCKET:
        return "no socket";
    case send_udp_result_code::BAD_PORT:
        return "bad port";
    case send_udp_result_code::TOO_LONG:
        return "too long";
    case send_udp_result_code::BAD_DESTINATION:
        return "bad destination";
    case send_udp_result_code::NO_ROUTE:
        return "no route";
    }

    return "unknown";
}

minstd::string_view network_stack::to_string(receive_udp_result_code code) noexcept
{
    switch (code)
    {
    case receive_udp_result_code::SUCCESS:
        return "success";
    case receive_udp_result_code::NO_SOCKET:
        return "no socket";
    case receive_udp_result_code::EMPTY:
        return "empty";
    }

    return "unknown";
}

minstd::string_view network_stack::to_string(address_state state) noexcept
{
    switch (state)
    {
    case address_state::NONE:
        return "none";
    case address_state::CHECKING:
        return "checking";
    case address_state::IN_USE:
        return "in use";
    case address_state::CONFLICT:
        return "conflict";
    }

    return "unknown";
}

minstd::string_view network_stack::to_string(echo_state state) noexcept
{
    switch (state)
    {
    case network_stack::echo_state::FREE:
        return "free";
    case network_stack::echo_state::WAITING:
        return "waiting";
    case network_stack::echo_state::REPLIED:
        return "replied";
    case network_stack::echo_state::UNREACHABLE:
        return "unreachable";
    case network_stack::echo_state::NO_ROUTE:
        return "no route";
    case network_stack::echo_state::UNRESOLVED:
        return "no ARP reply";
    case network_stack::echo_state::NOT_SENT:
        return "not sent";
    case network_stack::echo_state::BAD_DESTINATION:
        return "bad destination";
    }

    return "unknown";
}

minstd::string_view network_stack::to_string(lookup_state state) noexcept
{
    switch (state)
    {
    case network_stack::lookup_state::FREE:
        return "free";
    case network_stack::lookup_state::WAITING:
        return "waiting";
    case network_stack::lookup_state::RESOLVED:
        return "resolved";
    case network_stack::lookup_state::NOT_FOUND:
        return "not found";
    case network_stack::lookup_state::SERVER_FAILED:
        return "server failed";
    case network_stack::lookup_state::TRUNCATED:
        return "answer too long for UDP";
    case network_stack::lookup_state::SERVER_UNREACHABLE:
        return "server unreachable";
    case network_stack::lookup_state::TIMED_OUT:
        return "timed out";
    case network_stack::lookup_state::NO_SERVER:
        return "no DNS server";
    case network_stack::lookup_state::BAD_NAME:
        return "bad name";
    }

    return "unknown";
}

minstd::string_view network_stack::to_string(counter which) noexcept
{
    return (which < counter::COUNT) ? stack_statistics::describe(which).name_ : minstd::string_view("unknown");
}
