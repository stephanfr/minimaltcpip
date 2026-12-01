// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "net/network_stack.h"

#include <array>

namespace
{
    constexpr uint32_t MIN_PREFIX = 1;
    constexpr uint32_t MAX_PREFIX = 32;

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

    //  What a classification tells its owner.

    udp_input udp_input_from(const classification &decided, uint64_t now_ms)
    {
        const udp_datagram &datagram = *decided.parsed().udp_;

        return {.binding_ = *decided.key().binding_,
                .source_ = {.ip_address_ = decided.parsed().ip_->source(), .port_ = datagram.source_port()},
                .payload_ = datagram.payload(),
                .now_ms_ = now_ms};
    }

    echo_input echo_input_from(const classification &decided, uint64_t now_ms)
    {
        const icmp_message &message = *decided.parsed().icmp_;

        return {.source_ = decided.parsed().ip_->source(),
                .sequence_ = message.sequence(),
                .payload_length_ = message.payload().length(),
                .now_ms_ = now_ms};
    }

    icmp_report icmp_report_from(const classification &decided, uint64_t now_ms)
    {
        const icmp_quote &quote = *decided.parsed().quote_;

        return {.destination_ = {.ip_address_ = quote.destination(), .port_ = quote.destination_port()},
                .reporter_ = decided.parsed().ip_->source(),
                .type_ = decided.parsed().icmp_->type(),
                .code_ = decided.parsed().icmp_->code(),
                .sequence_ = quote.sequence(),
                .now_ms_ = now_ms};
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

interface_configurations network_stack::configurations() const
{
    interface_configurations configurations;

    for (uint32_t i = 0; i < MAX_BINDINGS; i++)
    {
        if (bindings_[i].bound())
        {
            configurations[i] = bindings_[i].config_;
        }
    }

    return configurations;
}

classify_context network_stack::context_for(uint32_t binding) const
{
    const network_interface &nic = bindings_[binding].nic();

    return {.binding_ = binding, .hardware_ = nic.address(), .mtu_ = nic.mtu(), .configurations_ = configurations()};
}

bool network_stack::is_valid_source(ipv4_address source) const
{
    return frame_classifier::is_valid_source(configurations(), source);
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

    if (found)
    {
        execute(*found, frame_classifier::classify(context_for(*found), frame), now_ms);
    }
}

void network_stack::execute(uint32_t index, const classification &decided, uint64_t now_ms)
{
    decided.counts().for_each([this](stack_counters which)
                             { increment(which); });

    switch (decided.action())
    {
    case disposition::DROP:
        break;

    case disposition::REPLY:
        send_reply(index, *decided.reply_now(), now_ms);
        break;

    case disposition::REASSEMBLE:
        reassemble(index, *decided.parsed().ip_, now_ms);
        break;

    case disposition::OBSERVE_ARP:
        observe_arp(index, *decided.parsed().arp_, now_ms);
        break;

    case disposition::OBSERVE_REDIRECT:
        observe_redirect(index, *decided.parsed().ip_, *decided.parsed().icmp_, now_ms);
        break;

    case disposition::DISPATCH:
        dispatch(index, decided, now_ms);
        break;
    }
}

void network_stack::send_reply(uint32_t index, const immediate_reply &reply, uint64_t now_ms)
{
    switch (reply.kind())
    {
    case immediate_reply::reply_kind::ECHO_REPLY:
        if (const route_result way = route_from(index, reply.addresses().destination_))
        {
            send_ipv4(*way, icmp_echo_datagram_for(reply.addresses(), next_identification_++, reply.echo(), reply.data()), now_ms, NO_OWNER);
        }
        else
        {
            increment(counter::IP_NO_ROUTE);
        }
        break;

    case immediate_reply::reply_kind::ICMP_ERROR:
        send_icmp_error(index, reply.data(), reply.error(), now_ms);
        break;

    case immediate_reply::reply_kind::ARP_REPLY:
        send_arp(index, arp_packet::REPLY, reply.target_hardware(), reply.target());
        break;
    }
}

//  The DHCP client and the address claim see the packet first.  Either can give up the address, which is why
//      decide_arp() comes after them.

void network_stack::observe_arp(uint32_t index, const arp_packet &packet, uint64_t now_ms)
{
    binding_record &binding = bindings_[index];
    binding_sender sender(*this, index, now_ms);

    if (binding.dhcp_.state() != dhcp_client::client_state::STOPPED)
    {
        apply_dhcp(index, binding.dhcp_.input(packet, now_ms, sender));
    }

    apply_claim(index, binding.claim_.input(packet, now_ms, sender));

    const arp_decision decided = frame_classifier::decide_arp(binding.config_, packet);

    if (decided.learn_ && binding.neighbours_.update(packet.sender_address(), packet.sender_hardware(), now_ms, decided.for_us_))
    {
        release(index, packet.sender_address(), now_ms);
    }

    if (decided.reply_)
    {
        send_reply(index, *decided.reply_, now_ms);
    }
}

void network_stack::reassemble(uint32_t index, const ipv4_header &fragment, uint64_t now_ms)
{
    const uint32_t evictions = reassembler_.evictions();
    const ipv4_reassembler::add_result whole = reassembler_.add(index, fragment, now_ms);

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

    //  A whole datagram is never a fragment, so this recurses no further.

    execute(index, frame_classifier::classify_datagram(context_for(index), *reassembled), now_ms);
}

template <typename TABLE, typename INPUT_FROM>
void network_stack::deliver(TABLE &table, control_block_id owner, INPUT_FROM &&input_from, uint32_t index, const classification &decided,
                            uint64_t now_ms)
{
    //  Always found: a control block's keys are unbound before it is released.

    if (const auto found = table.find(owner))
    {
        if (decided.event() == dispatch_event::ERROR)
        {
            apply_step(owner, found->on_icmp_error(icmp_report_from(decided, now_ms)));
        }
        else
        {
            owner_sender sender(*this, owner, now_ms);

            apply_step(owner, found->on_input(input_from(decided, now_ms), sender), index, decided, now_ms);
        }
    }
}

void network_stack::dispatch(uint32_t index, const classification &decided, uint64_t now_ms)
{
    const frame_dispatcher::find_result owner = dispatcher_.find(decided.key());

    if (owner && (owner->kind_ == control_block_kind::ECHO))
    {
        deliver(echoes_, *owner, echo_input_from, index, decided, now_ms);
    }
    else if (owner && (owner->kind_ == control_block_kind::LOOKUP))
    {
        deliver(lookups_, *owner, udp_input_from, index, decided, now_ms);
    }
    else if (decided.event() == dispatch_event::ERROR)
    {
        deliver_icmp_error_legacy(decided);
    }
    else if (decided.parsed().udp_)
    {
        deliver_udp_legacy(index, decided, now_ms);
    }
}

void network_stack::apply_step(control_block_id owner, const step &taken)
{
    taken.counts_.for_each([this](stack_counters which)
                           { increment(which); });

    if (!taken.event_)
    {
        return;
    }

    if ((owner.kind_ == control_block_kind::LOOKUP) && (*taken.event_ == completion_event::SETTLED))
    {
        if (const auto lookup = lookups_.find(owner); lookup && lookup->result())
        {
            dns_cache_.insert(lookup->name(), lookup->result()->ip_address_, lookup->result()->ttl_seconds_, lookup->result()->received_ms_);
        }
    }

    complete({.which_ = owner, .event_ = *taken.event_});
}

void network_stack::apply_step(control_block_id owner, const step &taken, uint32_t index, const classification &decided, uint64_t now_ms)
{
    apply_step(owner, taken);

    if (taken.delivery_ == delivery::REFUSED)
    {
        unclaimed(index, decided, now_ms);
    }
}

void network_stack::unclaimed(uint32_t index, const classification &decided, uint64_t now_ms)
{
    if (decided.reply_if_unclaimed())
    {
        increment(counter::UDP_NO_PORT);
        send_reply(index, *decided.reply_if_unclaimed(), now_ms);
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
              NO_OWNER);
}

void network_stack::deliver_icmp_error_legacy(const classification &decided)
{
    const icmp_quote &quote = *decided.parsed().quote_;

    if (quote.protocol() == ipv4_header::PROTOCOL_UDP)
    {
        input_udp_error(quote, *decided.parsed().icmp_, decided.parsed().ip_->source());
    }
}

//  RFC 1122 3.2.2.2: taken only from the current first hop for the destination, about a datagram we sent, and naming
//      another gateway on the subnet it arrived through.  A network redirect moves only the host (3.3.1.2), as the
//      destination's mask isn't known.

void network_stack::observe_redirect(uint32_t index, const ipv4_header &packet, const icmp_message &message, uint64_t now_ms)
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

//  The socket that sent the datagram, matched by its port.

void network_stack::input_udp_error(const icmp_quote &quote, const icmp_message &message, ipv4_address reporter)
{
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

//  DHCP replies go to the binding's client, and the rest to an open socket.

void network_stack::deliver_udp_legacy(uint32_t index, const classification &decided, uint64_t now_ms)
{
    const ipv4_address source = decided.parsed().ip_->source();
    const udp_datagram &datagram = *decided.parsed().udp_;

    if (datagram.destination_port() == DHCP_CLIENT_PORT)
    {
        if (bindings_[index].dhcp_.state() == dhcp_client::client_state::STOPPED)
        {
            unclaimed(index, decided, now_ms);
        }
        else if (datagram.source_port() == DHCP_SERVER_PORT)
        {
            input_dhcp(index, datagram.payload(), now_ms);
        }
        else
        {
            //  A running client is listening here, whatever this datagram's source, so it isn't refused.

            increment(counter::UDP_NO_PORT);
        }

        return;
    }

    for (uint32_t i = 0; i < MAX_UDP_SOCKETS; i++)
    {
        udp_socket &socket = sockets_[i];

        if (!socket.open_ || (socket.port_ != datagram.destination_port()))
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

        queued->source_ = {.ip_address_ = source, .port_ = datagram.source_port()};
        queued->payload_.clear();
        queued->payload_.append(datagram.payload());

        //  Whoever reads the socket reads until it is empty, so only its first datagram is worth a wake.

        if (was_empty)
        {
            complete({.which_ = udp_socket_handle(i, socket.generation_).id(), .event_ = completion_event::RECEIVED});
        }

        return;
    }

    unclaimed(index, decided, now_ms);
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
        stack_.send_ipv4({.binding_ = binding_, .next_hop_ = endpoints.destination_}, datagram, now_ms_, NO_OWNER);
        return;
    }

    const route_result way = stack_.route_from(binding_, endpoints.destination_);

    if (!way)
    {
        stack_.increment(counter::IP_NO_ROUTE);
        return;
    }

    stack_.send_ipv4(*way, datagram, now_ms_, NO_OWNER);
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

control_block_sender::send_result network_stack::owner_sender::send_udp(uint16_t source_port, const udp_endpoint &destination, byte_view payload)
{
    const route_result way = stack_.route(destination.ip_address_);

    if (!way)
    {
        stack_.increment(counter::IP_NO_ROUTE);
        return minstd::unexpected(send_result_code::NO_ROUTE);
    }

    //  Checked before it is built, which would cut a payload that is too long.

    if (stack_.over_mtu(way->binding_, ipv4_header::SIZE + udp_datagram::HEADER_SIZE + payload.length()))
    {
        stack_.increment(counter::IP_OVER_MTU);
        return minstd::unexpected(send_result_code::TOO_LONG);
    }

    const ipv4_datagram datagram = udp_datagram_for({.source_ = stack_.source_for(*way), .destination_ = destination.ip_address_},
                                                    stack_.next_identification_++, {.source_ = source_port, .destination_ = destination.port_}, payload);

    stack_.increment(counter::UDP_SENT);

    return stack_.send_ipv4(*way, datagram, now_ms_, owner_);
}

control_block_sender::send_result network_stack::owner_sender::send_echo_request(ipv4_address destination, const icmp_echo_fields &fields,
                                                                                 size_t payload_length)
{
    const route_result way = stack_.route(destination);

    if (!way)
    {
        stack_.increment(counter::IP_NO_ROUTE);
        return minstd::unexpected(send_result_code::NO_ROUTE);
    }

    const ipv4_datagram request = icmp_echo_datagram_for({.source_ = stack_.source_for(*way), .destination_ = destination},
                                                         stack_.next_identification_++, fields, byte_view(ECHO_DATA.bytes_).first(payload_length));

    return stack_.send_ipv4(*way, request, now_ms_, owner_);
}

ipv4_address network_stack::source_for(const route_entry &way) const
{
    return bindings_[way.binding_].config_.ip_address_;
}

control_block_sender::send_result network_stack::send_ipv4(const route_entry &way, const ipv4_datagram &datagram, uint64_t now_ms,
                                                           control_block_id owner)
{
    using send_result_code = control_block_sender::send_result_code;

    binding_record &binding = bindings_[way.binding_];
    const mac_address our_mac = binding.nic().address();
    minstd::simple_result sent;

    if (over_mtu(way.binding_, datagram.length()))
    {
        increment(counter::IP_OVER_MTU);
        return minstd::unexpected(send_result_code::TOO_LONG);
    }

    if (is_broadcast_hop(way))
    {
        sent = send_frame(way.binding_, datagram.to_frame({.source_ = our_mac, .destination_ = ETHERNET_BROADCAST}));
    }
    else if (const arp_cache::lookup_result hardware = binding.neighbours_.lookup(way.next_hop_, now_ms))
    {
        sent = send_frame(way.binding_, datagram.to_frame({.source_ = our_mac, .destination_ = *hardware}));
    }
    else
    {
        sent = hold(way, datagram, now_ms, owner);

        //  Even with no room to hold it: a later datagram may find the hop resolved.

        if (binding.neighbours_.resolve(way.next_hop_, now_ms))
        {
            send_arp(way.binding_, arp_packet::REQUEST, mac_address(), way.next_hop_);
        }
    }

    if (!sent)
    {
        return minstd::unexpected(send_result_code::NOT_SENT);
    }

    return {};
}

minstd::simple_result network_stack::send_frame(uint32_t index, const ethernet_frame &frame)
{
    if (!bindings_[index].nic().transmit(frame))
    {
        increment(counter::TRANSMIT_FAILURES);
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
    send_frame(index, packet.to_frame());
}

minstd::simple_result network_stack::send_arp_request(uint32_t index, ipv4_address sender_address, ipv4_address target)
{
    const arp_packet packet = {arp_packet::REQUEST, {.sender_mac_address_ = bindings_[index].nic().address(),
                                                     .sender_ip_address_ = sender_address,
                                                     .target_mac_address_ = mac_address(),
                                                     .target_ip_address_ = target}};

    return send_frame(index, packet.to_frame());
}

minstd::simple_result network_stack::hold(const route_entry &way, const ipv4_datagram &datagram, uint64_t now_ms, control_block_id owner)
{
    for (held_datagram &held : held_)
    {
        if (!held.used_)
        {
            held.used_ = true;
            held.binding_ = way.binding_;
            held.next_hop_ = way.next_hop_;
            held.expires_ms_ = now_ms + HOLD_MS;
            held.owner_ = owner;
            held.datagram_ = datagram;
            return {};
        }
    }

    increment(counter::HELD_FRAMES_DROPPED);

    return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
}

//  The hop has just resolved, so each goes straight out, unless the MTU shrank while it was held.

void network_stack::release(uint32_t index, ipv4_address next_hop, uint64_t now_ms)
{
    for (held_datagram &held : held_)
    {
        if (held.used_ && (held.binding_ == index) && (held.next_hop_ == next_hop))
        {
            const control_block_id owner = held.owner_;

            held.used_ = false;

            //  Its owner isn't the one sending it now, so it can be told at once.

            if (!send_ipv4({.binding_ = index, .next_hop_ = next_hop}, held.datagram_, now_ms, owner))
            {
                notify_send_failed(owner, send_failure::NOT_SENT);
            }
        }
    }
}

void network_stack::drop_held(uint32_t index, ipv4_address next_hop, send_failure failure)
{
    for (held_datagram &held : held_)
    {
        if (held.used_ && (held.binding_ == index) && (held.next_hop_ == next_hop))
        {
            held.used_ = false;
            increment(counter::HELD_FRAMES_DROPPED);
            notify_send_failed(held.owner_, failure);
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
            notify_send_failed(held.owner_, send_failure::NOT_SENT);
        }
    }
}

void network_stack::notify_send_failed(control_block_id owner, send_failure failure)
{
    switch (owner.kind_)
    {
    case control_block_kind::ECHO:
        if (const auto echo = echoes_.find(owner))
        {
            apply_step(owner, echo->on_send_failed(failure));
        }
        break;

    case control_block_kind::LOOKUP:
        if (const auto lookup = lookups_.find(owner))
        {
            apply_step(owner, lookup->on_send_failed(failure));
        }
        break;

    case control_block_kind::NONE:
    case control_block_kind::UDP_SOCKET:
    case control_block_kind::BINDING:
        break;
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
                drop_held(index, address, send_failure::UNRESOLVED);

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
            drop_held(held.binding_, held.next_hop_, send_failure::UNRESOLVED);
        }
    }

    lookups_.for_each([&](control_block_id which, dns_lookup &lookup)
                      {
                          if (now_ms >= lookup.next_deadline())
                          {
                              owner_sender sender(*this, which, now_ms);

                              apply_step(which, lookup.on_deadline(now_ms, sender));
                          } });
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

    lookups_.for_each([&](control_block_id, const dns_lookup &lookup)
                      { next = (lookup.next_deadline() < next) ? lookup.next_deadline() : next; });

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

    const minstd::optional<control_block_id> next = echoes_.peek_free();

    if (!next)
    {
        return minstd::unexpected(start_echo_result_code::NO_FREE_SLOT);
    }

    //  The slot in its low bits and the generation above, so a late reply to the slot's last echo doesn't match.

    const uint16_t identifier = static_cast<uint16_t>(next->generation_ * MAX_ECHOES + next->slot_);
    const icmp_echo_fields request = {.type_ = icmp_message::ECHO_REQUEST, .identifier_ = identifier, .sequence_ = sequence};
    const control_block_id which = *echoes_.allocate(destination, request, payload_length, now_ms);
    icmp_echo &echo = *echoes_.find(which);

    dispatcher_.bind(dispatch_key::for_echo(identifier), which);

    //  A reply to an echo comes from the host it was sent to, so a broadcast's could never match.

    if (is_sendable_destination(destination, false))
    {
        owner_sender sender(*this, which, now_ms);

        apply_step(which, echo.start(sender));
    }
    else
    {
        apply_step(which, echo.reject_destination());
    }

    return echo_handle(which);
}

network_stack::echo_status network_stack::echo(echo_handle which) const
{
    const auto found = echoes_.find(which.id());

    return found ? found->status() : echo_status();
}

//  A datagram still held for ARP keeps the finished echo's id, which no longer names anything.

void network_stack::finish_echo(echo_handle which)
{
    dispatcher_.unbind(which.id());
    echoes_.release(which.id());
}

network_stack::start_lookup_result network_stack::start_lookup(minstd::string_view name, uint64_t now_ms)
{
    if (!lookups_.peek_free())
    {
        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
    }

    const auto settled = [&](lookup_state state, const minstd::optional<ipv4_address> &cached = minstd::nullopt)
    {
        const control_block_id which = *lookups_.allocate(state, cached);

        apply_step(which, step{.event_ = completion_event::SETTLED});

        return lookup_handle(which);
    };

    const dns_name::parse_result parsed = dns_name::parse(name);

    if (!parsed)
    {
        return settled(lookup_state::BAD_NAME);
    }

    if (const dns_cache::lookup_result cached = dns_cache_.lookup(*parsed, now_ms))
    {
        increment(counter::DNS_CACHE_HITS);
        return settled(lookup_state::RESOLVED, *cached);
    }

    ipv4_address server;

    for (const binding_record &binding : bindings_)
    {
        if (binding.bound() && !binding.config_.ip_address_.is_unspecified() && !binding.config_.dns_server_ip_address_.is_unspecified())
        {
            server = binding.config_.dns_server_ip_address_;
            break;
        }
    }

    if (server.is_unspecified())
    {
        return settled(lookup_state::NO_SERVER);
    }

    const uint16_t id = static_cast<uint16_t>(random() >> 48);
    const uint16_t port = ephemeral_port();
    const control_block_id which = *lookups_.allocate(*parsed, server, id, port);

    dispatcher_.bind(dispatch_key::for_udp(port), which);

    owner_sender sender(*this, which, now_ms);

    apply_step(which, lookups_.find(which)->start(now_ms, sender));

    return lookup_handle(which);
}

network_stack::lookup_status network_stack::lookup(lookup_handle which) const
{
    const auto found = lookups_.find(which.id());

    return found ? found->status() : lookup_status();
}

void network_stack::finish_lookup(lookup_handle which)
{
    dispatcher_.unbind(which.id());
    lookups_.release(which.id());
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

    owner_sender sender(*this, socket.id(), now_ms);

    switch (sender.send_udp(sockets_[socket.slot_].port_, destination, payload).result_code())
    {
    case control_block_sender::send_result_code::NO_ROUTE:
        return minstd::unexpected(send_udp_result_code::NO_ROUTE);

    case control_block_sender::send_result_code::TOO_LONG:
        return minstd::unexpected(send_udp_result_code::TOO_LONG);

    //  Lost here is no different from lost on the wire: it is counted, and UDP promises no more.

    case control_block_sender::send_result_code::NOT_SENT:
    case control_block_sender::send_result_code::SUCCESS:
        break;
    }

    return {};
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
