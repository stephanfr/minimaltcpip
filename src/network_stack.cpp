// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "network_stack.h"

#include <array>
#include <new>

namespace minimaltcpip
{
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

        udp_input udp_input_from(const classification &decided, control_block_id binding, stack_time now)
        {
            const udp_datagram &datagram = *decided.parsed().udp_;

            return {.binding_ = binding,
                    .destination_ = decided.parsed().ip_->destination(),
                    .source_ = {.ip_address_ = decided.parsed().ip_->source(), .port_ = datagram.source_port()},
                    .payload_ = datagram.payload(),
                    .now_ = now};
        }

        echo_input echo_input_from(const classification &decided, stack_time now)
        {
            const icmp_message &message = *decided.parsed().icmp_;

            return {.source_ = decided.parsed().ip_->source(),
                    .sequence_ = message.sequence(),
                    .payload_length_ = message.payload().length(),
                    .now_ = now};
        }

        icmp_report icmp_report_from(const classification &decided, minstd::optional<uint32_t> path_mtu, stack_time now)
        {
            const icmp_quote &quote = *decided.parsed().quote_;

            return {.destination_ = {.ip_address_ = quote.destination(), .port_ = quote.destination_port()},
                    .reporter_ = decided.parsed().ip_->source(),
                    .type_ = decided.parsed().icmp_->type(),
                    .code_ = decided.parsed().icmp_->code(),
                    .sequence_ = quote.sequence(),
                    .tcp_sequence_ = quote.tcp_sequence_number(),
                    .path_mtu_ = path_mtu,
                    .now_ = now};
        }

        //  Why an echo whose request didn't go out failed to start.

        network_stack::start_echo_result_code start_failure(control_block_sender::send_result_code code)
        {
            switch (code)
            {
            case control_block_sender::send_result_code::BAD_DESTINATION:
                return network_stack::start_echo_result_code::BAD_DESTINATION;

            case control_block_sender::send_result_code::NO_ROUTE:
                return network_stack::start_echo_result_code::NO_ROUTE;

            case control_block_sender::send_result_code::TOO_LONG:
                return network_stack::start_echo_result_code::TOO_LONG;

            case control_block_sender::send_result_code::SUCCESS:
            case control_block_sender::send_result_code::NOT_SENT:
            case control_block_sender::send_result_code::BUSY:
                break;
            }

            return network_stack::start_echo_result_code::NOT_SENT;
        }

        udp_socket::send_result udp_send_result(control_block_sender::send_result_code code)
        {
            switch (code)
            {
            case control_block_sender::send_result_code::BAD_DESTINATION:
                return minstd::unexpected(send_udp_result_code::BAD_DESTINATION);

            case control_block_sender::send_result_code::NO_ROUTE:
                return minstd::unexpected(send_udp_result_code::NO_ROUTE);

            case control_block_sender::send_result_code::TOO_LONG:
                return minstd::unexpected(send_udp_result_code::TOO_LONG);

            case control_block_sender::send_result_code::NOT_SENT:
            case control_block_sender::send_result_code::BUSY:
                return minstd::unexpected(send_udp_result_code::NOT_SENT);

            case control_block_sender::send_result_code::SUCCESS:
                break;
            }

            return {};
        }

        //  The largest segment a datagram of 'mtu' bytes carries.

        uint16_t mss_for(uint32_t mtu)
        {
            constexpr uint32_t HEADERS = ipv4_header::SIZE + tcp_segment::HEADER_SIZE;

            const uint32_t mss = (mtu > HEADERS) ? (mtu - HEADERS) : 0;

            return (mss < UINT16_MAX) ? static_cast<uint16_t>(mss) : UINT16_MAX;
        }

        //  What receive() would return something for: bytes, or the peer's end.

        bool readable(const tcp_status &status)
        {
            return (status.readable_ > 0) || status.peer_finished_;
        }

        //  Whether a binding can answer from the address a datagram was sent to: its own, or a broadcast it hears, which
        //      is answered from its own.

        bool answers_as(const interface_configuration &ours, ipv4_address asked) noexcept
        {
            return (asked == ours.ip_address_) || asked.is_broadcast() || asked.is_subnet_broadcast_of(ours.ip_address_, ours.prefix_length_);
        }
    } // namespace

    static_assert(dhcp_message::MAX_SIZE <= network_stack::MAX_UDP_PAYLOAD);
    static_assert(dns_query::MAX_SIZE <= network_stack::MAX_UDP_PAYLOAD);

    network_stack::create_result network_stack::create(minstd::pmr::memory_resource &resource, const stack_key &key, uint32_t limits)
    {
        if (limits != network_stack_limits::SIGNATURE)
        {
            return minstd::unexpected(create_result_code::LIMITS_DIFFER);
        }

        void *const memory = resource.allocate(sizeof(network_stack), alignof(network_stack));

        if (memory == nullptr)
        {
            return minstd::unexpected(create_result_code::OUT_OF_MEMORY);
        }

        return minstd::unique_ptr<network_stack>(new (memory) network_stack(key), resource);
    }

    network_stack::network_stack(const stack_key &key)
        : output_(links_, statistics_, *this),
          dns_random_(key, secure_random::purpose::DNS),
          local_network_random_(key, secure_random::purpose::LOCAL_NETWORK),
          isn_(key)
    {
        //  No socket gets the DHCP client's port.  On an interface whose client runs, start_dhcp() binds it to the client.

        (void)dispatcher_.bind(dispatch_key::for_udp(DHCP_CLIENT_PORT), control_block_id());      //  can't fail: empty
    }

    network_stack::~network_stack()
    {
        if (owners_ != 0)
        {
            minstd::contract_violation("network_stack destroyed with an owner still open", __FILE__, __LINE__);
        }
    }

    void network_stack::check_serialized() const
    {
        if (serialization_check_ && !serialization_check_->get().held())
        {
            minstd::contract_violation("network_stack called without its caller's lock", __FILE__, __LINE__);
        }
    }

    network_stack::index_result network_stack::find(const link_device &interface) const
    {
        for (uint32_t i = 0; i < MAX_BINDINGS; i++)
        {
            if (links_[i].bound() && (&links_[i].device() == &interface))
            {
                return i;
            }
        }

        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
    }

    network_stack::binding_index_result network_stack::find(control_block_id binding) const
    {
        if ((binding.kind_ != control_block_kind::BINDING) || (binding.slot_ >= MAX_BINDINGS) || !links_[binding.slot_].bound() ||
            (binding.generation_ != bindings_[binding.slot_].generation_))
        {
            return minstd::unexpected(binding_result_code::UNBOUND);
        }

        return binding.slot_;
    }

    network_stack::index_result network_stack::binding_with(ipv4_address address) const
    {
        for (uint32_t index = 0; index < MAX_BINDINGS; index++)
        {
            if (links_[index].has_address() && (links_[index].config_.ip_address_ == address))
            {
                return index;
            }
        }

        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
    }

    //  A free binding for the interface, emptied of what it held.

    network_stack::claim_result network_stack::claim(link_device &interface)
    {
        if (find(interface))
        {
            return minstd::unexpected(bind_result_code::ALREADY_BOUND);
        }

        claim_result index = minstd::unexpected(bind_result_code::TABLE_FULL);

        for (uint32_t i = 0; !index && (i < MAX_BINDINGS); i++)
        {
            if (!links_[i].bound())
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

        links_[*index] = {.device_ = minstd::reference_wrapper<link_device>(interface), .config_ = configuration()};
        binding.requested_ = configuration();
        binding.claim_.stop();
        binding.dhcp_.stop();
        binding.link_ups_ = interface.link_ups();
        binding.generation_ = next_generation(binding.generation_);

        return index;
    }

    network_stack::bind_result network_stack::bind(link_device &interface, const configuration &configuration, stack_time now)
    {
        check_serialized();

        const ipv4_address address = configuration.ip_address_;
        const uint32_t prefix = configuration.prefix_length_;

        if ((prefix < MIN_PREFIX) || (prefix > MAX_PREFIX))
        {
            return minstd::unexpected(bind_result_code::BAD_PREFIX);
        }

        if (!address.is_assignable_host() || address.is_network_or_broadcast_of(address, prefix))
        {
            return minstd::unexpected(bind_result_code::BAD_ADDRESS);
        }

        if (!configuration.gateway_ip_address_.is_unspecified() && !configuration.gateway_ip_address_.is_gateway_for(address, prefix))
        {
            return minstd::unexpected(bind_result_code::BAD_GATEWAY);
        }

        if (!configuration.dns_server_ip_address_.is_unspecified() && !configuration.dns_server_ip_address_.is_another_host_from(address, prefix))
        {
            return minstd::unexpected(bind_result_code::BAD_DNS_SERVER);
        }

        const claim_result index = claim(interface);

        if (!index)
        {
            return minstd::unexpected(index.result_code());
        }

        binding_record &binding = bindings_[*index];

        binding.requested_ = configuration;
        binding.claim_.start(interface.address(), address, local_network_random_(), now);

        return minimaltcpip::binding(*this, binding_id(*index));
    }

    network_stack::bind_result network_stack::start_dhcp(link_device &interface, stack_time now)
    {
        check_serialized();

        const claim_result index = claim(interface);

        if (!index)
        {
            return minstd::unexpected(index.result_code());
        }

        binding_sender sender(*this, *index, now);

        bindings_[*index].dhcp_.start(interface.address(), local_network_random_.fork(interface.address()), now, sender);
        (void)dispatcher_.bind(dispatch_key::for_udp(DHCP_CLIENT_PORT, *index), binding_id(*index));     //  can't fail: claim() freed it

        return minimaltcpip::binding(*this, binding_id(*index));
    }

    void network_stack::forget_binding(uint32_t index)
    {
        binding_record &binding = bindings_[index];

        binding.dhcp_.stop();
        forget_link_state(index);
        dispatcher_.unbind(binding_id(index));

        links_[index] = ipv4_link();
        binding.requested_ = configuration();
        binding.claim_.stop();
        binding.generation_ = next_generation(binding.generation_);
        binding.release_by_.reset();
    }

    binding::configuration_result network_stack::configuration_for(control_block_id binding) const
    {
        check_serialized();

        const binding_index_result index = find(binding);

        if (!index)
        {
            return minstd::unexpected(index.result_code());
        }

        if (!links_[*index].has_address())
        {
            return minstd::unexpected(binding_result_code::NO_ADDRESS);
        }

        return links_[*index].config_;
    }

    binding::address_status_result network_stack::address_status_for(control_block_id binding) const
    {
        check_serialized();

        const binding_index_result index = find(binding);

        if (!index)
        {
            return minstd::unexpected(index.result_code());
        }

        if (links_[*index].has_address())
        {
            return address_state::IN_USE;
        }

        const binding_record &record = bindings_[*index];

        if ((record.claim_.state() == address_claim::claim_state::PROBING) || (record.dhcp_.state() == dhcp_client::client_state::CHECKING) ||
            (record.dhcp_.state() == dhcp_client::client_state::REBOOTING))
        {
            return address_state::CHECKING;
        }

        return (record.dhcp_.state() == dhcp_client::client_state::STOPPED) ? address_state::CONFLICT : address_state::NONE;
    }

    //  A static binding's client is always STOPPED, and a DHCP binding's never is.

    binding::dhcp_status_result network_stack::dhcp_status_for(control_block_id binding) const
    {
        check_serialized();

        const binding_index_result index = find(binding);

        if (!index)
        {
            return minstd::unexpected(index.result_code());
        }

        const dhcp_client &client = bindings_[*index].dhcp_;

        if (client.state() == dhcp_client::client_state::STOPPED)
        {
            return minstd::unexpected(binding_result_code::NOT_DHCP);
        }

        return dhcp_status{client.state(), client.current_lease(), client.counts()};
    }

    binding::neighbours_result network_stack::neighbours_for(control_block_id binding) const
    {
        check_serialized();

        const binding_index_result index = find(binding);

        if (!index)
        {
            return minstd::unexpected(index.result_code());
        }

        return *output_.neighbours(*index);         //  can't fail: the link is bound
    }

    binding::begin_release_result network_stack::begin_release_for(control_block_id binding, stack_time now)
    {
        check_serialized();

        recheck_links(now);

        const binding_index_result index = find(binding);

        if (!index)
        {
            return minstd::unexpected(index.result_code());
        }

        binding_record &record = bindings_[*index];

        if (record.release_by_)
        {
            return minstd::unexpected(binding_result_code::RELEASING);
        }

        if (!release_waits(*index, now))
        {
            finish_release(*index, now);
            return {};
        }

        record.release_by_ = now + MAX_RELEASE_WAIT;
        output_.resolve_hop(*output_.route_from(*index, record.dhcp_.current_lease().server_), now);      //  can't fail: release_waits() found it

        return {};
    }

    bool network_stack::release_waits(uint32_t binding, stack_time now)
    {
        const dhcp_client &client = bindings_[binding].dhcp_;

        if (!client.has_lease() || !links_[binding].device().link_up())
        {
            return false;
        }

        const route_result way = output_.route_from(binding, client.current_lease().server_);

        return way && !output_.hop_is_known(*way, now);
    }

    bool network_stack::release_due(uint32_t binding, stack_time now)
    {
        const minstd::optional<stack_time> release_by = bindings_[binding].release_by_;

        return release_by && ((now >= *release_by) || !release_waits(binding, now));
    }

    void network_stack::finish_release(uint32_t binding, stack_time now)
    {
        binding_record &record = bindings_[binding];
        const control_block_id id = binding_id(binding);
        const route_result way = output_.route_from(binding, record.dhcp_.current_lease().server_);

        //  The RELEASE goes out while the binding still has its address.

        if (record.dhcp_.has_lease() && way && output_.hop_is_known(*way, now))
        {
            binding_sender sender(*this, binding, now);

            record.dhcp_.release(sender);
        }

        forget_binding(binding);
        complete({.which_ = id, .event_ = completion_event::RELEASED});
    }

    interface_configurations network_stack::configurations() const
    {
        interface_configurations configurations;

        for (uint32_t i = 0; i < MAX_BINDINGS; i++)
        {
            if (links_[i].bound())
            {
                configurations[i] = links_[i].config_;
            }
        }

        return configurations;
    }

    classify_context network_stack::context_for(uint32_t binding) const
    {
        const ipv4_link &link = links_[binding];

        return {.binding_ = binding, .hardware_ = link.device().address(), .mtu_ = link.mtu(), .configurations_ = configurations()};
    }

    bool network_stack::is_valid_source(ipv4_address source) const
    {
        return frame_classifier::is_valid_source(configurations(), source);
    }

    void network_stack::input(link_device &interface, const ethernet_frame &frame, stack_time now)
    {
        check_serialized();

        recheck_links(now);

        const index_result found = find(interface);

        if (found)
        {
            execute(*found, frame_classifier::classify(context_for(*found), frame), now);

            //  The frame may have been ARP's answer for a release.

            if (release_due(*found, now))
            {
                finish_release(*found, now);
            }
        }
    }

    void network_stack::execute(uint32_t index, const classification &decided, stack_time now)
    {
        decided.counts().for_each([this](stack_counters which)
                                 { increment(which); });

        switch (decided.action())
        {
        case disposition::DROP:
            break;

        case disposition::REPLY:
            send_reply(index, *decided.reply_now(), now);
            break;

        case disposition::REASSEMBLE:
            reassemble(index, *decided.parsed().ip_, now);
            break;

        case disposition::OBSERVE_ARP:
            observe_arp(index, *decided.parsed().arp_, now);
            break;

        case disposition::OBSERVE_REDIRECT:
            observe_redirect(index, *decided.parsed().ip_, *decided.parsed().icmp_, now);
            break;

        case disposition::DISPATCH:
            dispatch(index, decided, now);
            break;
        }
    }

    void network_stack::send_reply(uint32_t index, const immediate_reply &reply, stack_time now)
    {
        switch (reply.kind())
        {
        case immediate_reply::reply_kind::ECHO_REPLY:
            if (const route_result way = output_.route_from(index, reply.addresses().destination_))
            {
                (void)output_.send(*way, [&]() { return icmp_echo_datagram_for(reply.addresses(), output_.next_identification(), reply.echo(), reply.data()); }, now,
                                   ipv4_output::NO_OWNER);      //  the pinger tries again
            }
            else
            {
                increment(counter::IP_NO_ROUTE);
            }
            break;

        case immediate_reply::reply_kind::ICMP_ERROR:
            send_icmp_error(index, reply.data(), reply.error(), now);
            break;

        case immediate_reply::reply_kind::ARP_REPLY:
            output_.send_arp_reply(index, reply.target_hardware(), reply.target());
            break;

        case immediate_reply::reply_kind::TCP_RESET:
            send_tcp_reset(index, reply, now);
            break;
        }
    }

    void network_stack::send_tcp_reset(uint32_t index, const immediate_reply &reset, stack_time now)
    {
        const route_result way = output_.route_from(index, reset.addresses().destination_);

        if (!way)
        {
            increment(counter::IP_NO_ROUTE);
            return;
        }

        if (!output_.hop_is_known(*way, now))
        {
            return;
        }

        increment(counter::TCP_RESETS_SENT);
        (void)output_.send(*way, [&]() { return tcp_segment_for(reset.addresses(), output_.next_identification(), reset.segment(), byte_view()); }, now,
                           ipv4_output::NO_OWNER);      //  the peer tries again, or gives up
    }

    //  The DHCP client and the address claim see the packet first.  Either can give up the address, which is why
    //      decide_arp() comes after them.

    void network_stack::observe_arp(uint32_t index, const arp_packet &packet, stack_time now)
    {
        binding_record &binding = bindings_[index];
        binding_sender sender(*this, index, now);

        if (binding.dhcp_.state() != dhcp_client::client_state::STOPPED)
        {
            apply_dhcp(index, binding.dhcp_.input(packet, now, sender));
        }

        apply_claim(index, binding.claim_.input(packet, now, sender));

        const arp_decision decided = frame_classifier::decide_arp(links_[index].config_, packet);

        if (decided.learn_)
        {
            output_.learn_neighbour(index, packet.sender_address(), packet.sender_hardware(), now, decided.for_us_);
        }

        if (decided.reply_)
        {
            send_reply(index, *decided.reply_, now);
        }
    }

    void network_stack::reassemble(uint32_t index, const ipv4_header &fragment, stack_time now)
    {
        const uint32_t evictions = reassembler_.evictions();
        const ipv4_reassembler::add_result whole = reassembler_.add(index, fragment, now);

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

        execute(index, frame_classifier::classify_datagram(context_for(index), *reassembled), now);
    }

    template <typename TABLE, typename INPUT_FROM>
    void network_stack::deliver(TABLE &table, control_block_id owner, INPUT_FROM &&input_from, uint32_t index, const classification &decided,
                                stack_time now)
    {
        //  Always found: a control block's keys are unbound before it is released.

        if (const auto found = table.find(owner))
        {
            if (decided.event() == dispatch_event::ERROR)
            {
                apply_step(owner, found->on_icmp_error(icmp_report_from(decided, learn_path_mtu(index, decided, now), now)));
            }
            else
            {
                owner_sender sender(*this, owner, now);

                apply_step(owner, found->on_input(input_from(decided, now), sender), index, decided, now);
            }
        }
    }

    //  Only from an error a control block owns, so about what one of ours sent to that host (RFC 5927 4.1).

    minstd::optional<uint32_t> network_stack::learn_path_mtu(uint32_t index, const classification &decided, stack_time now)
    {
        const icmp_message &error = *decided.parsed().icmp_;

        if ((error.type() != icmp_message::DESTINATION_UNREACHABLE) || (error.code() != icmp_message::CODE_FRAGMENTATION_NEEDED))
        {
            return minstd::nullopt;
        }

        const icmp_quote &quote = *decided.parsed().quote_;
        const ipv4_output::mtu_result learned =
            output_.learn_path_mtu(index, quote.destination(), {.next_hop_mtu_ = error.next_hop_mtu(), .refused_length_ = quote.total_length()}, now);

        return learned ? minstd::optional<uint32_t>(*learned) : minstd::nullopt;
    }

    void network_stack::dispatch(uint32_t index, const classification &decided, stack_time now)
    {
        const frame_dispatcher::find_result owner = dispatcher_.find(decided.key());
        const auto udp_input_for = [this, index](const classification &datagram, stack_time at)
        { return udp_input_from(datagram, binding_id(index), at); };

        if (decided.parsed().tcp_ && (!owner || (owner->kind_ == control_block_kind::TCP_LISTENER)) && time_wait_input(decided, now))
        {
            return;
        }

        switch (owner ? owner->kind_ : control_block_kind::NONE)
        {
        case control_block_kind::ECHO:
            deliver(echoes_, *owner, echo_input_from, index, decided, now);
            break;

        case control_block_kind::LOOKUP:
            deliver(lookups_, *owner, udp_input_for, index, decided, now);
            break;

        case control_block_kind::UDP_SOCKET:
            deliver(sockets_, *owner, udp_input_for, index, decided, now);
            break;

        case control_block_kind::TCP_CONNECTION:
            deliver_tcp(*owner, index, decided, now);
            break;

        //  An error about a segment no connection has, such as a SYN-ACK whose connection is gone, finds its listener.

        case control_block_kind::TCP_LISTENER:
            if (decided.event() != dispatch_event::ERROR)
            {
                listener_input(*owner, index, decided, now);
            }
            break;

        case control_block_kind::BINDING:

            //  An error about what its DHCP client sent changes nothing: the client's retries ride it out.

            if (decided.event() == dispatch_event::DATA)
            {
                apply_step(*owner, deliver_dhcp(index, udp_input_for(decided, now)), index, decided, now);
            }
            break;

        case control_block_kind::NONE:
            unclaimed(index, decided, now);
            break;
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
                dns_cache_.insert(lookup->source(), lookup->name(), lookup->result()->ip_address_, lookup->result()->ttl_seconds_, lookup->result()->received_);
            }
        }

        complete({.which_ = owner, .event_ = *taken.event_});
    }

    void network_stack::apply_step(control_block_id owner, const step &taken, uint32_t index, const classification &decided, stack_time now)
    {
        apply_step(owner, taken);

        if (taken.delivery_ == delivery::REFUSED)
        {
            unclaimed(index, decided, now);
        }
    }

    void network_stack::unclaimed(uint32_t index, const classification &decided, stack_time now)
    {
        if (!decided.reply_if_unclaimed())
        {
            return;
        }

        if (decided.reply_if_unclaimed()->kind() == immediate_reply::reply_kind::ICMP_ERROR)
        {
            increment(counter::UDP_NO_PORT);
        }

        send_reply(index, *decided.reply_if_unclaimed(), now);
    }

    void network_stack::send_icmp_error(uint32_t index, byte_view quote, const icmp_error_fields &error, stack_time now)
    {
        const ipv4_address source(quote.be32(12));
        const ipv4_address destination(quote.be32(16));
        const size_t header_length = (quote[0] & 0x0FU) * 4U;
        const bool about_an_error = (quote[9] == ipv4_header::PROTOCOL_ICMP) && icmp_message::is_error(quote[header_length]);
        const bool source_is_one_host = is_valid_source(source);

        //  RFC 1122 3.2.2: never about an error, a broadcast or multicast, or a source that isn't a single host.

        if (quote.empty() || about_an_error || !source_is_one_host || (destination != links_[index].config_.ip_address_))
        {
            return;
        }

        const route_result way = output_.route_from(index, source);

        if (!way)
        {
            return;
        }

        if ((now < next_icmp_error_) || !output_.hop_is_known(*way, now))
        {
            increment(counter::ICMP_ERRORS_SUPPRESSED);
            return;
        }

        next_icmp_error_ = now + ICMP_ERROR_INTERVAL;
        increment(counter::ICMP_ERRORS_SENT);
        (void)output_.send(*way, [&]() { return icmp_error_datagram_for({.source_ = destination, .destination_ = source}, output_.next_identification(), error, quote); },
                           now, ipv4_output::NO_OWNER);      //  errors are best effort
    }

    //  RFC 1122 3.2.2.2: taken only from the current first hop for the destination, about a datagram we sent, and naming
    //      another gateway on the subnet it arrived through.  A network redirect moves only the host (3.3.1.2), as the
    //      destination's mask isn't known.

    void network_stack::observe_redirect(uint32_t index, const ipv4_header &packet, const icmp_message &message, stack_time now)
    {
        const configuration &configuration = links_[index].config_;
        const ipv4_address gateway = message.redirect_gateway();
        const icmp_quote::parse_result quote = icmp_quote::parse(message);

        const bool about_us = quote && (quote->source() == configuration.ip_address_) && (packet.destination() == configuration.ip_address_);
        const route_result way = about_us ? output_.route_from(index, quote->destination()) : route_result(minstd::unexpected(send_result_code::NO_ROUTE));

        const bool from_first_hop = way && (way->next_hop() != quote->destination()) && (packet.source() == way->next_hop());
        const bool usable_gateway = gateway.in_subnet(configuration.ip_address_, configuration.prefix_length_) &&
                                    gateway.is_gateway_for(configuration.ip_address_, configuration.prefix_length_);

        if (!from_first_hop || !usable_gateway || (message.code() > icmp_message::MAX_REDIRECT_CODE))
        {
            increment(counter::ICMP_REDIRECTS_IGNORED);
            return;
        }

        output_.learn_route(index, {.destination_ = quote->destination(), .gateway_ = gateway}, now);
        increment(counter::ICMP_REDIRECTS_ACCEPTED);
    }

    step network_stack::deliver_dhcp(uint32_t index, const udp_input &input)
    {
        //  The client is listening here, whatever the source, so this isn't refused.

        if (input.source_.port_ != DHCP_SERVER_PORT)
        {
            return {.delivery_ = delivery::IGNORED, .counts_ = counter_set().add(counter::UDP_NO_PORT)};
        }

        const dhcp_message::parse_result message = dhcp_message::parse(input.payload_);

        if (!message)
        {
            return {.counts_ = counter_set().add(counter::DHCP_MALFORMED)};
        }

        binding_sender sender(*this, index, input.now_);

        apply_dhcp(index, bindings_[index].dhcp_.input(*message, input.now_, sender));

        return {};
    }

    void network_stack::apply_dhcp(uint32_t index, dhcp_client::event event)
    {
        interface_configuration &in_use = links_[index].config_;
        const dhcp_client::lease &lease = bindings_[index].dhcp_.current_lease();

        switch (event)
        {
        case dhcp_client::event::LEASED:
        case dhcp_client::event::RENEWED:
        {
            const bool moved = !(in_use.ip_address_ == lease.ip_address_);

            if (moved)
            {
                forget_link_state(index);
            }
            else if ((in_use.gateway_ip_address_ != lease.gateway_ip_address_) || (in_use.prefix_length_ != lease.prefix_length_))
            {
                output_.forget_routes(index);
            }

            in_use.ip_address_ = lease.ip_address_;
            in_use.prefix_length_ = lease.prefix_length_;
            in_use.gateway_ip_address_ = lease.gateway_ip_address_;
            in_use.dns_server_ip_address_ = lease.dns_server_ip_address_;

            increment((event == dhcp_client::event::LEASED) ? counter::DHCP_LEASES : counter::DHCP_RENEWALS);
            complete({.which_ = binding_id(index), .event_ = completion_event::ADDRESS_CHANGED});
            break;
        }

        case dhcp_client::event::LOST:
            forget_link_state(index);
            in_use = configuration();
            increment(counter::DHCP_LEASES_LOST);
            complete({.which_ = binding_id(index), .event_ = completion_event::ADDRESS_CHANGED});
            break;

        case dhcp_client::event::SUSPENDED:
            suspend_address(index);
            break;

        case dhcp_client::event::RESUMED:
            in_use = {.ip_address_ = lease.ip_address_, .prefix_length_ = lease.prefix_length_, .gateway_ip_address_ = lease.gateway_ip_address_, .dns_server_ip_address_ = lease.dns_server_ip_address_};
            complete({.which_ = binding_id(index), .event_ = completion_event::ADDRESS_CHANGED});
            break;

        case dhcp_client::event::NONE:
            break;
        }

        publish_state(binding_id(index));
    }

    void network_stack::apply_claim(uint32_t index, address_claim::event event)
    {
        switch (event)
        {
        case address_claim::event::CLAIMED:
            links_[index].config_ = bindings_[index].requested_;
            complete({.which_ = binding_id(index), .event_ = completion_event::ADDRESS_CHANGED});
            break;

        case address_claim::event::LOST:
            forget_link_state(index);
            links_[index].config_ = configuration();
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
        forget_link_state(index);
        links_[index].config_ = configuration();
        increment(counter::ADDRESS_RECHECKS);
        complete({.which_ = binding_id(index), .event_ = completion_event::ADDRESS_CHANGED});
    }

    //  The link came up again.  A static address is checked afresh, whether it was in use or still being checked; one
    //      another host had stays unused.

    void network_stack::recheck(uint32_t index, stack_time now)
    {
        binding_record &binding = bindings_[index];

        binding_sender sender(*this, index, now);

        apply_dhcp(index, binding.dhcp_.link_up(now, sender));

        if (binding.claim_.state() == address_claim::claim_state::IDLE)
        {
            return;
        }

        if (binding.claim_.state() == address_claim::claim_state::CLAIMED)
        {
            suspend_address(index);
        }

        binding.claim_.start(links_[index].device().address(), binding.requested_.ip_address_, local_network_random_(), now);
        publish_state(binding_id(index));
    }

    void network_stack::recheck_links(stack_time now)
    {
        for (uint32_t index = 0; index < MAX_BINDINGS; index++)
        {
            if (!links_[index].bound())
            {
                continue;
            }

            if (const uint32_t link_ups = links_[index].device().link_ups(); link_ups != bindings_[index].link_ups_)
            {
                bindings_[index].link_ups_ = link_ups;
                recheck(index, now);
            }
        }
    }

    void network_stack::binding_sender::send_dhcp(byte_view message, const ipv4_endpoints &endpoints)
    {
        //  A broadcast needs no route: it goes out of this binding.

        const route_result way = endpoints.destination_.is_broadcast() ? stack_.output_.broadcast_from(binding_)
                                                                       : stack_.output_.route_from(binding_, endpoints.destination_);

        if (!way)
        {
            stack_.increment(counter::IP_NO_ROUTE);
            return;
        }

        const auto datagram = [&]()
        {
            return udp_datagram_for(endpoints, stack_.output_.next_identification(), {.source_ = DHCP_CLIENT_PORT, .destination_ = DHCP_SERVER_PORT}, message);
        };

        stack_.increment(counter::UDP_SENT);
        (void)stack_.output_.send(*way, datagram, now_, stack_.binding_id(binding_));     //  DHCP retries
    }

    minstd::simple_result network_stack::binding_sender::send_arp_probe(ipv4_address address)
    {
        return stack_.output_.send_arp_probe(binding_, address);
    }

    void network_stack::binding_sender::send_arp_announcement(ipv4_address address)
    {
        stack_.output_.send_arp_announcement(binding_, address);
    }

    control_block_sender::send_result network_stack::owner_sender::send_udp(udp_port source_port, const udp_endpoint &destination, byte_view payload)
    {
        //  Only a socket may broadcast: a lookup's server is one host.

        const route_result way = stack_.output_.route(destination.ip_address_, (owner_.kind_ == control_block_kind::UDP_SOCKET)
                                                                                   ? ipv4_output::destinations::HOSTS_AND_BROADCASTS
                                                                                   : ipv4_output::destinations::HOSTS);

        if (!way)
        {
            stack_.increment(counter::IP_NO_ROUTE);
            return minstd::unexpected(way.result_code());
        }

        return stack_.send_udp_by(*way, source_port, destination, payload, owner_, now_);
    }

    control_block_sender::send_result network_stack::owner_sender::send_echo_request(ipv4_address destination, const icmp_echo_fields &fields,
                                                                                     size_t payload_length)
    {
        //  A reply comes from the host the echo was sent to, so a broadcast's could never match.

        const route_result way = stack_.output_.route(destination, ipv4_output::destinations::HOSTS);

        if (!way)
        {
            stack_.increment(counter::IP_NO_ROUTE);
            return minstd::unexpected(way.result_code());
        }

        const auto request = [&]()
        {
            return icmp_echo_datagram_for({.source_ = stack_.output_.source_for(*way), .destination_ = destination}, stack_.output_.next_identification(),
                                          fields, byte_view(ECHO_DATA.bytes_).first(payload_length));
        };

        return stack_.output_.send(*way, request, now_, owner_);
    }

    //  Out of the binding that has the source address, as udp_socket::reply() does, so a change of route can't change it.

    control_block_sender::send_result network_stack::owner_sender::send_tcp(const ipv4_endpoints &addresses, const tcp_segment_fields &fields,
                                                                            const byte_pieces &payload)
    {
        const index_result index = stack_.binding_with(addresses.source_);
        const route_result way = index ? stack_.output_.route_from(*index, addresses.destination_) : route_result(minstd::unexpected(send_result_code::NO_ROUTE));

        if (!way)
        {
            stack_.increment(counter::IP_NO_ROUTE);
            return minstd::unexpected(way.result_code());
        }

        if (stack_.output_.over_mtu(*way, addresses.destination_, ipv4_header::SIZE + fields.header_length() + payload.length()))
        {
            stack_.increment(counter::IP_OVER_MTU);
            return minstd::unexpected(send_result_code::TOO_LONG);
        }

        const send_result sent = stack_.output_.send(*way, [&]() { return tcp_segment_for(addresses, stack_.output_.next_identification(), fields, payload); },
                                                     now_, owner_);

        if (sent.result_code() == send_result_code::BUSY)
        {
            return sent;            //  the connection sends it again as if it never had
        }

        stack_.increment(counter::TCP_SENT);

        if (fields.control_.rst_)
        {
            stack_.increment(counter::TCP_RESETS_SENT);
        }

        return sent;
    }

    void network_stack::on_send_failed(control_block_id owner, send_failure failure)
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

        case control_block_kind::UDP_SOCKET:
            if (const auto socket = sockets_.find(owner))
            {
                apply_step(owner, socket->on_send_failed(failure));
            }
            break;

        case control_block_kind::NONE:
        case control_block_kind::BINDING:
        case control_block_kind::TCP_CONNECTION:     //  a lost segment is sent again
        case control_block_kind::TCP_LISTENER:
            break;
        }
    }

    void network_stack::forget_link_state(uint32_t index)
    {
        output_.forget_link(index);
        reassembler_.forget(index);

        if (links_[index].has_address())
        {
            lose_tcp_address(links_[index].config_.ip_address_);
        }
    }

    template <typename TABLE>
    void network_stack::poll_table(TABLE &table, stack_time now)
    {
        table.for_each([&](control_block_id which, auto &block)
                       {
                           if (now >= block.next_deadline())
                           {
                               owner_sender sender(*this, which, now);

                               apply_step(which, block.on_deadline(now, sender));
                           } });
    }

    //  next_deadline() covers the same things.

    void network_stack::poll(stack_time now)
    {
        check_serialized();

        recheck_links(now);

        for (uint32_t index = 0; index < MAX_BINDINGS; index++)
        {
            binding_record &binding = bindings_[index];

            if (!links_[index].bound())
            {
                continue;
            }

            if (release_due(index, now))
            {
                finish_release(index, now);
                continue;
            }

            output_.poll_neighbours(index, now);

            binding_sender sender(*this, index, now);

            apply_dhcp(index, binding.dhcp_.poll(now, sender));
            apply_claim(index, binding.claim_.poll(now, sender));
        }

        output_.poll(now);

        reassembler_.poll(now, [&](uint32_t index, byte_view quote)
                          {
                              increment(counter::IP_REASSEMBLY_TIMEOUTS);

                              if (!quote.empty())
                              {
                                  send_icmp_error(index, quote, {.type_ = icmp_message::TIME_EXCEEDED, .code_ = icmp_message::CODE_REASSEMBLY_TIME_EXCEEDED}, now);
                              } });

        poll_table(echoes_, now);
        poll_table(lookups_, now);
        poll_table(sockets_, now);

        catch_up_tcp(now);

        connections_.for_each([&](control_block_id which, tcp_connection_record &record)
                              {
                                  if (now >= connection_deadline(record))
                                  {
                                      poll_connection(which, record, now);
                                  } });

        time_wait_.poll(now);
    }

    stack_time network_stack::next_deadline() const
    {
        check_serialized();

        stack_time next = output_.next_deadline();

        const auto consider = [&next](stack_time deadline)
        { next = (deadline < next) ? deadline : next; };

        const auto consider_block = [&consider](control_block_id, const auto &block)
        { consider(block.next_deadline()); };

        for (uint32_t i = 0; i < MAX_BINDINGS; i++)
        {
            if (links_[i].bound())
            {
                consider(bindings_[i].dhcp_.next_deadline());
                consider(bindings_[i].claim_.next_deadline());

                if (bindings_[i].release_by_)
                {
                    consider(*bindings_[i].release_by_);
                }
            }
        }

        consider(reassembler_.next_deadline());

        echoes_.for_each(consider_block);
        lookups_.for_each(consider_block);
        sockets_.for_each(consider_block);

        connections_.for_each([&](control_block_id, const tcp_connection_record &record)
                              { consider(connection_deadline(record)); });

        consider(time_wait_.next_deadline());

        return next;
    }

    network_stack::start_echo_result network_stack::start_echo( ipv4_address                destination,
                                                                const echo_request          &wanted,
                                                                milliseconds                timeout,
                                                                stack_time                  now )
    {
        check_serialized();

        recheck_links(now);

        if (wanted.payload_length_ > MAX_ECHO_PAYLOAD)
        {
            return minstd::unexpected(start_echo_result_code::TOO_LONG);
        }

        if ((timeout <= milliseconds(0)) || (timeout > MAX_ECHO_TIMEOUT))
        {
            return minstd::unexpected(start_echo_result_code::BAD_TIMEOUT);
        }

        const minstd::optional<control_block_id> next = echoes_.peek_free();

        if (!next)
        {
            return minstd::unexpected(start_echo_result_code::NO_FREE_SLOT);
        }

        //  The slot in its low bits and the generation above, so a late reply to the slot's last echo doesn't match.

        const uint16_t identifier = static_cast<uint16_t>(next->generation_ * MAX_ECHOES + next->slot_);
        const icmp_echo_fields request = {.type_ = icmp_message::ECHO_REQUEST, .identifier_ = identifier, .sequence_ = wanted.sequence_};
        const control_block_id which = *echoes_.allocate(destination, request, wanted.payload_length_, timeout, now);
        owner_sender sender(*this, which, now);
        const control_block_sender::send_result sent = echoes_.find(which)->start(sender);

        if (!sent)
        {
            echoes_.release(which);

            return minstd::unexpected(start_failure(sent.result_code()));
        }

        (void)dispatcher_.bind(dispatch_key::for_echo(identifier), which);     //  can't fail: the slot's own identifier

        return echo(*this, which);
    }

    network_stack::echo_status network_stack::echo_status_for(control_block_id which) const
    {
        check_serialized();

        const auto found = echoes_.find(which);

        return found ? found->status() : echo_status();
    }

    minstd::optional<dns_source> network_stack::find_dns_source() const
    {
        for (uint32_t i = 0; i < MAX_BINDINGS; i++)
        {
            const configuration &in_use = links_[i].config_;

            if (links_[i].can_send() && !in_use.dns_server_ip_address_.is_unspecified())
            {
                return dns_source{.server_ = in_use.dns_server_ip_address_,
                                  .our_address_ = in_use.ip_address_,
                                  .binding_ = binding_id(i),
                                  .link_ups_ = bindings_[i].link_ups_};
            }
        }

        return minstd::nullopt;
    }

    network_stack::start_lookup_result network_stack::start_lookup(minstd::string_view name, stack_time now)
    {
        check_serialized();

        recheck_links(now);

        if (!lookups_.peek_free())
        {
            return minstd::unexpected(start_lookup_result_code::NO_FREE_SLOT);
        }

        const auto settled = [&](const lookup_status &status)
        {
            const control_block_id which = *lookups_.allocate(status);

            apply_step(which, step{.event_ = completion_event::SETTLED});

            return lookup(*this, which);
        };

        const dns_name::parse_result parsed = dns_name::parse(name);

        if (!parsed)
        {
            return settled({.state_ = lookup_state::BAD_NAME});
        }

        //  Never sent to a server (RFC 6761 6.3).

        if (parsed->is_localhost())
        {
            return settled({.state_ = lookup_state::RESOLVED, .address_ = ipv4_address::loopback()});
        }

        const minstd::optional<dns_source> source = find_dns_source();

        if (!source)
        {
            return settled({.state_ = lookup_state::NO_SERVER});
        }

        dns_cache_.use_source(*source);

        if (const dns_cache::lookup_result cached = dns_cache_.lookup(*parsed, now))
        {
            increment(counter::DNS_CACHE_HITS);
            return settled({.state_ = lookup_state::RESOLVED, .address_ = *cached, .cached_ = true});
        }

        const uint16_t id = static_cast<uint16_t>(dns_random_());
        const udp_port port = ephemeral_port();
        const control_block_id which = *lookups_.allocate(*parsed, *source, id, port);

        (void)dispatcher_.bind(dispatch_key::for_udp(port), which);     //  can't fail: ephemeral_port() found it free

        owner_sender sender(*this, which, now);

        apply_step(which, lookups_.find(which)->start(now, sender));

        return lookup(*this, which);
    }

    network_stack::lookup_status network_stack::lookup_status_for(control_block_id which) const
    {
        check_serialized();

        const auto found = lookups_.find(which);

        return found ? found->status() : lookup_status();
    }

    //  At most MAX_UDP_SOCKETS + MAX_LOOKUPS of the 16,384 are taken, so a free one turns up at once.

    udp_port network_stack::ephemeral_port()
    {
        udp_port port;

        do
        {
            port = udp_port(static_cast<uint16_t>(FIRST_EPHEMERAL_PORT + dns_random_() % EPHEMERAL_PORTS));
        } while (dispatcher_.in_use(dispatch_key::for_udp(port)));

        return port;
    }

    network_stack::open_udp_result network_stack::open_udp(udp_port port)
    {
        check_serialized();

        if ((port != udp_port()) && dispatcher_.in_use(dispatch_key::for_udp(port)))
        {
            return minstd::unexpected(open_udp_result_code::PORT_IN_USE);
        }

        if (!sockets_.peek_free())
        {
            return minstd::unexpected(open_udp_result_code::NO_FREE_SOCKET);
        }

        const udp_port opened_port = (port != udp_port()) ? port : ephemeral_port();
        const control_block_id which = *sockets_.allocate(opened_port);

        (void)dispatcher_.bind(dispatch_key::for_udp(opened_port), which);     //  can't fail: checked free above

        return udp_socket(*this, which, opened_port);
    }

    void network_stack::close(control_block_id owner)
    {
        check_serialized();

        //  A connection still talks to its peer once its owner has gone.

        if (owner.kind_ != control_block_kind::TCP_CONNECTION)
        {
            dispatcher_.unbind(owner);
        }

        switch (owner.kind_)
        {
        case control_block_kind::ECHO:
            echoes_.release(owner);
            break;

        case control_block_kind::LOOKUP:
            lookups_.release(owner);
            break;

        case control_block_kind::UDP_SOCKET:
            sockets_.release(owner);
            break;

        case control_block_kind::TCP_CONNECTION:
            close_connection(owner);
            break;

        case control_block_kind::TCP_LISTENER:
            forget_listener(owner);
            break;

        case control_block_kind::BINDING:
            if (const binding_index_result index = find(owner))
            {
                forget_binding(*index);
            }

            publish_state(owner);
            break;

        case control_block_kind::NONE:
            break;
        }

        owners_--;
    }

    network_stack::port_result network_stack::sending_port(control_block_id socket, const udp_endpoint &destination, byte_view payload) const
    {
        const auto open = sockets_.find(socket);

        if (!open)
        {
            return minstd::unexpected(send_udp_result_code::CLOSED);
        }

        if (destination.port_ == udp_port())
        {
            return minstd::unexpected(send_udp_result_code::BAD_PORT);
        }

        if (payload.length() > MAX_UDP_PAYLOAD)
        {
            return minstd::unexpected(send_udp_result_code::TOO_LONG);
        }

        return open->port();
    }

    control_block_sender::send_result network_stack::send_udp_by(const ipv4_output::route_entry &way, udp_port source_port, const udp_endpoint &destination,
                                                                 byte_view payload, control_block_id owner, stack_time now)
    {
        //  Checked before it is built, which would cut a payload that is too long.

        if (output_.over_mtu(way, destination.ip_address_, ipv4_header::SIZE + udp_datagram::HEADER_SIZE + payload.length()))
        {
            increment(counter::IP_OVER_MTU);
            return minstd::unexpected(send_result_code::TOO_LONG);
        }

        const auto datagram = [&]()
        {
            return udp_datagram_for({.source_ = output_.source_for(way), .destination_ = destination.ip_address_}, output_.next_identification(),
                                    {.source_ = source_port, .destination_ = destination.port_}, payload);
        };

        increment(counter::UDP_SENT);

        return output_.send(way, datagram, now, owner);
    }

    udp_socket::send_result network_stack::send_udp(control_block_id which, const udp_endpoint &destination, byte_view payload, stack_time now)
    {
        check_serialized();

        recheck_links(now);

        const port_result port = sending_port(which, destination, payload);

        if (!port)
        {
            return minstd::unexpected(port.result_code());
        }

        owner_sender sender(*this, which, now);

        return udp_send_result(sender.send_udp(*port, destination, payload).result_code());
    }

    udp_socket::send_result network_stack::reply_udp(control_block_id which, const received_datagram &request, byte_view payload, stack_time now)
    {
        check_serialized();

        recheck_links(now);

        const port_result port = sending_port(which, request.source_, payload);

        if (!port)
        {
            return minstd::unexpected(port.result_code());
        }

        const binding_index_result index = find(request.binding_);

        if (!index || !answers_as(links_[*index].config_, request.destination_))
        {
            increment(counter::IP_NO_ROUTE);
            return minstd::unexpected(send_udp_result_code::NO_ROUTE);
        }

        const route_result way = output_.route_from(*index, request.source_.ip_address_);

        if (!way)
        {
            increment(counter::IP_NO_ROUTE);
            return udp_send_result(way.result_code());
        }

        return udp_send_result(send_udp_by(*way, *port, request.source_, payload, which, now).result_code());
    }

    //  No lock: the socket's slot changes only when its owner closes it, which its receiver doesn't race.

    udp_socket::receive_result network_stack::receive_udp(control_block_id which) noexcept
    {
        const auto socket = sockets_.find(which);

        if (!socket)
        {
            return minstd::unexpected(receive_udp_result_code::CLOSED);
        }

        return socket->receive();
    }

    udp_socket::error_result network_stack::take_udp_error(control_block_id which) noexcept
    {
        const auto socket = sockets_.find(which);

        if (!socket)
        {
            return minstd::unexpected(receive_udp_result_code::CLOSED);
        }

        return socket->take_error();
    }

    network_stack::listen_tcp_result network_stack::listen_tcp(tcp_port port, const listen_options &options)
    {
        check_serialized();

        if (port == tcp_port())
        {
            return minstd::unexpected(listen_tcp_result_code::BAD_PORT);
        }

        if (dispatcher_.in_use(dispatch_key::for_tcp_listener(port)))
        {
            return minstd::unexpected(listen_tcp_result_code::PORT_IN_USE);
        }

        if (!listeners_.peek_free())
        {
            return minstd::unexpected(listen_tcp_result_code::NO_FREE_LISTENER);
        }

        const control_block_id which = *listeners_.allocate(tcp_listener_record{.port_ = port, .no_delay_ = options.no_delay_});

        (void)dispatcher_.bind(dispatch_key::for_tcp_listener(port), which);     //  can't fail: checked free above

        return tcp_listener(*this, which, port);
    }

    network_stack::connect_tcp_result network_stack::connect_tcp(const tcp_endpoint &remote, const connect_options &options, stack_time now)
    {
        check_serialized();

        recheck_links(now);

        if (remote.port_ == tcp_port())
        {
            return minstd::unexpected(connect_tcp_result_code::BAD_PORT);
        }

        if (options.give_up_after_ && (*options.give_up_after_ <= milliseconds(0)))
        {
            return minstd::unexpected(connect_tcp_result_code::BAD_TIMEOUT);
        }

        const index_result chosen = options.local_address_ ? binding_with(*options.local_address_) : index_result(0U);

        if (!chosen)
        {
            return minstd::unexpected(connect_tcp_result_code::BAD_LOCAL_ADDRESS);
        }

        const route_result way = options.local_address_ ? output_.route_from(*chosen, remote.ip_address_)
                                                        : output_.route(remote.ip_address_, ipv4_output::destinations::HOSTS);

        if (!way)
        {
            return minstd::unexpected((way.result_code() == send_result_code::BAD_DESTINATION) ? connect_tcp_result_code::BAD_DESTINATION
                                                                                                : connect_tcp_result_code::NO_ROUTE);
        }

        if (!connections_.peek_free())
        {
            return minstd::unexpected(connect_tcp_result_code::NO_FREE_CONNECTION);
        }

        const ipv4_address local = output_.source_for(*way);
        const tcp_endpoints endpoints = {.local_ = {.ip_address_ = local, .port_ = tcp_ephemeral_port(local, remote)}, .remote_ = remote};
        const control_block_id which = open_connection(endpoints, links_[way->link()].mtu(), output_.path_mtu(*way, remote.ip_address_),
                                                       options.give_up_after_.value_or(network_stack_limits::TCP_R2), options.no_delay_, now);
        tcp_connection_block &block = connections_.find(which)->block_;
        const tcp_status before = block.status();
        owner_sender sender(*this, which, now);

        apply_tcp_step(which, before, block.connect(now, sender), now);

        return tcp_connection(*this, which);
    }

    //  Few of the 16,384 are taken, so a free one turns up at once.  It shares no port with a listener, though the
    //      four-tuple would tell them apart, and names no connection that is open or in TIME-WAIT.

    tcp_port network_stack::tcp_ephemeral_port(const ipv4_address &local, const tcp_endpoint &remote)
    {
        tcp_port port;
        tcp_endpoints endpoints;

        do
        {
            port = tcp_port(static_cast<uint16_t>(FIRST_EPHEMERAL_PORT + dns_random_() % EPHEMERAL_PORTS));
            endpoints = {.local_ = {.ip_address_ = local, .port_ = port}, .remote_ = remote};
        } while (dispatcher_.in_use(dispatch_key::for_tcp_listener(port)) || dispatcher_.in_use(dispatch_key::for_tcp(endpoints)) ||
                 time_wait_.find(endpoints));

        return port;
    }

    control_block_id network_stack::open_connection(const tcp_endpoints &endpoints, uint32_t link_mtu, uint32_t path_mtu, milliseconds give_up_after,
                                                    bool no_delay, stack_time now)
    {
        const ipv4_endpoints addresses = {.source_ = endpoints.local_.ip_address_, .destination_ = endpoints.remote_.ip_address_};
        const tcp_ports ports = {.source_ = endpoints.local_.port_, .destination_ = endpoints.remote_.port_};
        tcp_sequence initial_sequence = isn_.initial_sequence(addresses, ports, now);

        //  One that reopens a connection in TIME-WAIT starts past every sequence number that one used (RFC 9293 MAY-2),
        //      which a fast one takes faster than the ISN clock runs.

        if (const tcp_time_wait_table::find_result previous = time_wait_.find(endpoints))
        {
            initial_sequence = (initial_sequence > previous->snd_nxt_) ? initial_sequence : previous->snd_nxt_ + 1;
            time_wait_.remove(endpoints);
        }

        const control_block_id which = *connections_.allocate(tcp_connection_setup{.addresses_ = addresses,
                                                                                   .ports_ = ports,
                                                                                   .initial_sequence_ = initial_sequence,
                                                                                   .receive_mss_ = mss_for(link_mtu),
                                                                                   .path_mss_ = mss_for(path_mtu),
                                                                                   .give_up_after_ = give_up_after,
                                                                                   .no_delay_ = no_delay});

        connections_.find(which)->order_ = ++tcp_order_;
        (void)dispatcher_.bind(dispatch_key::for_tcp(endpoints), which);     //  can't fail: nothing has the four-tuple

        return which;
    }

    void network_stack::free_connection(control_block_id connection)
    {
        dispatcher_.unbind(connection);
        connections_.release(connection);
    }

    bool network_stack::evict_half_open()
    {
        minstd::optional<control_block_id> oldest;
        uint64_t order = 0;

        connections_.for_each([&](control_block_id which, const tcp_connection_record &record)
                              {
                                  if ((record.keeper_ == tcp_keeper::LISTENER) && !record.established_ && (!oldest || (record.order_ < order)))
                                  {
                                      oldest = which;
                                      order = record.order_;
                                  } });

        if (!oldest)
        {
            return false;
        }

        free_connection(*oldest);
        increment(counter::TCP_SYNS_DROPPED);

        return true;
    }

    void network_stack::deliver_tcp(control_block_id connection, uint32_t index, const classification &decided, stack_time now)
    {
        const auto found = connections_.find(connection);

        if (!found)
        {
            return;
        }

        const tcp_status before = found->block_.status();

        if (decided.event() == dispatch_event::ERROR)
        {
            const icmp_report report = icmp_report_from(decided, minstd::nullopt, now);

            if (!found->block_.in_flight(report.tcp_sequence_))
            {
                increment(counter::TCP_ICMP_IGNORED);
                return;
            }

            apply_tcp_step(connection, before, found->block_.on_icmp_error(report), now);

            if (learn_path_mtu(index, decided, now))
            {
                path_mtu_fell(now);
            }
            return;
        }

        owner_sender sender(*this, connection, now);

        apply_tcp_step(connection, before, found->block_.on_input({.segment_ = *decided.parsed().tcp_, .now_ = now}, sender), now);
    }

    void network_stack::path_mtu_fell(stack_time now)
    {
        connections_.for_each([this, now](control_block_id which, tcp_connection_record &record)
                              {
                                  const tcp_endpoints endpoints = record.block_.status().endpoints_;
                                  const ipv4_address peer = endpoints.remote_.ip_address_;
                                  const index_result index = binding_with(endpoints.local_.ip_address_);
                                  const route_result way = index ? output_.route_from(*index, peer) : route_result(minstd::unexpected(send_result_code::NO_ROUTE));

                                  if (way)
                                  {
                                      owner_sender sender(*this, which, now);

                                      record.block_.path_mss_fell(mss_for(output_.path_mtu(*way, peer)), now, sender);
                                  } });
    }

    void network_stack::listener_input(control_block_id listener, uint32_t index, const classification &decided, stack_time now)
    {
        const tcp_control &control = decided.parsed().tcp_->control();

        if (control.ack_)
        {
            unclaimed(index, decided, now);
            return;
        }

        if (control.rst_ || !control.syn_)
        {
            return;
        }

        if (!connections_.peek_free() && !evict_half_open())
        {
            increment(counter::TCP_SYNS_DROPPED);
            return;
        }

        const tcp_endpoints &endpoints = *decided.key().connection_;
        const route_result way = output_.route_from(index, endpoints.remote_.ip_address_);

        if (!way)
        {
            increment(counter::IP_NO_ROUTE);
            return;
        }

        const control_block_id which = open_connection(endpoints, links_[index].mtu(), output_.path_mtu(*way, endpoints.remote_.ip_address_),
                                                       network_stack_limits::TCP_R2, listeners_.find(listener)->no_delay_, now);
        tcp_connection_record &record = *connections_.find(which);
        const tcp_status before = record.block_.status();
        owner_sender sender(*this, which, now);

        record.keeper_ = tcp_keeper::LISTENER;
        record.listener_ = listener;
        apply_tcp_step(which, before, record.block_.accept(*decided.parsed().tcp_, now, sender), now);
    }

    void network_stack::apply_tcp_step(control_block_id connection, const tcp_status &before, const step &taken, stack_time now)
    {
        taken.counts_.for_each([this](stack_counters which)
                               { increment(which); });

        const auto found = connections_.find(connection);

        if (!found)
        {
            return;
        }

        publish_state(connection);

        tcp_connection_record &record = *found;
        const tcp_status after = record.block_.status();

        if (const index_result index = binding_with(after.endpoints_.local_.ip_address_); taken.negative_advice_ && index)
        {
            output_.doubt_route(*index, after.endpoints_.remote_.ip_address_);
        }

        if (taken.event_ == completion_event::CONNECTED)
        {
            record.established_ = true;
            record.order_ = ++tcp_order_;
            increment(after.passive_ ? counter::TCP_ACCEPTS : counter::TCP_CONNECTS);
        }

        if ((taken.event_ == completion_event::SETTLED) && !record.established_)
        {
            increment(counter::TCP_CONNECT_FAILURES);
        }

        switch (record.keeper_)
        {
        case tcp_keeper::OWNER:
            if (taken.event_ && (*taken.event_ != completion_event::RECEIVED))
            {
                complete({.which_ = connection, .event_ = *taken.event_});
            }

            //  A reader on another task may have taken what 'before' counted, so a reader that found nothing decides.

            if ((readable(after) && record.block_.take_reader_waiting()) || (after.urgent_ > before.urgent_))       //  urgent data: MUST-32
            {
                complete({.which_ = connection, .event_ = completion_event::RECEIVED});
            }

            if ((after.state_ != tcp_state::CLOSED) && record.block_.take_wants_room())
            {
                complete({.which_ = connection, .event_ = completion_event::SENDABLE});
            }

            {
                owner_sender sender(*this, connection, now);

                record.block_.offer_window(sender);
            }

            if (after.state_ == tcp_state::CLOSED)
            {
                dispatcher_.unbind(connection);
            }
            break;

        //  Nobody hears of a connection before it is accepted: its listener is told when there is one to accept, and
        //      one that ends first goes as if it had never been.

        case tcp_keeper::LISTENER:
            if ((taken.event_ == completion_event::CONNECTED) && (ready_for(record.listener_).count_ == 1))
            {
                complete({.which_ = record.listener_, .event_ = completion_event::ACCEPTABLE});
            }

            //  Nothing is read yet, but whoever accepts it must know when a read has freed enough to tell the peer.

            {
                owner_sender sender(*this, connection, now);

                record.block_.offer_window(sender);
            }

            if (after.state_ == tcp_state::CLOSED)
            {
                free_connection(connection);
            }
            break;

        case tcp_keeper::CLOSING:
        case tcp_keeper::RESETTING:
        case tcp_keeper::STACK:
            finish_alone(connection, record, now);
            break;
        }
    }

    void network_stack::finish_alone(control_block_id connection, tcp_connection_record &record, stack_time now)
    {
        const tcp_status status = record.block_.status();

        if (status.state_ == tcp_state::TIME_WAIT)
        {
            time_wait_.add(record.block_.time_wait_entry());
            free_connection(connection);
        }
        else if (status.state_ == tcp_state::CLOSED)
        {
            free_connection(connection);
        }
        else if (record.keeper_ != tcp_keeper::STACK)
        {
            return;
        }
        else if (status.readable_ > 0)
        {
            owner_sender sender(*this, connection, now);

            record.block_.abort(sender);
            free_connection(connection);
        }
        else if ((status.state_ == tcp_state::FIN_WAIT_2) && (record.give_up_at_ == NO_DEADLINE))
        {
            record.give_up_at_ = now + network_stack_limits::TCP_FIN_WAIT_2_TIMEOUT;
        }
    }

    stack_time network_stack::connection_deadline(const tcp_connection_record &record) const
    {
        if ((record.keeper_ == tcp_keeper::CLOSING) || (record.keeper_ == tcp_keeper::RESETTING))
        {
            return stack_time();
        }

        const stack_time block = record.block_.next_deadline();

        return (record.give_up_at_ < block) ? record.give_up_at_ : block;
    }

    void network_stack::poll_connection(control_block_id connection, tcp_connection_record &record, stack_time now)
    {
        const tcp_status before = record.block_.status();
        owner_sender sender(*this, connection, now);

        switch (record.keeper_)
        {
        case tcp_keeper::CLOSING:
            if (before.readable_ > 0)
            {
                record.block_.abort(sender);
                free_connection(connection);
                return;
            }

            record.keeper_ = tcp_keeper::STACK;
            record.block_.abandon(now);
            (void)record.block_.shutdown(now, sender);      //  CLOSING when a FIN is already queued: nothing to do
            apply_tcp_step(connection, before, step(), now);
            return;

        case tcp_keeper::RESETTING:
            record.block_.abort(sender);
            free_connection(connection);
            return;

        case tcp_keeper::STACK:
            if (now >= record.give_up_at_)
            {
                record.block_.abort(sender);
                free_connection(connection);
                return;
            }
            break;

        case tcp_keeper::OWNER:
        case tcp_keeper::LISTENER:
            break;
        }

        apply_tcp_step(connection, before, record.block_.on_deadline(now, sender), now);
    }

    bool network_stack::time_wait_input(const classification &decided, stack_time now)
    {
        const tcp_endpoints &endpoints = *decided.key().connection_;
        const tcp_time_wait_table::find_result entry = time_wait_.find(endpoints);

        if (!entry)
        {
            return false;
        }

        const tcp_segment_fields acknowledgment = {.ports_ = {.source_ = endpoints.local_.port_, .destination_ = endpoints.remote_.port_},
                                                   .sequence_ = entry->snd_nxt_,
                                                   .acknowledgment_ = entry->rcv_nxt_,
                                                   .control_ = {.ack_ = true}};

        switch (time_wait_.input(endpoints, *decided.parsed().tcp_, now))
        {
        case tcp_time_wait_answer::ACKNOWLEDGE:
        {
            owner_sender sender(*this, control_block_id(), now);

            (void)sender.send_tcp({.source_ = endpoints.local_.ip_address_, .destination_ = endpoints.remote_.ip_address_}, acknowledgment,
                                  byte_view());
            return true;
        }

        case tcp_time_wait_answer::NOTHING:
            return true;

        case tcp_time_wait_answer::REOPEN:
            break;
        }

        return false;
    }

    void network_stack::close_connection(control_block_id connection)
    {
        const auto found = connections_.find(connection);

        if (!found)
        {
            return;
        }

        const tcp_state state = found->block_.status().state_;

        if (state == tcp_state::TIME_WAIT)
        {
            time_wait_.add(found->block_.time_wait_entry());
        }

        if ((state == tcp_state::CLOSED) || (state == tcp_state::TIME_WAIT))
        {
            free_connection(connection);
            return;
        }

        found->keeper_ = tcp_keeper::CLOSING;
    }

    void network_stack::lose_tcp_address(ipv4_address address)
    {
        connections_.for_each([&](control_block_id which, tcp_connection_record &record)
                              {
                                  if ((record.block_.status().endpoints_.local_.ip_address_ != address) || !record.block_.lose_address().event_)
                                  {
                                      return;
                                  }

                                  if (record.keeper_ == tcp_keeper::OWNER)
                                  {
                                      complete({.which_ = which, .event_ = completion_event::SETTLED});
                                      dispatcher_.unbind(which);
                                  }
                                  else
                                  {
                                      free_connection(which);
                                  } });
    }

    //  No lock: the connection's slot changes only when its owner closes it, which its sender and receiver don't race.

    tcp_connection::send_result network_stack::send_tcp_data(control_block_id connection, byte_view data) noexcept
    {
        const auto found = connections_.find(connection);

        if (!found || (unpacked_progress(signals_.published(signal_index(connection), connection.generation_)).state_ == tcp_state::CLOSED))
        {
            return minstd::unexpected(tcp_connection_result_code::CLOSED);
        }

        const tcp_connection::send_result queued = found->block_.write(data);

        if (queued && (*queued > 0))
        {
            catch_up_later(connection);
        }

        return queued;
    }

    //  A reset flushes what was received (RFC 9293 3.10.7.4).

    tcp_connection::receive_result network_stack::receive_tcp(control_block_id connection) noexcept
    {
        const auto found = connections_.find(connection);

        if (!found)
        {
            return minstd::unexpected(tcp_connection_result_code::CLOSED);
        }

        const tcp_ending ending = unpacked_progress(signals_.published(signal_index(connection), connection.generation_)).ending_;

        if ((ending != tcp_ending::OPEN) && (ending != tcp_ending::CLOSED))
        {
            return minstd::unexpected(tcp_connection_result_code::CLOSED);
        }

        const tcp_connection::receive_result bytes = found->block_.read();

        //  Even a read that finds nothing lets go of what the last one gave.

        if (found->block_.window_update_due())
        {
            catch_up_later(connection);
        }

        return bytes;
    }

    void network_stack::catch_up_later(control_block_id connection) noexcept
    {
        __atomic_fetch_or(&tcp_catching_up_, 1U << connection.slot_, __ATOMIC_SEQ_CST);

        if (activity_listener_)
        {
            activity_listener_->get().activity();
        }
    }

    void network_stack::catch_up_tcp(stack_time now)
    {
        const uint32_t slots = __atomic_exchange_n(&tcp_catching_up_, 0U, __ATOMIC_SEQ_CST);

        if (slots == 0)
        {
            return;
        }

        connections_.for_each([&](control_block_id which, tcp_connection_record &record)
                              {
                                  if (((slots & (1U << which.slot_)) == 0) || (record.keeper_ != tcp_keeper::OWNER))
                                  {
                                      return;
                                  }

                                  const tcp_status before = record.block_.status();
                                  owner_sender sender(*this, which, now);

                                  record.block_.send_written(now, sender);
                                  apply_tcp_step(which, before, step(), now);         //  which offers the window
                              });
    }

    tcp_connection::shutdown_result network_stack::shutdown_tcp(control_block_id connection, stack_time now)
    {
        check_serialized();

        recheck_links(now);

        const auto found = connections_.find(connection);

        if (!found)
        {
            return minstd::unexpected(tcp_connection_result_code::CLOSED);
        }

        owner_sender sender(*this, connection, now);
        const tcp_connection::shutdown_result shut = found->block_.shutdown(now, sender);

        publish_state(connection);

        if (found->block_.status().state_ == tcp_state::CLOSED)
        {
            dispatcher_.unbind(connection);
        }

        return shut;
    }

    void network_stack::abort_tcp(control_block_id connection, stack_time now)
    {
        check_serialized();

        recheck_links(now);

        if (const auto found = connections_.find(connection))
        {
            owner_sender sender(*this, connection, now);

            found->block_.abort(sender);
            dispatcher_.unbind(connection);
            publish_state(connection);
        }
    }

    void network_stack::publish_state(control_block_id id)
    {
        switch (id.kind_)
        {
        case control_block_kind::ECHO:
            signals_.publish(signal_index(id), id.generation_, static_cast<uint32_t>(echo_status_for(id).state_));
            break;

        case control_block_kind::LOOKUP:
            signals_.publish(signal_index(id), id.generation_, static_cast<uint32_t>(lookup_status_for(id).state_));
            break;

        case control_block_kind::TCP_CONNECTION:
            signals_.publish(signal_index(id), id.generation_, packed(tcp_status_for(id)));
            break;

        case control_block_kind::BINDING:
        {
            const binding::address_status_result status = address_status_for(id);

            signals_.publish(signal_index(id), id.generation_, status ? (BINDING_BOUND | static_cast<uint32_t>(*status)) : 0);
            break;
        }

        case control_block_kind::NONE:
        case control_block_kind::UDP_SOCKET:
        case control_block_kind::TCP_LISTENER:
            break;
        }
    }

    tcp_status network_stack::tcp_status_for(control_block_id connection) const
    {
        check_serialized();

        const auto found = connections_.find(connection);

        return found ? found->block_.status() : tcp_status();
    }

    tcp_connection::error_result network_stack::take_tcp_error(control_block_id connection)
    {
        check_serialized();

        const auto found = connections_.find(connection);

        if (!found)
        {
            return minstd::unexpected(tcp_connection_result_code::CLOSED);
        }

        return found->block_.take_error();
    }

    network_stack::ready_connections network_stack::ready_for(control_block_id listener) const
    {
        ready_connections ready;
        uint64_t order = 0;

        connections_.for_each([&](control_block_id which, const tcp_connection_record &record)
                              {
                                  if ((record.keeper_ == tcp_keeper::LISTENER) && (record.listener_ == listener) && record.established_)
                                  {
                                      ready.count_++;

                                      if (!ready.oldest_ || (record.order_ < order))
                                      {
                                          ready.oldest_ = which;
                                          order = record.order_;
                                      }
                                  } });

        return ready;
    }

    tcp_listener::accept_result network_stack::accept_tcp(control_block_id listener)
    {
        check_serialized();

        if (!listeners_.find(listener))
        {
            return minstd::unexpected(accept_tcp_result_code::CLOSED);
        }

        const ready_connections ready = ready_for(listener);

        if (!ready.oldest_)
        {
            return minstd::unexpected(accept_tcp_result_code::EMPTY);
        }

        tcp_connection_record &record = *connections_.find(*ready.oldest_);

        record.keeper_ = tcp_keeper::OWNER;

        if (readable(record.block_.status()) && record.block_.take_reader_waiting())
        {
            complete({.which_ = *ready.oldest_, .event_ = completion_event::RECEIVED});
        }

        if (ready.count_ > 1)
        {
            complete({.which_ = listener, .event_ = completion_event::ACCEPTABLE});
        }

        return tcp_connection(*this, *ready.oldest_);
    }

    void network_stack::forget_listener(control_block_id listener)
    {
        listeners_.release(listener);

        connections_.for_each([&](control_block_id, tcp_connection_record &record)
                              {
                                  if ((record.keeper_ == tcp_keeper::LISTENER) && (record.listener_ == listener))
                                  {
                                      record.keeper_ = tcp_keeper::RESETTING;
                                  } });
    }

    minstd::string_view network_stack::to_string(create_result_code code) noexcept
    {
        switch (code)
        {
        case create_result_code::SUCCESS:
            return "created";
        case create_result_code::OUT_OF_MEMORY:
            return "out of memory";
        case create_result_code::LIMITS_DIFFER:
            return "limits differ";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(start_echo_result_code code) noexcept
    {
        switch (code)
        {
        case start_echo_result_code::SUCCESS:
            return "started";
        case start_echo_result_code::TOO_LONG:
            return "too long";
        case start_echo_result_code::NO_FREE_SLOT:
            return "no free echo slot";
        case start_echo_result_code::BAD_TIMEOUT:
            return "bad timeout";
        case start_echo_result_code::BAD_DESTINATION:
            return "bad destination";
        case start_echo_result_code::NO_ROUTE:
            return "no route";
        case start_echo_result_code::NOT_SENT:
            return "not sent";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(start_lookup_result_code code) noexcept
    {
        switch (code)
        {
        case start_lookup_result_code::SUCCESS:
            return "started";
        case start_lookup_result_code::NO_FREE_SLOT:
            return "no free lookup slot";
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
            return "sent or held";
        case send_udp_result_code::CLOSED:
            return "closed";
        case send_udp_result_code::BAD_PORT:
            return "bad port";
        case send_udp_result_code::TOO_LONG:
            return "too long";
        case send_udp_result_code::BAD_DESTINATION:
            return "bad destination";
        case send_udp_result_code::NO_ROUTE:
            return "no route";
        case send_udp_result_code::NOT_SENT:
            return "not sent";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(receive_udp_result_code code) noexcept
    {
        switch (code)
        {
        case receive_udp_result_code::SUCCESS:
            return "success";
        case receive_udp_result_code::CLOSED:
            return "closed";
        case receive_udp_result_code::EMPTY:
            return "empty";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(connect_tcp_result_code code) noexcept
    {
        switch (code)
        {
        case connect_tcp_result_code::SUCCESS:
            return "connecting";
        case connect_tcp_result_code::BAD_PORT:
            return "bad port";
        case connect_tcp_result_code::BAD_TIMEOUT:
            return "bad timeout";
        case connect_tcp_result_code::BAD_LOCAL_ADDRESS:
            return "not an address in use";
        case connect_tcp_result_code::BAD_DESTINATION:
            return "bad destination";
        case connect_tcp_result_code::NO_ROUTE:
            return "no route";
        case connect_tcp_result_code::NO_FREE_CONNECTION:
            return "no free connection";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(listen_tcp_result_code code) noexcept
    {
        switch (code)
        {
        case listen_tcp_result_code::SUCCESS:
            return "listening";
        case listen_tcp_result_code::BAD_PORT:
            return "bad port";
        case listen_tcp_result_code::PORT_IN_USE:
            return "port in use";
        case listen_tcp_result_code::NO_FREE_LISTENER:
            return "no free listener";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(accept_tcp_result_code code) noexcept
    {
        switch (code)
        {
        case accept_tcp_result_code::SUCCESS:
            return "accepted";
        case accept_tcp_result_code::EMPTY:
            return "none to accept";
        case accept_tcp_result_code::CLOSED:
            return "closed";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(tcp_connection_result_code code) noexcept
    {
        switch (code)
        {
        case tcp_connection_result_code::SUCCESS:
            return "success";
        case tcp_connection_result_code::FULL:
            return "send buffer full";
        case tcp_connection_result_code::EMPTY:
            return "empty";
        case tcp_connection_result_code::END:
            return "end";
        case tcp_connection_result_code::CLOSING:
            return "closing";
        case tcp_connection_result_code::CLOSED:
            return "closed";
        }

        return "unknown";
    }

    //  RFC 9293's names.

    minstd::string_view network_stack::to_string(tcp_state state) noexcept
    {
        switch (state)
        {
        case tcp_state::CLOSED:
            return "CLOSED";
        case tcp_state::SYN_SENT:
            return "SYN-SENT";
        case tcp_state::SYN_RECEIVED:
            return "SYN-RECEIVED";
        case tcp_state::ESTABLISHED:
            return "ESTABLISHED";
        case tcp_state::FIN_WAIT_1:
            return "FIN-WAIT-1";
        case tcp_state::FIN_WAIT_2:
            return "FIN-WAIT-2";
        case tcp_state::CLOSE_WAIT:
            return "CLOSE-WAIT";
        case tcp_state::CLOSING:
            return "CLOSING";
        case tcp_state::LAST_ACK:
            return "LAST-ACK";
        case tcp_state::TIME_WAIT:
            return "TIME-WAIT";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(tcp_ending ending) noexcept
    {
        switch (ending)
        {
        case tcp_ending::OPEN:
            return "open";
        case tcp_ending::CLOSED:
            return "closed";
        case tcp_ending::REFUSED:
            return "refused";
        case tcp_ending::RESET:
            return "reset";
        case tcp_ending::TIMED_OUT:
            return "timed out";
        case tcp_ending::ABORTED:
            return "aborted";
        case tcp_ending::ADDRESS_LOST:
            return "address lost";
        case tcp_ending::UNREACHABLE:
            return "unreachable";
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

    minstd::string_view network_stack::to_string(bind_result_code code) noexcept
    {
        switch (code)
        {
        case bind_result_code::SUCCESS:
            return "bound";
        case bind_result_code::BAD_PREFIX:
            return "bad prefix";
        case bind_result_code::BAD_ADDRESS:
            return "bad address";
        case bind_result_code::BAD_GATEWAY:
            return "bad gateway";
        case bind_result_code::BAD_DNS_SERVER:
            return "bad DNS server";
        case bind_result_code::ALREADY_BOUND:
            return "already bound";
        case bind_result_code::TABLE_FULL:
            return "no free binding";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(binding_result_code code) noexcept
    {
        switch (code)
        {
        case binding_result_code::SUCCESS:
            return "success";
        case binding_result_code::UNBOUND:
            return "unbound";
        case binding_result_code::NO_ADDRESS:
            return "no address in use";
        case binding_result_code::NOT_DHCP:
            return "not DHCP";
        case binding_result_code::RELEASING:
            return "release under way";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(echo_state state) noexcept
    {
        switch (state)
        {
        case network_stack::echo_state::CLOSED:
            return "closed";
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
        case network_stack::echo_state::TIMED_OUT:
            return "timed out";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(lookup_state state) noexcept
    {
        switch (state)
        {
        case network_stack::lookup_state::CLOSED:
            return "closed";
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
} // namespace minimaltcpip
