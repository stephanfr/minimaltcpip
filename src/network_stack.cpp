// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "network_stack.h"

#include "dhcpv6.h"
#include "icmpv6.h"
#include "interface_group.h"
#include "ipv6.h"

#include <algorithm>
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
                    .kind_ = decided.parsed().icmp_->error_kind(),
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

            case control_block_sender::send_result_code::AMBIGUOUS_LINK:
                return network_stack::start_echo_result_code::AMBIGUOUS_LINK;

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

            case control_block_sender::send_result_code::AMBIGUOUS_LINK:
                return minstd::unexpected(send_udp_result_code::AMBIGUOUS_LINK);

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

        //  Why a connect has no way to its peer.

        network_stack::connect_tcp_result_code connect_failure(control_block_sender::send_result_code code)
        {
            switch (code)
            {
            case control_block_sender::send_result_code::BAD_DESTINATION:
                return network_stack::connect_tcp_result_code::BAD_DESTINATION;

            case control_block_sender::send_result_code::AMBIGUOUS_LINK:
                return network_stack::connect_tcp_result_code::AMBIGUOUS_LINK;

            default:
                return network_stack::connect_tcp_result_code::NO_ROUTE;
            }
        }

        bool is_link_local(const ip_address &address) noexcept
        {
            const minstd::optional<ipv6_address> ipv6 = address.as_ipv6();

            return ipv6 && ipv6->is_link_local();
        }

        interface_configuration configuration_from(const dhcp_client::lease &lease)
        {
            return {.ip_address_ = lease.ip_address_,
                    .prefix_length_ = lease.prefix_length_,
                    .gateway_ip_address_ = lease.gateway_ip_address_,
                    .dns_server_ip_address_ = lease.dns_server_ip_address_};
        }

        //  The largest segment a datagram of 'mtu' bytes carries.

        uint16_t mss_for(uint32_t mtu, ip_family family)
        {
            const uint32_t headers = ip_datagram::header_size(family) + tcp_segment::HEADER_SIZE;
            const uint32_t mss = (mtu > headers) ? (mtu - headers) : 0;

            return static_cast<uint16_t>(minstd::min<uint32_t>(mss, UINT16_MAX));
        }

        icmp_error_fields reassembly_timeout_for(byte_view quote) noexcept
        {
            return ipv6_header::parse(quote) ? icmp_error_fields{.type_ = icmpv6::TIME_EXCEEDED, .code_ = icmpv6::CODE_REASSEMBLY_TIME_EXCEEDED}
                                             : icmp_error_fields{.type_ = icmp_message::TIME_EXCEEDED, .code_ = icmp_message::CODE_REASSEMBLY_TIME_EXCEEDED};
        }

        //  What receive() would return something for: bytes, or the peer's end.

        bool readable(const tcp_status &status)
        {
            return (status.readable_ > 0) || status.peer_finished_;
        }

        //  Whether a binding can still answer a datagram sent to this address: its own, or a broadcast or group it hears.

        bool hears(const interface_configuration &ours, const ipv6_configuration &ours_ipv6, const ip_address &asked) noexcept
        {
            const minstd::optional<ipv4_address> address = asked.as_ipv4();

            if (!address)
            {
                return ours_ipv6.receives(*asked.as_ipv6());
            }

            return (*address == ours.ip_address_) || address->is_broadcast() || address->is_subnet_broadcast_of(ours.ip_address_, ours.prefix_length_);
        }

        //  Endpoints of two families make nothing: no such echo is ever answered or asked for.

        ip_datagram echo_datagram_for(const ip_endpoints &endpoints, uint16_t identification, const icmp_echo_fields &echo, byte_view data) noexcept
        {
            if (const minstd::optional<ipv4_endpoints> ipv4 = endpoints.as_ipv4())
            {
                return icmp_echo_datagram_for(*ipv4, identification, echo, data);
            }

            const minstd::optional<ipv6_endpoints> ipv6 = endpoints.as_ipv6();

            return ipv6 ? icmpv6_echo_datagram_for(*ipv6, echo, data) : ip_datagram();
        }

        ip_datagram error_datagram_for(const ip_endpoints &endpoints, uint16_t identification, const icmp_error_fields &error, byte_view quote) noexcept
        {
            if (const minstd::optional<ipv4_endpoints> ipv4 = endpoints.as_ipv4())
            {
                return icmp_error_datagram_for(*ipv4, identification, error, quote);
            }

            const minstd::optional<ipv6_endpoints> ipv6 = endpoints.as_ipv6();

            return ipv6 ? icmpv6_error_datagram_for(*ipv6, error, quote) : ip_datagram();
        }
    } // namespace

    static_assert(dhcp_message::MAX_SIZE <= network_stack::MAX_UDP_PAYLOAD);
    static_assert(dns_query::MAX_SIZE <= network_stack::MAX_UDP_PAYLOAD);

    network_stack::create_result network_stack::create(minstd::pmr::memory_resource &resource, const stack_key &key, stack_platform &platform,
                                                       tcp_buffer_sizes tcp_buffers, uint32_t limits)
    {
        if (limits != network_stack_limits::SIGNATURE)
        {
            return minstd::unexpected(create_result_code::LIMITS_DIFFER);
        }

        if ((tcp_buffers.send_ == 0) || (tcp_buffers.send_ > ring_indices::MAX_CAPACITY) || (tcp_buffers.receive_ < 2 * network_stack_limits::MAX_TCP_READ) ||
            (tcp_buffers.receive_ > tcp_connection_block::MAX_RECEIVE_BUFFER))
        {
            return minstd::unexpected(create_result_code::BAD_BUFFER_SIZES);
        }

        tcp_buffer_storage::allocate_result buffers = tcp_buffer_storage::allocate(resource, tcp_buffers, MAX_TCP_CONNECTIONS);

        if (!buffers)
        {
            return minstd::unexpected(create_result_code::OUT_OF_MEMORY);
        }

        void *const memory = resource.allocate(sizeof(network_stack), alignof(network_stack));

        if (memory == nullptr)
        {
            return minstd::unexpected(create_result_code::OUT_OF_MEMORY);
        }

        return minstd::unique_ptr<network_stack>(new (memory) network_stack(key, platform, minstd::move(*buffers)), resource);
    }

    network_stack::network_stack(const stack_key &key, stack_platform &platform, tcp_buffer_storage &&tcp_buffers)
        : platform_(platform),
          doorbell_(platform),
          output_(links_, ipv6_links_, statistics_, *this),
          tcp_buffers_(minstd::move(tcp_buffers)),
          dns_random_(key, secure_random::purpose::DNS),
          local_network_random_(key, secure_random::purpose::LOCAL_NETWORK),
          isn_(key)
    {
        //  No socket gets either DHCP client's port.  On an interface whose client runs, the port is bound to the client.

        (void)dispatcher_.bind(dispatch_key::for_udp(DHCP_CLIENT_PORT), control_block_id());      //  can't fail: empty
        (void)dispatcher_.bind(dispatch_key::for_udp(DHCPV6_CLIENT_PORT), control_block_id());    //  can't fail: another port
    }

    network_stack::~network_stack()
    {
        if (owners_ != 0)
        {
            minstd::contract_violation("network_stack destroyed with an owner still open", __FILE__, __LINE__);
        }
    }

    tcp_buffer_sizes network_stack::buffer_sizes() const noexcept
    {
        return tcp_buffers_.sizes();
    }

    void network_stack::unlock(lock_holder holder)
    {
        bool sooner = false;

        if (holder == lock_holder::OTHER_TASK)
        {
            const stack_time next = earliest_deadline();

            sooner = next < network_task_wake_;
            network_task_wake_ = sooner ? next : network_task_wake_;
        }

        platform_.unlock();

        const signalled_owners signalled = signals_.take_signalled();

        if (!signalled.empty())
        {
            signalled.for_each([this](uint32_t index) { platform_.wake_all(index); });
            platform_.wake_all(ANY_QUEUE);
        }

        if (sooner)
        {
            platform_.ring();
        }
    }

    network_stack::attach_result network_stack::attach(network_interface &interface)
    {
        attach_result attached = attach_link(interface, minstd::reference_wrapper<network_interface>(interface));

        if (attached)
        {
            platform_.ring();
        }

        return attached;
    }

    network_stack::attach_result network_stack::attach_link(link_device &interface, const attached_slot &reader)
    {
        const lock_scope locked(*this);

        if (find(interface))
        {
            return minstd::unexpected(attach_result_code::ALREADY_ATTACHED);
        }

        uint32_t index = 0;

        while ((index < MAX_BINDINGS) && links_[index].bound())
        {
            index++;
        }

        if (index == MAX_BINDINGS)
        {
            return minstd::unexpected(attach_result_code::TABLE_FULL);
        }

        binding_record &binding = bindings_[index];

        links_[index] = {.device_ = minstd::reference_wrapper<link_device>(interface), .config_ = configuration()};
        binding.link_ups_ = interface.link_ups();
        binding.generation_ = next_generation(binding.generation_);
        interfaces_[index] = reader;

        if (reader)
        {
            reader->get().set_activity_listener(doorbell_);
        }

        attached_interface attached(*this, binding_id(index));

        publish_state(attached.id());

        return attached;
    }

    void network_stack::run_once()
    {
        bool more = false;
        stack_time wake = NO_DEADLINE;
        uint32_t attached = 0;

        {
            const lock_scope locked(*this, lock_holder::NETWORK_TASK);

            network_task_wake_ = stack_time();         //  looking now: no call needs to ring it

            for (uint32_t index = 0; index < interfaces_.size(); index++)
            {
                attached |= interfaces_[index] ? (1U << index) : 0;
            }
        }

        for (uint32_t index = 0; index < interfaces_.size(); index++)
        {
            uint32_t taken = 0;
            bool drained = (attached & (1U << index)) == 0;

            while (!drained && (taken < RECEIVE_BATCH))
            {
                const lock_scope locked(*this, lock_holder::NETWORK_TASK);
                const uint32_t limit = taken + LOCKED_FRAMES;

                while (!drained && (taken < limit))
                {
                    drained = !receive_one(index);
                    taken += drained ? 0 : 1;
                }
            }

            more = more || (taken == RECEIVE_BATCH);
        }

        {
            const lock_scope locked(*this, lock_holder::NETWORK_TASK);
            const stack_time now = platform_.now();

            run_timers(now);

            const stack_time next = earliest_deadline();

            wake = more ? now : minstd::min(next, now + IDLE_WAKE);
            network_task_wake_ = wake;
        }

        if (more)
        {
            return;
        }

        const stack_time now = platform_.now();

        platform_.sleep((wake > now) ? milliseconds(wake - now) : milliseconds(1));
    }

    bool network_stack::receive_one(uint32_t index)
    {
        if (!interfaces_[index])
        {
            return false;
        }

        network_interface &interface = interfaces_[index]->get();
        const network_interface::receive_result received = interface.receive();

        if (!received)
        {
            return false;
        }

        receive_frame(interface, **received, platform_.now());
        return true;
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
            return minstd::unexpected(interface_result_code::DETACHED);
        }

        return binding.slot_;
    }

    attached_interface::configure_result network_stack::configure_for(control_block_id binding, const configuration &configuration, stack_time now)
    {
        const ipv4_address address = configuration.ip_address_;
        const uint32_t prefix = configuration.prefix_length_;

        if ((prefix < MIN_PREFIX) || (prefix > MAX_PREFIX))
        {
            return minstd::unexpected(configure_result_code::BAD_PREFIX);
        }

        if (!address.is_assignable_host() || address.is_network_or_broadcast_of(address, prefix))
        {
            return minstd::unexpected(configure_result_code::BAD_ADDRESS);
        }

        if (!configuration.gateway_ip_address_.is_unspecified() && !configuration.gateway_ip_address_.is_gateway_for(address, prefix))
        {
            return minstd::unexpected(configure_result_code::BAD_GATEWAY);
        }

        if (!configuration.dns_server_ip_address_.is_unspecified() && !configuration.dns_server_ip_address_.is_another_host_from(address, prefix))
        {
            return minstd::unexpected(configure_result_code::BAD_DNS_SERVER);
        }

        const binding_index_result index = find(binding);

        if (!index)
        {
            return minstd::unexpected(configure_result_code::DETACHED);
        }

        binding_record &record = bindings_[*index];

        if (record.release_by_)
        {
            return minstd::unexpected(configure_result_code::RELEASING);
        }

        if (clear_address(*index))
        {
            complete_address_change(*index);
        }

        record.link_ups_ = links_[*index].device().link_ups();
        record.requested_ = configuration;
        record.claim_.start(links_[*index].device().address(), address, local_network_random_(), now);
        publish_state(binding);

        return {};
    }

    attached_interface::start_dhcp_result network_stack::start_dhcp_for(control_block_id binding, stack_time now)
    {
        const binding_index_result index = find(binding);

        if (!index)
        {
            return minstd::unexpected(index.result_code());
        }

        binding_record &record = bindings_[*index];

        if (record.release_by_)
        {
            return minstd::unexpected(interface_result_code::RELEASING);
        }

        if (clear_address(*index))
        {
            complete_address_change(*index);
        }

        record.link_ups_ = links_[*index].device().link_ups();

        const mac_address hardware = links_[*index].device().address();
        binding_sender sender(*this, *index, now);

        record.dhcp_.start(hardware, local_network_random_.fork(hardware), now, sender);
        (void)dispatcher_.bind(dispatch_key::for_udp(DHCP_CLIENT_PORT, interface_set::only(*index)), binding);     //  can't fail: clear_address() freed it
        publish_state(binding);

        return {};
    }

    bool network_stack::clear_address(uint32_t index)
    {
        binding_record &binding = bindings_[index];
        const bool had_address = links_[index].has_address();

        binding.dhcp_.stop();
        forget_ipv4_state(index);
        dispatcher_.unbind(dispatch_key::for_udp(DHCP_CLIENT_PORT, interface_set::only(index)));

        links_[index].config_ = configuration();
        binding.requested_ = configuration();
        binding.claim_.stop();
        binding.release_by_.reset();

        return had_address;
    }

    void network_stack::forget_binding(uint32_t index)
    {
        (void)clear_address(index);
        stop_dhcpv6(index);
        (void)clear_ipv6(index);

        if (interfaces_[index])
        {
            interfaces_[index]->get().clear_activity_listener();
            interfaces_[index].reset();
        }

        dispatcher_.forget_interface(index);
        links_[index] = ipv4_link();
        bindings_[index].generation_ = next_generation(bindings_[index].generation_);
    }

    attached_interface::configuration_result network_stack::configuration_for(control_block_id binding) const
    {
        const binding_index_result index = find(binding);

        if (!index)
        {
            return minstd::unexpected(index.result_code());
        }

        if (!links_[*index].has_address())
        {
            return minstd::unexpected(interface_result_code::NO_ADDRESS);
        }

        return links_[*index].config_;
    }

    attached_interface::address_status_result network_stack::address_status_for(control_block_id binding) const
    {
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

        const bool conflict = (record.dhcp_.state() == dhcp_client::client_state::STOPPED) && !record.requested_.ip_address_.is_unspecified();

        return conflict ? address_state::CONFLICT : address_state::NONE;
    }

    //  The client is STOPPED unless start_dhcp() started it.

    attached_interface::dhcp_status_result network_stack::dhcp_status_for(control_block_id binding) const
    {
        const binding_index_result index = find(binding);

        if (!index)
        {
            return minstd::unexpected(index.result_code());
        }

        const dhcp_client &client = bindings_[*index].dhcp_;

        if (client.state() == dhcp_client::client_state::STOPPED)
        {
            return minstd::unexpected(interface_result_code::NOT_DHCP);
        }

        return dhcp_status{client.state(), client.current_lease(), client.counts()};
    }

    attached_interface::neighbours_result network_stack::neighbours_for(control_block_id binding) const
    {
        const binding_index_result index = find(binding);

        if (!index)
        {
            return minstd::unexpected(index.result_code());
        }

        return *output_.ipv4().neighbours(*index);         //  can't fail: the link is attached
    }

    attached_interface::begin_release_result network_stack::begin_release_for(control_block_id binding, stack_time now)
    {
        recheck_links(now);

        const binding_index_result index = find(binding);

        if (!index)
        {
            return minstd::unexpected(index.result_code());
        }

        binding_record &record = bindings_[*index];

        if (record.release_by_)
        {
            return minstd::unexpected(interface_result_code::RELEASING);
        }

        if (!release_waits(*index, now))
        {
            finish_release(*index, now);
            return {};
        }

        record.release_by_ = now + MAX_RELEASE_WAIT;
        output_.ipv4().resolve_hop(*output_.route_from(*index, record.dhcp_.current_lease().server_), now);      //  can't fail: release_waits() found it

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

        (void)clear_address(binding);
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
        const ipv6_link &ipv6 = ipv6_links_[binding];

        return {.binding_ = binding,
                .hardware_ = link.device().address(),
                .mtu_ = link.mtu(),
                .configurations_ = configurations(),
                .ipv6_configurations_ = ipv6_configurations_,
                .ipv6_mtu_ = ipv6.is_on() ? ipv6.mtu() : static_cast<uint32_t>(ipv6_header::MINIMUM_MTU)};
    }

    bool network_stack::is_valid_source(ipv4_address source) const
    {
        return frame_classifier::is_valid_source(configurations(), source);
    }

    void network_stack::receive_frame(link_device &interface, const ethernet_frame &frame, stack_time now)
    {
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
            reassemble(index, *decided.parsed().fragment_, now);
            break;

        case disposition::OBSERVE_ARP:
            observe_arp(index, *decided.parsed().arp_, now);
            break;

        case disposition::OBSERVE_REDIRECT:
            observe_redirect(index, *decided.parsed().ip_, *decided.parsed().icmp_, now);
            break;

        case disposition::OBSERVE_NEIGHBOUR:
            observe_neighbour(index, *decided.parsed().neighbour_, now);
            break;

        case disposition::OBSERVE_LISTENER_QUERY:
            bindings_[index].reporter_.input(*decided.parsed().listener_query_, now);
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
            send_echo_reply(index, reply, now);
            break;

        case immediate_reply::reply_kind::ICMP_ERROR:
            send_icmp_error(index, reply.data(), reply.error(), now);
            break;

        case immediate_reply::reply_kind::ARP_REPLY:
            output_.ipv4().send_arp_reply(index, reply.target_hardware(), reply.target());
            break;

        case immediate_reply::reply_kind::TCP_RESET:
            send_tcp_reset(index, reply, now);
            break;
        }
    }

    void network_stack::send_echo_reply(uint32_t index, const immediate_reply &reply, stack_time now)
    {
        if (const route_result way = counted(output_.route_from(index, reply.addresses().destination_)))
        {
            (void)output_.send(*way, [&]() { return echo_datagram_for(reply.addresses(), output_.next_identification(), reply.echo(), reply.data()); }, now,
                               ip_output::NO_OWNER);      //  the pinger tries again
        }
    }

    void network_stack::send_tcp_reset(uint32_t index, const immediate_reply &reset, stack_time now)
    {
        const route_result way = counted(output_.route_from(index, reset.addresses().destination_));

        if (!way)
        {
            return;
        }

        if (!output_.hop_is_known(*way, now))
        {
            return;
        }

        increment(counter::TCP_RESETS_SENT);
        (void)output_.send(*way, [&]() { return tcp_segment_for(reset.addresses(), output_.next_identification(), reset.segment(), byte_view()); }, now,
                           ip_output::NO_OWNER);      //  the peer tries again, or gives up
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
            output_.ipv4().learn_neighbour(index, packet.sender_address(), packet.sender_hardware(), now, decided.for_us_);
        }

        if (decided.reply_)
        {
            send_reply(index, *decided.reply_, now);
        }
    }

    void network_stack::reassemble(uint32_t index, const ip_fragment &fragment, stack_time now)
    {
        const uint32_t evictions = reassembler_.evictions();
        const ip_reassembler::add_result whole = reassembler_.add(index, fragment, now);

        if (reassembler_.evictions() != evictions)
        {
            increment(counter::IP_REASSEMBLY_EVICTIONS);
        }

        if (!whole)
        {
            if (whole.result_code() != ip_reassembler::add_result_code::INCOMPLETE)
            {
                increment(counter::IP_FRAGMENTS_DROPPED);
            }

            return;
        }

        const ipv4_header::parse_result ipv4 = ipv4_header::parse(*whole);
        const ipv6_header::parse_result ipv6 = ipv6_header::parse(*whole);

        if (!ipv4 && !ipv6)
        {
            increment(counter::IP_MALFORMED);
            return;
        }

        increment(counter::IP_REASSEMBLED);

        //  A whole datagram is never a fragment, so this recurses no further.

        execute(index, ipv4 ? frame_classifier::classify_datagram(context_for(index), *ipv4) : frame_classifier::classify_ipv6_packet(context_for(index), *ipv6), now);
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

        if (error.error_kind() != icmp_error_kind::PACKET_TOO_BIG)
        {
            return minstd::nullopt;
        }

        const icmp_quote &quote = *decided.parsed().quote_;
        const ip_output::mtu_result learned =
            output_.learn_path_mtu(index, quote.destination(), {.next_hop_mtu_ = error.next_hop_mtu(), .refused_length_ = quote.total_length()}, now);

        return learned ? minstd::optional<uint32_t>(*learned) : minstd::nullopt;
    }

    void network_stack::dispatch(uint32_t index, const classification &decided, stack_time now)
    {
        const frame_dispatcher::find_result found = dispatcher_.find(decided.key());
        const bool refused = found && !admits(*found, index, decided.parsed().ip_->destination());
        const frame_dispatcher::find_result owner = refused ? frame_dispatcher::find_result(minstd::unexpected(minstd::simple_success_or_failure::FAILURE)) : found;
        const auto udp_input_for = [this, index](const classification &datagram, stack_time at)
        { return udp_input_from(datagram, binding_id(index), at); };

        if (decided.parsed().tcp_ && (!owner || (owner->kind_ == control_block_kind::TCP_LISTENER)) && time_wait_input(index, decided, now))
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

            if ((decided.event() == dispatch_event::DATA) && (decided.key().local_ == DHCPV6_CLIENT_PORT.value()))
            {
                apply_step(*owner, deliver_dhcpv6(index, udp_input_for(decided, now)), index, decided, now);
            }
            else if (decided.event() == dispatch_event::DATA)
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
            if (const auto lookup = lookups_.find(owner))
            {
                for (const dns_answer &answer : lookup->answered())
                {
                    dns_cache_.insert(lookup->source(), lookup->name(), answer);
                }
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

    minstd::optional<ip_endpoints> network_stack::answerable(uint32_t index, byte_view quote, const icmp_error_fields &error) const
    {
        if (const ipv6_header::parse_result offending = ipv6_header::parse(quote))
        {
            if (!icmpv6::may_answer(*offending, error))
            {
                return minstd::nullopt;
            }

            return ip_endpoints{.source_ = offending->source(), .destination_ = offending->destination()};
        }

        const ipv4_address source(quote.be32(12));
        const ipv4_address destination(quote.be32(16));
        const size_t header_length = (quote[0] & 0x0FU) * 4U;
        const bool about_an_error = (quote[9] == ipv4_header::PROTOCOL_ICMP) && icmp_message::is_error(quote[header_length]);

        //  RFC 1122 3.2.2: never about an error, a broadcast or multicast, or a source that isn't a single host.

        if (quote.empty() || about_an_error || !is_valid_source(source) || (destination != links_[index].config_.ip_address_))
        {
            return minstd::nullopt;
        }

        return ip_endpoints{.source_ = source, .destination_ = destination};
    }

    void network_stack::send_icmp_error(uint32_t index, byte_view quote, const icmp_error_fields &error, stack_time now)
    {
        const minstd::optional<ip_endpoints> offending = answerable(index, quote, error);

        if (!offending)
        {
            return;
        }

        const ip_address &offender = offending->source_;
        const route_result way = output_.route_from(index, offender);

        if (!way)
        {
            return;
        }

        if ((now < next_icmp_error_) || !output_.hop_is_known(*way, now))
        {
            increment(counter::ICMP_ERRORS_SUPPRESSED);
            return;
        }

        const ip_endpoints endpoints = {.source_ = offending->destination_.is_multicast() ? output_.source_for(*way, offender) : offending->destination_,
                                        .destination_ = offender};

        next_icmp_error_ = now + ICMP_ERROR_INTERVAL;
        increment(counter::ICMP_ERRORS_SENT);
        (void)output_.send(*way, [&]() { return error_datagram_for(endpoints, output_.next_identification(), error, quote); }, now,
                           ip_output::NO_OWNER);      //  errors are best effort
    }

    //  RFC 1122 3.2.2.2: taken only from the current first hop for the destination, about a datagram we sent, and naming
    //      another gateway on the subnet it arrived through.  A network redirect moves only the host (3.3.1.2), as the
    //      destination's mask isn't known.

    void network_stack::observe_redirect(uint32_t index, const ip_packet &packet, const icmp_message &message, stack_time now)
    {
        const configuration &configuration = links_[index].config_;
        const ipv4_address gateway = message.redirect_gateway();
        const icmp_quote::parse_result quote = icmp_quote::parse(message);
        const minstd::optional<ipv4_address> sent_to = quote ? quote->destination().as_ipv4() : minstd::nullopt;

        const bool about_us = sent_to && (quote->source() == configuration.ip_address_) && (packet.destination() == configuration.ip_address_);
        const route_result way = about_us ? output_.route_from(index, *sent_to) : route_result(minstd::unexpected(send_result_code::NO_ROUTE));

        const bool from_first_hop = way && (way->next_hop() != *sent_to) && (packet.source() == way->next_hop());
        const bool usable_gateway = gateway.in_subnet(configuration.ip_address_, configuration.prefix_length_) &&
                                    gateway.is_gateway_for(configuration.ip_address_, configuration.prefix_length_);

        if (!from_first_hop || !usable_gateway || (message.code() > icmp_message::MAX_REDIRECT_CODE))
        {
            increment(counter::ICMP_REDIRECTS_IGNORED);
            return;
        }

        output_.ipv4().learn_route(index, {.destination_ = *sent_to, .gateway_ = gateway}, now);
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
                forget_ipv4_state(index);
            }
            else if ((in_use.gateway_ip_address_ != lease.gateway_ip_address_) || (in_use.prefix_length_ != lease.prefix_length_))
            {
                output_.ipv4().forget_routes(index);
            }

            in_use = configuration_from(lease);

            increment((event == dhcp_client::event::LEASED) ? counter::DHCP_LEASES : counter::DHCP_RENEWALS);
            complete_address_change(index);
            break;
        }

        case dhcp_client::event::LOST:
            forget_ipv4_state(index);
            in_use = configuration();
            increment(counter::DHCP_LEASES_LOST);
            complete_address_change(index);
            break;

        case dhcp_client::event::SUSPENDED:
            suspend_address(index);
            break;

        case dhcp_client::event::RESUMED:
            in_use = configuration_from(lease);
            complete_address_change(index);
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
            complete_address_change(index);
            break;

        case address_claim::event::LOST:
            forget_ipv4_state(index);
            links_[index].config_ = configuration();
            [[fallthrough]];

        case address_claim::event::CONFLICT:
            increment(counter::ADDRESS_CONFLICTS);
            complete_address_change(index);
            break;

        case address_claim::event::DEFENDED:
        case address_claim::event::NONE:
            break;
        }

    }

    //  Out of use until checked again: what waited on ARP goes, and the neighbours may be another network's.

    void network_stack::suspend_address(uint32_t index)
    {
        forget_ipv4_state(index);
        links_[index].config_ = configuration();
        increment(counter::ADDRESS_RECHECKS);
        complete_address_change(index);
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

            if (ipv6_links_[index].is_on() && (links_[index].device().link_ups() != bindings_[index].ipv6_link_ups_))
            {
                recheck_ipv6(index, now);
            }
        }
    }

    void network_stack::binding_sender::send_dhcp(byte_view message, const ipv4_endpoints &endpoints)
    {
        //  A broadcast needs no route: it goes out of this binding.

        const route_result way = stack_.counted(endpoints.destination_.is_broadcast() ? stack_.output_.ipv4().broadcast_from(binding_)
                                                                                      : stack_.output_.route_from(binding_, endpoints.destination_));

        if (!way)
        {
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
        return stack_.output_.ipv4().send_arp_probe(binding_, address);
    }

    void network_stack::binding_sender::send_arp_announcement(ipv4_address address)
    {
        stack_.output_.ipv4().send_arp_announcement(binding_, address);
    }

    control_block_sender::send_result network_stack::owner_sender::send_udp(udp_port source_port, const udp_endpoint &destination, byte_view payload)
    {
        //  Only a socket may broadcast: a lookup's server is one host.  A lookup may send two queries in a step, so they are
        //      counted here.

        if (owner_.kind_ == control_block_kind::LOOKUP)
        {
            stack_.increment(counter::DNS_QUERIES_SENT);
        }

        const route_result way = stack_.counted(stack_.route(stack_.groups_[signal_index(owner_)], destination.ip_address_,
                                                             (owner_.kind_ == control_block_kind::UDP_SOCKET) ? ip_destinations::HOSTS_AND_BROADCASTS
                                                                                                              : ip_destinations::HOSTS));

        if (!way)
        {
            return minstd::unexpected(way.result_code());
        }

        return stack_.send_udp_by(*way, {.ip_address_ = stack_.output_.source_for(*way, destination.ip_address_), .port_ = source_port}, destination, payload,
                                  owner_, now_);
    }

    control_block_sender::send_result network_stack::owner_sender::send_echo_request(const ip_address &destination, const icmp_echo_fields &fields,
                                                                                     size_t payload_length)
    {
        //  A reply comes from the host the echo was sent to, so a broadcast's could never match.

        const route_result way = stack_.counted(stack_.route(stack_.groups_[signal_index(owner_)], destination, ip_destinations::HOSTS));

        if (!way)
        {
            return minstd::unexpected(way.result_code());
        }

        const ip_endpoints addresses = {.source_ = stack_.output_.source_for(*way, destination), .destination_ = destination};
        const auto request = [&]()
        { return echo_datagram_for(addresses, stack_.output_.next_identification(), fields, byte_view(ECHO_DATA.bytes_).first(payload_length)); };

        return stack_.output_.send(*way, request, now_, owner_);
    }

    //  Always found: only a connection sends segments this way.

    control_block_sender::send_result network_stack::owner_sender::send_tcp(const ip_endpoints &addresses, const tcp_segment_fields &fields,
                                                                            const byte_pieces &payload)
    {
        return stack_.send_tcp_by(stack_.connections_.find(owner_)->link_, addresses, fields, payload, owner_, now_);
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

    void network_stack::forget_ipv4_state(uint32_t index)
    {
        output_.ipv4().forget_link(index);
        reassembler_.forget(index, ip_family::IPV4);

        if (links_[index].has_address())
        {
            lose_tcp_address(index, links_[index].config_.ip_address_);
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

    //  earliest_deadline() covers the same things.

    void network_stack::run_timers(stack_time now)
    {
        recheck_links(now);

        for (uint32_t index = 0; index < MAX_BINDINGS; index++)
        {
            binding_record &binding = bindings_[index];

            if (!links_[index].bound())
            {
                continue;
            }

            poll_ipv6(index, now);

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
                                  send_icmp_error(index, quote, reassembly_timeout_for(quote), now);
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

        //  What was sent since may have used a neighbour whose refresh was already due, which would leave it due.

        for (uint32_t index = 0; index < MAX_BINDINGS; index++)
        {
            output_.poll_neighbours(index, now);
        }
    }

    stack_time network_stack::earliest_deadline() const
    {
        stack_time next = output_.next_deadline();

        const auto consider = [&next](stack_time deadline)
        { next = minstd::min(deadline, next); };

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

                consider(bindings_[i].reporter_.next_deadline());

                if (ipv6_links_[i].addresses_.link_local())
                {
                    consider(bindings_[i].dhcpv6_.next_deadline());
                }

                consider(ipv6_links_[i].addresses_.next_deadline());
                consider(ipv6_links_[i].routers_.next_deadline());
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

    network_stack::start_echo_result network_stack::start_echo( const group_members         &group,
                                                                const ip_address            &destination,
                                                                const echo_request          &wanted,
                                                                milliseconds                timeout,
                                                                stack_time                  now )
    {
        recheck_links(now);

        const bool ipv6 = destination.is_ipv6();

        if (wanted.payload_length_ > (ipv6 ? icmpv6::MAX_ECHO_DATA : icmp_message::MAX_ECHO_DATA))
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
        const icmp_echo_fields request = {.type_ = ipv6 ? icmpv6::ECHO_REQUEST : icmp_message::ECHO_REQUEST, .identifier_ = identifier, .sequence_ = wanted.sequence_};
        const control_block_id which = *echoes_.allocate(destination, request, wanted.payload_length_, timeout, now);
        owner_sender sender(*this, which, now);

        groups_[signal_index(which)] = group;

        const control_block_sender::send_result sent = echoes_.find(which)->start(sender);

        if (!sent)
        {
            echoes_.release(which);

            return minstd::unexpected(start_failure(sent.result_code()));
        }

        //  On another link, a link-local address is another host's, which hasn't been asked.

        const interface_set answering = is_link_local(destination) ? links_of(group) : interface_set::every();

        (void)dispatcher_.bind(dispatch_key::for_echo(identifier, answering, destination.family()), which);     //  can't fail: the slot's own identifier

        return echo(*this, which);
    }

    network_stack::echo_status network_stack::echo_status_for(control_block_id which) const
    {
        const auto found = echoes_.find(which);

        return found ? found->status() : echo_status();
    }

    minstd::optional<dns_source> network_stack::find_dns_source(const group_members &group) const
    {
        for (const bool configured : {true, false})
        {
            for (const ip_family family : {ip_family::IPV4, ip_family::IPV6})
            {
                const ip_route_candidates candidates = resolve(group, family).candidates_;

                for (uint32_t c = 0; c < candidates.count_; c++)
                {
                    const uint32_t i = candidates.candidates_[c].link_;
                    const minstd::optional<ip_address> server = dns_server_of(i, family, configured);
                    ip_route_candidates member;

                    member.add(candidates.candidates_[c]);

                    const route_result way = server ? output_.route(*server, ip_destinations::HOSTS, member) : route_result(minstd::unexpected(send_result_code::NO_ROUTE));

                    if (way)
                    {
                        return dns_source{.server_ = *server,
                                          .our_address_ = output_.source_for(*way, *server),
                                          .binding_ = binding_id(i),
                                          .link_ups_ = bindings_[i].link_ups_};
                    }
                }
            }
        }

        return minstd::nullopt;
    }

    //  An IPv4 server is configured with a static address, and learned with a lease; an IPv6 one is configured by
    //      start_ipv6(), and learned from DHCPv6 before a router.

    minstd::optional<ip_address> network_stack::dns_server_of(uint32_t index, ip_family family, bool configured) const
    {
        if (family == ip_family::IPV4)
        {
            const ipv4_address server = links_[index].config_.dns_server_ip_address_;
            const bool is_static = !bindings_[index].requested_.ip_address_.is_unspecified();

            return (server.is_unspecified() || (is_static != configured)) ? minstd::nullopt : minstd::optional<ip_address>(server);
        }

        if (configured)
        {
            const minstd::optional<ipv6_address> &server = bindings_[index].ipv6_.dns_server_;

            return server ? minstd::optional<ip_address>(*server) : minstd::nullopt;
        }

        const dhcpv6_client::dns_servers &leased = bindings_[index].dhcpv6_.learned_dns_servers();
        const router_list::dns_server_result advertised = ipv6_links_[index].routers_.first_dns_server();

        if (!leased.empty())
        {
            return minstd::optional<ip_address>(leased.front());
        }

        return advertised ? minstd::optional<ip_address>(*advertised) : minstd::nullopt;
    }

    bool network_stack::reaches_past_link(const group_members &group, ip_family family) const
    {
        const ip_route_candidates candidates = resolve(group, family).candidates_;

        for (uint32_t c = 0; c < candidates.count_; c++)
        {
            const ip_route_candidate &member = candidates.candidates_[c];
            const ipv6_link &ipv6 = ipv6_links_[member.link_];

            if (family == ip_family::IPV4)
            {
                if (links_[member.link_].can_send())
                {
                    return true;
                }

                continue;
            }

            if (!ipv6.is_on() || !ipv6.device().link_up())
            {
                continue;
            }

            if (member.pinned_source_)
            {
                if (!member.pinned_source_->as_ipv6()->is_link_local())
                {
                    return true;
                }

                continue;
            }

            for (const ipv6_configuration::own_address &ours : ipv6_configurations_[member.link_].addresses_)
            {
                if (ours.usable_ && !ours.ip_address_.is_link_local())
                {
                    return true;
                }
            }
        }

        return false;
    }

    group_members network_stack::lookup_member(const dns_source &source)
    {
        group_members member = {.every_ = false};

        member.members_[0] = group_member(source.binding_, source.our_address_);

        return member;
    }

    network_stack::start_lookup_result network_stack::start_lookup(const group_members &group, minstd::string_view name, stack_time now)
    {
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
            lookup_addresses loopback;

            loopback.push_back(ipv4_address::loopback());

            return settled({.state_ = lookup_state::RESOLVED, .addresses_ = loopback});
        }

        const minstd::optional<dns_source> source = find_dns_source(group);

        if (!source)
        {
            return settled({.state_ = lookup_state::NO_SERVER});
        }

        //  Without IPv4, IPv6 that reaches only its link is asked for all the same: the name may be a neighbour's.

        const bool ipv4 = reaches_past_link(group, ip_family::IPV4);
        const bool ipv6 = !ipv4 || reaches_past_link(group, ip_family::IPV6);
        dns_lookup::questions asked;
        lookup_addresses known;
        bool all_known = true;

        dns_cache_.use_source(*source);

        for (const ip_family family : {ip_family::IPV4, ip_family::IPV6})
        {
            if ((family == ip_family::IPV4) ? ipv4 : ipv6)
            {
                const dns_cache::lookup_result cached = dns_cache_.lookup(*parsed, family, now);

                asked.push_back({.family_ = family});
                all_known = all_known && cached.has_value();

                if (cached && *cached)
                {
                    known.push_back(**cached);
                }
            }
        }

        if (all_known)
        {
            increment(counter::DNS_CACHE_HITS);
            return settled({.state_ = known.empty() ? lookup_state::NOT_FOUND : lookup_state::RESOLVED,
                            .addresses_ = dns_lookup::in_order_to_try(known),
                            .cached_ = true});
        }

        for (uint32_t i = 0; i < asked.size(); i++)
        {
            asked[i].id_ = static_cast<uint16_t>(dns_random_());
        }

        const udp_port port = ephemeral_port();
        const control_block_id which = *lookups_.allocate(*parsed, *source, asked, port);

        groups_[signal_index(which)] = lookup_member(*source);

        (void)dispatcher_.bind(dispatch_key::for_udp(port), which);     //  can't fail: ephemeral_port() found it free

        owner_sender sender(*this, which, now);

        apply_step(which, lookups_.find(which)->start(now, sender));

        return lookup(*this, which);
    }

    network_stack::lookup_status network_stack::lookup_status_for(control_block_id which) const
    {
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

    network_stack::open_udp_result network_stack::open_udp(const group_members &group, udp_port port)
    {
        const interface_set interfaces = interfaces_of(group);

        if ((port != udp_port()) && dispatcher_.in_use(dispatch_key::for_udp(port, interfaces)))
        {
            return minstd::unexpected(open_udp_result_code::PORT_IN_USE);
        }

        if (!sockets_.peek_free())
        {
            return minstd::unexpected(open_udp_result_code::NO_FREE_SOCKET);
        }

        const udp_port opened_port = (port != udp_port()) ? port : ephemeral_port();
        const control_block_id which = *sockets_.allocate(opened_port);

        groups_[signal_index(which)] = group;
        (void)dispatcher_.bind(dispatch_key::for_udp(opened_port, interfaces), which);     //  can't fail: checked free above

        return udp_socket(*this, which, opened_port);
    }

    interface_group network_stack::interfaces()
    {
        return interface_group(*this, group_members());
    }

    network_stack::group_result network_stack::group(std::initializer_list<group_member> members)
    {
        const lock_scope locked(*this);
        group_members chosen{.every_ = false};
        uint32_t count = 0;

        if (members.size() > chosen.members_.size())
        {
            return minstd::unexpected(group_result_code::TOO_MANY_MEMBERS);
        }

        for (const group_member &member : members)
        {
            if (!find(member.interface_))
            {
                return minstd::unexpected(group_result_code::DETACHED);
            }

            chosen.members_[count++] = member;
        }

        return interface_group(*this, chosen);
    }

    interface_set network_stack::interfaces_of(const group_members &group) const
    {
        interface_set interfaces = group.every_ ? interface_set::every() : interface_set();

        for_each_member(group, [&](uint32_t index, const minstd::optional<ip_address> &) { interfaces = interfaces.with(index); });

        return interfaces;
    }

    network_stack::resolved_group network_stack::resolve(const group_members &group, ip_family family) const
    {
        resolved_group resolved;

        for_each_member(group, [&](uint32_t index, const minstd::optional<ip_address> &pin)
                        {
                            if (pin && ((pin->family() != family) || !has_address(index, *pin)))
                            {
                                resolved.pin_missed_ = true;
                                return;
                            }

                            resolved.candidates_.add({.link_ = index, .pinned_source_ = pin});
                        });

        return resolved;
    }

    minstd::optional<ip_address> network_stack::pin_on(uint32_t index, const group_members &group, ip_family family) const
    {
        const ip_route_candidates usable = resolve(group, family).candidates_;

        for (uint32_t c = 0; c < usable.count_; c++)
        {
            if (usable.candidates_[c].link_ == index)
            {
                return usable.candidates_[c].pinned_source_;
            }
        }

        return minstd::nullopt;
    }

    interface_set network_stack::links_of(const group_members &group) const
    {
        interface_set links;

        for_each_member(group, [&](uint32_t index, const minstd::optional<ip_address> &pin)
                        { links = (ipv6_links_[index].is_on() && !(pin && pin->is_ipv4())) ? links.with(index) : links; });

        return links;
    }

    network_stack::route_result network_stack::route(const group_members &group, const ip_address &destination, ip_destinations allowed) const
    {
        if (is_link_local(destination) && (links_of(group).breadth() > 1))
        {
            return minstd::unexpected(send_result_code::AMBIGUOUS_LINK);
        }

        return output_.route(destination, allowed, resolve(group, destination.family()).candidates_);
    }

    bool network_stack::has_address(uint32_t index, const ip_address &address) const noexcept
    {
        const minstd::optional<ipv6_address> ipv6 = address.as_ipv6();

        return ipv6 ? ipv6_configurations_[index].has(*ipv6) : (links_[index].has_address() && (links_[index].config_.ip_address_ == address));
    }

    bool network_stack::admits(control_block_id owner, uint32_t index, const ip_address &asked) const
    {
        if ((owner.kind_ != control_block_kind::UDP_SOCKET) && (owner.kind_ != control_block_kind::TCP_LISTENER) && (owner.kind_ != control_block_kind::LOOKUP))
        {
            return true;
        }

        const group_members &group = groups_[signal_index(owner)];
        bool admitted = false;

        if (group.every_)
        {
            return true;
        }

        for_each_member(group, [&](uint32_t member, const minstd::optional<ip_address> &pin)
                        {
                            const bool at_pin = pin && (pin->family() == asked.family()) && has_address(index, *pin) &&
                                                ((asked == *pin) || !has_address(index, asked));

                            admitted = admitted || ((member == index) && (!pin || at_pin));
                        });

        return admitted;
    }

    void network_stack::close(control_block_id owner)
    {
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
                complete({.which_ = owner, .event_ = completion_event::RELEASED});         //  for whoever watches it by id
            }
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

        if (payload.length() > udp_datagram::max_payload(destination.ip_address_.family()))
        {
            return minstd::unexpected(send_udp_result_code::TOO_LONG);
        }

        return open->port();
    }

    control_block_sender::send_result network_stack::send_udp_by(const ip_route &way, const udp_endpoint &source, const udp_endpoint &destination,
                                                                 byte_view payload, control_block_id owner, stack_time now)
    {
        //  Checked before it is built, which would cut a payload that is too long.

        if (output_.over_mtu(way, destination.ip_address_, ip_datagram::header_size(destination.ip_address_.family()) + udp_datagram::HEADER_SIZE + payload.length()))
        {
            increment(counter::IP_OVER_MTU);
            return minstd::unexpected(send_result_code::TOO_LONG);
        }

        const auto datagram = [&]()
        {
            return udp_datagram_for({.source_ = source.ip_address_, .destination_ = destination.ip_address_}, output_.next_identification(),
                                    {.source_ = source.port_, .destination_ = destination.port_}, payload);
        };

        increment(counter::UDP_SENT);

        return output_.send(way, datagram, now, owner);
    }

    udp_socket::send_result network_stack::send_udp(control_block_id which, const udp_endpoint &destination, byte_view payload, stack_time now)
    {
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
        recheck_links(now);

        const port_result port = sending_port(which, request.source_, payload);

        if (!port)
        {
            return minstd::unexpected(port.result_code());
        }

        const binding_index_result index = find(request.binding_);

        if (!index || !hears(links_[*index].config_, ipv6_configurations_[*index], request.destination_))
        {
            increment(counter::IP_NO_ROUTE);
            return minstd::unexpected(send_udp_result_code::NO_ROUTE);
        }

        const route_result way = counted(output_.route_from(*index, request.source_.ip_address_));

        if (!way)
        {
            return udp_send_result(way.result_code());
        }

        //  A broadcast or a group isn't an address to answer from.

        const bool was_to_us = (request.destination_ == links_[*index].config_.ip_address_) || (request.destination_.is_ipv6() && !request.destination_.is_multicast());
        const ip_address ours = pin_on(*index, groups_[signal_index(which)], request.source_.ip_address_.family()).value_or(output_.source_for(*way, request.source_.ip_address_));
        const udp_endpoint source = {.ip_address_ = was_to_us ? request.destination_ : ours, .port_ = *port};

        return udp_send_result(send_udp_by(*way, source, request.source_, payload, which, now).result_code());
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

    network_stack::listen_tcp_result network_stack::listen_tcp(const group_members &group, tcp_port port, const listen_options &options)
    {
        if (port == tcp_port())
        {
            return minstd::unexpected(listen_tcp_result_code::BAD_PORT);
        }

        const interface_set interfaces = interfaces_of(group);

        if (dispatcher_.in_use(dispatch_key::for_tcp_listener(port, interfaces)))
        {
            return minstd::unexpected(listen_tcp_result_code::PORT_IN_USE);
        }

        if (!listeners_.peek_free())
        {
            return minstd::unexpected(listen_tcp_result_code::NO_FREE_LISTENER);
        }

        const control_block_id which = *listeners_.allocate(tcp_listener_record{.port_ = port, .no_delay_ = options.no_delay_});

        groups_[signal_index(which)] = group;
        (void)dispatcher_.bind(dispatch_key::for_tcp_listener(port, interfaces), which);     //  can't fail: checked free above

        return tcp_listener(*this, which, port);
    }

    network_stack::connect_tcp_result network_stack::connect_tcp(const group_members &group, const tcp_endpoint &remote, const connect_options &options,
                                                                 stack_time now)
    {
        recheck_links(now);

        if (remote.port_ == tcp_port())
        {
            return minstd::unexpected(connect_tcp_result_code::BAD_PORT);
        }

        if (options.give_up_after_ && (*options.give_up_after_ <= milliseconds(0)))
        {
            return minstd::unexpected(connect_tcp_result_code::BAD_TIMEOUT);
        }

        const resolved_group members = resolve(group, remote.ip_address_.family());

        if ((members.candidates_.count_ == 0) && members.pin_missed_)
        {
            return minstd::unexpected(connect_tcp_result_code::BAD_LOCAL_ADDRESS);
        }

        const route_result way = route(group, remote.ip_address_, ip_destinations::HOSTS);

        if (!way)
        {
            return minstd::unexpected(connect_failure(way.result_code()));
        }

        if (!connections_.peek_free())
        {
            return minstd::unexpected(connect_tcp_result_code::NO_FREE_CONNECTION);
        }

        const ip_address local = output_.source_for(*way, remote.ip_address_);
        const tcp_endpoints endpoints = {.local_ = {.ip_address_ = local, .port_ = tcp_ephemeral_port(way->link(), local, remote)}, .remote_ = remote};
        const control_block_id which = open_connection(endpoints, *way, options.give_up_after_.value_or(network_stack_limits::TCP_R2), options.no_delay_, now);
        tcp_connection_block &block = connections_.find(which)->block_;
        const tcp_status before = block.status();
        owner_sender sender(*this, which, now);

        apply_tcp_step(which, before, block.connect(now, sender), now);

        return tcp_connection(*this, which);
    }

    //  Few of the 16,384 are taken, so a free one turns up at once.  It shares no port with a listener, though the
    //      four-tuple would tell them apart, and names no connection that is open or in TIME-WAIT.

    tcp_port network_stack::tcp_ephemeral_port(uint32_t link, const ip_address &local, const tcp_endpoint &remote)
    {
        tcp_port port;
        tcp_endpoints endpoints;

        do
        {
            port = tcp_port(static_cast<uint16_t>(FIRST_EPHEMERAL_PORT + dns_random_() % EPHEMERAL_PORTS));
            endpoints = {.local_ = {.ip_address_ = local, .port_ = port}, .remote_ = remote};
        } while (dispatcher_.in_use(dispatch_key::for_tcp_listener(port)) || dispatcher_.in_use(dispatch_key::for_tcp(endpoints, interface_set::only(link))) ||
                 time_wait_.find(link, endpoints));

        return port;
    }

    control_block_id network_stack::open_connection(const tcp_endpoints &endpoints, const ip_route &way, milliseconds give_up_after, bool no_delay,
                                                    stack_time now)
    {
        const uint32_t link = way.link();
        const ip_family family = endpoints.remote_.ip_address_.family();
        const uint32_t link_mtu = (family == ip_family::IPV4) ? links_[link].mtu() : ipv6_links_[link].mtu();
        const ip_endpoints addresses = {.source_ = endpoints.local_.ip_address_, .destination_ = endpoints.remote_.ip_address_};
        const tcp_ports ports = {.source_ = endpoints.local_.port_, .destination_ = endpoints.remote_.port_};
        tcp_sequence initial_sequence = isn_.initial_sequence(addresses, ports, now);

        //  One that reopens a connection in TIME-WAIT starts past every sequence number that one used (RFC 9293 MAY-2),
        //      which a fast one takes faster than the ISN clock runs.

        if (const tcp_time_wait_table::find_result previous = time_wait_.find(link, endpoints))
        {
            initial_sequence = (initial_sequence > previous->snd_nxt_) ? initial_sequence : previous->snd_nxt_ + 1;
            time_wait_.remove(link, endpoints);
        }

        const tcp_connection_setup setup{.addresses_ = addresses,
                                         .ports_ = ports,
                                         .initial_sequence_ = initial_sequence,
                                         .receive_mss_ = mss_for(link_mtu, family),
                                         .path_mss_ = mss_for(output_.path_mtu(way, addresses.destination_), family),
                                         .give_up_after_ = give_up_after,
                                         .no_delay_ = no_delay};
        const control_block_id which = *connections_.allocate(link, setup, tcp_buffers_.for_slot(connections_.peek_free()->slot_));

        connections_.find(which)->order_ = ++tcp_order_;
        (void)dispatcher_.bind(dispatch_key::for_tcp(endpoints, interface_set::only(link)), which);     //  can't fail: nothing there has the four-tuple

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
                path_mtu_fell(index, now);
            }
            return;
        }

        owner_sender sender(*this, connection, now);

        apply_tcp_step(connection, before, found->block_.on_input({.segment_ = *decided.parsed().tcp_, .now_ = now}, sender), now);
    }

    control_block_sender::send_result network_stack::send_tcp_by(uint32_t link, const ip_endpoints &addresses, const tcp_segment_fields &fields,
                                                                 const byte_pieces &payload, control_block_id owner, stack_time now)
    {
        const route_result way = counted(output_.route_from(link, addresses.destination_));

        if (!way)
        {
            return minstd::unexpected(way.result_code());
        }

        if (output_.over_mtu(*way, addresses.destination_, ip_datagram::header_size(addresses.destination_.family()) + fields.header_length() + payload.length()))
        {
            increment(counter::IP_OVER_MTU);
            return minstd::unexpected(send_result_code::TOO_LONG);
        }

        const control_block_sender::send_result sent =
            output_.send(*way, [&]() { return tcp_segment_for(addresses, output_.next_identification(), fields, payload); }, now, owner);

        if (sent.result_code() == send_result_code::BUSY)
        {
            return sent;            //  the connection sends it again as if it never had
        }

        increment(counter::TCP_SENT);

        if (fields.control_.rst_)
        {
            increment(counter::TCP_RESETS_SENT);
        }

        return sent;
    }

    void network_stack::path_mtu_fell(uint32_t link, stack_time now)
    {
        connections_.for_each([this, link, now](control_block_id which, tcp_connection_record &record)
                              {
                                  const ip_address peer = record.block_.status().endpoints_.remote_.ip_address_;
                                  const route_result way = (record.link_ == link) ? output_.route_from(link, peer) : route_result(minstd::unexpected(send_result_code::NO_ROUTE));

                                  if (way)
                                  {
                                      owner_sender sender(*this, which, now);

                                      record.block_.path_mss_fell(mss_for(output_.path_mtu(*way, peer), peer.family()), now, sender);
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
        const route_result way = counted(output_.route_from(index, endpoints.remote_.ip_address_));

        if (!way)
        {
            return;
        }

        const control_block_id which = open_connection(endpoints, *way, network_stack_limits::TCP_R2, listeners_.find(listener)->no_delay_, now);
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
        const tcp_status status = record.block_.status();

        if (taken.negative_advice_)
        {
            output_.doubt_route(record.link_, status.endpoints_.remote_.ip_address_);
        }

        count_opening(record, taken);

        switch (record.keeper_)
        {
        case tcp_keeper::OWNER:
            tell_owner(connection, record, before, taken);
            offer_window(connection, record, now);

            if (status.state_ == tcp_state::CLOSED)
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

            offer_window(connection, record, now);

            if (status.state_ == tcp_state::CLOSED)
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

    void network_stack::count_opening(tcp_connection_record &record, const step &taken)
    {
        if (taken.event_ == completion_event::CONNECTED)
        {
            record.established_ = true;
            record.order_ = ++tcp_order_;
            increment(record.block_.status().passive_ ? counter::TCP_ACCEPTS : counter::TCP_CONNECTS);
        }

        if ((taken.event_ == completion_event::SETTLED) && !record.established_)
        {
            increment(counter::TCP_CONNECT_FAILURES);
        }
    }

    void network_stack::tell_owner(control_block_id connection, tcp_connection_record &record, const tcp_status &before, const step &taken)
    {
        const tcp_status after = record.block_.status();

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
    }

    void network_stack::offer_window(control_block_id connection, tcp_connection_record &record, stack_time now)
    {
        owner_sender sender(*this, connection, now);

        record.block_.offer_window(sender);
    }

    void network_stack::finish_alone(control_block_id connection, tcp_connection_record &record, stack_time now)
    {
        const tcp_status status = record.block_.status();

        if (status.state_ == tcp_state::TIME_WAIT)
        {
            time_wait_.add(record.block_.time_wait_entry(record.link_));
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

        return minstd::min(record.give_up_at_, block);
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

    bool network_stack::time_wait_input(uint32_t index, const classification &decided, stack_time now)
    {
        const tcp_endpoints &endpoints = *decided.key().connection_;
        const tcp_time_wait_table::find_result entry = time_wait_.find(index, endpoints);

        if (!entry)
        {
            return false;
        }

        const tcp_segment_fields acknowledgment = {.ports_ = {.source_ = endpoints.local_.port_, .destination_ = endpoints.remote_.port_},
                                                   .sequence_ = entry->snd_nxt_,
                                                   .acknowledgment_ = entry->rcv_nxt_,
                                                   .control_ = {.ack_ = true}};

        switch (time_wait_.input(index, endpoints, *decided.parsed().tcp_, now))
        {
        case tcp_time_wait_answer::ACKNOWLEDGE:
            (void)send_tcp_by(index, {.source_ = endpoints.local_.ip_address_, .destination_ = endpoints.remote_.ip_address_}, acknowledgment, byte_view(),
                              ip_output::NO_OWNER, now);
            return true;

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
            time_wait_.add(found->block_.time_wait_entry(found->link_));
        }

        if ((state == tcp_state::CLOSED) || (state == tcp_state::TIME_WAIT))
        {
            free_connection(connection);
            return;
        }

        found->keeper_ = tcp_keeper::CLOSING;
    }

    void network_stack::lose_tcp_address(uint32_t link, const ip_address &address)
    {
        connections_.for_each([&](control_block_id which, tcp_connection_record &record)
                              {
                                  const bool uses_it = (record.link_ == link) && (record.block_.status().endpoints_.local_.ip_address_ == address);

                                  if (!uses_it || !record.block_.lose_address().event_)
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

    tcp_connection::receive_result network_stack::receive_tcp(control_block_id connection, size_t most) noexcept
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

        const tcp_connection::receive_result bytes = found->block_.read(most);

        //  Even a read that finds nothing lets go of what the last one gave.

        if (found->block_.window_update_due())
        {
            catch_up_later(connection);
        }

        return bytes;
    }

    void network_stack::catch_up_later(control_block_id connection) noexcept
    {
        tcp_catching_up_.fetch_or(1U << connection.slot_);

        platform_.ring();
    }

    void network_stack::catch_up_tcp(stack_time now)
    {
        const uint32_t slots = tcp_catching_up_.exchange(0);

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
        recheck_links(now);

        const auto found = connections_.find(connection);

        if (!found)
        {
            return minstd::unexpected(tcp_connection_result_code::CLOSED);
        }

        owner_sender sender(*this, connection, now);
        const tcp_connection::shutdown_result shut = found->block_.shutdown(now, sender);

        publish_state(connection);

        //  Another task may be waiting on the connection, and nothing else will tell it.

        if (shut && (found->block_.status().state_ == tcp_state::CLOSED))
        {
            count_opening(*found, {.event_ = completion_event::SETTLED});
            complete({.which_ = connection, .event_ = completion_event::SETTLED});
            dispatcher_.unbind(connection);
        }
        else if (found->block_.take_wants_room())
        {
            complete({.which_ = connection, .event_ = completion_event::SENDABLE});
        }

        return shut;
    }

    void network_stack::abort_tcp(control_block_id connection, stack_time now)
    {
        recheck_links(now);

        if (const auto found = connections_.find(connection))
        {
            const tcp_state before = found->block_.status().state_;
            owner_sender sender(*this, connection, now);

            found->block_.abort(sender);
            dispatcher_.unbind(connection);
            publish_state(connection);

            if ((before != tcp_state::CLOSED) && (before != tcp_state::TIME_WAIT))          //  which had settled already
            {
                count_opening(*found, {.event_ = completion_event::SETTLED});
                complete({.which_ = connection, .event_ = completion_event::SETTLED});
            }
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
            const attached_interface::address_status_result status = address_status_for(id);

            signals_.publish(signal_index(id), id.generation_, status ? packed(*status, ipv6_state_of(id.slot_)) : 0);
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
        const auto found = connections_.find(connection);

        return found ? found->block_.status() : tcp_status();
    }

    tcp_connection::error_result network_stack::take_tcp_error(control_block_id connection)
    {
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

    network_stack::start_echo_result interface_group::start_echo(const ip_address &destination, const network_stack::echo_request &request,
                                                                 milliseconds timeout) const
    {
        const network_stack::lock_scope locked(stack_.get());

        return stack_.get().start_echo(members_, destination, request, timeout, stack_.get().now());
    }

    network_stack::start_lookup_result interface_group::start_lookup(minstd::string_view name) const
    {
        const network_stack::lock_scope locked(stack_.get());

        return stack_.get().start_lookup(members_, name, stack_.get().now());
    }

    network_stack::open_udp_result interface_group::open_udp(udp_port port) const
    {
        const network_stack::lock_scope locked(stack_.get());

        return stack_.get().open_udp(members_, port);
    }

    network_stack::connect_tcp_result interface_group::connect_tcp(const tcp_endpoint &remote, const network_stack::connect_options &options) const
    {
        const network_stack::lock_scope locked(stack_.get());

        return stack_.get().connect_tcp(members_, remote, options, stack_.get().now());
    }

    network_stack::listen_tcp_result interface_group::listen_tcp(tcp_port port, const network_stack::listen_options &options) const
    {
        const network_stack::lock_scope locked(stack_.get());

        return stack_.get().listen_tcp(members_, port, options);
    }
} // namespace minimaltcpip
