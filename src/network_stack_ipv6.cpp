// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "network_stack.h"

#include <functional>
#include <optional>

#include "ipv6.h"
#include "udp.h"

namespace minimaltcpip
{
    namespace
    {
        constexpr uint32_t MIN_PREFIX = 1;
        constexpr uint32_t MAX_PREFIX = ipv6_address::BITS;
        constexpr uint32_t POINT_TO_POINT_PREFIX = 127;         //  from which the prefix itself is a host's too (RFC 6164)

        start_ipv6_result_code check(const ipv6_settings &settings) noexcept
        {
            const ipv6_prefix address = settings.address_.value_or(ipv6_prefix{.ip_address_ = ipv6_address(), .length_ = 0});

            const auto is_another_host = [&](const ipv6_address &host)
            { return host.is_assignable_host() && !(host == address.ip_address_); };

            const auto is_on_link = [&](const ipv6_address &host)
            { return host.is_link_local() || (settings.address_ && host.in_prefix(address.ip_address_, address.length_)); };

            if (settings.address_)
            {
                if ((address.length_ < MIN_PREFIX) || (address.length_ > MAX_PREFIX))
                {
                    return start_ipv6_result_code::BAD_PREFIX;
                }

                const bool is_prefix = (address.length_ < POINT_TO_POINT_PREFIX) && (address.ip_address_ == address.ip_address_.network(address.length_));

                if (!address.ip_address_.is_assignable_host() || address.ip_address_.is_link_local() || is_prefix)
                {
                    return start_ipv6_result_code::BAD_ADDRESS;
                }
            }

            if (settings.gateway_ && !(is_another_host(*settings.gateway_) && is_on_link(*settings.gateway_)))
            {
                return start_ipv6_result_code::BAD_GATEWAY;
            }

            if (settings.dns_server_ && !is_another_host(*settings.dns_server_))
            {
                return start_ipv6_result_code::BAD_DNS_SERVER;
            }

            return start_ipv6_result_code::SUCCESS;
        }
    } // namespace

    attached_interface::start_ipv6_result network_stack::start_ipv6_for(control_block_id binding, const ipv6_settings &settings, stack_time now)
    {
        const start_ipv6_result_code checked = check(settings);

        if (checked != start_ipv6_result_code::SUCCESS)
        {
            return minstd::unexpected(checked);
        }

        const binding_index_result index = find(binding);

        if (!index)
        {
            return minstd::unexpected(start_ipv6_result_code::DETACHED);
        }

        if (links_[*index].device().mtu().value_or(ipv6_header::MINIMUM_MTU) < ipv6_header::MINIMUM_MTU)
        {
            return minstd::unexpected(start_ipv6_result_code::MTU_TOO_SMALL);
        }

        ipv6_settings &wanted = bindings_[*index].ipv6_;

        stop_dhcpv6(*index);
        (void)clear_ipv6(*index);
        wanted = settings;

        if (!wanted.identifier_secret_)
        {
            wanted.identifier_secret_ = local_network_random_.next_key();
        }

        begin_ipv6(*index, now);

        if (wanted.autoconfigure_)
        {
            start_dhcpv6(*index);
        }

        return {};
    }

    void network_stack::begin_ipv6(uint32_t index, stack_time now)
    {
        binding_record &binding = bindings_[index];
        ipv6_link &link = ipv6_links_[index];
        const ipv6_settings &wanted = binding.ipv6_;
        link_device &device = links_[index].device();

        link.device_ = minstd::reference_wrapper<link_device>(device);
        link.addresses_.start({.hardware_ = device.address(), .secret_ = *wanted.identifier_secret_, .seed_ = local_network_random_()}, now);
        output_.ipv6().start_link(index, local_network_random_());
        binding.reporter_.start(local_network_random_());
        binding.ipv6_link_ups_ = device.link_ups();

        if (wanted.address_)
        {
            (void)link.addresses_.assign(*wanted.address_, ipv6_addresses::address_source::STATIC, ipv6_lifetimes(), now);     //  there is room: it just started
            link.routers_.add_prefix(*wanted.address_);
        }

        if (wanted.gateway_)
        {
            link.routers_.add_router(*wanted.gateway_);
        }

        if (wanted.autoconfigure_)
        {
            link.routers_.start_soliciting(local_network_random_(), now);
        }

        follow_ipv6(index, now);
    }

    attached_interface::stop_ipv6_result network_stack::stop_ipv6_for(control_block_id binding)
    {
        const binding_index_result index = find(binding);

        if (!index)
        {
            return minstd::unexpected(index.result_code());
        }

        dhcpv6_link_sender sender(*this, *index);

        bindings_[*index].dhcpv6_.release(sender);
        stop_dhcpv6(*index);

        if (clear_ipv6(*index))
        {
            complete_address_change(*index);
        }

        return {};
    }

    bool network_stack::clear_ipv6(uint32_t index)
    {
        const bool was_on = ipv6_links_[index].is_on();

        output_.ipv6().forget_link(index);
        reassembler_.forget(index, ip_family::IPV6);

        ipv6_links_[index] = ipv6_link();
        use_ipv6(index, ipv6_configuration());
        bindings_[index].ipv6_ = ipv6_settings();
        bindings_[index].reporter_ = mld_reporter();

        return was_on;
    }

    void network_stack::recheck_ipv6(uint32_t index, stack_time now)
    {
        const ipv6_settings wanted = bindings_[index].ipv6_;

        ipv6_links_[index].addresses_.for_each([this](const ipv6_addresses::entry &ours)
                                               {
                                                   if (ours.is_usable())
                                                   {
                                                       increment(counter::ADDRESS_RECHECKS);
                                                   }
                                               });

        (void)clear_ipv6(index);
        bindings_[index].ipv6_ = wanted;
        begin_ipv6(index, now);
        bindings_[index].dhcpv6_.link_up(now);
    }

    void network_stack::use_ipv6(uint32_t index, const ipv6_configuration &latest)
    {
        const ipv6_configuration before = ipv6_configurations_[index];

        ipv6_configurations_[index] = latest;

        for (const ipv6_configuration::own_address &ours : before.addresses_)
        {
            if (!latest.has(ours.ip_address_))
            {
                lose_tcp_address(index, ours.ip_address_);
            }
        }
    }

    void network_stack::follow_ipv6(uint32_t index, stack_time now)
    {
        const ipv6_addresses &addresses = ipv6_links_[index].addresses_;
        const ipv6_configuration latest = addresses.configuration();

        if (ipv6_configurations_[index] == latest)
        {
            return;
        }

        use_ipv6(index, latest);
        bindings_[index].reporter_.follow(latest, addresses.link_local(), now);
        complete_address_change(index);
    }

    void network_stack::poll_ipv6(uint32_t index, stack_time now)
    {
        ipv6_link &link = ipv6_links_[index];
        mld_reporter &reporter = bindings_[index].reporter_;
        ipv6_sender sender(output_.ipv6(), index, now);

        if (!link.is_on())
        {
            return;
        }

        //  Groups before checks, so a switch lets the answer to one through, and again for an address that is now usable.

        dhcpv6_link_sender dhcpv6_sender(*this, index);

        reporter.poll(now, sender);
        link.addresses_.poll(now, sender, [](const ipv6_address &, ipv6_addresses::event) {});
        link.routers_.poll(now, sender);

        //  DHCPv6 waits for the address it sends from (RFC 8415 18.2).

        if (link.addresses_.link_local())
        {
            follow_routers(index, now);
            apply_dhcpv6(index, bindings_[index].dhcpv6_.poll(now, dhcpv6_sender), now);
        }

        follow_ipv6(index, now);
        reporter.poll(now, sender);
    }

    void network_stack::start_dhcpv6(uint32_t index)
    {
        const mac_address hardware = links_[index].device().address();

        bindings_[index].dhcpv6_.start(hardware, local_network_random_.fork(hardware));
        (void)dispatcher_.bind(dispatch_key::for_udp(DHCPV6_CLIENT_PORT, interface_set::only(index)), binding_id(index));     //  can't fail: stop_dhcpv6() freed it
    }

    void network_stack::stop_dhcpv6(uint32_t index)
    {
        bindings_[index].dhcpv6_.stop();
        dispatcher_.unbind(dispatch_key::for_udp(DHCPV6_CLIENT_PORT, interface_set::only(index)));
    }

    void network_stack::follow_routers(uint32_t index, stack_time now)
    {
        const ipv6_link &link = ipv6_links_[index];

        if (!link.addresses_.link_local())
        {
            return;
        }

        const dhcpv6_client::mode wanted = link.routers_.managed()               ? dhcpv6_client::mode::MANAGED
                                           : link.routers_.other_configuration() ? dhcpv6_client::mode::OTHER_CONFIGURATION
                                                                                 : dhcpv6_client::mode::NONE;

        bindings_[index].dhcpv6_.follow(wanted, now);
    }

    void network_stack::apply_dhcpv6(uint32_t index, dhcpv6_client::event event, stack_time now)
    {
        ipv6_addresses &addresses = ipv6_links_[index].addresses_;
        const dhcpv6_client::lease &lease = bindings_[index].dhcpv6_.current_lease();
        minstd::inplace_vector<ipv6_address, ipv6_addresses::ENTRIES> others;

        if (event == dhcpv6_client::event::NONE)
        {
            return;
        }

        addresses.for_each([&](const ipv6_addresses::entry &ours)
                           {
                               if ((ours.source_ == ipv6_addresses::address_source::DHCPV6) && !(ours.prefix_.ip_address_ == lease.ip_address_))
                               {
                                   others.push_back(ours.prefix_.ip_address_);
                               }
                           });

        for (const ipv6_address &other : others)
        {
            addresses.remove(other);
        }

        if (event == dhcpv6_client::event::LOST)
        {
            increment(counter::DHCPV6_LEASES_LOST);
        }
        else
        {
            const auto left = [now](stack_time until)
            { return (until == NO_DEADLINE) ? INFINITE_LIFETIME : minstd::chrono::duration_cast<seconds>(until - now); };

            increment((event == dhcpv6_client::event::LEASED) ? counter::DHCPV6_LEASES : counter::DHCPV6_RENEWALS);
            (void)addresses.assign({.ip_address_ = lease.ip_address_, .length_ = ipv6_address::BITS}, ipv6_addresses::address_source::DHCPV6,
                                   {.valid_ = left(lease.valid_until_), .preferred_ = left(lease.preferred_until_)}, now);
        }

        follow_ipv6(index, now);
    }

    step network_stack::deliver_dhcpv6(uint32_t index, const udp_input &input)
    {
        if ((input.source_.port_ != DHCPV6_SERVER_PORT) || !input.source_.ip_address_.is_ipv6())
        {
            return {.delivery_ = delivery::IGNORED, .counts_ = counter_set().add(counter::UDP_NO_PORT)};
        }

        const dhcpv6_message::parse_result message = dhcpv6_message::parse(input.payload_);

        if (!message)
        {
            return {.counts_ = counter_set().add(counter::DHCPV6_MALFORMED)};
        }

        dhcpv6_link_sender sender(*this, index);

        apply_dhcpv6(index, bindings_[index].dhcpv6_.input(*message, input.now_, sender), input.now_);

        return {};
    }

    void network_stack::observe_neighbour(uint32_t index, const neighbour_message &message, stack_time now)
    {
        ipv6_addresses &addresses = ipv6_links_[index].addresses_;
        ipv6_output &output = output_.ipv6();
        ipv6_addresses::event event = ipv6_addresses::event::NONE;
        ipv6_address target;

        if (const minstd::optional<neighbour_solicitation> solicitation = message.solicitation())
        {
            ipv6_sender sender(output, index, now);

            //  Learned first, as the answer goes there.

            if (solicitation->source_hardware_ && ipv6_configurations_[index].has(solicitation->target_))
            {
                output.learn_neighbour(index, solicitation->source_, *solicitation->source_hardware_, now, true);
            }

            event = addresses.input(*solicitation, now, sender);
            target = solicitation->target_;
        }
        else if (const minstd::optional<neighbour_advertisement> advertisement = message.advertisement())
        {
            output.learn_neighbour(index, *advertisement, now);
            event = addresses.input(*advertisement, now);
            target = advertisement->target_;
        }
        else if (const minstd::optional<router_advertisement> router = message.router())
        {
            observe_router(index, *router, now);
        }
        else if (const minstd::optional<ipv6_redirect> redirect = message.redirect())
        {
            output.learn_route(index, *redirect, now);
        }

        dhcpv6_client &dhcpv6 = bindings_[index].dhcpv6_;

        if ((event == ipv6_addresses::event::CONFLICT) && dhcpv6.has_lease() && (target == dhcpv6.current_lease().ip_address_))
        {
            apply_dhcpv6(index, dhcpv6.declined(now), now);
        }

        if (event == ipv6_addresses::event::CONFLICT)
        {
            increment(counter::IPV6_ADDRESS_CONFLICTS);
        }
        else if (event == ipv6_addresses::event::DISPUTED)
        {
            increment(counter::IPV6_ADDRESS_DISPUTES);
        }

        follow_ipv6(index, now);
    }

    void network_stack::observe_router(uint32_t index, const router_advertisement &advertisement, stack_time now)
    {
        increment(counter::ROUTER_ADVERTISEMENTS);

        if (!bindings_[index].ipv6_.autoconfigure_)
        {
            return;
        }

        const uint32_t mtu = ipv6_links_[index].mtu();

        output_.ipv6().learn_router(index, advertisement, now);
        advertisement.for_each_prefix([&](const advertised_prefix &prefix)
                                      { ipv6_links_[index].addresses_.learn_prefix(prefix, now); });

        if (ipv6_links_[index].mtu() < mtu)
        {
            path_mtu_fell(index, now);
        }

        follow_routers(index, now);
    }

    ipv6_state network_stack::ipv6_state_of(uint32_t index) const
    {
        const ipv6_link &link = ipv6_links_[index];
        ipv6_state state = link.is_on() ? ipv6_state::CONFLICT : ipv6_state::OFF;

        link.addresses_.for_each([&state](const ipv6_addresses::entry &ours)
                                 {
                                     if (ours.is_usable() && !ours.prefix_.ip_address_.is_link_local())
                                     {
                                         state = ipv6_state::GLOBAL;
                                     }
                                     else if (ours.is_usable() && (state != ipv6_state::GLOBAL))
                                     {
                                         state = ipv6_state::LINK_LOCAL;
                                     }
                                     else if ((ours.state_ == ipv6_addresses::address_state::CHECKING) && (state == ipv6_state::CONFLICT))
                                     {
                                         state = ipv6_state::CHECKING;
                                     }
                                 });

        return state;
    }

    attached_interface::ipv6_status_result network_stack::ipv6_status_for(control_block_id binding) const
    {
        const binding_index_result index = find(binding);

        if (!index)
        {
            return minstd::unexpected(index.result_code());
        }

        const ipv6_link &link = ipv6_links_[*index];
        const dhcpv6_client &dhcpv6 = bindings_[*index].dhcpv6_;
        const minstd::optional<ip_address> learned = dns_server_of(*index, ip_family::IPV6, false);
        ipv6_status status;

        status.state_ = ipv6_state_of(*index);
        status.dns_server_ = bindings_[*index].ipv6_.dns_server_;
        status.managed_ = link.routers_.managed();
        status.other_configuration_ = link.routers_.other_configuration();
        status.dhcpv6_state_ = dhcpv6.state();
        status.lease_ = dhcpv6.current_lease();

        if (!status.dns_server_ && learned)
        {
            status.dns_server_ = *learned->as_ipv6();
        }

        link.addresses_.for_each([&status](const ipv6_addresses::entry &ours)
                                 { status.addresses_.push_back(ours); });
        link.routers_.for_each_router([&status](const router_list::router &router)
                                      { status.routers_.push_back(router); });

        return status;
    }

    attached_interface::ipv6_neighbours_result network_stack::ipv6_neighbours_for(control_block_id binding) const
    {
        const binding_index_result index = find(binding);

        if (!index)
        {
            return minstd::unexpected(index.result_code());
        }

        const ipv6_output::neighbours_result neighbours = output_.ipv6().neighbours(*index);

        return neighbours ? *neighbours : neighbour_cache();
    }

    minstd::simple_result network_stack::ipv6_sender::send_neighbour_solicitation(const neighbour_solicitation &solicitation, const ipv6_address &)
    {
        return output_.send_neighbour_solicitation(link_, solicitation);
    }

    void network_stack::ipv6_sender::send_neighbour_advertisement(const neighbour_advertisement &advertisement, const ipv6_address &destination)
    {
        output_.send_neighbour_advertisement(link_, advertisement, destination, now_);
    }

    minstd::simple_result network_stack::ipv6_sender::send_router_solicitation()
    {
        return output_.send_router_solicitation(link_);
    }

    minstd::simple_result network_stack::ipv6_sender::send_listener_report(const ip_datagram &report)
    {
        return output_.send_to_group(link_, report);
    }

    minstd::simple_result network_stack::dhcpv6_link_sender::send_dhcpv6(byte_view message)
    {
        const minstd::optional<ipv6_address> link_local = stack_.ipv6_links_[link_].addresses_.link_local();

        if (!link_local)
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        const minstd::simple_result sent = stack_.output_.ipv6().send_to_group(
            link_, [&]()
            { return udp_datagram_for({.source_ = *link_local, .destination_ = DHCPV6_SERVERS}, 0, {.source_ = DHCPV6_CLIENT_PORT, .destination_ = DHCPV6_SERVER_PORT}, message); });

        if (sent)
        {
            stack_.increment(counter::UDP_SENT);
        }

        return sent;
    }
} // namespace minimaltcpip
