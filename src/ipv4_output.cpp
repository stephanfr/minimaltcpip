// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "ipv4_output.h"

#include <algorithm>

namespace minimaltcpip
{
    ipv4_output::ipv4_output(const ipv4_links &links, shared_output &shared) noexcept
        : links_(links),
          shared_(shared)
    {
    }

    bool ipv4_output::is_broadcast_address(ipv4_address destination) const noexcept
    {
        for (const ipv4_link &link : links_)
        {
            if (link.has_address() && destination.is_subnet_broadcast_of(link.config_.ip_address_, link.config_.prefix_length_))
            {
                return true;
            }
        }

        return destination.is_broadcast();
    }

    bool ipv4_output::is_sendable(ipv4_address destination, ip_destinations allowed) const noexcept
    {
        if (is_broadcast_address(destination))
        {
            return allowed == ip_destinations::HOSTS_AND_BROADCASTS;
        }

        if (!destination.is_assignable_host())
        {
            return false;
        }

        for (const ipv4_link &link : links_)
        {
            if (link.has_address() && !destination.is_another_host_from(link.config_.ip_address_, link.config_.prefix_length_))
            {
                return false;
            }
        }

        return true;
    }

    ip_route_result ipv4_output::route(ipv4_address destination, ip_destinations allowed, const ip_route_candidates &candidates) const noexcept
    {
        if (!is_sendable(destination, allowed))
        {
            return minstd::unexpected(send_result_code::BAD_DESTINATION);
        }

        minstd::optional<uint32_t> on_link;

        for (uint32_t c = 0; c < candidates.count_; c++)
        {
            const uint32_t i = candidates.candidates_[c].link_;
            const interface_configuration &candidate = links_[i].config_;

            if (!links_[i].can_send())
            {
                continue;
            }

            if (destination.is_broadcast())
            {
                return ip_route(i, destination);
            }

            if (destination.in_subnet(candidate.ip_address_, candidate.prefix_length_) &&
                (!on_link || (candidate.prefix_length_ > links_[*on_link].config_.prefix_length_)))
            {
                on_link = i;
            }
        }

        if (on_link)
        {
            return ip_route(*on_link, destination);
        }

        //  The broadcast of a subnet whose link is down isn't for a gateway to pass on.

        if (is_broadcast_address(destination))
        {
            return minstd::unexpected(send_result_code::NO_ROUTE);
        }

        for (uint32_t c = 0; c < candidates.count_; c++)
        {
            const uint32_t i = candidates.candidates_[c].link_;

            if (links_[i].can_send() && !links_[i].config_.gateway_ip_address_.is_unspecified())
            {
                return ip_route(i, gateway_for(i, destination));
            }
        }

        return minstd::unexpected(send_result_code::NO_ROUTE);
    }

    ip_route_result ipv4_output::route_from(uint32_t link, ipv4_address destination) const noexcept
    {
        const link_result bound = bound_link(link);

        if (!bound)
        {
            return minstd::unexpected(send_result_code::NO_ROUTE);
        }

        const interface_configuration &configuration = bound->config_;

        if (!is_sendable(destination, ip_destinations::HOSTS))
        {
            return minstd::unexpected(send_result_code::BAD_DESTINATION);
        }

        if (configuration.ip_address_.is_unspecified())
        {
            return minstd::unexpected(send_result_code::NO_ROUTE);
        }

        if (destination.in_subnet(configuration.ip_address_, configuration.prefix_length_))
        {
            return ip_route(link, destination);
        }

        if (configuration.gateway_ip_address_.is_unspecified())
        {
            return minstd::unexpected(send_result_code::NO_ROUTE);
        }

        return ip_route(link, gateway_for(link, destination));
    }

    ip_route_result ipv4_output::broadcast_from(uint32_t link) const noexcept
    {
        if (!bound_link(link))
        {
            return minstd::unexpected(send_result_code::NO_ROUTE);
        }

        return ip_route(link, ipv4_address::broadcast());
    }

    ipv4_address ipv4_output::source_for(const ip_route &way) const noexcept
    {
        return links_[way.link()].config_.ip_address_;
    }

    bool ipv4_output::over_mtu(const ip_route &way, ip_address destination, size_t datagram_length) const noexcept
    {
        const link_result bound = bound_link(way);

        if (!bound)
        {
            return false;
        }

        return datagram_length > mtu_to(way.link(), destination);
    }

    uint32_t ipv4_output::path_mtu(const ip_route &way, ip_address destination) const noexcept
    {
        return bound_link(way) ? mtu_to(way.link(), destination) : ipv4_link::DEFAULT_MTU;
    }

    bool ipv4_output::hop_is_known(const ip_route &way, stack_time now) noexcept
    {
        return is_broadcast_hop(way) || neighbours_[way.link()].lookup(hop_of(way), now, arp_cache::entry_use::OTHERS).has_value();
    }

    void ipv4_output::resolve_hop(const ip_route &way, stack_time now)
    {
        if (bound_link(way))
        {
            start_arp(way, now, arp_cache::entry_use::OURS);
        }
    }

    ipv4_output::send_result ipv4_output::send_outgoing(const ip_route &way, ip_datagram &datagram, stack_time now, control_block_id owner)
    {
        const link_result bound = bound_link(way);

        if (!bound)
        {
            return minstd::unexpected(send_result_code::NO_ROUTE);
        }

        const mac_address our_mac = bound->device().address();
        const arp_cache::entry_use use = (owner == NO_OWNER) ? arp_cache::entry_use::OTHERS : arp_cache::entry_use::OURS;
        send_result sent;

        if (over_mtu(way, datagram.destination(), datagram.length()))
        {
            shared_.statistics_.increment(stack_counters::IP_OVER_MTU);
            return minstd::unexpected(send_result_code::TOO_LONG);
        }

        if (is_broadcast_hop(way))
        {
            sent = shared_.transmit(bound->device(), datagram.addressed({.source_ = our_mac, .destination_ = ETHERNET_BROADCAST}));
        }
        else if (const arp_cache::lookup_result hardware = neighbours_[way.link()].lookup(hop_of(way), now, use))
        {
            sent = shared_.transmit(bound->device(), datagram.addressed({.source_ = our_mac, .destination_ = *hardware}));
        }
        else
        {
            shared_.held_.hold(way, datagram, now, owner);
            start_arp(way, now, use);
        }

        return sent;
    }

    void ipv4_output::send_arp_reply(uint32_t link, const mac_address &target_hardware, ipv4_address target)
    {
        const link_result bound = bound_link(link);

        if (!bound)
        {
            return;
        }

        const arp_packet packet = {arp_packet::REPLY, {.sender_mac_address_ = bound->device().address(),
                                                       .sender_ip_address_ = bound->config_.ip_address_,
                                                       .target_mac_address_ = target_hardware,
                                                       .target_ip_address_ = target}};

        shared_.statistics_.increment(stack_counters::ARP_REPLIES_SENT);
        (void)send_arp(link, packet);          //  ARP retries
    }

    minstd::simple_result ipv4_output::send_arp_probe(uint32_t link, ipv4_address address)
    {
        const link_result bound = bound_link(link);

        if (!bound)
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        const arp_packet packet = {arp_packet::REQUEST, {.sender_mac_address_ = bound->device().address(),
                                                         .sender_ip_address_ = ipv4_address(),
                                                         .target_mac_address_ = mac_address(),
                                                         .target_ip_address_ = address}};

        const send_result sent = send_arp(link, packet);

        if (!sent)
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        shared_.statistics_.increment(stack_counters::ARP_PROBES_SENT);

        return {};
    }

    void ipv4_output::send_arp_announcement(uint32_t link, ipv4_address address)
    {
        const link_result bound = bound_link(link);

        if (!bound)
        {
            return;
        }

        const arp_packet packet = {arp_packet::REQUEST, {.sender_mac_address_ = bound->device().address(),
                                                         .sender_ip_address_ = address,
                                                         .target_mac_address_ = mac_address(),
                                                         .target_ip_address_ = address}};

        shared_.statistics_.increment(stack_counters::ARP_ANNOUNCEMENTS_SENT);
        (void)send_arp(link, packet);          //  ARP retries
    }

    void ipv4_output::learn_neighbour(uint32_t link, ipv4_address address, const mac_address &hardware, stack_time now, bool create)
    {
        if (bound_link(link) && neighbours_[link].update(address, hardware, now, create))
        {
            release(ip_route(link, address), now);
        }
    }

    void ipv4_output::learn_route(uint32_t link, const redirected_host &host, stack_time now) noexcept
    {
        if (bound_link(link))
        {
            shared_.routes_.learn(link, host.destination_, host.gateway_, now);
        }
    }

    void ipv4_output::doubt_route(uint32_t link, ipv4_address destination) noexcept
    {
        const ip_route_result way = route_from(link, destination);

        shared_.routes_.forget_destination(link, destination);

        if (way && !is_broadcast_hop(*way))
        {
            neighbours_[way->link()].forget(hop_of(*way));
        }
    }

    void ipv4_output::forget_routes(uint32_t link) noexcept
    {
        shared_.routes_.forget(link, ip_family::IPV4);
    }

    ipv4_output::mtu_result ipv4_output::learn_path_mtu(uint32_t link, ip_address destination, const path_mtu_cache::report &reported,
                                                        stack_time now) noexcept
    {
        if (!bound_link(link))
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        shared_.paths_.learn(link, destination, reported, now);

        return mtu_to(link, destination);
    }

    void ipv4_output::forget_link(uint32_t link)
    {
        if (link >= MAX_LINKS)
        {
            return;
        }

        shared_.forget_link(link, ip_family::IPV4);
        neighbours_[link].clear();
    }

    ipv4_output::neighbours_result ipv4_output::neighbours(uint32_t link) const noexcept
    {
        if (!bound_link(link))
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        return neighbours_[link];
    }

    void ipv4_output::poll_neighbours(uint32_t link, stack_time now)
    {
        if (!bound_link(link))
        {
            return;
        }

        held_datagrams::failed_sends failed;

        neighbours_[link].poll(
            now,
            [&](ipv4_address address)
            { send_arp_request(link, address, mac_address()); },
            [&](ipv4_address address, const mac_address &hardware)
            { send_arp_request(link, address, hardware); },
            [&](ipv4_address address)
            {
                shared_.statistics_.increment(stack_counters::ARP_FAILURES);
                shared_.held_.drop(ip_route(link, address), send_failure::UNRESOLVED, failed);

                //  A redirected gateway that is gone: back to the configured one (RFC 1122 3.3.1.4).

                shared_.routes_.forget_gateway(link, address);
            });

        shared_.held_.report(failed);
    }

    stack_time ipv4_output::next_deadline() const noexcept
    {
        stack_time next = NO_DEADLINE;

        for (uint32_t i = 0; i < MAX_LINKS; i++)
        {
            if (links_[i].bound())
            {
                next = minstd::min(neighbours_[i].next_deadline(), next);
            }
        }

        return next;
    }

    ipv4_output::link_result ipv4_output::bound_link(uint32_t link) const noexcept
    {
        if ((link >= MAX_LINKS) || !links_[link].bound())
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        return links_[link];
    }

    ipv4_output::link_result ipv4_output::bound_link(const ip_route &way) const noexcept
    {
        return way.next_hop().is_ipv4() ? bound_link(way.link()) : link_result(minstd::unexpected(minstd::simple_success_or_failure::FAILURE));
    }

    ipv4_address ipv4_output::hop_of(const ip_route &way) noexcept
    {
        return way.next_hop().as_ipv4().value_or(ipv4_address());
    }

    uint32_t ipv4_output::mtu_to(uint32_t link, ip_address destination) const noexcept
    {
        return shared_.path_mtu(link, destination, links_[link].mtu());
    }

    ipv4_address ipv4_output::gateway_for(uint32_t link, ipv4_address destination) const noexcept
    {
        const ipv4_address configured = links_[link].config_.gateway_ip_address_;
        const route_cache::gateway_result redirected = shared_.routes_.gateway_for(link, destination);

        return redirected ? redirected->as_ipv4().value_or(configured) : configured;
    }

    bool ipv4_output::is_broadcast_hop(const ip_route &way) const noexcept
    {
        const interface_configuration &configuration = links_[way.link()].config_;

        return hop_of(way).is_broadcast() ||
               (!configuration.ip_address_.is_unspecified() && hop_of(way).is_subnet_broadcast_of(configuration.ip_address_, configuration.prefix_length_));
    }

    ipv4_output::send_result ipv4_output::send_arp(uint32_t link, const arp_packet &packet)
    {
        return shared_.transmit(links_[link].device(), shared_.outgoing_.build([&packet]() { return packet.to_frame(); }));
    }

    void ipv4_output::send_arp_request(uint32_t link, ipv4_address target, const mac_address &target_hardware)
    {
        const arp_packet packet = {arp_packet::REQUEST, {.sender_mac_address_ = links_[link].device().address(),
                                                         .sender_ip_address_ = links_[link].config_.ip_address_,
                                                         .target_mac_address_ = target_hardware,
                                                         .target_ip_address_ = target}};

        shared_.statistics_.increment(stack_counters::ARP_REQUESTS_SENT);
        (void)send_arp(link, packet);          //  ARP retries
    }

    void ipv4_output::start_arp(const ip_route &way, stack_time now, arp_cache::entry_use use)
    {
        if (neighbours_[way.link()].resolve(hop_of(way), now, use))
        {
            send_arp_request(way.link(), hop_of(way), mac_address());
        }
    }

    //  The hop has just resolved, so each goes straight out, oldest first, unless the MTU shrank while it was held.

    void ipv4_output::release(const ip_route &way, stack_time now)
    {
        shared_.held_.release(way, [&](const ip_datagram &datagram, control_block_id owner)
                              { return send(way, datagram, now, owner); });
    }
} // namespace minimaltcpip
