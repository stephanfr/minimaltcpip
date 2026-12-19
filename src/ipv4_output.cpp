// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "ipv4_output.h"

#include <algorithm>

namespace minimaltcpip
{
    ipv4_output::ipv4_output(const ipv4_links &links, stack_statistics &statistics, send_failure_listener &listener) noexcept
        : links_(links),
          statistics_(statistics),
          listener_(listener)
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

    bool ipv4_output::is_sendable(ipv4_address destination, destinations allowed) const noexcept
    {
        if (is_broadcast_address(destination))
        {
            return allowed == destinations::HOSTS_AND_BROADCASTS;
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

    ipv4_output::route_result ipv4_output::route(ipv4_address destination, destinations allowed, const route_candidates &candidates) const noexcept
    {
        if (!is_sendable(destination, allowed))
        {
            return minstd::unexpected(send_result_code::BAD_DESTINATION);
        }

        minstd::optional<uint32_t> on_link;

        for (uint32_t c = 0; c < candidates.count_; c++)
        {
            const uint32_t i = candidates.links_[c];
            const interface_configuration &candidate = links_[i].config_;

            if (!links_[i].can_send())
            {
                continue;
            }

            if (destination.is_broadcast())
            {
                return route_entry(i, destination);
            }

            if (destination.in_subnet(candidate.ip_address_, candidate.prefix_length_) &&
                (!on_link || (candidate.prefix_length_ > links_[*on_link].config_.prefix_length_)))
            {
                on_link = i;
            }
        }

        if (on_link)
        {
            return route_entry(*on_link, destination);
        }

        //  The broadcast of a subnet whose link is down isn't for a gateway to pass on.

        if (is_broadcast_address(destination))
        {
            return minstd::unexpected(send_result_code::NO_ROUTE);
        }

        for (uint32_t c = 0; c < candidates.count_; c++)
        {
            const uint32_t i = candidates.links_[c];

            if (links_[i].can_send() && !links_[i].config_.gateway_ip_address_.is_unspecified())
            {
                return route_entry(i, gateway_for(i, destination));
            }
        }

        return minstd::unexpected(send_result_code::NO_ROUTE);
    }

    ipv4_output::route_result ipv4_output::route_from(uint32_t link, ipv4_address destination) const noexcept
    {
        const link_result bound = bound_link(link);

        if (!bound)
        {
            return minstd::unexpected(send_result_code::NO_ROUTE);
        }

        const interface_configuration &configuration = bound->config_;

        if (!is_sendable(destination, destinations::HOSTS))
        {
            return minstd::unexpected(send_result_code::BAD_DESTINATION);
        }

        if (configuration.ip_address_.is_unspecified())
        {
            return minstd::unexpected(send_result_code::NO_ROUTE);
        }

        if (destination.in_subnet(configuration.ip_address_, configuration.prefix_length_))
        {
            return route_entry(link, destination);
        }

        if (configuration.gateway_ip_address_.is_unspecified())
        {
            return minstd::unexpected(send_result_code::NO_ROUTE);
        }

        return route_entry(link, gateway_for(link, destination));
    }

    ipv4_output::route_result ipv4_output::broadcast_from(uint32_t link) const noexcept
    {
        if (!bound_link(link))
        {
            return minstd::unexpected(send_result_code::NO_ROUTE);
        }

        return route_entry(link, ipv4_address::broadcast());
    }

    ipv4_address ipv4_output::source_for(const route_entry &way) const noexcept
    {
        return links_[way.link()].config_.ip_address_;
    }

    bool ipv4_output::over_mtu(const route_entry &way, ipv4_address destination, size_t datagram_length) const noexcept
    {
        const link_result bound = bound_link(way.link());

        if (!bound)
        {
            return false;
        }

        return datagram_length > mtu_to(way.link(), destination);
    }

    uint32_t ipv4_output::path_mtu(const route_entry &way, ipv4_address destination) const noexcept
    {
        return bound_link(way.link()) ? mtu_to(way.link(), destination) : ipv4_link::DEFAULT_MTU;
    }

    bool ipv4_output::hop_is_known(const route_entry &way, stack_time now) noexcept
    {
        return is_broadcast_hop(way) || neighbours_[way.link()].lookup(way.next_hop(), now, arp_cache::entry_use::OTHERS).has_value();
    }

    void ipv4_output::resolve_hop(const route_entry &way, stack_time now)
    {
        if (bound_link(way.link()))
        {
            start_arp(way, now, arp_cache::entry_use::OURS);
        }
    }

    ipv4_output::send_result ipv4_output::send_outgoing(const route_entry &way, ipv4_datagram &datagram, stack_time now, control_block_id owner)
    {
        const link_result bound = bound_link(way.link());

        if (!bound)
        {
            return minstd::unexpected(send_result_code::NO_ROUTE);
        }

        const mac_address our_mac = bound->device().address();
        const arp_cache::entry_use use = (owner == NO_OWNER) ? arp_cache::entry_use::OTHERS : arp_cache::entry_use::OURS;
        send_result sent;

        if (over_mtu(way, datagram.destination(), datagram.length()))
        {
            statistics_.increment(stack_counters::IP_OVER_MTU);
            return minstd::unexpected(send_result_code::TOO_LONG);
        }

        if (is_broadcast_hop(way))
        {
            sent = send_frame(way.link(), datagram.addressed({.source_ = our_mac, .destination_ = ETHERNET_BROADCAST}));
        }
        else if (const arp_cache::lookup_result hardware = neighbours_[way.link()].lookup(way.next_hop(), now, use))
        {
            sent = send_frame(way.link(), datagram.addressed({.source_ = our_mac, .destination_ = *hardware}));
        }
        else
        {
            hold(way, datagram, now, owner);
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

        statistics_.increment(stack_counters::ARP_REPLIES_SENT);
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

        statistics_.increment(stack_counters::ARP_PROBES_SENT);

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

        statistics_.increment(stack_counters::ARP_ANNOUNCEMENTS_SENT);
        (void)send_arp(link, packet);          //  ARP retries
    }

    void ipv4_output::learn_neighbour(uint32_t link, ipv4_address address, const mac_address &hardware, stack_time now, bool create)
    {
        if (bound_link(link) && neighbours_[link].update(address, hardware, now, create))
        {
            release(route_entry(link, address), now);
        }
    }

    void ipv4_output::learn_route(uint32_t link, const redirected_host &host, stack_time now) noexcept
    {
        if (bound_link(link))
        {
            routes_.learn(link, host.destination_, host.gateway_, now);
        }
    }

    void ipv4_output::doubt_route(uint32_t link, ipv4_address destination) noexcept
    {
        const route_result way = route_from(link, destination);

        routes_.forget_destination(link, destination);

        if (way && !is_broadcast_hop(*way))
        {
            neighbours_[way->link()].forget(way->next_hop());
        }
    }

    void ipv4_output::forget_routes(uint32_t link) noexcept
    {
        routes_.forget(link);
    }

    ipv4_output::mtu_result ipv4_output::learn_path_mtu(uint32_t link, ipv4_address destination, const path_mtu_cache::report &reported,
                                                        stack_time now) noexcept
    {
        if (!bound_link(link))
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        paths_.learn(link, destination, reported, now);

        return mtu_to(link, destination);
    }

    void ipv4_output::forget_link(uint32_t link)
    {
        if (link >= MAX_LINKS)
        {
            return;
        }

        failed_sends failed;

        for (held_datagram &held : held_)
        {
            if (held.used_ && (held.link_ == link))
            {
                drop(held, send_failure::NOT_SENT, failed);
            }
        }

        failed.report(listener_);

        neighbours_[link].clear();
        routes_.forget(link);
        paths_.forget(link);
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

        failed_sends failed;

        neighbours_[link].poll(
            now,
            [&](ipv4_address address)
            { send_arp_request(link, address, mac_address()); },
            [&](ipv4_address address, const mac_address &hardware)
            { send_arp_request(link, address, hardware); },
            [&](ipv4_address address)
            {
                statistics_.increment(stack_counters::ARP_FAILURES);
                drop_held(route_entry(link, address), send_failure::UNRESOLVED, failed);

                //  A redirected gateway that is gone: back to the configured one (RFC 1122 3.3.1.4).

                routes_.forget_gateway(link, address);
            });

        failed.report(listener_);
    }

    void ipv4_output::poll(stack_time now)
    {
        routes_.poll(now);
        paths_.poll(now);

        //  A datagram whose resolution was evicted from a full cache, rather than failed, ends here.

        failed_sends failed;

        for (held_datagram &held : held_)
        {
            if (held.used_ && (now >= held.expires_))
            {
                drop(held, send_failure::UNRESOLVED, failed);
            }
        }

        failed.report(listener_);
    }

    stack_time ipv4_output::next_deadline() const noexcept
    {
        stack_time next = routes_.next_deadline();

        const auto consider = [&next](stack_time deadline)
        { next = minstd::min(deadline, next); };

        consider(paths_.next_deadline());

        for (uint32_t i = 0; i < MAX_LINKS; i++)
        {
            if (links_[i].bound())
            {
                consider(neighbours_[i].next_deadline());
            }
        }

        for (const held_datagram &held : held_)
        {
            if (held.used_)
            {
                consider(held.expires_);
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

    uint32_t ipv4_output::mtu_to(uint32_t link, ipv4_address destination) const noexcept
    {
        const uint32_t link_mtu = links_[link].mtu();
        const path_mtu_cache::mtu_result path = paths_.mtu_for(link, destination);

        return (path && (*path < link_mtu)) ? *path : link_mtu;
    }

    ipv4_address ipv4_output::gateway_for(uint32_t link, ipv4_address destination) const noexcept
    {
        const route_cache::gateway_result redirected = routes_.gateway_for(link, destination);

        return redirected ? *redirected : links_[link].config_.gateway_ip_address_;
    }

    bool ipv4_output::is_broadcast_hop(const route_entry &way) const noexcept
    {
        const interface_configuration &configuration = links_[way.link()].config_;

        return way.next_hop().is_broadcast() ||
               (!configuration.ip_address_.is_unspecified() && way.next_hop().is_subnet_broadcast_of(configuration.ip_address_, configuration.prefix_length_));
    }

    ipv4_output::send_result ipv4_output::send_frame(uint32_t link, const ethernet_frame &frame)
    {
        const link_device::transmit_result taken = links_[link].device().transmit(frame);

        if (!taken)
        {
            statistics_.increment(stack_counters::TRANSMIT_FAILURES);

            return minstd::unexpected((taken.result_code() == link_device::transmit_result_code::FULL) ? send_result_code::BUSY : send_result_code::NOT_SENT);
        }

        if (frame.ethertype() == ethernet_header::ETHERTYPE_IPV4)
        {
            statistics_.increment(stack_counters::IP_SENT);
        }

        return {};
    }

    ipv4_output::send_result ipv4_output::send_arp(uint32_t link, const arp_packet &packet)
    {
        return send_frame(link, outgoing_.build([&packet]() { return packet.to_frame(); }));
    }

    void ipv4_output::send_arp_request(uint32_t link, ipv4_address target, const mac_address &target_hardware)
    {
        const arp_packet packet = {arp_packet::REQUEST, {.sender_mac_address_ = links_[link].device().address(),
                                                         .sender_ip_address_ = links_[link].config_.ip_address_,
                                                         .target_mac_address_ = target_hardware,
                                                         .target_ip_address_ = target}};

        statistics_.increment(stack_counters::ARP_REQUESTS_SENT);
        (void)send_arp(link, packet);          //  ARP retries
    }

    void ipv4_output::start_arp(const route_entry &way, stack_time now, arp_cache::entry_use use)
    {
        if (neighbours_[way.link()].resolve(way.next_hop(), now, use))
        {
            send_arp_request(way.link(), way.next_hop(), mac_address());
        }
    }

    bool ipv4_output::waits_for(const held_datagram &held, const route_entry &way) noexcept
    {
        return held.used_ && (route_entry(held.link_, held.next_hop_) == way);
    }

    ipv4_output::held_result ipv4_output::oldest_for(const route_entry &way) noexcept
    {
        held_result oldest = minstd::unexpected(minstd::simple_success_or_failure::FAILURE);

        for (held_datagram &held : held_)
        {
            if (waits_for(held, way) && (!oldest || (held.sequence_ < oldest->sequence_)))
            {
                oldest = held_result(held);
            }
        }

        return oldest;
    }

    //  With none free, the oldest datagram of the hop with the most waiting goes, counting the new one.  So one hop
    //      can't keep out the others, and each keeps its latest (RFC 1122 2.3.2.2) unless there are more hops than places.

    ipv4_output::held_datagram &ipv4_output::place_for(const route_entry &way) noexcept
    {
        uint32_t chosen = 0;
        uint32_t most = 0;

        for (uint32_t i = 0; i < MAX_HELD_FRAMES; i++)
        {
            if (!held_[i].used_)
            {
                return held_[i];
            }

            const route_entry hop(held_[i].link_, held_[i].next_hop_);
            uint32_t waiting = (hop == way) ? 1 : 0;

            for (uint32_t j = 0; j < MAX_HELD_FRAMES; j++)
            {
                waiting += waits_for(held_[j], hop) ? 1 : 0;
            }

            if ((waiting > most) || ((waiting == most) && (held_[i].sequence_ < held_[chosen].sequence_)))
            {
                chosen = i;
                most = waiting;
            }
        }

        return held_[chosen];
    }

    void ipv4_output::hold(const route_entry &way, const ipv4_datagram &datagram, stack_time now, control_block_id owner)
    {
        held_datagram &place = (owner == NO_OWNER) ? held_[REPLY_PLACE] : place_for(way);
        failed_sends failed;

        if (place.used_)
        {
            statistics_.increment(stack_counters::HELD_FRAMES_DROPPED);

            if (place.owner_ != owner)
            {
                failed.add(place.owner_, send_failure::NOT_SENT);
            }
        }

        place.used_ = true;
        place.sequence_ = next_sequence_++;
        place.link_ = way.link();
        place.next_hop_ = way.next_hop();
        place.expires_ = now + HOLD_TIME;
        place.owner_ = owner;
        place.datagram_ = datagram;

        failed.report(listener_);
    }

    //  The hop has just resolved, so each goes straight out, oldest first, unless the MTU shrank while it was held.

    void ipv4_output::release(const route_entry &way, stack_time now)
    {
        failed_sends failed;

        for (size_t sent = 0; sent < held_.size(); sent++)
        {
            const held_result oldest = oldest_for(way);

            if (!oldest)
            {
                break;
            }

            const control_block_id owner = oldest->owner_;

            oldest->used_ = false;

            if (!send(way, oldest->datagram_, now, owner))
            {
                failed.add(owner, send_failure::NOT_SENT);
            }
        }

        failed.report(listener_);
    }

    void ipv4_output::drop(held_datagram &held, send_failure failure, failed_sends &failed)
    {
        held.used_ = false;
        statistics_.increment(stack_counters::HELD_FRAMES_DROPPED);
        failed.add(held.owner_, failure);
    }

    void ipv4_output::drop_held(const route_entry &way, send_failure failure, failed_sends &failed)
    {
        for (held_datagram &held : held_)
        {
            if (waits_for(held, way))
            {
                drop(held, failure, failed);
            }
        }
    }
} // namespace minimaltcpip
