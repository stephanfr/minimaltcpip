// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "ipv4_output.h"

namespace minimaltcpip
{
    ipv4_output::ipv4_output(const ipv4_links &links, stack_statistics &statistics, send_failure_listener &listener) noexcept
        : links_(links),
          statistics_(statistics),
          listener_(listener)
    {
    }

    bool ipv4_output::is_sendable_destination(ipv4_address destination, bool broadcasts) const noexcept
    {
        if (destination.is_unspecified() || destination.is_multicast() || ((destination.value() >> 24) == 127))
        {
            return false;
        }

        if (destination.is_broadcast())
        {
            return broadcasts;
        }

        for (const ipv4_link &link : links_)
        {
            const interface_configuration &configuration = link.config_;

            if (!link.has_address())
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

    ipv4_output::route_result ipv4_output::route(ipv4_address destination) const noexcept
    {
        for (uint32_t i = 0; i < MAX_LINKS; i++)
        {
            const ipv4_link &candidate = links_[i];

            if (candidate.has_address() &&
                (destination.is_broadcast() || destination.in_subnet(candidate.config_.ip_address_, candidate.config_.prefix_length_)))
            {
                return route_entry(i, destination);
            }
        }

        for (uint32_t i = 0; i < MAX_LINKS; i++)
        {
            const ipv4_link &candidate = links_[i];

            if (candidate.has_address() && !candidate.config_.gateway_ip_address_.is_unspecified())
            {
                return route_entry(i, gateway_for(i, destination));
            }
        }

        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
    }

    ipv4_output::route_result ipv4_output::route_from(uint32_t link, ipv4_address destination) const noexcept
    {
        const interface_configuration &configuration = links_[link].config_;

        if (configuration.ip_address_.is_unspecified())
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        if (destination.is_broadcast() || destination.in_subnet(configuration.ip_address_, configuration.prefix_length_))
        {
            return route_entry(link, destination);
        }

        if (configuration.gateway_ip_address_.is_unspecified())
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        return route_entry(link, gateway_for(link, destination));
    }

    ipv4_output::route_entry ipv4_output::broadcast_from(uint32_t link) const noexcept
    {
        return route_entry(link, ipv4_address::broadcast());
    }

    ipv4_address ipv4_output::source_for(const route_entry &way) const noexcept
    {
        return links_[way.link()].config_.ip_address_;
    }

    bool ipv4_output::over_mtu(const route_entry &way, size_t datagram_length) const noexcept
    {
        const uint32_t mtu = links_[way.link()].nic().mtu();

        return (mtu != 0) && (datagram_length > mtu);
    }

    bool ipv4_output::hop_is_known(const route_entry &way, uint64_t now_ms) noexcept
    {
        return is_broadcast_hop(way) || neighbours_[way.link()].lookup(way.next_hop(), now_ms).has_value();
    }

    void ipv4_output::resolve_hop(const route_entry &way, uint64_t now_ms)
    {
        if (neighbours_[way.link()].resolve(way.next_hop(), now_ms))
        {
            send_arp_request(way.link(), way.next_hop());
        }
    }

    ipv4_output::send_result ipv4_output::send(const route_entry &way, const ipv4_datagram &datagram, uint64_t now_ms, control_block_id owner)
    {
        const mac_address our_mac = links_[way.link()].nic().address();
        minstd::simple_result sent;

        if (over_mtu(way, datagram.length()))
        {
            statistics_.increment(stack_counters::IP_OVER_MTU);
            return minstd::unexpected(send_result_code::TOO_LONG);
        }

        if (is_broadcast_hop(way))
        {
            sent = send_frame(way.link(), datagram.to_frame({.source_ = our_mac, .destination_ = ETHERNET_BROADCAST}));
        }
        else if (const arp_cache::lookup_result hardware = neighbours_[way.link()].lookup(way.next_hop(), now_ms))
        {
            sent = send_frame(way.link(), datagram.to_frame({.source_ = our_mac, .destination_ = *hardware}));
        }
        else
        {
            sent = hold(way, datagram, now_ms, owner);

            //  Even with no room to hold it: a later datagram may find the hop resolved.

            resolve_hop(way, now_ms);
        }

        if (!sent)
        {
            return minstd::unexpected(send_result_code::NOT_SENT);
        }

        return {};
    }

    void ipv4_output::send_arp_reply(uint32_t link, const mac_address &target_hardware, ipv4_address target)
    {
        const arp_packet packet = {arp_packet::REPLY, {.sender_mac_address_ = links_[link].nic().address(),
                                                       .sender_ip_address_ = links_[link].config_.ip_address_,
                                                       .target_mac_address_ = target_hardware,
                                                       .target_ip_address_ = target}};

        statistics_.increment(stack_counters::ARP_REPLIES_SENT);
        send_frame(link, packet.to_frame());
    }

    minstd::simple_result ipv4_output::send_arp_probe(uint32_t link, ipv4_address address)
    {
        const arp_packet packet = {arp_packet::REQUEST, {.sender_mac_address_ = links_[link].nic().address(),
                                                         .sender_ip_address_ = ipv4_address(),
                                                         .target_mac_address_ = mac_address(),
                                                         .target_ip_address_ = address}};

        const minstd::simple_result sent = send_frame(link, packet.to_frame());

        if (sent)
        {
            statistics_.increment(stack_counters::ARP_PROBES_SENT);
        }

        return sent;
    }

    void ipv4_output::send_arp_announcement(uint32_t link, ipv4_address address)
    {
        const arp_packet packet = {arp_packet::REQUEST, {.sender_mac_address_ = links_[link].nic().address(),
                                                         .sender_ip_address_ = address,
                                                         .target_mac_address_ = mac_address(),
                                                         .target_ip_address_ = address}};

        statistics_.increment(stack_counters::ARP_ANNOUNCEMENTS_SENT);
        send_frame(link, packet.to_frame());
    }

    void ipv4_output::learn_neighbour(uint32_t link, ipv4_address address, const mac_address &hardware, uint64_t now_ms, bool create)
    {
        if (neighbours_[link].update(address, hardware, now_ms, create))
        {
            release(route_entry(link, address), now_ms);
        }
    }

    void ipv4_output::learn_route(uint32_t link, const redirected_host &host, uint64_t now_ms) noexcept
    {
        routes_.learn(link, host.destination_, host.gateway_, now_ms);
    }

    void ipv4_output::forget_routes(uint32_t link) noexcept
    {
        routes_.forget(link);
    }

    void ipv4_output::forget_link(uint32_t link)
    {
        for (held_datagram &held : held_)
        {
            if (held.used_ && (held.link_ == link))
            {
                drop(held, send_failure::NOT_SENT);
            }
        }

        neighbours_[link].clear();
        routes_.forget(link);
    }

    void ipv4_output::poll_neighbours(uint32_t link, uint64_t now_ms)
    {
        neighbours_[link].poll(
            now_ms,
            [&](ipv4_address address)
            { send_arp_request(link, address); },
            [&](ipv4_address address)
            {
                statistics_.increment(stack_counters::ARP_FAILURES);
                drop_held(route_entry(link, address), send_failure::UNRESOLVED);

                //  A redirected gateway that is gone: back to the configured one (RFC 1122 3.3.1.4).

                routes_.forget_gateway(link, address);
            });
    }

    void ipv4_output::poll(uint64_t now_ms)
    {
        routes_.poll(now_ms);

        //  A datagram whose resolution was evicted from a full cache, rather than failed, ends here.

        for (held_datagram &held : held_)
        {
            if (held.used_ && (now_ms >= held.expires_ms_))
            {
                drop_held(route_entry(held.link_, held.next_hop_), send_failure::UNRESOLVED);
            }
        }
    }

    uint64_t ipv4_output::next_deadline() const noexcept
    {
        uint64_t next = routes_.next_deadline();

        const auto consider = [&next](uint64_t deadline)
        { next = (deadline < next) ? deadline : next; };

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
                consider(held.expires_ms_);
            }
        }

        return next;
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

    minstd::simple_result ipv4_output::send_frame(uint32_t link, const ethernet_frame &frame)
    {
        if (!links_[link].nic().transmit(frame))
        {
            statistics_.increment(stack_counters::TRANSMIT_FAILURES);
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        if (frame.ethertype() == ethernet_header::ETHERTYPE_IPV4)
        {
            statistics_.increment(stack_counters::IP_SENT);
        }

        return {};
    }

    void ipv4_output::send_arp_request(uint32_t link, ipv4_address target)
    {
        const arp_packet packet = {arp_packet::REQUEST, {.sender_mac_address_ = links_[link].nic().address(),
                                                         .sender_ip_address_ = links_[link].config_.ip_address_,
                                                         .target_mac_address_ = mac_address(),
                                                         .target_ip_address_ = target}};

        statistics_.increment(stack_counters::ARP_REQUESTS_SENT);
        send_frame(link, packet.to_frame());
    }

    minstd::simple_result ipv4_output::hold(const route_entry &way, const ipv4_datagram &datagram, uint64_t now_ms, control_block_id owner)
    {
        for (held_datagram &held : held_)
        {
            if (!held.used_)
            {
                held.used_ = true;
                held.link_ = way.link();
                held.next_hop_ = way.next_hop();
                held.expires_ms_ = now_ms + HOLD_MS;
                held.owner_ = owner;
                held.datagram_ = datagram;
                return {};
            }
        }

        statistics_.increment(stack_counters::HELD_FRAMES_DROPPED);

        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
    }

    //  The hop has just resolved, so each goes straight out, unless the MTU shrank while it was held.

    void ipv4_output::release(const route_entry &way, uint64_t now_ms)
    {
        for (held_datagram &held : held_)
        {
            if (held.used_ && (held.link_ == way.link()) && (held.next_hop_ == way.next_hop()))
            {
                const control_block_id owner = held.owner_;

                held.used_ = false;

                //  Its owner isn't the one sending it now, so it can be told at once.

                if (!send(way, held.datagram_, now_ms, owner))
                {
                    listener_.on_send_failed(owner, send_failure::NOT_SENT);
                }
            }
        }
    }

    void ipv4_output::drop(held_datagram &held, send_failure failure)
    {
        held.used_ = false;
        statistics_.increment(stack_counters::HELD_FRAMES_DROPPED);
        listener_.on_send_failed(held.owner_, failure);
    }

    void ipv4_output::drop_held(const route_entry &way, send_failure failure)
    {
        for (held_datagram &held : held_)
        {
            if (held.used_ && (held.link_ == way.link()) && (held.next_hop_ == way.next_hop()))
            {
                drop(held, failure);
            }
        }
    }
} // namespace minimaltcpip
