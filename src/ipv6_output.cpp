// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "ipv6_output.h"

#include <algorithm>

namespace minimaltcpip
{
    ipv6_output::ipv6_output(ipv6_links &links, shared_output &shared) noexcept
        : links_(links),
          shared_(shared)
    {
    }

    ipv6_output::link_result ipv6_output::link_on(uint32_t link) const noexcept
    {
        if ((link >= MAX_LINKS) || !links_[link].is_on())
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        return links_[link];
    }

    ipv6_output::link_result ipv6_output::link_on(const ip_route &way) const noexcept
    {
        return way.next_hop().is_ipv6() ? link_on(way.link()) : link_result(minstd::unexpected(minstd::simple_success_or_failure::FAILURE));
    }

    ipv6_address ipv6_output::hop_of(const ip_route &way) noexcept
    {
        return way.next_hop().as_ipv6().value_or(ipv6_address());
    }

    bool ipv6_output::is_ours(uint32_t link, const ipv6_address &address) const noexcept
    {
        bool found = false;

        links_[link].addresses_.for_each([&](const ipv6_addresses::entry &ours)
                                         { found = found || ((ours.prefix_.ip_address_ == address) &&
                                                             (ours.state_ != ipv6_addresses::address_state::DUPLICATE)); });

        return found;
    }

    bool ipv6_output::is_sendable(const ipv6_address &destination) const noexcept
    {
        for (uint32_t i = 0; i < MAX_LINKS; i++)
        {
            if (links_[i].is_on() && !destination.is_link_local() && is_ours(i, destination))
            {
                return false;
            }
        }

        return destination.is_assignable_host();
    }

    //  A router doesn't pass on what comes from a link-local address (RFC 4291 2.5.6).

    minstd::optional<ipv6_address> ipv6_output::first_hop(uint32_t link, const ipv6_address &destination,
                                                          const minstd::optional<ipv6_address> &source) const noexcept
    {
        const ipv6_link &out = links_[link];

        if (!source || is_ours(link, destination))
        {
            return minstd::nullopt;
        }

        if (out.routers_.is_on_link(destination))
        {
            return destination;
        }

        if (source->is_link_local())
        {
            return minstd::nullopt;
        }

        if (const route_cache::gateway_result redirected = shared_.routes_.gateway_for(link, destination))
        {
            return redirected->as_ipv6();
        }

        const router_list::router_result router = out.routers_.default_router([&](const ipv6_address &candidate)
                                                                              { return neighbours_[link].knows(candidate); });

        return router ? minstd::optional<ipv6_address>(*router) : minstd::nullopt;
    }

    ip_route_result ipv6_output::route(const ipv6_address &destination, const ip_route_candidates &candidates) const noexcept
    {
        minstd::optional<ip_route> by_router;

        if (!is_sendable(destination))
        {
            return minstd::unexpected(send_result_code::BAD_DESTINATION);
        }

        for (uint32_t c = 0; c < candidates.count_; c++)
        {
            const uint32_t i = candidates.candidates_[c].link_;
            const minstd::optional<ip_address> &pinned = candidates.candidates_[c].pinned_source_;

            if (!links_[i].is_on() || !links_[i].device().link_up())
            {
                continue;
            }

            const minstd::optional<ipv6_address> hop = first_hop(i, destination, pinned ? pinned->as_ipv6() : links_[i].addresses_.source_for(destination));

            if (hop && (*hop == destination))
            {
                return ip_route(i, destination, pinned);
            }

            if (hop && !by_router)
            {
                by_router = ip_route(i, *hop, pinned);
            }
        }

        if (!by_router)
        {
            return minstd::unexpected(send_result_code::NO_ROUTE);
        }

        return *by_router;
    }

    ip_route_result ipv6_output::route_from(uint32_t link, const ipv6_address &destination) const noexcept
    {
        if (!link_on(link))
        {
            return minstd::unexpected(send_result_code::NO_ROUTE);
        }

        if (!is_sendable(destination) || is_ours(link, destination))
        {
            return minstd::unexpected(send_result_code::BAD_DESTINATION);
        }

        const minstd::optional<ipv6_address> hop = first_hop(link, destination, links_[link].addresses_.source_for(destination));

        if (!hop)
        {
            return minstd::unexpected(send_result_code::NO_ROUTE);
        }

        return ip_route(link, *hop);
    }

    ipv6_address ipv6_output::source_for(const ip_route &way, const ipv6_address &destination) const noexcept
    {
        const link_result out = link_on(way);

        if (way.pinned_source())
        {
            return way.pinned_source()->as_ipv6().value_or(ipv6_address());
        }

        return out ? out->addresses_.source_for(destination).value_or(ipv6_address()) : ipv6_address();
    }

    bool ipv6_output::over_mtu(const ip_route &way, const ip_address &destination, size_t datagram_length) const noexcept
    {
        return link_on(way) && (datagram_length > path_mtu(way, destination));
    }

    uint32_t ipv6_output::path_mtu(const ip_route &way, const ip_address &destination) const noexcept
    {
        const link_result out = link_on(way);

        return out ? shared_.path_mtu(way.link(), destination, out->mtu()) : ipv6_header::MINIMUM_MTU;
    }

    bool ipv6_output::hop_is_known(const ip_route &way, stack_time now) noexcept
    {
        return link_on(way) && neighbours_[way.link()].lookup(hop_of(way), now, neighbour_use::OTHERS);
    }

    ipv6_output::send_result ipv6_output::send_outgoing(const ip_route &way, ip_datagram &datagram, stack_time now, control_block_id owner)
    {
        const link_result out = link_on(way);
        const neighbour_use use = (owner == NO_OWNER) ? neighbour_use::OTHERS : neighbour_use::OURS;

        if (!out)
        {
            return minstd::unexpected(send_result_code::NO_ROUTE);
        }

        if (over_mtu(way, datagram.destination(), datagram.length()))
        {
            shared_.statistics_.increment(stack_counters::IP_OVER_MTU);
            return minstd::unexpected(send_result_code::TOO_LONG);
        }

        if (const neighbour_cache::lookup_result hardware = neighbours_[way.link()].lookup(hop_of(way), now, use))
        {
            return shared_.transmit(out->device(), datagram.addressed({.source_ = out->device().address(), .destination_ = *hardware}));
        }

        shared_.held_.hold(way, datagram, now, owner);

        if (neighbours_[way.link()].resolve(hop_of(way), now, use))
        {
            solicit(way.link(), hop_of(way));
        }

        return {};
    }

    minstd::simple_result ipv6_output::send_outgoing_to_group(uint32_t link, ip_datagram &datagram)
    {
        const link_result out = link_on(link);
        const minstd::optional<ipv6_address> group = datagram.destination().as_ipv6();

        if (!out || !group || !group->is_multicast())
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        if (!shared_.transmit(out->device(), datagram.addressed({.source_ = out->device().address(), .destination_ = group->multicast_hardware()})))
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        return {};
    }

    minstd::simple_result ipv6_output::send_solicitation(const ipv6_link &link, const neighbour_solicitation &solicitation,
                                                         const ipv6_address &destination, const mac_address &hardware)
    {
        ip_datagram &outgoing = shared_.outgoing_.build([&]() { return neighbour_solicitation_datagram_for(solicitation, destination); });

        if (!shared_.transmit(link.device(), outgoing.addressed({.source_ = link.device().address(), .destination_ = hardware})))
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        shared_.statistics_.increment(stack_counters::ND_SOLICITATIONS_SENT);

        return {};
    }

    minstd::simple_result ipv6_output::send_neighbour_solicitation(uint32_t link, const neighbour_solicitation &solicitation)
    {
        const link_result out = link_on(link);
        const ipv6_address group = solicitation.target_.solicited_node();

        if (!out)
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        return send_solicitation(*out, solicitation, group, group.multicast_hardware());
    }

    //  One that can't go now is asked for again when its time is up.

    void ipv6_output::solicit(uint32_t link, const ipv6_address &target, const minstd::optional<mac_address> &known)
    {
        const ipv6_link &out = links_[link];
        const minstd::optional<ipv6_address> source = out.addresses_.source_for(target);
        const ipv6_address destination = known ? target : target.solicited_node();

        //  From no address it would be a check whether anyone has the target.

        if (source)
        {
            (void)send_solicitation(out,
                                    {.source_ = *source, .target_ = target, .source_hardware_ = out.device().address(), .nonce_ = minstd::nullopt},
                                    destination, known ? *known : destination.multicast_hardware());
        }
    }

    void ipv6_output::send_neighbour_advertisement(uint32_t link, const neighbour_advertisement &advertisement, const ipv6_address &destination,
                                                   stack_time now)
    {
        const auto make = [&]() { return neighbour_advertisement_datagram_for(advertisement, destination); };

        if (!link_on(link))
        {
            return;
        }

        shared_.statistics_.increment(stack_counters::ND_ADVERTISEMENTS_SENT);

        //  Whoever asked asks again if it is lost.

        if (destination.is_multicast())
        {
            (void)send_to_group(link, make);
        }
        else
        {
            (void)send(ip_route(link, destination), make, now, NO_OWNER);
        }
    }

    minstd::simple_result ipv6_output::send_router_solicitation(uint32_t link)
    {
        const link_result out = link_on(link);

        if (!out)
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        const minstd::optional<ipv6_address> source = out->addresses_.link_local();
        const router_solicitation solicitation = {.source_ = source.value_or(ipv6_address()),
                                                  .source_hardware_ = source ? minstd::optional<mac_address>(out->device().address()) : minstd::nullopt};

        return send_to_group(link, [&]() { return router_solicitation_datagram_for(solicitation); });
    }

    void ipv6_output::learn_neighbour(uint32_t link, const ipv6_address &address, const mac_address &hardware, stack_time now, bool create)
    {
        if (link_on(link) && neighbours_[link].update(address, hardware, now, create))
        {
            release(ip_route(link, address), now);
        }
    }

    void ipv6_output::learn_neighbour(uint32_t link, const neighbour_advertisement &advertisement, stack_time now)
    {
        const ipv6_address &target = advertisement.target_;

        if (!link_on(link) || !neighbours_[link].update(advertisement, now))
        {
            return;
        }

        router_list &routers = links_[link].routers_;

        if (!advertisement.router_ && routers.forget_router(target))
        {
            shared_.routes_.forget_gateway(link, target);
        }

        release(ip_route(link, target), now);
    }

    void ipv6_output::learn_router(uint32_t link, const router_advertisement &advertisement, stack_time now)
    {
        const minstd::optional<mac_address> hardware = advertisement.source_hardware();

        if (!link_on(link))
        {
            return;
        }

        links_[link].routers_.input(advertisement, now);
        neighbours_[link].learn_timing(advertisement);

        if (hardware)
        {
            learn_neighbour(link, advertisement.router(), *hardware, now, true);
        }
    }

    void ipv6_output::learn_route(uint32_t link, const ipv6_redirect &redirect, stack_time now)
    {
        const ip_route_result way = route_from(link, redirect.destination_);
        const bool from_first_hop = way && (way->next_hop() == redirect.router_) && !(redirect.router_ == redirect.destination_);

        if (!from_first_hop || is_ours(link, redirect.target_))
        {
            shared_.statistics_.increment(stack_counters::ICMP_REDIRECTS_IGNORED);
            return;
        }

        shared_.statistics_.increment(stack_counters::ICMP_REDIRECTS_ACCEPTED);
        shared_.routes_.learn(link, redirect.destination_, redirect.target_, now);

        if (redirect.target_hardware_)
        {
            learn_neighbour(link, redirect.target_, *redirect.target_hardware_, now, true);
        }
    }

    void ipv6_output::doubt_route(uint32_t link, const ipv6_address &destination) noexcept
    {
        const ip_route_result way = route_from(link, destination);

        shared_.routes_.forget_destination(link, destination);

        if (way)
        {
            neighbours_[link].doubt(hop_of(*way));
        }
    }

    ipv6_output::mtu_result ipv6_output::learn_path_mtu(uint32_t link, const ip_address &destination, const path_mtu_cache::report &reported,
                                                        stack_time now) noexcept
    {
        const link_result out = link_on(link);

        if (!out)
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        shared_.paths_.learn(link, destination, reported, now);

        return shared_.path_mtu(link, destination, out->mtu());
    }

    void ipv6_output::start_link(uint32_t link, uint64_t seed) noexcept
    {
        if (link < MAX_LINKS)
        {
            neighbours_[link].start(seed);
        }
    }

    void ipv6_output::forget_link(uint32_t link)
    {
        shared_.forget_link(link, ip_family::IPV6);
        start_link(link, 0);
    }

    ipv6_output::neighbours_result ipv6_output::neighbours(uint32_t link) const noexcept
    {
        if (!link_on(link))
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        return neighbours_[link];
    }

    void ipv6_output::poll_neighbours(uint32_t link, stack_time now)
    {
        if (!link_on(link))
        {
            return;
        }

        held_datagrams::failed_sends failed;

        neighbours_[link].poll(
            now,
            [&](const ipv6_address &address)
            { solicit(link, address); },
            [&](const ipv6_address &address, const mac_address &hardware)
            { solicit(link, address, hardware); },
            [&](const ipv6_address &address)
            {
                shared_.statistics_.increment(stack_counters::ND_FAILURES);
                shared_.held_.drop(ip_route(link, address), send_failure::UNRESOLVED, failed);

                //  Whatever went through it goes another way from now on, if there is one.

                shared_.routes_.forget_gateway(link, address);
                links_[link].routers_.router_failed(address);
            });

        shared_.held_.report(failed);
    }

    stack_time ipv6_output::next_deadline() const noexcept
    {
        stack_time next = NO_DEADLINE;

        for (uint32_t i = 0; i < MAX_LINKS; i++)
        {
            if (links_[i].is_on())
            {
                next = minstd::min(neighbours_[i].next_deadline(), next);
            }
        }

        return next;
    }

    void ipv6_output::release(const ip_route &way, stack_time now)
    {
        shared_.held_.release(way, [&](const ip_datagram &datagram, control_block_id owner)
                              { return send(way, datagram, now, owner); });
    }
} // namespace minimaltcpip
