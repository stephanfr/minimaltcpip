// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "router_list.h"

#include <algorithm>

#include "ipv6.h"

namespace minimaltcpip
{
    namespace
    {
        constexpr seconds NO_LIFETIME{0};

        auto router_at(const ipv6_address &ip_address) noexcept
        {
            return [&ip_address](const router_list::router &held)
            { return held.ip_address_ == ip_address; };
        }

        //  A lifetime of none ends the entry that matches.

        template <typename T, uint32_t ENTRIES, typename MATCHES>
        void learn(expiring_entries<T, ENTRIES> &entries, MATCHES matches, const T &learned, seconds lifetime) noexcept
        {
            if (lifetime == NO_LIFETIME)
            {
                entries.forget(matches);
            }
            else if (entries.find(matches) || (entries.size() < ENTRIES))
            {
                entries.replace(matches, learned);
            }
        }
    } // namespace

    void router_list::clear() noexcept
    {
        *this = router_list();
    }

    void router_list::start_soliciting(uint64_t seed, stack_time now) noexcept
    {
        random_.seed(seed);
        solicit_interval_ = FIRST_SOLICIT_INTERVAL;
        solicit_at_ = now;
    }

    void router_list::stop_soliciting() noexcept
    {
        solicit_at_ = NO_DEADLINE;
    }

    void router_list::input(const router_advertisement &advertisement, stack_time now) noexcept
    {
        const minstd::optional<uint32_t> mtu = advertisement.mtu();

        learn_router(advertisement, now);

        advertisement.for_each_prefix([&](const advertised_prefix &advertised)
                                      { learn_prefix(advertised, now); });
        advertisement.for_each_dns_server([&](const advertised_dns_server &advertised)
                                          { learn_dns_server(advertised, now); });

        if (mtu && (*mtu >= ipv6_header::MINIMUM_MTU))
        {
            mtu_ = mtu;
        }
    }

    void router_list::learn_router(const router_advertisement &advertisement, stack_time now) noexcept
    {
        const auto matches = router_at(advertisement.router());
        const auto held = routers_.find(matches);

        learn(routers_, matches,
              router{.ip_address_ = advertisement.router(),
                     .managed_ = advertisement.managed(),
                     .other_configuration_ = advertisement.other_configuration(),
                     .failed_ = held ? held->failed_ : 0,
                     .expires_ = now + advertisement.lifetime()},
              advertisement.lifetime());

        if (advertisement.lifetime() != NO_LIFETIME)
        {
            stop_soliciting();
        }
    }

    void router_list::learn_prefix(const advertised_prefix &advertised, stack_time now) noexcept
    {
        const ipv6_prefix &prefix = advertised.prefix_;

        if (!advertised.on_link_ || prefix.ip_address_.is_link_local())
        {
            return;
        }

        learn(prefixes_,
              [&](const on_link_prefix &held)
              { return (held.prefix_.length_ == prefix.length_) && (held.prefix_.ip_address_ == prefix.ip_address_); },
              on_link_prefix{.prefix_ = prefix, .expires_ = lifetime_end(now, advertised.lifetimes_.valid_)}, advertised.lifetimes_.valid_);
    }

    void router_list::learn_dns_server(const advertised_dns_server &advertised, stack_time now) noexcept
    {
        if (!advertised.ip_address_.is_assignable_host())
        {
            return;
        }

        learn(dns_servers_,
              [&](const dns_server &held)
              { return held.ip_address_ == advertised.ip_address_; },
              dns_server{.ip_address_ = advertised.ip_address_, .expires_ = lifetime_end(now, advertised.lifetime_)}, advertised.lifetime_);
    }

    void router_list::add_router(const ipv6_address &ip_address) noexcept
    {
        learn(routers_, router_at(ip_address), router{.ip_address_ = ip_address, .expires_ = NO_DEADLINE}, INFINITE_LIFETIME);
    }

    void router_list::add_prefix(const ipv6_prefix &prefix) noexcept
    {
        learn_prefix({.prefix_ = {.ip_address_ = prefix.ip_address_.network(prefix.length_), .length_ = prefix.length_},
                      .on_link_ = true,
                      .autonomous_ = false,
                      .lifetimes_ = ipv6_lifetimes()},
                     stack_time());
    }

    bool router_list::forget_router(const ipv6_address &ip_address) noexcept
    {
        const auto found = routers_.find(router_at(ip_address));

        if (!found || (found->expires_ == NO_DEADLINE))
        {
            return false;
        }

        routers_.forget(router_at(ip_address));

        return true;
    }

    void router_list::router_failed(const ipv6_address &ip_address) noexcept
    {
        if (const auto found = routers_.find(router_at(ip_address)))
        {
            found->failed_ = ++failures_;
        }
    }

    bool router_list::is_router(const ipv6_address &ip_address) const noexcept
    {
        return routers_.find(router_at(ip_address)).has_value();
    }

    bool router_list::is_on_link(const ipv6_address &ip_address) const noexcept
    {
        return ip_address.is_link_local() || prefixes_.find([&](const on_link_prefix &held)
                                                            { return ip_address.in_prefix(held.prefix_.ip_address_, held.prefix_.length_); });
    }

    router_list::dns_server_result router_list::first_dns_server() const noexcept
    {
        const auto first = dns_servers_.find([](const dns_server &)
                                             { return true; });

        if (!first)
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        return first->ip_address_;
    }

    bool router_list::managed() const noexcept
    {
        return routers_.find([](const router &held)
                             { return held.managed_; })
            .has_value();
    }

    bool router_list::other_configuration() const noexcept
    {
        return routers_.find([](const router &held)
                             { return held.other_configuration_; })
            .has_value();
    }

    milliseconds router_list::spread(milliseconds interval) noexcept
    {
        const uint64_t tenth = static_cast<uint64_t>(interval.count()) / 10;

        return interval - milliseconds(static_cast<int64_t>(tenth)) + milliseconds(static_cast<int64_t>(random_() % (2 * tenth + 1)));
    }

    void router_list::poll(stack_time now, router_list_sender &sender)
    {
        routers_.poll(now);
        prefixes_.poll(now);
        dns_servers_.poll(now);

        if (now < solicit_at_)
        {
            return;
        }

        solicit_at_ = now + spread(solicit_interval_);

        if (sender.send_router_solicitation())
        {
            solicit_interval_ = minstd::min(2 * solicit_interval_, MAX_SOLICIT_INTERVAL);
        }
    }

    stack_time router_list::next_deadline() const noexcept
    {
        return minstd::min(minstd::min(routers_.next_deadline(), prefixes_.next_deadline()), minstd::min(dns_servers_.next_deadline(), solicit_at_));
    }
} // namespace minimaltcpip
