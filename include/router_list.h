// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include <optional>
#include <random>
#include <result>

#include "expiring_entries.h"
#include "ipv6_address.h"
#include "neighbour_messages.h"
#include "network_stack_limits.h"
#include "stack_time.h"

namespace minimaltcpip
{
    class router_list_sender
    {
    public:
        //  Fails when the interface refuses it.

        virtual minstd::simple_result send_router_solicitation() = 0;

    protected:
        ~router_list_sender() = default;
    };

    //  What one interface's routers advertise (RFC 4861 6.3, RFC 8106), each until its lifetime runs out: the routers, the
    //      prefixes on the link, DNS servers and the MTU.  When a table is full, what is new is ignored, so a flood of
    //      advertisements can't push out what is in use.  Single-threaded.
    //
    //      An advertised hop limit is ignored: a low one, forged, would cut us off, and the stack's is what routers advise.

    class router_list
    {
    public:
        static constexpr uint32_t ROUTERS = network_stack_limits::IPV6_ROUTERS;
        static constexpr uint32_t PREFIXES = network_stack_limits::IPV6_PREFIXES;
        static constexpr uint32_t DNS_SERVERS = network_stack_limits::IPV6_DNS_SERVERS;

        //  RFC 7559: hosts ask for as long as no router answers, ever less often.

        static constexpr milliseconds FIRST_SOLICIT_INTERVAL{4000};
        static constexpr milliseconds MAX_SOLICIT_INTERVAL{3600000};

        struct router
        {
            ipv6_address        ip_address_;
            bool                managed_ = false;                   //  addresses come from DHCPv6
            bool                other_configuration_ = false;       //  the rest does
            uint32_t            failed_ = 0;                        //  higher the later it last did
            stack_time          expires_;

            template <typename Archive, typename Self>
            static void transfer(Archive &archive, Self &self)
            {
                archive(self.ip_address_, self.managed_, self.other_configuration_, self.failed_, self.expires_);
            }
        };

        struct on_link_prefix
        {
            ipv6_prefix         prefix_;
            stack_time          expires_;

            template <typename Archive, typename Self>
            static void transfer(Archive &archive, Self &self)
            {
                archive(self.prefix_, self.expires_);
            }
        };

        struct dns_server
        {
            ipv6_address        ip_address_;
            stack_time          expires_;

            template <typename Archive, typename Self>
            static void transfer(Archive &archive, Self &self)
            {
                archive(self.ip_address_, self.expires_);
            }
        };

        using router_result = minstd::value_result<minstd::simple_success_or_failure, ipv6_address>;
        using dns_server_result = minstd::value_result<minstd::simple_success_or_failure, ipv6_address>;

        void clear() noexcept;

        //  Asks for an advertisement, at the next poll(), until a router answers.  'seed' spreads when.

        void start_soliciting( uint64_t seed, stack_time now ) noexcept;

        void stop_soliciting() noexcept;

        //  Its timing and its prefixes' addresses are for neighbour_cache and ipv6_addresses.

        void input( const router_advertisement &advertisement, stack_time now ) noexcept;

        //  For a static configuration.  Neither expires.

        void add_router( const ipv6_address &ip_address ) noexcept;
        void add_prefix( const ipv6_prefix &prefix ) noexcept;

        //  One that says it is no longer a router.  True if it was in use as one that advertised itself: a configured one
        //      stays, whatever it says.

        bool forget_router( const ipv6_address &ip_address ) noexcept;

        //  One that can't be reached: it is the last to be tried from now on.

        void router_failed( const ipv6_address &ip_address ) noexcept;

        //  Where to send what isn't on the link (RFC 4861 6.3.6): a router that is_known(ip_address) says has answered, or
        //      else one that never failed, or failed longest ago.

        template <typename IsKnown>
        router_result default_router( IsKnown &&is_known ) const
        {
            minstd::optional<router> best;
            bool best_is_known = false;

            routers_.for_each([&](const router &candidate)
                              {
                                  const bool known = is_known(candidate.ip_address_);

                                  if (!best || (known && !best_is_known) || ((known == best_is_known) && (candidate.failed_ < best->failed_)))
                                  {
                                      best = candidate;
                                      best_is_known = known;
                                  }
                              });

            if (!best)
            {
                return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
            }

            return best->ip_address_;
        }

        bool is_router( const ipv6_address &ip_address ) const noexcept;

        bool is_on_link( const ipv6_address &ip_address ) const noexcept;

        dns_server_result first_dns_server() const noexcept;

        //  The link's, if a router gave one that IPv6 allows.  It may still be more than the interface's.

        const minstd::optional<uint32_t> &mtu() const noexcept
        {
            return mtu_;
        }

        //  Whether any default router says so.

        bool managed() const noexcept;
        bool other_configuration() const noexcept;

        void poll( stack_time now, router_list_sender &sender );

        stack_time next_deadline() const noexcept;

        //  visit(router)

        template <typename Visit>
        void for_each_router( Visit &&visit ) const
        {
            routers_.for_each(visit);
        }

        //  One that was read goes on with a seed of its own.

        void reseed( uint64_t seed ) noexcept
        {
            random_.seed(seed);
        }

        template <typename Archive, typename Self>
        static void transfer(Archive &archive, Self &self)
        {
            archive(self.routers_, self.prefixes_, self.dns_servers_, self.mtu_, self.failures_, self.solicit_at_, self.solicit_interval_);
            archive.require(self.solicit_interval_ >= milliseconds(10));
        }

    private:
        expiring_entries<router, ROUTERS>                   routers_;
        expiring_entries<on_link_prefix, PREFIXES>          prefixes_;
        expiring_entries<dns_server, DNS_SERVERS>           dns_servers_;
        minstd::optional<uint32_t>                          mtu_;
        uint32_t                                            failures_ = 0;
        stack_time                                          solicit_at_ = NO_DEADLINE;
        milliseconds                                        solicit_interval_ = FIRST_SOLICIT_INTERVAL;
        minstd::fast_single_threaded_low_quality_rng        random_;

        void learn_router( const router_advertisement &advertisement, stack_time now ) noexcept;
        void learn_prefix( const advertised_prefix &advertised, stack_time now ) noexcept;
        void learn_dns_server( const advertised_dns_server &advertised, stack_time now ) noexcept;

        //  Within a tenth of it, so hosts don't ask in step.

        milliseconds spread( milliseconds interval ) noexcept;
    };
} // namespace minimaltcpip
