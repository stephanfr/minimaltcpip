// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "ip_output.h"

#include <stddef.h>
#include <stdint.h>

#include <functional>

#include "ip_route_test_access.h"
#include "output_fakes.h"
#include "udp.h"

namespace
{
    using namespace minimaltcpip;

    using Counter = stack_counters;
    using SendCode = control_block_sender::send_result_code;

    constexpr stack_time NOW = At(10000);

    const mac_address OUR_MAC(0x02, 0, 0, 0, 0, 0x01);
    const mac_address PEER_MAC(0x02, 0, 0, 0, 0, 0x09);

    const ipv4_address IPV4_ADDRESS(10, 0, 2, 15);
    const ipv4_address IPV4_GATEWAY(10, 0, 2, 2);
    const ipv4_address IPV4_REMOTE(198, 51, 100, 7);

    const ipv6_address IPV6_ADDRESS(0x2001, 0xDB8, 1, 0, 0, 0, 0, 0x15);
    const ipv6_address IPV6_ROUTER(0xFE80, 0, 0, 0, 0, 0, 0, 1);
    const ipv6_address IPV6_REMOTE(0x2001, 0xDB8, 0xFF, 0, 0, 0, 0, 7);

    const ip_address REMOTES[] = {IPV4_REMOTE, IPV6_REMOTE};

    constexpr uint32_t LINK = 1;

    constexpr control_block_id OWNER = {.kind_ = control_block_kind::ECHO, .slot_ = 1, .generation_ = 7};

    class SilentLink : public ipv6_addresses_sender
    {
    public:
        minstd::simple_result send_neighbour_solicitation(const neighbour_solicitation &, const ipv6_address &) override
        {
            return {};
        }

        void send_neighbour_advertisement(const neighbour_advertisement &, const ipv6_address &) override
        {
        }
    };

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"

    //  One link, with an address and a router of each family.

    TEST_GROUP(IpOutputTests)
    {
        RecordingInterface nic{OUR_MAC};
        ipv4_links ipv4;
        ipv6_links ipv6;
        stack_statistics statistics;
        RecordingListener listener;
        ip_output output{ipv4, ipv6, statistics, listener};

        void setup() override
        {
            const minstd::reference_wrapper<link_device> device(nic);
            SilentLink silent;

            ipv4[LINK] = {.device_ = device,
                          .config_ = {.ip_address_ = IPV4_ADDRESS, .prefix_length_ = 24, .gateway_ip_address_ = IPV4_GATEWAY, .dns_server_ip_address_ = ipv4_address()}};

            ipv6[LINK].device_ = device;
            CHECK_TRUE(ipv6[LINK].addresses_.assign({.ip_address_ = IPV6_ADDRESS, .length_ = 64}, ipv6_addresses::address_source::STATIC, {}, At(0)).has_value());
            ipv6[LINK].routers_.add_router(IPV6_ROUTER);

            while (ipv6[LINK].addresses_.next_deadline() <= NOW)
            {
                ipv6[LINK].addresses_.poll(ipv6[LINK].addresses_.next_deadline(), silent, [](const ipv6_address &, ipv6_addresses::event) {});
            }
        }

        static ip_address OurAddress(const ip_address &destination)
        {
            return destination.is_ipv4() ? ip_address(IPV4_ADDRESS) : ip_address(IPV6_ADDRESS);
        }

        static ip_address Router(const ip_address &destination)
        {
            return destination.is_ipv4() ? ip_address(IPV4_GATEWAY) : ip_address(IPV6_ROUTER);
        }

        ip_route Route(const ip_address &destination) const
        {
            const ip_route_result way = output.route(destination, ip_destinations::HOSTS);

            CHECK_TRUE(way.has_value());
            return *way;
        }

        SendCode Send(const ip_address &destination)
        {
            const auto datagram = [&]()
            {
                return udp_datagram_for({.source_ = OurAddress(destination), .destination_ = destination}, output.next_identification(),
                                        {.source_ = udp_port(5000), .destination_ = udp_port(6000)}, byte_view());
            };

            return output.send(Route(destination), datagram, NOW, OWNER).result_code();
        }

        void LearnRouters()
        {
            output.ipv4().learn_neighbour(LINK, IPV4_GATEWAY, PEER_MAC, NOW, true);
            output.ipv6().learn_neighbour(LINK, IPV6_ROUTER, PEER_MAC, NOW, true);
        }
    };
#pragma GCC diagnostic pop

    TEST(IpOutputTests, EachFamilyHasItsOwnRouteAndSource)
    {
        for (const ip_address &destination : REMOTES)
        {
            const ip_route way = Route(destination);

            CHECK_EQUAL(LINK, way.link());
            CHECK_TRUE(way.next_hop() == Router(destination));
            CHECK_TRUE(output.source_for(way, destination) == OurAddress(destination));
            CHECK_TRUE(*output.route_from(LINK, destination) == way);
            CHECK_FALSE(output.route_from(0, destination).has_value());
            CHECK_FALSE(output.route(destination, ip_destinations::HOSTS, ip_route_candidates()).has_value());
            CHECK_EQUAL(static_cast<int>(SendCode::BAD_DESTINATION), static_cast<int>(output.route(OurAddress(destination), ip_destinations::HOSTS).result_code()));
        }

        CHECK_FALSE(output.route(ipv4_address::broadcast(), ip_destinations::HOSTS).has_value());
        CHECK_TRUE(output.route(ipv4_address::broadcast(), ip_destinations::HOSTS_AND_BROADCASTS).has_value());
    }

    TEST(IpOutputTests, ADatagramGoesOutAsItsFamilyOnceItsNextHopIsKnown)
    {
        for (const ip_address &destination : REMOTES)
        {
            CHECK_FALSE(output.hop_is_known(Route(destination), NOW));
            CHECK_EQUAL(static_cast<int>(SendCode::SUCCESS), static_cast<int>(Send(destination)));
        }

        CHECK_EQUAL(1U, statistics.value(Counter::ARP_REQUESTS_SENT));
        CHECK_EQUAL(1U, statistics.value(Counter::ND_SOLICITATIONS_SENT));
        CHECK_EQUAL(0U, statistics.value(Counter::IP_SENT) - statistics.value(Counter::ND_SOLICITATIONS_SENT));

        LearnRouters();

        CHECK_EQUAL(4U, nic.count_);
        CHECK_TRUE(ipv4_header::parse(nic.frames_[2])->destination() == IPV4_REMOTE);
        CHECK_TRUE(ipv6_header::parse(nic.frames_[3].payload())->destination() == IPV6_REMOTE);
        CHECK_TRUE(output.hop_is_known(Route(IPV4_REMOTE), NOW) && output.hop_is_known(Route(IPV6_REMOTE), NOW));
    }

    TEST(IpOutputTests, EachFamilysPathMtuIsItsOwn)
    {
        for (const ip_address &destination : REMOTES)
        {
            const ip_route way = Route(destination);

            CHECK_EQUAL(1500U, output.path_mtu(way, destination));
            CHECK_FALSE(output.over_mtu(way, destination, 1500));

            CHECK_EQUAL(1400U, *output.learn_path_mtu(LINK, destination, {.next_hop_mtu_ = 1400, .refused_length_ = 1500}, NOW));
            CHECK_EQUAL(1400U, output.path_mtu(way, destination));
            CHECK_TRUE(output.over_mtu(way, destination, 1401));
            CHECK_FALSE(output.learn_path_mtu(0, destination, {.next_hop_mtu_ = 1400, .refused_length_ = 1500}, NOW).has_value());
        }

        //  What every link carries differs.

        nic.mtu_ = minstd::nullopt;
        CHECK_EQUAL(576U, output.path_mtu(Route(IPV4_REMOTE), IPV4_REMOTE));
        CHECK_EQUAL(1280U, output.path_mtu(Route(IPV6_REMOTE), IPV6_REMOTE));
    }

    TEST(IpOutputTests, DoubtReachesTheFirstHopOfTheDestinationsFamily)
    {
        const auto router_is = [&](neighbour_cache::entry_state state)
        {
            bool found = false;

            output.ipv6().neighbours(LINK)->for_each([&](const neighbour_cache::entry &entry)
                                                     { found = found || (entry.state_ == state); });

            return found;
        };

        LearnRouters();
        output.ipv6().learn_neighbour(LINK, {.source_ = IPV6_ROUTER, .target_ = IPV6_ROUTER, .target_hardware_ = PEER_MAC, .router_ = true, .solicited_ = true, .override_ = true}, NOW);
        CHECK_TRUE(router_is(neighbour_cache::entry_state::REACHABLE));

        //  Neighbour Discovery will ask the router once it is used, and ARP forgets the gateway.

        output.doubt_route(LINK, IPV6_REMOTE);
        CHECK_TRUE(router_is(neighbour_cache::entry_state::STALE));
        CHECK_TRUE(output.hop_is_known(Route(IPV4_REMOTE), NOW));

        output.doubt_route(LINK, IPV4_REMOTE);
        CHECK_FALSE(output.hop_is_known(Route(IPV4_REMOTE), NOW));
        CHECK_TRUE(output.hop_is_known(Route(IPV6_REMOTE), NOW));
    }

    TEST(IpOutputTests, PollingAsksAgainForNeighboursOfBothFamilies)
    {
        CHECK_EQUAL(NO_DEADLINE, output.next_deadline());
        (void)output.learn_path_mtu(LINK, IPV6_REMOTE, {.next_hop_mtu_ = 1400, .refused_length_ = 1500}, NOW);
        CHECK_EQUAL(NOW + path_mtu_cache::LIFETIME, output.next_deadline());

        (void)Send(IPV6_REMOTE);
        CHECK_EQUAL(NOW + neighbour_cache::RETRANSMIT_INTERVAL, output.next_deadline());
        (void)Send(IPV4_REMOTE);
        CHECK_EQUAL(NOW + minstd::min(arp_cache::RETRY_INTERVAL, neighbour_cache::RETRANSMIT_INTERVAL), output.next_deadline());

        output.poll_neighbours(LINK, NOW + minstd::max(arp_cache::RETRY_INTERVAL, neighbour_cache::RETRANSMIT_INTERVAL));
        CHECK_EQUAL(2U, statistics.value(Counter::ARP_REQUESTS_SENT));
        CHECK_EQUAL(2U, statistics.value(Counter::ND_SOLICITATIONS_SENT));

        output.poll(NOW + held_datagrams::HOLD_TIME);
        CHECK_EQUAL(2U, listener.count_);
    }

    TEST(IpOutputTests, EachFamilyCanHaveALinkWithoutTheOther)
    {
        ipv6[LINK].device_.reset();
        CHECK_TRUE(output.route(IPV4_REMOTE, ip_destinations::HOSTS).has_value());
        CHECK_EQUAL(static_cast<int>(SendCode::NO_ROUTE), static_cast<int>(output.route(IPV6_REMOTE, ip_destinations::HOSTS).result_code()));

        ipv6[LINK].device_ = minstd::reference_wrapper<link_device>(nic);
        ipv4[LINK] = ipv4_link();
        CHECK_EQUAL(static_cast<int>(SendCode::NO_ROUTE), static_cast<int>(output.route(IPV4_REMOTE, ip_destinations::HOSTS).result_code()));
        CHECK_EQUAL(static_cast<int>(SendCode::SUCCESS), static_cast<int>(Send(IPV6_REMOTE)));
        CHECK_TRUE(output.learn_path_mtu(LINK, IPV6_REMOTE, {.next_hop_mtu_ = 1400, .refused_length_ = 1500}, NOW).has_value());
        CHECK_FALSE(output.learn_path_mtu(LINK, IPV4_REMOTE, {.next_hop_mtu_ = 1400, .refused_length_ = 1500}, NOW).has_value());
    }
} // namespace
