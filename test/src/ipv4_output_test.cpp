// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "ipv4_output.h"

#include <stddef.h>
#include <stdint.h>

#include <array>

#include "arp_test_access.h"
#include "udp.h"

namespace
{
    using namespace minimaltcpip;

    using Counter = stack_counters;
    using SendCode = ipv4_output::send_result_code;
    using Destinations = ipv4_output::destinations;

    constexpr stack_time NOW = At(1000);

    const mac_address NEAR_MAC(0x02, 0, 0, 0, 0, 0x01);
    const mac_address FAR_MAC(0x02, 0, 0, 0, 0, 0x02);
    const mac_address PEER_MAC(0x02, 0, 0, 0, 0, 0x09);

    const ipv4_address NEAR_ADDRESS(10, 0, 2, 15);
    const ipv4_address NEAR_GATEWAY(10, 0, 2, 2);
    const ipv4_address OTHER_GATEWAY(10, 0, 2, 3);
    const ipv4_address NEAR_PEER(10, 0, 2, 50);
    const ipv4_address SILENT(10, 0, 2, 99);
    const ipv4_address FIRST_NEWER(10, 0, 2, 100);
    const ipv4_address NEAR_BROADCAST(10, 0, 2, 255);

    const ipv4_address FAR_ADDRESS(192, 168, 7, 1);
    const ipv4_address FAR_GATEWAY(192, 168, 7, 254);
    const ipv4_address FAR_PEER(192, 168, 7, 20);

    const ipv4_address REMOTE(198, 51, 100, 7);
    const ipv4_address OTHER_REMOTE(198, 51, 100, 8);

    const interface_configuration NEAR_CONFIGURATION = {
        .ip_address_ = NEAR_ADDRESS, .prefix_length_ = 24, .gateway_ip_address_ = NEAR_GATEWAY, .dns_server_ip_address_ = ipv4_address()};
    const interface_configuration FAR_CONFIGURATION = {
        .ip_address_ = FAR_ADDRESS, .prefix_length_ = 24, .gateway_ip_address_ = FAR_GATEWAY, .dns_server_ip_address_ = ipv4_address()};

    constexpr uint32_t NEAR = 0;
    constexpr uint32_t FAR = 1;
    constexpr uint32_t UNBOUND = 2;
    constexpr uint32_t PAST_THE_TABLE = network_stack_limits::MAX_NETWORK_INTERFACE_BINDINGS;

    constexpr control_block_id OWNER = {.kind_ = control_block_kind::ECHO, .slot_ = 1, .generation_ = 7};
    constexpr control_block_id OTHER_OWNER = {.kind_ = control_block_kind::UDP_SOCKET, .slot_ = 2, .generation_ = 9};

    //  Records what is transmitted.  With the link down, it refuses every frame.

    class RecordingInterface : public link_device
    {
    public:
        static constexpr uint32_t CAPACITY = 32;

        explicit RecordingInterface(const mac_address &address)
            : address_(address)
        {
        }

        mac_address address() const override
        {
            return address_;
        }

        minstd::optional<uint32_t> mtu() const override
        {
            return mtu_;
        }

        bool link_up() const override
        {
            return link_up_;
        }

        uint32_t link_ups() const override
        {
            return 1;
        }

        transmit_result transmit(const ethernet_frame &frame) override
        {
            if (!link_up_)
            {
                return minstd::unexpected(transmit_result_code::LINK_DOWN);
            }

            if (count_ == CAPACITY)
            {
                return minstd::unexpected(transmit_result_code::FULL);
            }

            frames_[count_++] = frame;

            return {};
        }

        bool link_up_ = true;
        minstd::optional<uint32_t> mtu_ = 1500;
        minstd::array<ethernet_frame, CAPACITY> frames_;
        uint32_t count_ = 0;

    private:
        mac_address address_;
    };

    class RecordingListener : public send_failure_listener
    {
    public:
        static constexpr uint32_t CAPACITY = 8;

        struct report
        {
            control_block_id owner_;
            send_failure failure_ = send_failure::NO_ROUTE;
        };

        void on_send_failed(control_block_id owner, send_failure failure) override
        {
            CHECK_TRUE(count_ < CAPACITY);
            reports_[count_++] = {.owner_ = owner, .failure_ = failure};
        }

        minstd::array<report, CAPACITY> reports_;
        uint32_t count_ = 0;
    };

    //  Records each failure, and for the first sends one more datagram, from a new owner, to 'hop'.

    class ResendingListener : public send_failure_listener
    {
    public:
        explicit ResendingListener(ipv4_address hop)
            : hop_(hop)
        {
        }

        void through(ipv4_output &output)
        {
            output_ = minstd::reference_wrapper<ipv4_output>(output);
        }

        void on_send_failed(control_block_id owner, send_failure failure) override
        {
            recorded_.on_send_failed(owner, failure);

            if (output_ && !resent_)
            {
                resent_ = true;

                ipv4_output &output = output_->get();
                const ipv4_output::route_result way = output.route(hop_, Destinations::HOSTS_AND_BROADCASTS);
                byte_buffer<8> payload;

                payload.append_zeros(8);
                CHECK_TRUE(way.has_value());
                CHECK_TRUE(output.send(*way,
                                       udp_datagram_for({.source_ = NEAR_ADDRESS, .destination_ = hop_}, output.next_identification(),
                                                        {.source_ = udp_port(5000), .destination_ = udp_port(6000)}, payload.view()),
                                       NOW, RESENDER).has_value());
            }
        }

        static constexpr control_block_id RESENDER = {.kind_ = control_block_kind::UDP_SOCKET, .slot_ = 3, .generation_ = 11};

        RecordingListener recorded_;

    private:
        ipv4_address hop_;
        minstd::optional<minstd::reference_wrapper<ipv4_output>> output_;
        bool resent_ = false;
    };

    //  Two links, each with an address and a gateway.

    struct Ipv4OutputFixture : public Utest
    {
        RecordingInterface near_nic{NEAR_MAC};
        RecordingInterface far_nic{FAR_MAC};
        ipv4_links links;
        stack_statistics statistics;
        RecordingListener listener;
        ipv4_output output{links, statistics, listener};

        Ipv4OutputFixture()
        {
            links[NEAR] = {.device_ = minstd::reference_wrapper<link_device>(near_nic), .config_ = NEAR_CONFIGURATION};
            links[FAR] = {.device_ = minstd::reference_wrapper<link_device>(far_nic), .config_ = FAR_CONFIGURATION};
        }

        uint64_t Count(Counter which) const
        {
            return statistics.value(which);
        }

        uint32_t Resolved(uint32_t link) const
        {
            uint32_t resolved = 0;

            output.neighbours(link)->for_each([&](const arp_cache::entry &entry)
                                              { resolved += (entry.state_ == arp_cache::entry_state::RESOLVED) ? 1 : 0; });

            return resolved;
        }

        ipv4_output::route_result FindRoute(ipv4_address destination) const
        {
            return output.route(destination, Destinations::HOSTS_AND_BROADCASTS);
        }

        ipv4_output::route_entry Route(ipv4_address destination) const
        {
            const ipv4_output::route_result way = FindRoute(destination);

            CHECK_TRUE(way.has_value());
            return *way;
        }

        void CheckRoute(const ipv4_output::route_result &way, uint32_t link, ipv4_address next_hop)
        {
            CHECK_TRUE(way.has_value());
            CHECK_EQUAL(link, way->link());
            CHECK_TRUE(way->next_hop() == next_hop);
        }

        ipv4_datagram Datagram(ipv4_address destination, size_t payload_length = 8)
        {
            byte_buffer<udp_datagram::MAX_PAYLOAD> payload;

            payload.append_zeros(payload_length);

            return udp_datagram_for({.source_ = NEAR_ADDRESS, .destination_ = destination}, output.next_identification(),
                                    {.source_ = udp_port(5000), .destination_ = udp_port(6000)}, payload.view());
        }

        SendCode Send(ipv4_address destination, control_block_id owner = OWNER, stack_time now = NOW)
        {
            return output.send(Route(destination), Datagram(destination), now, owner).result_code();
        }

        void CheckSent(SendCode expected, SendCode sent)
        {
            CHECK_EQUAL(static_cast<int>(expected), static_cast<int>(sent));
        }

        void Learn(ipv4_address address, stack_time now = NOW)
        {
            output.learn_neighbour(NEAR, address, PEER_MAC, now, true);
        }

        //  Enough new resolutions, a little later, to push out every older one.  FIRST_NEWER's is the oldest of them.

        void EvictOlderResolutions()
        {
            for (uint32_t i = 0; i < arp_cache_test_access::ENTRIES; i++)
            {
                output.resolve_hop(Route(ipv4_address(FIRST_NEWER.value() + i)), (i == 0) ? NOW + 1ms : NOW + 2ms);
            }
        }

        void CheckReported(uint32_t index, control_block_id owner, send_failure failure)
        {
            CHECK_TRUE(index < listener.count_);
            CHECK_TRUE(listener.reports_[index].owner_ == owner);
            CHECK_EQUAL(static_cast<int>(failure), static_cast<int>(listener.reports_[index].failure_));
        }

        void CheckArp(const ethernet_frame &frame, uint16_t operation, const arp_addresses &expected)
        {
            const arp_packet::parse_result packet = arp_packet::parse(frame);

            CHECK_TRUE(packet.has_value());
            CHECK_EQUAL(operation, packet->operation());
            CHECK_TRUE(packet->sender_hardware() == expected.sender_mac_address_);
            CHECK_TRUE(packet->sender_address() == expected.sender_ip_address_);
            CHECK_TRUE(packet->target_hardware() == expected.target_mac_address_);
            CHECK_TRUE(packet->target_address() == expected.target_ip_address_);
        }

        void CheckArpRequest(const ethernet_frame &frame, ipv4_address target)
        {
            CheckArp(frame, arp_packet::REQUEST,
                     {.sender_mac_address_ = NEAR_MAC, .sender_ip_address_ = NEAR_ADDRESS, .target_mac_address_ = mac_address(), .target_ip_address_ = target});
        }

        void CheckDatagram(const ethernet_frame &frame, const mac_address &hardware, ipv4_address destination, uint16_t identification)
        {
            const ethernet_header::parse_result link = ethernet_header::parse(frame);
            const ipv4_header::parse_result packet = ipv4_header::parse(frame);

            CHECK_TRUE(link.has_value() && packet.has_value());
            CHECK_TRUE(link->source() == NEAR_MAC);
            CHECK_TRUE(link->destination() == hardware);
            CHECK_TRUE(packet->destination() == destination);
            CHECK_EQUAL(identification, packet->identification());
        }
    };

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP_BASE(Ipv4OutputRouteTests, Ipv4OutputFixture)
    {};

    TEST_GROUP_BASE(Ipv4OutputSendTests, Ipv4OutputFixture)
    {};

    TEST_GROUP_BASE(Ipv4OutputHoldTests, Ipv4OutputFixture)
    {};

    TEST_GROUP_BASE(Ipv4OutputArpTests, Ipv4OutputFixture)
    {};

    TEST_GROUP_BASE(Ipv4OutputDeadlineTests, Ipv4OutputFixture)
    {};

    TEST_GROUP_BASE(Ipv4OutputLinkTests, Ipv4OutputFixture)
    {};
#pragma GCC diagnostic pop

    //  Routes

    TEST(Ipv4OutputRouteTests, OnlyALinkWithAnAddressHasARoute)
    {
        links[NEAR].config_ = interface_configuration();
        links[FAR] = ipv4_link();

        CHECK_FALSE(FindRoute(NEAR_PEER).has_value());
        CHECK_FALSE(FindRoute(REMOTE).has_value());
        CHECK_FALSE(FindRoute(ipv4_address::broadcast()).has_value());
        CHECK_FALSE(output.route_from(NEAR, NEAR_PEER).has_value());

        //  A configuration left on a free link isn't used.

        links[FAR].config_ = FAR_CONFIGURATION;
        CHECK_FALSE(FindRoute(FAR_PEER).has_value());
        CHECK_FALSE(FindRoute(REMOTE).has_value());
    }

    TEST(Ipv4OutputRouteTests, AnOnLinkDestinationIsItsOwnNextHop)
    {
        CheckRoute(FindRoute(NEAR_PEER), NEAR, NEAR_PEER);

        //  Even past a gateway on an earlier link.

        CheckRoute(FindRoute(FAR_PEER), FAR, FAR_PEER);
        CHECK_TRUE(output.source_for(Route(FAR_PEER)) == FAR_ADDRESS);
    }

    TEST(Ipv4OutputRouteTests, AnOffLinkDestinationGoesToTheFirstGateway)
    {
        CheckRoute(FindRoute(REMOTE), NEAR, NEAR_GATEWAY);

        links[NEAR].config_.gateway_ip_address_ = ipv4_address();
        CheckRoute(FindRoute(REMOTE), FAR, FAR_GATEWAY);

        links[FAR].config_.gateway_ip_address_ = ipv4_address();
        CHECK_FALSE(FindRoute(REMOTE).has_value());
    }

    TEST(Ipv4OutputRouteTests, TheMostSpecificSubnetWinsThenTheFirst)
    {
        const ipv4_address inner_peer(10, 0, 3, 20);

        links[NEAR].config_.prefix_length_ = 8;
        links[FAR].config_.ip_address_ = ipv4_address(10, 0, 3, 1);

        CheckRoute(FindRoute(inner_peer), FAR, inner_peer);
        CheckRoute(FindRoute(NEAR_PEER), NEAR, NEAR_PEER);

        links[NEAR].config_.ip_address_ = ipv4_address(10, 0, 3, 2);
        links[NEAR].config_.prefix_length_ = 24;
        CheckRoute(FindRoute(inner_peer), NEAR, inner_peer);
    }

    TEST(Ipv4OutputRouteTests, ALinkThatIsDownIsNeverChosen)
    {
        near_nic.link_up_ = false;

        CheckRoute(FindRoute(REMOTE), FAR, FAR_GATEWAY);
        CheckRoute(FindRoute(NEAR_PEER), FAR, FAR_GATEWAY);
        CheckRoute(FindRoute(ipv4_address::broadcast()), FAR, ipv4_address::broadcast());

        //  No gateway passes on its subnet's broadcast.

        CheckSent(SendCode::NO_ROUTE, FindRoute(NEAR_BROADCAST).result_code());

        far_nic.link_up_ = false;
        CheckSent(SendCode::NO_ROUTE, FindRoute(REMOTE).result_code());
        CheckSent(SendCode::NO_ROUTE, FindRoute(ipv4_address::broadcast()).result_code());
    }

    TEST(Ipv4OutputRouteTests, ARouteFromALinkNeverLeavesByAnother)
    {
        CheckRoute(output.route_from(FAR, FAR_PEER), FAR, FAR_PEER);
        CheckRoute(output.route_from(FAR, NEAR_PEER), FAR, FAR_GATEWAY);

        links[FAR].config_.gateway_ip_address_ = ipv4_address();
        CHECK_FALSE(output.route_from(FAR, NEAR_PEER).has_value());
    }

    TEST(Ipv4OutputRouteTests, TheLimitedBroadcastNeedsAnAddressOnlyWhenRouted)
    {
        CheckRoute(FindRoute(ipv4_address::broadcast()), NEAR, ipv4_address::broadcast());

        links[NEAR].config_ = interface_configuration();
        CheckRoute(FindRoute(ipv4_address::broadcast()), FAR, ipv4_address::broadcast());

        CheckRoute(output.broadcast_from(NEAR), NEAR, ipv4_address::broadcast());
    }

    TEST(Ipv4OutputRouteTests, ALearnedRouteMovesOneHostOnOneLink)
    {
        output.learn_route(NEAR, {.destination_ = REMOTE, .gateway_ = OTHER_GATEWAY}, NOW);

        CheckRoute(FindRoute(REMOTE), NEAR, OTHER_GATEWAY);
        CheckRoute(output.route_from(NEAR, REMOTE), NEAR, OTHER_GATEWAY);
        CheckRoute(FindRoute(OTHER_REMOTE), NEAR, NEAR_GATEWAY);
        CheckRoute(output.route_from(FAR, REMOTE), FAR, FAR_GATEWAY);

        output.forget_routes(FAR);
        CheckRoute(FindRoute(REMOTE), NEAR, OTHER_GATEWAY);

        output.forget_routes(NEAR);
        CheckRoute(FindRoute(REMOTE), NEAR, NEAR_GATEWAY);
    }

    TEST(Ipv4OutputRouteTests, NegativeAdviceForgetsTheRedirectAndTheFirstHopsHardware)
    {
        output.learn_route(NEAR, {.destination_ = REMOTE, .gateway_ = OTHER_GATEWAY}, NOW);
        output.learn_route(NEAR, {.destination_ = OTHER_REMOTE, .gateway_ = OTHER_GATEWAY}, NOW);
        output.learn_neighbour(NEAR, OTHER_GATEWAY, PEER_MAC, NOW, true);
        output.learn_neighbour(NEAR, NEAR_GATEWAY, PEER_MAC, NOW, true);

        output.doubt_route(NEAR, REMOTE);
        CheckRoute(FindRoute(REMOTE), NEAR, NEAR_GATEWAY);
        CheckRoute(FindRoute(OTHER_REMOTE), NEAR, OTHER_GATEWAY);
        CHECK_FALSE(output.hop_is_known(Route(OTHER_GATEWAY), NOW));
        CHECK_TRUE(output.hop_is_known(Route(NEAR_GATEWAY), NOW));

        //  With no redirect left, the gateway it goes to now is asked for again.

        output.doubt_route(NEAR, REMOTE);
        CHECK_FALSE(output.hop_is_known(Route(NEAR_GATEWAY), NOW));
    }

    TEST(Ipv4OutputRouteTests, ALearnedRouteExpires)
    {
        output.learn_route(NEAR, {.destination_ = REMOTE, .gateway_ = OTHER_GATEWAY}, NOW);

        output.poll(NOW + route_cache::LIFETIME - 1ms);
        CheckRoute(FindRoute(REMOTE), NEAR, OTHER_GATEWAY);

        output.poll(NOW + route_cache::LIFETIME);
        CheckRoute(FindRoute(REMOTE), NEAR, NEAR_GATEWAY);
    }

    TEST(Ipv4OutputRouteTests, ARouteGoesOnlyToAnotherHostOrWhereAllowedToABroadcast)
    {
        const auto check = [&](ipv4_address destination, SendCode to_hosts, SendCode with_broadcasts)
        {
            CheckSent(to_hosts, output.route(destination, Destinations::HOSTS).result_code());
            CheckSent(to_hosts, output.route_from(NEAR, destination).result_code());
            CheckSent(with_broadcasts, output.route(destination, Destinations::HOSTS_AND_BROADCASTS).result_code());
        };

        check(NEAR_PEER, SendCode::SUCCESS, SendCode::SUCCESS);
        check(REMOTE, SendCode::SUCCESS, SendCode::SUCCESS);

        for (const ipv4_address &destination : {ipv4_address(), ipv4_address(0, 1, 2, 3), ipv4_address(127, 0, 0, 1), ipv4_address(224, 0, 0, 1),
                                                ipv4_address(240, 0, 0, 1), NEAR_ADDRESS, FAR_ADDRESS, ipv4_address(10, 0, 2, 0)})
        {
            check(destination, SendCode::BAD_DESTINATION, SendCode::BAD_DESTINATION);
        }

        for (const ipv4_address &destination : {ipv4_address::broadcast(), NEAR_BROADCAST, FAR_ADDRESS.subnet_broadcast(24)})
        {
            check(destination, SendCode::BAD_DESTINATION, SendCode::SUCCESS);
        }

        //  Once the link is free, its addresses are like any other host's.

        links[NEAR].device_.reset();
        CHECK_TRUE(output.route(NEAR_ADDRESS, Destinations::HOSTS).has_value());
        CHECK_TRUE(output.route(NEAR_BROADCAST, Destinations::HOSTS).has_value());
    }

    //  Sending at once

    TEST(Ipv4OutputSendTests, ADatagramToAKnownHopGoesStraightOut)
    {
        Learn(NEAR_PEER);
        CHECK_TRUE(output.hop_is_known(Route(NEAR_PEER), NOW));

        CheckSent(SendCode::SUCCESS, Send(NEAR_PEER));

        CHECK_EQUAL(1, near_nic.count_);
        CHECK_EQUAL(0, far_nic.count_);
        CheckDatagram(near_nic.frames_[0], PEER_MAC, NEAR_PEER, 1);
        CHECK_EQUAL(1, Count(Counter::IP_SENT));
        CHECK_EQUAL(0, Count(Counter::ARP_REQUESTS_SENT));
    }

    TEST(Ipv4OutputSendTests, AnOffLinkDatagramGoesToTheGatewaysHardware)
    {
        Learn(NEAR_GATEWAY);

        CheckSent(SendCode::SUCCESS, Send(REMOTE));
        CheckDatagram(near_nic.frames_[0], PEER_MAC, REMOTE, 1);
    }

    TEST(Ipv4OutputSendTests, ABroadcastNeedsNoArp)
    {
        CHECK_TRUE(output.hop_is_known(Route(NEAR_BROADCAST), NOW));
        CheckSent(SendCode::SUCCESS, Send(NEAR_BROADCAST));

        links[NEAR].config_ = interface_configuration();

        const ipv4_output::send_result sent =
            output.send(*output.broadcast_from(NEAR), Datagram(ipv4_address::broadcast()), NOW, ipv4_output::NO_OWNER);

        CheckSent(SendCode::SUCCESS, sent.result_code());
        CHECK_EQUAL(2, near_nic.count_);
        CheckDatagram(near_nic.frames_[0], ETHERNET_BROADCAST, NEAR_BROADCAST, 1);
        CheckDatagram(near_nic.frames_[1], ETHERNET_BROADCAST, ipv4_address::broadcast(), 2);
        CHECK_EQUAL(0, Count(Counter::ARP_REQUESTS_SENT));
    }

    TEST(Ipv4OutputSendTests, ALearnedPathMtuLimitsOnlyItsDestination)
    {
        Learn(NEAR_GATEWAY);

        const ipv4_output::route_entry way = Route(REMOTE);
        const ipv4_datagram datagram = Datagram(REMOTE, 1000);
        const uint32_t path_mtu = static_cast<uint32_t>(datagram.length()) - 1;

        CHECK_EQUAL(path_mtu, *output.learn_path_mtu(NEAR, REMOTE, {.next_hop_mtu_ = path_mtu, .refused_length_ = 1500}, NOW));
        CHECK_TRUE(output.over_mtu(way, REMOTE, datagram.length()));
        CheckSent(SendCode::TOO_LONG, output.send(way, datagram, NOW, OWNER).result_code());
        CHECK_EQUAL(1, Count(Counter::IP_OVER_MTU));

        CHECK_FALSE(output.over_mtu(way, OTHER_REMOTE, datagram.length()));
        CheckSent(SendCode::SUCCESS, output.send(way, Datagram(OTHER_REMOTE, 1000), NOW, OWNER).result_code());

        //  Never more than the link carries, whatever the path.

        near_nic.mtu_ = path_mtu - 100;
        CHECK_EQUAL(path_mtu - 100, *output.learn_path_mtu(NEAR, REMOTE, {.next_hop_mtu_ = path_mtu - 50, .refused_length_ = path_mtu}, NOW));

        //  Forgotten with the link, and nothing is learned for a link with no interface.

        near_nic.mtu_ = 1500;
        output.forget_link(NEAR);
        CHECK_FALSE(output.over_mtu(way, REMOTE, datagram.length()));
        CHECK_FALSE(output.learn_path_mtu(UNBOUND, REMOTE, {.next_hop_mtu_ = 600, .refused_length_ = 1500}, NOW).has_value());
    }

    TEST(Ipv4OutputSendTests, ADatagramOverTheMtuIsRefused)
    {
        Learn(NEAR_PEER);

        const ipv4_output::route_entry way = Route(NEAR_PEER);
        const ipv4_datagram datagram = Datagram(NEAR_PEER, 100);

        near_nic.mtu_ = static_cast<uint32_t>(datagram.length()) - 1;
        CHECK_TRUE(output.over_mtu(way, NEAR_PEER, datagram.length()));
        CheckSent(SendCode::TOO_LONG, output.send(way, datagram, NOW, OWNER).result_code());
        CHECK_EQUAL(0, near_nic.count_);
        CHECK_EQUAL(1, Count(Counter::IP_OVER_MTU));

        near_nic.mtu_ = static_cast<uint32_t>(datagram.length());
        CHECK_FALSE(output.over_mtu(way, NEAR_PEER, datagram.length()));
        CheckSent(SendCode::SUCCESS, output.send(way, datagram, NOW, OWNER).result_code());

        //  Not known yet: what every host takes (RFC 1122 3.3.3).

        near_nic.mtu_ = minstd::nullopt;
        CHECK_FALSE(output.over_mtu(way, NEAR_PEER, datagram.length()));
        CheckSent(SendCode::SUCCESS, output.send(way, datagram, NOW, OWNER).result_code());
        CHECK_FALSE(output.over_mtu(way, NEAR_PEER, 576));
        CHECK_TRUE(output.over_mtu(way, NEAR_PEER, 577));

        CHECK_EQUAL(1, Count(Counter::IP_OVER_MTU));
        CHECK_EQUAL(0, listener.count_);
    }

    TEST(Ipv4OutputSendTests, AFailureAtOnceIsOnlyReturned)
    {
        Learn(NEAR_PEER);
        near_nic.count_ = RecordingInterface::CAPACITY;

        CheckSent(SendCode::NOT_SENT, Send(NEAR_PEER));
        CHECK_EQUAL(1, Count(Counter::TRANSMIT_FAILURES));
        CHECK_EQUAL(0, Count(Counter::IP_SENT));
        CHECK_EQUAL(0, listener.count_);
    }

    //  Holding for ARP

    TEST(Ipv4OutputHoldTests, DatagramsWaitForTheirHopThenGoOutInOrder)
    {
        CheckSent(SendCode::SUCCESS, Send(NEAR_PEER));
        CheckSent(SendCode::SUCCESS, Send(NEAR_PEER, OTHER_OWNER));
        CheckSent(SendCode::SUCCESS, Send(SILENT));

        //  One request for each hop, and no datagram yet.

        CHECK_FALSE(output.hop_is_known(Route(NEAR_PEER), NOW));
        CHECK_EQUAL(2, near_nic.count_);
        CheckArpRequest(near_nic.frames_[0], NEAR_PEER);
        CheckArpRequest(near_nic.frames_[1], SILENT);

        Learn(NEAR_PEER);

        CHECK_EQUAL(4, near_nic.count_);
        CheckDatagram(near_nic.frames_[2], PEER_MAC, NEAR_PEER, 1);
        CheckDatagram(near_nic.frames_[3], PEER_MAC, NEAR_PEER, 2);
        CHECK_EQUAL(2, Count(Counter::IP_SENT));
        CHECK_EQUAL(0, Count(Counter::HELD_FRAMES_DROPPED));
        CHECK_EQUAL(0, listener.count_);

        //  Nothing is sent twice.

        Learn(NEAR_PEER);
        CHECK_EQUAL(4, near_nic.count_);
    }

    TEST(Ipv4OutputHoldTests, RoomIsMadeFromTheHopWithTheMostWaiting)
    {
        //  The first datagram is alone in waiting for its hop, so it is never the one to go.

        CheckSent(SendCode::SUCCESS, Send(NEAR_PEER));

        for (uint32_t i = 1; i < ipv4_output::MAX_HELD_FRAMES; i++)
        {
            CheckSent(SendCode::SUCCESS, Send(SILENT));
        }

        CheckSent(SendCode::SUCCESS, Send(FIRST_NEWER, OTHER_OWNER));

        CHECK_EQUAL(1, Count(Counter::HELD_FRAMES_DROPPED));
        CHECK_EQUAL(1, listener.count_);
        CheckReported(0, OWNER, send_failure::NOT_SENT);

        //  SILENT's own newer one takes the place of its oldest.  The owner sending it isn't told.

        CheckSent(SendCode::SUCCESS, Send(SILENT));

        CHECK_EQUAL(2, Count(Counter::HELD_FRAMES_DROPPED));
        CHECK_EQUAL(1, listener.count_);

        //  Each hop kept its latest, and they go out oldest first wherever they were held.

        near_nic.count_ = 0;
        Learn(NEAR_PEER);
        Learn(FIRST_NEWER);
        Learn(SILENT);

        CHECK_EQUAL(ipv4_output::MAX_HELD_FRAMES, near_nic.count_);
        CheckDatagram(near_nic.frames_[0], PEER_MAC, NEAR_PEER, 1);
        CheckDatagram(near_nic.frames_[1], PEER_MAC, FIRST_NEWER, ipv4_output::MAX_HELD_FRAMES + 1);
        CheckDatagram(near_nic.frames_[2], PEER_MAC, SILENT, ipv4_output::MAX_HELD_FRAMES);
        CheckDatagram(near_nic.frames_[3], PEER_MAC, SILENT, ipv4_output::MAX_HELD_FRAMES + 2);
    }

    TEST(Ipv4OutputHoldTests, EachHopKeepsItsLatestUntilThereAreMoreHopsThanPlaces)
    {
        const auto hop = [](uint32_t index)
        { return ipv4_address(FIRST_NEWER.value() + index); };

        for (uint32_t i = 0; i < ipv4_output::MAX_HELD_FRAMES; i++)
        {
            CheckSent(SendCode::SUCCESS, Send(hop(i)));
        }

        //  A newer datagram takes the place of its own hop's, not of the oldest.

        CheckSent(SendCode::SUCCESS, Send(hop(ipv4_output::MAX_HELD_FRAMES - 1)));
        near_nic.count_ = 0;
        Learn(hop(0));
        CHECK_EQUAL(1, near_nic.count_);

        //  The next one takes the place that left free.  One hop too many, and the oldest datagram goes.

        CheckSent(SendCode::SUCCESS, Send(hop(ipv4_output::MAX_HELD_FRAMES)));
        CheckSent(SendCode::SUCCESS, Send(hop(ipv4_output::MAX_HELD_FRAMES + 1)));
        near_nic.count_ = 0;
        Learn(hop(1));
        CHECK_EQUAL(0, near_nic.count_);
        Learn(hop(ipv4_output::MAX_HELD_FRAMES));
        CHECK_EQUAL(1, near_nic.count_);
    }

    TEST(Ipv4OutputHoldTests, OnlyTheLatestReplyIsHeldAndApartFromOurOwn)
    {
        for (uint32_t i = 0; i < ipv4_output::MAX_HELD_FRAMES; i++)
        {
            CheckSent(SendCode::SUCCESS, Send(SILENT));
        }

        CheckSent(SendCode::SUCCESS, Send(NEAR_PEER, ipv4_output::NO_OWNER));
        CHECK_EQUAL(0, Count(Counter::HELD_FRAMES_DROPPED));

        CheckSent(SendCode::SUCCESS, Send(FIRST_NEWER, ipv4_output::NO_OWNER));
        CHECK_EQUAL(1, Count(Counter::HELD_FRAMES_DROPPED));

        near_nic.count_ = 0;
        Learn(NEAR_PEER);
        CHECK_EQUAL(0, near_nic.count_);

        Learn(FIRST_NEWER);
        CHECK_EQUAL(1, near_nic.count_);
        CheckDatagram(near_nic.frames_[0], PEER_MAC, FIRST_NEWER, ipv4_output::MAX_HELD_FRAMES + 2);

        Learn(SILENT);
        CHECK_EQUAL(1 + ipv4_output::MAX_HELD_FRAMES, near_nic.count_);
    }

    //  The listener is told once the place is taken over, so what it sends takes another place, whose owner is told in
    //      turn, and nothing is lost without its owner hearing.

    TEST(Ipv4OutputHoldTests, AListenerThatSendsAgainLosesNothingUnheard)
    {
        const auto hop = [](uint32_t index)
        { return ipv4_address(FIRST_NEWER.value() + index); };
        const auto owner = [](uint32_t index)
        { return control_block_id{.kind_ = control_block_kind::ECHO, .slot_ = index, .generation_ = 1}; };
        constexpr uint32_t PLACES = ipv4_output::MAX_HELD_FRAMES;

        ResendingListener resender(hop(PLACES + 1));
        ipv4_output resending{links, statistics, resender};

        resender.through(resending);

        const auto send = [&](uint32_t index)
        {
            const ipv4_output::route_result way = resending.route(hop(index), Destinations::HOSTS_AND_BROADCASTS);

            CHECK_TRUE(way.has_value());
            CHECK_TRUE(resending.send(*way, Datagram(hop(index)), NOW, owner(index)).has_value());
        };

        for (uint32_t i = 0; i <= PLACES; i++)
        {
            send(i);
        }

        CHECK_EQUAL(2, resender.recorded_.count_);
        CHECK_TRUE(resender.recorded_.reports_[0].owner_ == owner(0));
        CHECK_TRUE(resender.recorded_.reports_[1].owner_ == owner(1));

        near_nic.count_ = 0;

        for (uint32_t i = 2; i <= PLACES + 1; i++)
        {
            resending.learn_neighbour(NEAR, hop(i), PEER_MAC, NOW, true);
        }

        CHECK_EQUAL(PLACES, near_nic.count_);
    }

    TEST(Ipv4OutputHoldTests, EachOwnerIsToldWhenItsHopNeverAnswers)
    {
        CheckSent(SendCode::SUCCESS, Send(SILENT));
        CheckSent(SendCode::SUCCESS, Send(SILENT, OTHER_OWNER));
        CheckSent(SendCode::SUCCESS, Send(NEAR_PEER));
        Learn(NEAR_PEER);

        for (uint32_t i = 1; i < arp_cache::MAX_REQUESTS; i++)
        {
            output.poll_neighbours(NEAR, NOW + i * arp_cache::RETRY_INTERVAL);
        }

        CHECK_EQUAL(arp_cache::MAX_REQUESTS + 1, Count(Counter::ARP_REQUESTS_SENT));
        CHECK_EQUAL(0, listener.count_);

        output.poll_neighbours(NEAR, NOW + arp_cache::MAX_REQUESTS * arp_cache::RETRY_INTERVAL);

        CHECK_EQUAL(2, listener.count_);
        CheckReported(0, OWNER, send_failure::UNRESOLVED);
        CheckReported(1, OTHER_OWNER, send_failure::UNRESOLVED);
        CHECK_EQUAL(1, Count(Counter::ARP_FAILURES));
        CHECK_EQUAL(2, Count(Counter::HELD_FRAMES_DROPPED));
    }

    TEST(Ipv4OutputHoldTests, ALearnedGatewayThatNeverAnswersIsGivenUp)
    {
        output.learn_route(NEAR, {.destination_ = REMOTE, .gateway_ = OTHER_GATEWAY}, NOW);
        CheckSent(SendCode::SUCCESS, Send(REMOTE));
        CheckArpRequest(near_nic.frames_[0], OTHER_GATEWAY);

        for (uint32_t i = 1; i <= arp_cache::MAX_REQUESTS; i++)
        {
            CheckRoute(FindRoute(REMOTE), NEAR, OTHER_GATEWAY);
            output.poll_neighbours(NEAR, NOW + i * arp_cache::RETRY_INTERVAL);
        }

        CheckRoute(FindRoute(REMOTE), NEAR, NEAR_GATEWAY);
        CheckReported(0, OWNER, send_failure::UNRESOLVED);
    }

    TEST(Ipv4OutputHoldTests, AnOwnerIsToldWhenItsDatagramCantGoOutOnceResolved)
    {
        CheckSent(SendCode::SUCCESS, Send(NEAR_PEER));
        near_nic.mtu_ = 20;
        Learn(NEAR_PEER);

        CHECK_EQUAL(1, listener.count_);
        CheckReported(0, OWNER, send_failure::NOT_SENT);
        CHECK_EQUAL(1, Count(Counter::IP_OVER_MTU));

        near_nic.mtu_ = 1500;
        CheckSent(SendCode::SUCCESS, Send(SILENT, OTHER_OWNER));
        near_nic.link_up_ = false;
        Learn(SILENT);

        CHECK_EQUAL(2, listener.count_);
        CheckReported(1, OTHER_OWNER, send_failure::NOT_SENT);
        CHECK_EQUAL(1, Count(Counter::TRANSMIT_FAILURES));

        //  They were refused rather than dropped, and nothing is held any more.

        CHECK_EQUAL(0, Count(Counter::HELD_FRAMES_DROPPED));
        output.forget_link(NEAR);
        CHECK_EQUAL(2, listener.count_);
    }

    TEST(Ipv4OutputHoldTests, ForgettingALinkLeavesTheOthersAlone)
    {
        Learn(NEAR_GATEWAY);
        output.learn_neighbour(FAR, FAR_GATEWAY, PEER_MAC, NOW, true);
        output.learn_route(NEAR, {.destination_ = REMOTE, .gateway_ = OTHER_GATEWAY}, NOW);
        output.learn_route(FAR, {.destination_ = REMOTE, .gateway_ = FAR_PEER}, NOW);

        CheckSent(SendCode::SUCCESS, Send(NEAR_PEER));
        CheckSent(SendCode::SUCCESS, Send(FAR_PEER, OTHER_OWNER));

        output.forget_link(NEAR);

        CHECK_EQUAL(1, listener.count_);
        CheckReported(0, OWNER, send_failure::NOT_SENT);
        CHECK_EQUAL(1, Count(Counter::HELD_FRAMES_DROPPED));
        CHECK_FALSE(output.hop_is_known(*output.route_from(NEAR, NEAR_GATEWAY), NOW));
        CHECK_TRUE(output.hop_is_known(*output.route_from(FAR, FAR_GATEWAY), NOW));
        CheckRoute(output.route_from(NEAR, REMOTE), NEAR, NEAR_GATEWAY);
        CheckRoute(output.route_from(FAR, REMOTE), FAR, FAR_PEER);

        output.forget_link(FAR);
        CHECK_EQUAL(2, listener.count_);
        CheckReported(1, OTHER_OWNER, send_failure::NOT_SENT);
    }

    TEST(Ipv4OutputHoldTests, ADatagramWhoseResolutionWasEvictedGoesOutWhenItsHopAnswers)
    {
        CheckSent(SendCode::SUCCESS, Send(SILENT));
        EvictOlderResolutions();

        //  The answer takes the place of a neighbour that isn't being resolved.

        Learn(FIRST_NEWER);
        near_nic.count_ = 0;
        Learn(SILENT);

        CHECK_EQUAL(1, near_nic.count_);
        CheckDatagram(near_nic.frames_[0], PEER_MAC, SILENT, 1);
        CHECK_EQUAL(0, listener.count_);
    }

    TEST(Ipv4OutputHoldTests, ADatagramWhoseResolutionWasEvictedStillExpires)
    {
        CheckSent(SendCode::SUCCESS, Send(SILENT));
        EvictOlderResolutions();

        for (uint32_t i = 1; i <= arp_cache::MAX_REQUESTS; i++)
        {
            near_nic.count_ = 0;
            output.poll_neighbours(NEAR, NOW + 2ms + i * arp_cache::RETRY_INTERVAL);
        }

        CHECK_EQUAL(arp_cache_test_access::ENTRIES, Count(Counter::ARP_FAILURES));
        CHECK_EQUAL(NOW + ipv4_output::HOLD_TIME, output.next_deadline());

        output.poll(NOW + ipv4_output::HOLD_TIME - 1ms);
        CHECK_EQUAL(0, listener.count_);

        //  Each expires by itself: a newer one to the same hop has its own time.

        CheckSent(SendCode::SUCCESS, Send(SILENT, OTHER_OWNER, NOW + ipv4_output::HOLD_TIME - 1ms));
        output.poll(NOW + ipv4_output::HOLD_TIME);
        CHECK_EQUAL(1, listener.count_);
        CheckReported(0, OWNER, send_failure::UNRESOLVED);

        output.poll(NOW + 2 * ipv4_output::HOLD_TIME - 1ms);
        CHECK_EQUAL(2, listener.count_);
        CheckReported(1, OTHER_OWNER, send_failure::UNRESOLVED);
    }

    //  ARP

    TEST(Ipv4OutputArpTests, EachPacketCarriesItsOwnAddresses)
    {
        output.send_arp_reply(NEAR, PEER_MAC, NEAR_PEER);
        CHECK_TRUE(output.send_arp_probe(NEAR, SILENT).has_value());
        output.send_arp_announcement(NEAR, SILENT);

        CHECK_EQUAL(3, near_nic.count_);
        CheckArp(near_nic.frames_[0], arp_packet::REPLY,
                 {.sender_mac_address_ = NEAR_MAC, .sender_ip_address_ = NEAR_ADDRESS, .target_mac_address_ = PEER_MAC, .target_ip_address_ = NEAR_PEER});
        CheckArp(near_nic.frames_[1], arp_packet::REQUEST,
                 {.sender_mac_address_ = NEAR_MAC, .sender_ip_address_ = ipv4_address(), .target_mac_address_ = mac_address(), .target_ip_address_ = SILENT});
        CheckArp(near_nic.frames_[2], arp_packet::REQUEST,
                 {.sender_mac_address_ = NEAR_MAC, .sender_ip_address_ = SILENT, .target_mac_address_ = mac_address(), .target_ip_address_ = SILENT});

        CHECK_EQUAL(1, Count(Counter::ARP_REPLIES_SENT));
        CHECK_EQUAL(1, Count(Counter::ARP_PROBES_SENT));
        CHECK_EQUAL(1, Count(Counter::ARP_ANNOUNCEMENTS_SENT));
        CHECK_EQUAL(0, Count(Counter::ARP_REQUESTS_SENT));
        CHECK_EQUAL(0, Count(Counter::IP_SENT));
    }

    TEST(Ipv4OutputArpTests, AProbeTheInterfaceRefusedIsntCounted)
    {
        near_nic.link_up_ = false;

        CHECK_FALSE(output.send_arp_probe(NEAR, SILENT).has_value());
        CHECK_EQUAL(0, Count(Counter::ARP_PROBES_SENT));
        CHECK_EQUAL(1, Count(Counter::TRANSMIT_FAILURES));
    }

    TEST(Ipv4OutputArpTests, AHopIsAskedForOnceUntilItsRetryIsDue)
    {
        output.resolve_hop(Route(SILENT), NOW);
        output.resolve_hop(Route(SILENT), NOW + 1ms);
        CHECK_EQUAL(1, near_nic.count_);
        CheckArpRequest(near_nic.frames_[0], SILENT);

        output.poll_neighbours(NEAR, NOW + arp_cache::RETRY_INTERVAL - 1ms);
        CHECK_EQUAL(1, near_nic.count_);

        output.poll_neighbours(NEAR, NOW + arp_cache::RETRY_INTERVAL);
        CHECK_EQUAL(2, near_nic.count_);
        CheckArpRequest(near_nic.frames_[1], SILENT);
        CHECK_EQUAL(2, Count(Counter::ARP_REQUESTS_SENT));
    }

    TEST(Ipv4OutputArpTests, NegativeAdviceLeavesAHopBeingAskedFor)
    {
        output.resolve_hop(Route(NEAR_PEER), NOW);
        output.doubt_route(NEAR, NEAR_PEER);
        output.resolve_hop(Route(NEAR_PEER), NOW);
        CHECK_EQUAL(1, Count(Counter::ARP_REQUESTS_SENT));
    }

    TEST(Ipv4OutputArpTests, ANeighbourIsAddedOnlyWhenAskedTo)
    {
        output.learn_neighbour(NEAR, NEAR_PEER, PEER_MAC, NOW, false);
        CHECK_FALSE(output.hop_is_known(Route(NEAR_PEER), NOW));

        output.learn_neighbour(NEAR, NEAR_PEER, PEER_MAC, NOW, true);
        CHECK_TRUE(output.hop_is_known(Route(NEAR_PEER), NOW));
        CHECK_EQUAL(1U, Resolved(NEAR));
        CHECK_EQUAL(0U, Resolved(FAR));
    }

    //  Deadlines

    TEST(Ipv4OutputDeadlineTests, TheNextDeadlineIsTheSoonestOfAll)
    {
        CHECK_EQUAL(NO_DEADLINE, output.next_deadline());

        output.learn_route(NEAR, {.destination_ = REMOTE, .gateway_ = OTHER_GATEWAY}, NOW);
        CHECK_EQUAL(NOW + route_cache::LIFETIME, output.next_deadline());

        CHECK_TRUE(output.learn_path_mtu(NEAR, REMOTE, {.next_hop_mtu_ = 1000, .refused_length_ = 1500}, NOW - 5ms).has_value());
        CHECK_EQUAL(NOW - 5ms + path_mtu_cache::LIFETIME, output.next_deadline());

        output.resolve_hop(Route(FAR_PEER), NOW + 10ms);
        CHECK_EQUAL(NOW + 10ms + arp_cache::RETRY_INTERVAL, output.next_deadline());

        output.resolve_hop(Route(NEAR_PEER), NOW);
        CHECK_EQUAL(NOW + arp_cache::RETRY_INTERVAL, output.next_deadline());
    }

    TEST(Ipv4OutputDeadlineTests, AFreeLinksNeighboursAreNotADeadline)
    {
        output.resolve_hop(Route(FAR_PEER), NOW);
        CHECK_EQUAL(NOW + arp_cache::RETRY_INTERVAL, output.next_deadline());

        links[FAR].device_.reset();
        CHECK_EQUAL(NO_DEADLINE, output.next_deadline());
    }

    //  Link numbers

    TEST(Ipv4OutputLinkTests, OnlyABoundLinkHasABroadcastRoute)
    {
        CheckRoute(output.broadcast_from(NEAR), NEAR, ipv4_address::broadcast());

        for (const uint32_t link : {UNBOUND, PAST_THE_TABLE})
        {
            CHECK_EQUAL(static_cast<int>(SendCode::NO_ROUTE), static_cast<int>(output.broadcast_from(link).result_code()));
        }
    }

    TEST(Ipv4OutputLinkTests, NothingIsSentOrLearnedForALinkUnboundOrPastTheTable)
    {
        links[UNBOUND].config_ = NEAR_CONFIGURATION;

        for (const uint32_t link : {UNBOUND, PAST_THE_TABLE})
        {
            CHECK_EQUAL(static_cast<int>(SendCode::NO_ROUTE), static_cast<int>(output.route_from(link, NEAR_PEER).result_code()));
            output.send_arp_reply(link, PEER_MAC, NEAR_PEER);
            CHECK_FALSE(output.send_arp_probe(link, SILENT).has_value());
            output.send_arp_announcement(link, SILENT);
            output.learn_neighbour(link, NEAR_PEER, PEER_MAC, NOW, true);
            output.learn_route(link, {.destination_ = REMOTE, .gateway_ = OTHER_GATEWAY}, NOW);
            output.poll_neighbours(link, NOW + arp_cache::RETRY_INTERVAL);
            CHECK_FALSE(output.neighbours(link).has_value());
        }

        CHECK_EQUAL(0, near_nic.count_ + far_nic.count_);
        CHECK_EQUAL(0, Count(Counter::ARP_REPLIES_SENT) + Count(Counter::ARP_PROBES_SENT) + Count(Counter::ARP_ANNOUNCEMENTS_SENT));

        //  Bound now, it has learned nothing: no neighbour and no route.

        links[UNBOUND].device_ = minstd::reference_wrapper<link_device>(far_nic);

        CHECK_EQUAL(0U, Resolved(UNBOUND));
        CHECK_EQUAL(NO_DEADLINE, output.next_deadline());
    }

    TEST(Ipv4OutputLinkTests, ForgettingALinkPastTheTableChangesNothing)
    {
        CheckSent(SendCode::SUCCESS, Send(SILENT));

        output.forget_link(PAST_THE_TABLE);
        output.forget_routes(PAST_THE_TABLE);
        Learn(SILENT);

        CHECK_EQUAL(2, near_nic.count_);
        CheckDatagram(near_nic.frames_[1], PEER_MAC, SILENT, 1);
    }

    TEST(Ipv4OutputLinkTests, ARouteToALinkUnboundSinceSendsNothing)
    {
        const ipv4_output::route_entry known = Route(NEAR_PEER);
        const ipv4_output::route_entry unknown = Route(SILENT);
        const ipv4_output::route_entry another = Route(FIRST_NEWER);

        Learn(NEAR_PEER);
        output.resolve_hop(unknown, NOW);
        CHECK_EQUAL(1, near_nic.count_);

        links[NEAR] = ipv4_link();

        CHECK_EQUAL(static_cast<int>(SendCode::NO_ROUTE), static_cast<int>(output.send(known, Datagram(NEAR_PEER), NOW, OWNER).result_code()));
        CHECK_EQUAL(static_cast<int>(SendCode::NO_ROUTE), static_cast<int>(output.send(another, Datagram(FIRST_NEWER), NOW, OWNER).result_code()));
        CHECK_FALSE(output.over_mtu(known, NEAR_PEER, 2000));
        output.resolve_hop(another, NOW);
        output.poll_neighbours(NEAR, NOW + arp_cache::RETRY_INTERVAL);

        CHECK_EQUAL(1, near_nic.count_);
        CHECK_EQUAL(1, Count(Counter::ARP_REQUESTS_SENT));
    }

    TEST(Ipv4OutputLinkTests, ALinkPastTheTableIsNeverRead)
    {
        //  Links of their own, outside the fixture, so that a read past them is one ASan sees.

        const ipv4_links own_links;
        ipv4_output own_output{own_links, statistics, listener};

        CHECK_FALSE(own_output.broadcast_from(PAST_THE_TABLE).has_value());
        CHECK_FALSE(own_output.route_from(PAST_THE_TABLE, NEAR_PEER).has_value());
        CHECK_FALSE(own_output.neighbours(PAST_THE_TABLE).has_value());
        CHECK_FALSE(own_output.send_arp_probe(PAST_THE_TABLE, SILENT).has_value());
    }
} // namespace
