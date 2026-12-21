// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "ipv6_output.h"

#include <stddef.h>
#include <stdint.h>

#include <algorithm>
#include <optional>

#include "ip_packet.h"
#include "ip_route_test_access.h"
#include "ipv6.h"
#include "neighbour_message_builder.h"
#include "output_fakes.h"
#include "udp.h"

namespace
{
    using namespace minimaltcpip;

    using Advertisement = router_advertisement_builder;
    using Counter = stack_counters;
    using SendCode = ipv6_output::send_result_code;
    using Source = ipv6_addresses::address_source;
    using State = neighbour_cache::entry_state;

    constexpr stack_time NOW = At(10000);

    const mac_address NEAR_MAC(0x02, 0, 0, 0, 0, 0x01);
    const mac_address FAR_MAC(0x02, 0, 0, 0, 0, 0x02);
    const mac_address PEER_MAC(0x02, 0, 0, 0, 0, 0x09);
    const mac_address ROUTER_MAC(0x02, 0, 0, 0, 0, 0x0A);

    const ipv6_address NEAR_NETWORK(0x2001, 0xDB8, 1, 0, 0, 0, 0, 0);
    const ipv6_address NEAR_ADDRESS(0x2001, 0xDB8, 1, 0, 0, 0, 0, 0x15);
    const ipv6_address NEAR_PEER(0x2001, 0xDB8, 1, 0, 0, 0, 0, 0x50);
    const ipv6_address SILENT(0x2001, 0xDB8, 1, 0, 0, 0, 0, 0x99);

    const ipv6_address FAR_NETWORK(0x2001, 0xDB8, 2, 0, 0, 0, 0, 0);
    const ipv6_address FAR_ADDRESS(0x2001, 0xDB8, 2, 0, 0, 0, 0, 1);
    const ipv6_address FAR_PEER(0x2001, 0xDB8, 2, 0, 0, 0, 0, 0x20);

    const ipv6_address ROUTER(0xFE80, 0, 0, 0, 0, 0, 1, 1);
    const ipv6_address OTHER_ROUTER(0xFE80, 0, 0, 0, 0, 0, 1, 2);
    const ipv6_address FAR_ROUTER(0xFE80, 0, 0, 0, 0, 0, 2, 1);
    const ipv6_address LINK_PEER(0xFE80, 0, 0, 0, 0, 0, 0, 0x50);

    const ipv6_address REMOTE(0x2001, 0xDB8, 0xFF, 0, 0, 0, 0, 7);
    const ipv6_address OTHER_REMOTE(0x2001, 0xDB8, 0xFF, 0, 0, 0, 0, 8);
    const ipv6_address UNSPECIFIED;

    constexpr uint32_t NEAR = 0;
    constexpr uint32_t FAR = 1;
    constexpr uint32_t OFF = 2;
    constexpr uint32_t PAST_THE_TABLE = network_stack_limits::MAX_NETWORK_INTERFACE_BINDINGS;

    constexpr control_block_id OWNER = {.kind_ = control_block_kind::ECHO, .slot_ = 1, .generation_ = 7};
    constexpr control_block_id OTHER_OWNER = {.kind_ = control_block_kind::UDP_SOCKET, .slot_ = 2, .generation_ = 9};

    ip_route_candidates Only(uint32_t link)
    {
        ip_route_candidates candidates;

        candidates.add({.link_ = link});

        return candidates;
    }

    //  Nobody answers, so every address checked is ours.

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

    //  Two links, each with a link-local address, one in its own network, and a router there.

    struct Ipv6OutputFixture : public Utest
    {
        RecordingInterface near_nic{NEAR_MAC};
        RecordingInterface far_nic{FAR_MAC};
        ipv6_links links;
        stack_statistics statistics;
        RecordingListener listener;
        shared_output shared{statistics, listener};
        ipv6_output output{links, shared};

        Ipv6OutputFixture()
        {
            TurnOn(NEAR, near_nic);
            TurnOn(FAR, far_nic);
            Assign(NEAR, NEAR_ADDRESS);
            Assign(FAR, FAR_ADDRESS);
            output.learn_router(NEAR, Advertisement(ROUTER).prefix({.ip_address_ = NEAR_NETWORK, .length_ = 64}).received(), NOW);
            output.learn_router(FAR, Advertisement(FAR_ROUTER).prefix({.ip_address_ = FAR_NETWORK, .length_ = 64}).received(), NOW);
        }

        void TurnOn(uint32_t link, RecordingInterface &nic)
        {
            links[link].device_ = minstd::reference_wrapper<link_device>(nic);
            links[link].addresses_.start({.hardware_ = nic.address(), .secret_ = {}, .seed_ = 1}, At(0));
            output.start_link(link, 1);
            Settle(link);
        }

        void Assign(uint32_t link, const ipv6_address &address)
        {
            CHECK_TRUE(links[link].addresses_.assign({.ip_address_ = address, .length_ = 64}, Source::STATIC, {}, At(3000)).has_value());
            Settle(link);
        }

        void Settle(uint32_t link)
        {
            SilentLink silent;

            while (links[link].addresses_.next_deadline() <= NOW)
            {
                links[link].addresses_.poll(links[link].addresses_.next_deadline(), silent, [](const ipv6_address &, ipv6_addresses::event) {});
            }
        }

        //  With no address usable, and the link's own being checked again.

        void StartAgain(uint32_t link)
        {
            links[link].addresses_.start({.hardware_ = links[link].device().address(), .secret_ = {}, .seed_ = 1}, NOW);
            CHECK_TRUE(links[link].addresses_.assign({.ip_address_ = NEAR_ADDRESS, .length_ = 64}, Source::STATIC, {}, NOW).has_value());
        }

        ipv6_address LinkLocal(uint32_t link) const
        {
            return *links[link].addresses_.link_local();
        }

        uint64_t Count(Counter which) const
        {
            return statistics.value(which);
        }

        ip_route Route(const ipv6_address &destination) const
        {
            const ip_route_result way = output.route(destination);

            CHECK_TRUE(way.has_value());
            return *way;
        }

        void CheckRoute(const ip_route_result &way, uint32_t link, const ipv6_address &next_hop)
        {
            CHECK_TRUE(way.has_value());
            CHECK_EQUAL(link, way->link());
            STRCMP_EQUAL(next_hop.to_string().c_str(), way->next_hop().to_string().c_str());
        }

        void CheckCode(SendCode expected, SendCode result)
        {
            CHECK_EQUAL(static_cast<int>(expected), static_cast<int>(result));
        }

        //  Its source port tells it from the others.

        ip_datagram Datagram(const ipv6_address &destination, uint16_t port = 5000, size_t payload_length = 8)
        {
            byte_buffer<udp_datagram::MAX_PAYLOAD> payload;

            payload.append_zeros(payload_length);

            return udp_datagram_for({.source_ = NEAR_ADDRESS, .destination_ = destination}, 0,
                                    {.source_ = udp_port(port), .destination_ = udp_port(6000)}, payload.view());
        }

        SendCode Send(const ipv6_address &destination, control_block_id owner = OWNER, uint16_t port = 5000)
        {
            return output.send(Route(destination), Datagram(destination, port), NOW, owner).result_code();
        }

        void Learn(const ipv6_address &address, const mac_address &hardware = PEER_MAC)
        {
            output.learn_neighbour(NEAR, address, hardware, NOW, true);
        }

        void PollNeighbours(stack_time end)
        {
            while (output.next_deadline() <= end)
            {
                output.poll_neighbours(NEAR, output.next_deadline());
            }
        }

        minstd::optional<neighbour_cache::entry> Neighbour(uint32_t link, const ipv6_address &address) const
        {
            minstd::optional<neighbour_cache::entry> found;

            output.neighbours(link)->for_each([&](const neighbour_cache::entry &entry)
                                              {
                                                  if (entry.ip_address_ == address)
                                                  {
                                                      found = entry;
                                                  }
                                              });

            return found;
        }

        void CheckReported(uint32_t index, control_block_id owner, send_failure failure)
        {
            CHECK_TRUE(index < listener.count_);
            CHECK_TRUE(listener.reports_[index].owner_ == owner);
            CHECK_EQUAL(static_cast<int>(failure), static_cast<int>(listener.reports_[index].failure_));
        }

        ipv6_packet CheckAddressed(const ethernet_frame &frame, const mac_address &source, const mac_address &hardware, const ipv6_address &destination)
        {
            const ethernet_header::parse_result link = ethernet_header::parse(frame);
            const ipv6_header::parse_result header = ipv6_header::parse(frame.payload());

            CHECK_TRUE(link.has_value() && header.has_value());
            CHECK_TRUE(link->source() == source);
            CHECK_TRUE(link->destination() == hardware);
            CHECK_EQUAL(ethernet_header::ETHERTYPE_IPV6, link->ethertype());
            CHECK_TRUE(header->destination() == destination);

            return *ipv6_packet::parse(*header);
        }

        void CheckDatagram(const ethernet_frame &frame, const mac_address &hardware, const ipv6_address &destination, uint16_t port = 5000)
        {
            const ipv6_packet packet = CheckAddressed(frame, NEAR_MAC, hardware, destination);

            CHECK_EQUAL(port, packet.payload().be16(0));
        }

        //  Of its group, or of itself at 'hardware'.

        void CheckSolicitation(const ethernet_frame &frame, const ipv6_address &source, const ipv6_address &target,
                               const minstd::optional<mac_address> &hardware = minstd::nullopt)
        {
            const ipv6_address destination = hardware ? target : target.solicited_node();

            (void)CheckAddressed(frame, NEAR_MAC, hardware ? *hardware : destination.multicast_hardware(), destination);

            const minstd::optional<neighbour_solicitation> sent = read_neighbour_message(frame.payload())->solicitation();

            CHECK_TRUE(sent.has_value());
            CHECK_TRUE(sent->source_ == source);
            CHECK_TRUE(sent->target_ == target);
            CHECK_TRUE(sent->source_hardware_ == NEAR_MAC);
            CHECK_FALSE(sent->nonce_.has_value());
        }
    };

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP_BASE(Ipv6OutputRouteTests, Ipv6OutputFixture)
    {};

    TEST_GROUP_BASE(Ipv6OutputSendTests, Ipv6OutputFixture)
    {};

    TEST_GROUP_BASE(Ipv6OutputHoldTests, Ipv6OutputFixture)
    {};

    TEST_GROUP_BASE(Ipv6OutputNeighbourTests, Ipv6OutputFixture)
    {};

    TEST_GROUP_BASE(Ipv6OutputLearnTests, Ipv6OutputFixture)
    {};

    TEST_GROUP_BASE(Ipv6OutputLinkTests, Ipv6OutputFixture)
    {};
#pragma GCC diagnostic pop

    //  Routes

    TEST(Ipv6OutputRouteTests, AnOnLinkDestinationIsItsOwnNextHopAndAnyOtherGoesToTheFirstRouter)
    {
        CheckRoute(output.route(NEAR_PEER), NEAR, NEAR_PEER);

        //  Even past a router on an earlier link.

        CheckRoute(output.route(FAR_PEER), FAR, FAR_PEER);
        CheckRoute(output.route(REMOTE), NEAR, ROUTER);

        links[NEAR].routers_.clear();
        CheckRoute(output.route(REMOTE), FAR, FAR_ROUTER);
        CheckRoute(output.route(NEAR_PEER), FAR, FAR_ROUTER);

        links[FAR].routers_.clear();
        CheckCode(SendCode::NO_ROUTE, output.route(REMOTE).result_code());
    }

    TEST(Ipv6OutputRouteTests, ALinkLocalDestinationIsOnEveryLink)
    {
        CheckRoute(output.route(LINK_PEER), NEAR, LINK_PEER);
        CheckRoute(output.route(LINK_PEER, Only(FAR)), FAR, LINK_PEER);
        CheckRoute(output.route_from(FAR, LINK_PEER), FAR, LINK_PEER);

        //  Our own on one link may be another host's on the other.

        CheckRoute(output.route(LinkLocal(NEAR)), FAR, LinkLocal(NEAR));
        CheckRoute(output.route_from(FAR, LinkLocal(NEAR)), FAR, LinkLocal(NEAR));
        CheckCode(SendCode::BAD_DESTINATION, output.route_from(NEAR, LinkLocal(NEAR)).result_code());
    }

    TEST(Ipv6OutputRouteTests, NoRouteGoesToAGroupOrToOurselves)
    {
        for (const ipv6_address &destination : {UNSPECIFIED, ipv6_address::loopback(), ipv6_address::all_nodes(), NEAR_ADDRESS, FAR_ADDRESS})
        {
            CheckCode(SendCode::BAD_DESTINATION, output.route(destination).result_code());
            CheckCode(SendCode::BAD_DESTINATION, output.route_from(NEAR, destination).result_code());
        }

        //  Once the link is off, its addresses are like any other host's.

        links[FAR].device_.reset();
        CheckRoute(output.route(FAR_ADDRESS), NEAR, ROUTER);
    }

    TEST(Ipv6OutputRouteTests, ALinkThatIsDownOrNotACandidateIsNeverChosen)
    {
        CheckRoute(output.route(REMOTE, Only(FAR)), FAR, FAR_ROUTER);

        near_nic.link_up_ = false;
        CheckRoute(output.route(REMOTE), FAR, FAR_ROUTER);
        CheckRoute(output.route(LINK_PEER), FAR, LINK_PEER);
        CheckCode(SendCode::NO_ROUTE, output.route(REMOTE, Only(NEAR)).result_code());
    }

    TEST(Ipv6OutputRouteTests, ALinkWithoutAUsableAddressHasNoRoute)
    {
        links[FAR].device_.reset();
        StartAgain(NEAR);
        CheckCode(SendCode::NO_ROUTE, output.route(NEAR_PEER).result_code());
        CheckCode(SendCode::NO_ROUTE, output.route(LINK_PEER).result_code());
        CheckCode(SendCode::NO_ROUTE, output.route_from(NEAR, REMOTE).result_code());
        CHECK_TRUE(output.source_for(ip_route_test_access::make(NEAR, LINK_PEER), LINK_PEER).is_unspecified());

        //  One being checked is already no other host's.

        CheckCode(SendCode::BAD_DESTINATION, output.route(NEAR_ADDRESS).result_code());
    }

    TEST(Ipv6OutputRouteTests, AnAddressAnotherHostHasIsThatHosts)
    {
        ipv6_addresses &addresses = links[NEAR].addresses_;

        CHECK_TRUE(addresses.assign({.ip_address_ = SILENT, .length_ = 64}, Source::STATIC, {}, At(3000)).has_value());
        CheckCode(SendCode::BAD_DESTINATION, output.route(SILENT).result_code());

        (void)addresses.input({.source_ = SILENT, .target_ = SILENT, .target_hardware_ = PEER_MAC, .override_ = true}, At(3000));
        CheckRoute(output.route(SILENT), NEAR, SILENT);
    }

    TEST(Ipv6OutputRouteTests, ALinkLocalAddressReachesOnlyItsLink)
    {
        links[FAR].device_.reset();
        links[NEAR].addresses_.start({.hardware_ = NEAR_MAC, .secret_ = {}, .seed_ = 1}, At(5000));
        Settle(NEAR);

        CheckRoute(output.route(LINK_PEER), NEAR, LINK_PEER);
        CheckRoute(output.route(NEAR_PEER), NEAR, NEAR_PEER);
        CHECK_TRUE(output.source_for(Route(NEAR_PEER), NEAR_PEER) == LinkLocal(NEAR));
        CheckCode(SendCode::NO_ROUTE, output.route(REMOTE).result_code());
    }

    TEST(Ipv6OutputRouteTests, TheSourceFitsTheDestination)
    {
        CHECK_TRUE(output.source_for(Route(REMOTE), REMOTE) == NEAR_ADDRESS);
        CHECK_TRUE(output.source_for(Route(FAR_PEER), FAR_PEER) == FAR_ADDRESS);
        CHECK_TRUE(output.source_for(Route(LINK_PEER), LINK_PEER) == LinkLocal(NEAR));
    }

    TEST(Ipv6OutputRouteTests, APinnedCandidateIsUsedOnlyWhereItsAddressCanSend)
    {
        ip_route_candidates candidates;

        candidates.add({.link_ = NEAR, .pinned_source_ = ip_address(LinkLocal(NEAR))});
        CheckCode(SendCode::NO_ROUTE, output.route(REMOTE, candidates).result_code());
        CheckRoute(output.route(NEAR_PEER, candidates), NEAR, NEAR_PEER);
        CHECK_TRUE(output.source_for(*output.route(NEAR_PEER, candidates), NEAR_PEER) == LinkLocal(NEAR));

        //  The same link, from another of its addresses.

        candidates.add({.link_ = NEAR, .pinned_source_ = ip_address(NEAR_ADDRESS)});
        CheckRoute(output.route(REMOTE, candidates), NEAR, ROUTER);
        CHECK_TRUE(output.source_for(*output.route(REMOTE, candidates), REMOTE) == NEAR_ADDRESS);
        CHECK_TRUE(output.source_for(*output.route(LINK_PEER, candidates), LINK_PEER) == LinkLocal(NEAR));
    }

    TEST(Ipv6OutputRouteTests, APinIsKeptPastARouterThoughAnotherAddressFitsBetter)
    {
        const ipv6_address next_to_remote(0x2001, 0xDB8, 0xFE, 0, 0, 0, 0, 1);
        ip_route_candidates candidates;

        Assign(NEAR, next_to_remote);
        CHECK_TRUE(output.source_for(Route(REMOTE), REMOTE) == next_to_remote);

        candidates.add({.link_ = NEAR, .pinned_source_ = ip_address(NEAR_ADDRESS)});
        CHECK_TRUE(output.source_for(*output.route(REMOTE, candidates), REMOTE) == NEAR_ADDRESS);
    }

    TEST(Ipv6OutputRouteTests, ARouterThatAnswersIsPreferred)
    {
        output.learn_router(NEAR, Advertisement(OTHER_ROUTER).received(), NOW);
        CheckRoute(output.route(REMOTE), NEAR, ROUTER);

        Learn(OTHER_ROUTER);
        CheckRoute(output.route(REMOTE), NEAR, OTHER_ROUTER);

        Learn(ROUTER);
        CheckRoute(output.route(REMOTE), NEAR, ROUTER);
    }

    TEST(Ipv6OutputRouteTests, AnotherRouterTakesOverFromOneThatStopsAnswering)
    {
        output.learn_router(NEAR, Advertisement(OTHER_ROUTER).received(), NOW);
        CheckCode(SendCode::SUCCESS, Send(REMOTE));
        CheckRoute(output.route(REMOTE), NEAR, ROUTER);

        PollNeighbours(NOW + 10s);
        CheckReported(0, OWNER, send_failure::UNRESOLVED);
        CheckRoute(output.route(REMOTE), NEAR, OTHER_ROUTER);

        //  It has failed the more recently of the two then, so the first has its turn.

        CheckCode(SendCode::SUCCESS, Send(REMOTE));
        output.poll_neighbours(NEAR, NOW);

        for (uint32_t i = 1; i <= neighbour_cache::MAX_SOLICITATIONS; i++)
        {
            output.poll_neighbours(NEAR, NOW + i * neighbour_cache::RETRANSMIT_INTERVAL);
        }

        CheckRoute(output.route(REMOTE), NEAR, ROUTER);
    }

    //  Sending at once

    TEST(Ipv6OutputSendTests, ADatagramToAKnownHopGoesStraightOut)
    {
        Learn(NEAR_PEER);
        Learn(ROUTER, ROUTER_MAC);
        CHECK_TRUE(output.hop_is_known(Route(NEAR_PEER), NOW));
        CHECK_FALSE(output.hop_is_known(Route(SILENT), NOW));

        CheckCode(SendCode::SUCCESS, Send(NEAR_PEER));
        CheckCode(SendCode::SUCCESS, Send(REMOTE));

        CHECK_EQUAL(2U, near_nic.count_);
        CHECK_EQUAL(0U, far_nic.count_);
        CheckDatagram(near_nic.frames_[0], PEER_MAC, NEAR_PEER);
        CheckDatagram(near_nic.frames_[1], ROUTER_MAC, REMOTE);
        CHECK_EQUAL(2U, Count(Counter::IP_SENT));
        CHECK_EQUAL(0U, Count(Counter::ND_SOLICITATIONS_SENT));
    }

    TEST(Ipv6OutputSendTests, AFailureAtOnceIsOnlyReturned)
    {
        Learn(NEAR_PEER);
        near_nic.count_ = RecordingInterface::CAPACITY;

        CheckCode(SendCode::BUSY, Send(NEAR_PEER));
        CHECK_EQUAL(1U, Count(Counter::TRANSMIT_FAILURES));
        CHECK_EQUAL(0U, listener.count_);
    }

    TEST(Ipv6OutputSendTests, TheLinksMtuIsTheSmallestOfTheDevicesAndTheRouters)
    {
        const ip_route way = Route(NEAR_PEER);

        CHECK_EQUAL(1500U, output.path_mtu(way, NEAR_PEER));

        output.learn_router(NEAR, Advertisement(ROUTER).mtu(1400).received(), NOW);
        CHECK_EQUAL(1400U, output.path_mtu(way, NEAR_PEER));
        CHECK_EQUAL(1500U, output.path_mtu(Route(FAR_PEER), FAR_PEER));

        output.learn_router(NEAR, Advertisement(ROUTER).mtu(9000).received(), NOW);
        CHECK_EQUAL(1500U, output.path_mtu(way, NEAR_PEER));

        //  Not known yet: what every link carries.

        near_nic.mtu_ = minstd::nullopt;
        CHECK_EQUAL(1280U, output.path_mtu(way, NEAR_PEER));
    }

    TEST(Ipv6OutputSendTests, ALearnedPathMtuLimitsOnlyItsDestination)
    {
        Learn(ROUTER, ROUTER_MAC);

        const ip_route way = Route(REMOTE);
        const ip_datagram datagram = Datagram(REMOTE, 5000, 1300);
        const uint32_t path_mtu = static_cast<uint32_t>(datagram.length()) - 1;

        CHECK_EQUAL(path_mtu, *output.learn_path_mtu(NEAR, REMOTE, {.next_hop_mtu_ = path_mtu, .refused_length_ = 1500}, NOW));
        CHECK_TRUE(output.over_mtu(way, REMOTE, datagram.length()));
        CHECK_FALSE(output.over_mtu(way, REMOTE, path_mtu));
        CheckCode(SendCode::TOO_LONG, output.send(way, datagram, NOW, OWNER).result_code());
        CHECK_EQUAL(1U, Count(Counter::IP_OVER_MTU));
        CHECK_EQUAL(0U, near_nic.count_);

        CHECK_FALSE(output.over_mtu(way, OTHER_REMOTE, datagram.length()));
        CheckCode(SendCode::SUCCESS, output.send(way, Datagram(OTHER_REMOTE, 5000, 1300), NOW, OWNER).result_code());

        output.forget_link(NEAR);
        CHECK_FALSE(output.over_mtu(way, REMOTE, datagram.length()));
    }

    TEST(Ipv6OutputSendTests, AGroupNeedsNoNeighbour)
    {
        CHECK_TRUE(output.send_to_group(NEAR, Datagram(ipv6_address::all_nodes())).has_value());
        CheckDatagram(near_nic.frames_[0], ipv6_address::all_nodes().multicast_hardware(), ipv6_address::all_nodes());

        //  Nor is a host one, of either family.

        CHECK_FALSE(output.send_to_group(NEAR, Datagram(NEAR_PEER)).has_value());
        CHECK_FALSE(output.send_to_group(NEAR, udp_datagram_for({.source_ = ipv4_address(10, 0, 2, 15), .destination_ = ipv4_address(224, 0, 0, 1)}, 0,
                                                                {.source_ = udp_port(5000), .destination_ = udp_port(6000)}, byte_view()))
                        .has_value());
        CHECK_EQUAL(1U, near_nic.count_);

        near_nic.count_ = RecordingInterface::CAPACITY;
        CHECK_FALSE(output.send_to_group(NEAR, Datagram(ipv6_address::all_nodes())).has_value());
    }

    //  Holding while a neighbour is asked

    TEST(Ipv6OutputHoldTests, DatagramsWaitForTheirHopThenGoOutInOrder)
    {
        CheckCode(SendCode::SUCCESS, Send(NEAR_PEER, OWNER, 5001));
        CheckCode(SendCode::SUCCESS, Send(NEAR_PEER, OTHER_OWNER, 5002));
        CheckCode(SendCode::SUCCESS, Send(REMOTE));

        //  One solicitation for each hop, and no datagram yet.

        CHECK_EQUAL(2U, near_nic.count_);
        CheckSolicitation(near_nic.frames_[0], NEAR_ADDRESS, NEAR_PEER);
        CheckSolicitation(near_nic.frames_[1], LinkLocal(NEAR), ROUTER);
        CHECK_EQUAL(2U, Count(Counter::ND_SOLICITATIONS_SENT));

        output.learn_neighbour(NEAR, {.source_ = NEAR_PEER, .target_ = NEAR_PEER, .target_hardware_ = PEER_MAC, .solicited_ = true, .override_ = true}, NOW);

        CHECK_EQUAL(4U, near_nic.count_);
        CheckDatagram(near_nic.frames_[2], PEER_MAC, NEAR_PEER, 5001);
        CheckDatagram(near_nic.frames_[3], PEER_MAC, NEAR_PEER, 5002);

        output.learn_router(NEAR, Advertisement(ROUTER).hardware(ROUTER_MAC).received(), NOW);

        CHECK_EQUAL(5U, near_nic.count_);
        CheckDatagram(near_nic.frames_[4], ROUTER_MAC, REMOTE);
        CHECK_TRUE(shared.held_.is_empty());
        CHECK_EQUAL(0U, listener.count_);
    }

    TEST(Ipv6OutputHoldTests, EachOwnerIsToldWhenItsHopNeverAnswers)
    {
        CheckCode(SendCode::SUCCESS, Send(SILENT));
        CheckCode(SendCode::SUCCESS, Send(SILENT, OTHER_OWNER));

        for (uint32_t i = 1; i < neighbour_cache::MAX_SOLICITATIONS; i++)
        {
            output.poll_neighbours(NEAR, NOW + i * neighbour_cache::RETRANSMIT_INTERVAL);
            CheckSolicitation(near_nic.frames_[i], NEAR_ADDRESS, SILENT);
        }

        CHECK_EQUAL(neighbour_cache::MAX_SOLICITATIONS, near_nic.count_);
        CHECK_EQUAL(0U, listener.count_);

        output.poll_neighbours(NEAR, NOW + neighbour_cache::MAX_SOLICITATIONS * neighbour_cache::RETRANSMIT_INTERVAL);

        CHECK_EQUAL(neighbour_cache::MAX_SOLICITATIONS, near_nic.count_);
        CHECK_EQUAL(2U, listener.count_);
        CheckReported(0, OWNER, send_failure::UNRESOLVED);
        CheckReported(1, OTHER_OWNER, send_failure::UNRESOLVED);
        CHECK_TRUE(shared.held_.is_empty());
        CHECK_EQUAL(1U, Count(Counter::ND_FAILURES));
        CHECK_EQUAL(NO_DEADLINE, output.next_deadline());
    }

    TEST(Ipv6OutputHoldTests, ARepliesNeighbourCountsAsOtherHosts)
    {
        CheckCode(SendCode::SUCCESS, Send(NEAR_PEER));
        CheckCode(SendCode::SUCCESS, Send(SILENT, ipv6_output::NO_OWNER));

        CHECK_EQUAL(static_cast<int>(neighbour_use::OURS), static_cast<int>(Neighbour(NEAR, NEAR_PEER)->use_));
        CHECK_EQUAL(static_cast<int>(neighbour_use::OTHERS), static_cast<int>(Neighbour(NEAR, SILENT)->use_));
    }

    TEST(Ipv6OutputHoldTests, ForgettingALinkLeavesTheOthersAlone)
    {
        CheckCode(SendCode::SUCCESS, Send(NEAR_PEER));
        CheckCode(SendCode::SUCCESS, Send(FAR_PEER, OTHER_OWNER));

        output.forget_link(NEAR);

        CHECK_EQUAL(1U, listener.count_);
        CheckReported(0, OWNER, send_failure::NOT_SENT);
        CHECK_FALSE(Neighbour(NEAR, NEAR_PEER).has_value());
        CHECK_TRUE(Neighbour(FAR, FAR_PEER).has_value());
        CHECK_FALSE(shared.held_.is_empty());

        output.forget_link(PAST_THE_TABLE);
        CHECK_TRUE(Neighbour(FAR, FAR_PEER).has_value());
    }

    //  Neighbour Discovery's messages

    TEST(Ipv6OutputNeighbourTests, ANeighbourNotHeardFromIsAskedItself)
    {
        Learn(NEAR_PEER);
        CheckCode(SendCode::SUCCESS, Send(NEAR_PEER));

        output.poll_neighbours(NEAR, NOW + neighbour_cache::DELAY_FIRST_PROBE_TIME);

        CHECK_EQUAL(2U, near_nic.count_);
        CheckSolicitation(near_nic.frames_[1], NEAR_ADDRESS, NEAR_PEER, PEER_MAC);
        CHECK_EQUAL(static_cast<int>(State::PROBE), static_cast<int>(Neighbour(NEAR, NEAR_PEER)->state_));
    }

    TEST(Ipv6OutputNeighbourTests, NobodyIsAskedFromNoAddress)
    {
        CheckCode(SendCode::SUCCESS, Send(SILENT));
        StartAgain(NEAR);
        output.poll_neighbours(NEAR, NOW + neighbour_cache::RETRANSMIT_INTERVAL);

        CHECK_EQUAL(1U, near_nic.count_);
    }

    TEST(Ipv6OutputNeighbourTests, ASolicitationGoesToTheTargetsGroupAndIsCountedOnceSent)
    {
        const neighbour_solicitation check = {.source_ = UNSPECIFIED, .target_ = NEAR_ADDRESS, .source_hardware_ = minstd::nullopt, .nonce_ = 7};

        CHECK_TRUE(output.send_neighbour_solicitation(NEAR, check).has_value());

        const ipv6_address group = NEAR_ADDRESS.solicited_node();

        (void)CheckAddressed(near_nic.frames_[0], NEAR_MAC, group.multicast_hardware(), group);

        const minstd::optional<neighbour_solicitation> sent = read_neighbour_message(near_nic.frames_[0].payload())->solicitation();

        CHECK_TRUE(sent && (sent->target_ == NEAR_ADDRESS) && sent->source_.is_unspecified());
        CHECK_TRUE(sent->nonce_ == uint64_t(7));
        CHECK_EQUAL(1U, Count(Counter::ND_SOLICITATIONS_SENT));

        near_nic.link_up_ = false;
        CHECK_FALSE(output.send_neighbour_solicitation(NEAR, check).has_value());
        CHECK_EQUAL(1U, Count(Counter::ND_SOLICITATIONS_SENT));
    }

    TEST(Ipv6OutputNeighbourTests, AnAdvertisementGoesToAGroupAtOnceAndToAHostOnceItIsKnown)
    {
        const neighbour_advertisement ours = {.source_ = NEAR_ADDRESS, .target_ = NEAR_ADDRESS, .target_hardware_ = NEAR_MAC, .override_ = true};
        const auto check = [&](const ethernet_frame &frame)
        {
            const minstd::optional<neighbour_advertisement> sent = read_neighbour_message(frame.payload())->advertisement();

            CHECK_TRUE(sent && (sent->target_ == NEAR_ADDRESS) && (sent->target_hardware_ == NEAR_MAC));
        };

        output.send_neighbour_advertisement(NEAR, ours, ipv6_address::all_nodes(), NOW);
        (void)CheckAddressed(near_nic.frames_[0], NEAR_MAC, ipv6_address::all_nodes().multicast_hardware(), ipv6_address::all_nodes());
        check(near_nic.frames_[0]);

        output.send_neighbour_advertisement(NEAR, ours, NEAR_PEER, NOW);
        CHECK_EQUAL(2U, near_nic.count_);
        CheckSolicitation(near_nic.frames_[1], NEAR_ADDRESS, NEAR_PEER);
        CHECK_EQUAL(static_cast<int>(neighbour_use::OTHERS), static_cast<int>(Neighbour(NEAR, NEAR_PEER)->use_));

        Learn(NEAR_PEER);
        CHECK_EQUAL(3U, near_nic.count_);
        (void)CheckAddressed(near_nic.frames_[2], NEAR_MAC, PEER_MAC, NEAR_PEER);
        check(near_nic.frames_[2]);
        CHECK_EQUAL(2U, Count(Counter::ND_ADVERTISEMENTS_SENT));
    }

    TEST(Ipv6OutputNeighbourTests, ARouterSolicitationNamesOurHardwareOnlyWithAnAddress)
    {
        const ipv6_address routers = ipv6_address::all_routers();

        CHECK_TRUE(output.send_router_solicitation(NEAR).has_value());

        const ipv6_packet from_address = CheckAddressed(near_nic.frames_[0], NEAR_MAC, routers.multicast_hardware(), routers);

        CHECK_TRUE(from_address.header().source() == LinkLocal(NEAR));
        CHECK_TRUE(neighbour_options(from_address.payload().subview(8)).hardware(neighbour_options::SOURCE_HARDWARE) == NEAR_MAC);

        StartAgain(NEAR);
        CHECK_TRUE(output.send_router_solicitation(NEAR).has_value());

        const ipv6_packet from_none = CheckAddressed(near_nic.frames_[1], NEAR_MAC, routers.multicast_hardware(), routers);

        CHECK_TRUE(from_none.header().source().is_unspecified());
        CHECK_EQUAL(8U, from_none.payload().length());

        near_nic.link_up_ = false;
        CHECK_FALSE(output.send_router_solicitation(NEAR).has_value());
    }

    //  What others tell us

    TEST(Ipv6OutputLearnTests, AnAdvertisementGivesARouterItsHardwareAndTheLinksTiming)
    {
        output.learn_router(NEAR, Advertisement(OTHER_ROUTER).hardware(ROUTER_MAC).timing(0ms, 200ms).received(), NOW);

        CHECK_TRUE(Neighbour(NEAR, OTHER_ROUTER)->mac_address_ == ROUTER_MAC);
        CHECK_FALSE(Neighbour(NEAR, ROUTER).has_value());

        CheckCode(SendCode::SUCCESS, Send(SILENT));
        CHECK_EQUAL(NOW + 200ms, output.next_deadline());
    }

    TEST(Ipv6OutputLearnTests, OnlyTheFirstHopInUseMayRedirect)
    {
        const auto redirect = [&](const ipv6_address &router, const ipv6_address &target, const ipv6_address &destination)
        {
            output.learn_route(NEAR, {.router_ = router, .target_ = target, .destination_ = destination, .target_hardware_ = PEER_MAC}, NOW);
        };

        //  From another router, for a neighbour, from the destination itself, and to ourselves.

        redirect(OTHER_ROUTER, OTHER_ROUTER, REMOTE);
        redirect(ROUTER, OTHER_ROUTER, NEAR_PEER);
        redirect(LINK_PEER, OTHER_ROUTER, LINK_PEER);
        redirect(ROUTER, LinkLocal(NEAR), REMOTE);

        CHECK_EQUAL(4U, Count(Counter::ICMP_REDIRECTS_IGNORED));
        CheckRoute(output.route(REMOTE), NEAR, ROUTER);
        CheckRoute(output.route(LINK_PEER), NEAR, LINK_PEER);
        CHECK_FALSE(Neighbour(NEAR, OTHER_ROUTER).has_value());

        redirect(ROUTER, OTHER_ROUTER, REMOTE);

        CHECK_EQUAL(1U, Count(Counter::ICMP_REDIRECTS_ACCEPTED));
        CheckRoute(output.route(REMOTE), NEAR, OTHER_ROUTER);
        CheckRoute(output.route(OTHER_REMOTE), NEAR, ROUTER);
        CheckRoute(output.route_from(FAR, REMOTE), FAR, FAR_ROUTER);
        CHECK_TRUE(Neighbour(NEAR, OTHER_ROUTER)->mac_address_ == PEER_MAC);

        //  Only the router it goes to now may move it again.

        redirect(ROUTER, ROUTER, REMOTE);
        CheckRoute(output.route(REMOTE), NEAR, OTHER_ROUTER);
        redirect(OTHER_ROUTER, ROUTER, REMOTE);
        CheckRoute(output.route(REMOTE), NEAR, ROUTER);
    }

    TEST(Ipv6OutputLearnTests, ARedirectCanPutItsDestinationOnTheLink)
    {
        output.learn_route(NEAR, {.router_ = ROUTER, .target_ = REMOTE, .destination_ = REMOTE, .target_hardware_ = minstd::nullopt}, NOW);

        CheckRoute(output.route(REMOTE), NEAR, REMOTE);
        CHECK_FALSE(Neighbour(NEAR, REMOTE).has_value());
    }

    TEST(Ipv6OutputLearnTests, ARouterThatBecomesAHostIsNoLongerUsed)
    {
        const neighbour_advertisement as_host = {.source_ = ROUTER, .target_ = ROUTER, .target_hardware_ = ROUTER_MAC, .solicited_ = true, .override_ = true};
        neighbour_advertisement as_router = as_host;

        as_router.router_ = true;
        output.learn_router(NEAR, Advertisement(OTHER_ROUTER).received(), NOW);
        output.learn_route(NEAR, {.router_ = ROUTER, .target_ = OTHER_ROUTER, .destination_ = REMOTE, .target_hardware_ = minstd::nullopt}, NOW);
        output.learn_route(NEAR, {.router_ = OTHER_ROUTER, .target_ = ROUTER, .destination_ = REMOTE, .target_hardware_ = minstd::nullopt}, NOW);
        CHECK_EQUAL(2U, Count(Counter::ICMP_REDIRECTS_ACCEPTED));
        Learn(ROUTER, ROUTER_MAC);

        output.learn_neighbour(NEAR, as_router, NOW);
        CheckRoute(output.route(REMOTE), NEAR, ROUTER);
        CheckRoute(output.route(OTHER_REMOTE), NEAR, ROUTER);

        output.learn_neighbour(NEAR, as_host, NOW);
        CheckRoute(output.route(REMOTE), NEAR, OTHER_ROUTER);
        CheckRoute(output.route(OTHER_REMOTE), NEAR, OTHER_ROUTER);
    }

    TEST(Ipv6OutputLearnTests, ARouterGivenByHandIsUsedWhateverItSays)
    {
        links[NEAR].routers_.clear();
        links[NEAR].routers_.add_router(ROUTER);
        Learn(ROUTER, ROUTER_MAC);

        output.learn_neighbour(NEAR, {.source_ = ROUTER, .target_ = ROUTER, .target_hardware_ = ROUTER_MAC, .override_ = true}, NOW);
        CheckRoute(output.route_from(NEAR, REMOTE), NEAR, ROUTER);
    }

    TEST(Ipv6OutputLearnTests, DoubtForgetsTheRedirectAndHasTheFirstHopAsked)
    {
        output.learn_route(NEAR, {.router_ = ROUTER, .target_ = OTHER_ROUTER, .destination_ = REMOTE, .target_hardware_ = PEER_MAC}, NOW);

        const neighbour_advertisement answer = {.source_ = OTHER_ROUTER, .target_ = OTHER_ROUTER, .target_hardware_ = PEER_MAC, .router_ = true, .solicited_ = true, .override_ = true};

        output.learn_neighbour(NEAR, answer, NOW);
        CHECK_EQUAL(static_cast<int>(State::REACHABLE), static_cast<int>(Neighbour(NEAR, OTHER_ROUTER)->state_));

        output.doubt_route(NEAR, REMOTE);
        CheckRoute(output.route(REMOTE), NEAR, ROUTER);
        CHECK_EQUAL(static_cast<int>(State::STALE), static_cast<int>(Neighbour(NEAR, OTHER_ROUTER)->state_));
    }

    TEST(Ipv6OutputLearnTests, ARedirectToARouterThatNeverAnswersIsGivenUp)
    {
        output.learn_route(NEAR, {.router_ = ROUTER, .target_ = OTHER_ROUTER, .destination_ = REMOTE, .target_hardware_ = minstd::nullopt}, NOW);
        CheckCode(SendCode::SUCCESS, Send(REMOTE));
        CheckRoute(output.route(REMOTE), NEAR, OTHER_ROUTER);

        PollNeighbours(NOW + 10s);
        CheckRoute(output.route(REMOTE), NEAR, ROUTER);
    }

    TEST(Ipv6OutputLearnTests, ANeighbourIsAddedOnlyWhenAskedTo)
    {
        output.learn_neighbour(NEAR, NEAR_PEER, PEER_MAC, NOW, false);
        output.learn_neighbour(NEAR, {.source_ = NEAR_PEER, .target_ = NEAR_PEER, .target_hardware_ = PEER_MAC, .override_ = true}, NOW);
        CHECK_FALSE(Neighbour(NEAR, NEAR_PEER).has_value());

        output.learn_neighbour(NEAR, NEAR_PEER, PEER_MAC, NOW, true);
        CHECK_TRUE(Neighbour(NEAR, NEAR_PEER).has_value());
        CHECK_FALSE(Neighbour(FAR, NEAR_PEER).has_value());
    }

    //  Links

    TEST(Ipv6OutputLinkTests, TheNextDeadlineIsTheSoonestOfLinksThatAreOn)
    {
        CHECK_EQUAL(NO_DEADLINE, output.next_deadline());

        CheckCode(SendCode::SUCCESS, output.send(Route(FAR_PEER), Datagram(FAR_PEER), NOW, OWNER).result_code());
        CheckCode(SendCode::SUCCESS, output.send(Route(NEAR_PEER), Datagram(NEAR_PEER), NOW + 10ms, OWNER).result_code());
        CHECK_EQUAL(NOW + neighbour_cache::RETRANSMIT_INTERVAL, output.next_deadline());

        links[FAR].device_.reset();
        CHECK_EQUAL(NOW + 10ms + neighbour_cache::RETRANSMIT_INTERVAL, output.next_deadline());
    }

    TEST(Ipv6OutputLinkTests, NothingIsSentOrLearnedForALinkOffOrPastTheTable)
    {
        const neighbour_advertisement theirs = {.source_ = NEAR_PEER, .target_ = NEAR_PEER, .target_hardware_ = PEER_MAC, .override_ = true};

        for (const uint32_t link : {OFF, PAST_THE_TABLE})
        {
            const ip_route way = ip_route_test_access::make(link, NEAR_PEER);

            CheckCode(SendCode::NO_ROUTE, output.route_from(link, NEAR_PEER).result_code());
            CheckCode(SendCode::NO_ROUTE, output.send(way, Datagram(NEAR_PEER), NOW, OWNER).result_code());
            CHECK_FALSE(output.hop_is_known(way, NOW));
            CHECK_FALSE(output.over_mtu(way, NEAR_PEER, 2000));
            CHECK_EQUAL(1280U, output.path_mtu(way, NEAR_PEER));
            CHECK_FALSE(output.send_to_group(link, Datagram(ipv6_address::all_nodes())).has_value());
            CHECK_FALSE(output.send_neighbour_solicitation(link, {.source_ = UNSPECIFIED, .target_ = NEAR_ADDRESS, .source_hardware_ = minstd::nullopt, .nonce_ = minstd::nullopt}).has_value());
            output.send_neighbour_advertisement(link, theirs, ipv6_address::all_nodes(), NOW);
            CHECK_FALSE(output.send_router_solicitation(link).has_value());

            output.learn_neighbour(link, NEAR_PEER, PEER_MAC, NOW, true);
            output.learn_neighbour(link, theirs, NOW);
            output.learn_router(link, Advertisement(ROUTER).hardware(ROUTER_MAC).received(), NOW);
            output.learn_route(link, {.router_ = ROUTER, .target_ = OTHER_ROUTER, .destination_ = REMOTE, .target_hardware_ = PEER_MAC}, NOW);
            CHECK_FALSE(output.learn_path_mtu(link, REMOTE, {.next_hop_mtu_ = 1400, .refused_length_ = 1500}, NOW).has_value());
            output.doubt_route(link, NEAR_PEER);
            output.start_link(link, 1);
            output.poll_neighbours(link, NOW);
            CHECK_FALSE(output.neighbours(link).has_value());
        }

        CHECK_EQUAL(0U, near_nic.count_ + far_nic.count_);
        CHECK_EQUAL(0U, Count(Counter::ND_SOLICITATIONS_SENT) + Count(Counter::ND_ADVERTISEMENTS_SENT));

        //  On now, it has learned nothing.

        links[OFF].device_ = minstd::reference_wrapper<link_device>(far_nic);

        CHECK_FALSE(Neighbour(OFF, NEAR_PEER).has_value() || Neighbour(OFF, ROUTER).has_value());
        CHECK_FALSE(links[OFF].routers_.is_router(ROUTER));
        CHECK_EQUAL(NO_DEADLINE, minstd::min(output.next_deadline(), shared.next_deadline()));
    }

    TEST(Ipv6OutputLinkTests, ARouteOfTheOtherFamilySendsNothing)
    {
        const ip_route way = ip_route_test_access::make(NEAR, ipv4_address(10, 0, 2, 50));

        CheckCode(SendCode::NO_ROUTE, output.send(way, Datagram(NEAR_PEER), NOW, OWNER).result_code());
        CHECK_FALSE(output.hop_is_known(way, NOW));
        CHECK_EQUAL(0U, near_nic.count_);
    }

    TEST(Ipv6OutputLinkTests, ALinkPastTheTableIsNeverRead)
    {
        //  Links of their own, outside the fixture, so that a read past them is one ASan sees.

        ipv6_links own_links;
        ipv6_output own_output{own_links, shared};
        const ip_route way = ip_route_test_access::make(PAST_THE_TABLE, NEAR_PEER);

        CHECK_TRUE(own_output.source_for(way, NEAR_PEER).is_unspecified());
        CHECK_FALSE(own_output.route_from(PAST_THE_TABLE, NEAR_PEER).has_value());
        CHECK_FALSE(own_output.neighbours(PAST_THE_TABLE).has_value());
        CHECK_FALSE(own_output.send_router_solicitation(PAST_THE_TABLE).has_value());
    }
} // namespace
