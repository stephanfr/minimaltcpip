// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "shared_output.h"

#include <stdint.h>

#include "ethernet.h"
#include "ip_route_test_access.h"
#include "output_fakes.h"

namespace
{
    using namespace minimaltcpip;

    using Counter = stack_counters;
    using SendCode = control_block_sender::send_result_code;

    constexpr uint8_t PROTOCOL = 17;

    const mac_address OUR_MAC(0x02, 0, 0, 0, 0, 0x01);
    const mac_address PEER_MAC(0x02, 0, 0, 0, 0, 0x09);

    const ip_address REMOTE = ipv4_address(198, 51, 100, 7);
    const ip_address ROUTER = ipv4_address(192, 0, 2, 1);
    const ip_address IPV6_REMOTE = *ip_address::from_string("2001:db8::7");
    const ip_address IPV6_ROUTER = *ip_address::from_string("fe80::1");

    constexpr control_block_id OWNER = {.kind_ = control_block_kind::ECHO, .slot_ = 1, .generation_ = 7};

    ip_datagram Datagram(const ip_address &destination)
    {
        return ip_datagram(PROTOCOL, {.source_ = destination, .destination_ = destination}, 0, ip_contents());
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(SharedOutputTests)
    {
        RecordingInterface nic{OUR_MAC};
        stack_statistics statistics;
        RecordingListener listener;
        shared_output shared{statistics, listener};

        SendCode Transmit(const ethernet_frame &frame)
        {
            return shared.transmit(nic, frame).result_code();
        }

        void CheckSent(SendCode expected, SendCode sent)
        {
            CHECK_EQUAL(static_cast<int>(expected), static_cast<int>(sent));
        }
    };
#pragma GCC diagnostic pop

    TEST(SharedOutputTests, ADatagramOfEitherFamilyCountsAsSentAndArpDoesNot)
    {
        const link_addresses link = {.source_ = OUR_MAC, .destination_ = PEER_MAC};

        CheckSent(SendCode::SUCCESS, Transmit(ethernet_frame::unaddressed(ethernet_header::ETHERTYPE_ARP)));
        CHECK_EQUAL(0U, statistics.value(Counter::IP_SENT));

        CheckSent(SendCode::SUCCESS, Transmit(Datagram(REMOTE).to_frame(link)));
        CheckSent(SendCode::SUCCESS, Transmit(Datagram(IPV6_REMOTE).to_frame(link)));
        CHECK_EQUAL(2U, statistics.value(Counter::IP_SENT));
        CHECK_EQUAL(3U, nic.count_);
        CHECK_EQUAL(0U, statistics.value(Counter::TRANSMIT_FAILURES));
    }

    TEST(SharedOutputTests, AFullDeviceIsToldApartFromOneThatFails)
    {
        const ethernet_frame frame = Datagram(REMOTE).to_frame({.source_ = OUR_MAC, .destination_ = PEER_MAC});

        nic.count_ = RecordingInterface::CAPACITY;
        CheckSent(SendCode::BUSY, Transmit(frame));

        nic.link_up_ = false;
        CheckSent(SendCode::NOT_SENT, Transmit(frame));

        CHECK_EQUAL(2U, statistics.value(Counter::TRANSMIT_FAILURES));
        CHECK_EQUAL(0U, statistics.value(Counter::IP_SENT));
    }

    TEST(SharedOutputTests, APathCarriesNoMoreThanItsLink)
    {
        CHECK_EQUAL(1500U, shared.path_mtu(0, IPV6_REMOTE, 1500));

        shared.paths_.learn(0, IPV6_REMOTE, {.next_hop_mtu_ = 1400, .refused_length_ = 1500}, At(0));
        CHECK_EQUAL(1400U, shared.path_mtu(0, IPV6_REMOTE, 1500));
        CHECK_EQUAL(1300U, shared.path_mtu(0, IPV6_REMOTE, 1300));
        CHECK_EQUAL(1500U, shared.path_mtu(1, IPV6_REMOTE, 1500));
        CHECK_EQUAL(1500U, shared.path_mtu(0, REMOTE, 1500));
    }

    TEST(SharedOutputTests, ForgettingALinkLeavesItsOtherFamilyAlone)
    {
        for (const ip_address &destination : {REMOTE, IPV6_REMOTE})
        {
            shared.held_.hold(ip_route_test_access::make(0, destination), Datagram(destination), At(0), OWNER);
            shared.routes_.learn(0, destination, destination.is_ipv4() ? ROUTER : IPV6_ROUTER, At(0));
            shared.paths_.learn(0, destination, {.next_hop_mtu_ = 1400, .refused_length_ = 1500}, At(0));
        }

        shared.forget_link(0, ip_family::IPV4);

        CHECK_EQUAL(1U, listener.count_);
        CHECK_FALSE(shared.held_.is_empty());
        CHECK_FALSE(shared.routes_.gateway_for(0, REMOTE).has_value());
        CHECK_FALSE(shared.paths_.mtu_for(0, REMOTE).has_value());
        CHECK_TRUE(shared.routes_.gateway_for(0, IPV6_REMOTE).has_value());
        CHECK_TRUE(shared.paths_.mtu_for(0, IPV6_REMOTE).has_value());

        shared.forget_link(0, ip_family::IPV6);

        CHECK_TRUE(shared.held_.is_empty());
        CHECK_FALSE(shared.routes_.gateway_for(0, IPV6_REMOTE).has_value());
        CHECK_FALSE(shared.paths_.mtu_for(0, IPV6_REMOTE).has_value());
    }

    TEST(SharedOutputTests, EachThingExpiresAtItsOwnTime)
    {
        CHECK_EQUAL(NO_DEADLINE, shared.next_deadline());

        shared.routes_.learn(0, REMOTE, ROUTER, At(20));
        CHECK_EQUAL(At(20) + route_cache::LIFETIME, shared.next_deadline());

        shared.paths_.learn(0, REMOTE, {.next_hop_mtu_ = 1400, .refused_length_ = 1500}, At(10));
        CHECK_EQUAL(At(10) + path_mtu_cache::LIFETIME, shared.next_deadline());

        shared.held_.hold(ip_route_test_access::make(0, REMOTE), Datagram(REMOTE), At(0), OWNER);
        CHECK_EQUAL(At(0) + held_datagrams::HOLD_TIME, shared.next_deadline());

        shared.poll(At(0) + held_datagrams::HOLD_TIME);
        CHECK_TRUE(shared.held_.is_empty());

        shared.poll(At(10) + path_mtu_cache::LIFETIME);
        CHECK_FALSE(shared.paths_.mtu_for(0, REMOTE).has_value());
        CHECK_TRUE(shared.routes_.gateway_for(0, REMOTE).has_value());

        shared.poll(At(20) + route_cache::LIFETIME);
        CHECK_EQUAL(NO_DEADLINE, shared.next_deadline());
    }
} // namespace
