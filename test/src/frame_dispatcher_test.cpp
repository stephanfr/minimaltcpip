// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "frame_dispatcher.h"

#include <stdint.h>

namespace
{
    using namespace minimaltcpip;

    using BindCode = frame_dispatcher::bind_result_code;

    constexpr control_block_id SOCKET = {.kind_ = control_block_kind::UDP_SOCKET, .slot_ = 1, .generation_ = 3};
    constexpr control_block_id LOOKUP = {.kind_ = control_block_kind::LOOKUP, .slot_ = 1, .generation_ = 3};
    constexpr control_block_id BINDING = {.kind_ = control_block_kind::BINDING, .slot_ = 0, .generation_ = 1};
    constexpr udp_port PORT(5000);
    constexpr udp_port RESERVED_PORT(68);

    //  Two connections on port 80, from two ports of one peer.

    const tcp_endpoints CONNECTION = {.local_ = {.ip_address_ = ipv4_address(10, 0, 2, 15), .port_ = tcp_port(80)},
                                      .remote_ = {.ip_address_ = ipv4_address(10, 0, 2, 2), .port_ = tcp_port(40000)}};
    const tcp_endpoints OTHER_CONNECTION = {.local_ = CONNECTION.local_, .remote_ = {.ip_address_ = ipv4_address(10, 0, 2, 2), .port_ = tcp_port(40001)}};

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(FrameDispatcherTests)
    {
        frame_dispatcher dispatcher;

        void CheckBind(BindCode expected, const dispatch_key &key, control_block_id owner)
        {
            CHECK_EQUAL(static_cast<int>(expected), static_cast<int>(dispatcher.bind(key, owner).result_code()));
        }

        void CheckOwner(control_block_id expected, const dispatch_key &key)
        {
            const frame_dispatcher::find_result found = dispatcher.find(key);

            CHECK_TRUE(found.has_value());
            CHECK_TRUE(*found == expected);
        }
    };
#pragma GCC diagnostic pop

    TEST(FrameDispatcherTests, KeysNameTheirProtocolLocalValueAndInterface)
    {
        const dispatch_key udp = dispatch_key::for_udp(PORT, interface_set::only(2));
        const dispatch_key echo = dispatch_key::for_echo(PORT.value());

        CHECK_EQUAL(ipv4_header::PROTOCOL_UDP, udp.protocol_);
        CHECK_EQUAL(PORT.value(), udp.local_);
        CHECK_TRUE(udp.interfaces_ == interface_set::only(2));
        CHECK_EQUAL(ipv4_header::PROTOCOL_ICMP, echo.protocol_);
        CHECK_TRUE(echo.interfaces_.is_every());

        CHECK_TRUE(udp == dispatch_key::for_udp(PORT, interface_set::only(2)));
        CHECK_FALSE(udp == dispatch_key::for_udp(PORT, interface_set::only(1)));
        CHECK_FALSE(udp == dispatch_key::for_udp(PORT));
        CHECK_FALSE(echo == dispatch_key::for_udp(PORT));
    }

    TEST(FrameDispatcherTests, AKeyForAnyInterfaceIsFoundOnEachByItsProtocolAndLocalValue)
    {
        CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(PORT), SOCKET);

        CheckOwner(SOCKET, dispatch_key::for_udp(PORT));
        CheckOwner(SOCKET, dispatch_key::for_udp(PORT, interface_set::only(0)));
        CheckOwner(SOCKET, dispatch_key::for_udp(PORT, interface_set::only(3)));

        CHECK_FALSE(dispatcher.find(dispatch_key::for_udp(udp_port(PORT.value() + 1), interface_set::only(0))).has_value());
        CHECK_FALSE(dispatcher.find(dispatch_key::for_echo(PORT.value(), interface_set::only(0))).has_value());
    }

    TEST(FrameDispatcherTests, AKeyForOneInterfaceIsFoundOnlyOnIt)
    {
        CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(PORT, interface_set::only(1)), SOCKET);

        CheckOwner(SOCKET, dispatch_key::for_udp(PORT, interface_set::only(1)));
        CHECK_FALSE(dispatcher.find(dispatch_key::for_udp(PORT, interface_set::only(0))).has_value());
        CHECK_FALSE(dispatcher.find(dispatch_key::for_udp(PORT, interface_set())).has_value());
    }

    TEST(FrameDispatcherTests, KeysOnDisjointInterfacesShareALocalValue)
    {
        const interface_set first_two = interface_set::only(0).with(1);

        CheckBind(BindCode::SUCCESS, dispatch_key::for_tcp_listener(tcp_port(80), first_two), SOCKET);
        CheckBind(BindCode::IN_USE, dispatch_key::for_tcp_listener(tcp_port(80), interface_set::only(1).with(2)), LOOKUP);
        CheckBind(BindCode::IN_USE, dispatch_key::for_tcp_listener(tcp_port(80)), LOOKUP);
        CheckBind(BindCode::SUCCESS, dispatch_key::for_tcp_listener(tcp_port(80), interface_set::only(2).with(3)), LOOKUP);

        CheckOwner(SOCKET, dispatch_key::for_tcp_listener(tcp_port(80), interface_set::only(0)));
        CheckOwner(SOCKET, dispatch_key::for_tcp_listener(tcp_port(80), interface_set::only(1)));
        CheckOwner(LOOKUP, dispatch_key::for_tcp_listener(tcp_port(80), interface_set::only(3)));
    }

    TEST(FrameDispatcherTests, TheKeyForTheFewestInterfacesWins)
    {
        CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(RESERVED_PORT), control_block_id());
        CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(RESERVED_PORT, interface_set::only(0).with(1)), SOCKET);

        CheckOwner(SOCKET, dispatch_key::for_udp(RESERVED_PORT, interface_set::only(1)));
        CheckOwner(control_block_id(), dispatch_key::for_udp(RESERVED_PORT, interface_set::only(2)));
    }

    TEST(FrameDispatcherTests, ADetachedInterfaceLeavesEveryKeyButOnesForAll)
    {
        CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(PORT, interface_set::only(0).with(1)), SOCKET);
        CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(udp_port(PORT.value() + 1)), LOOKUP);

        dispatcher.forget_interface(1);

        CheckOwner(SOCKET, dispatch_key::for_udp(PORT, interface_set::only(0)));
        CHECK_FALSE(dispatcher.find(dispatch_key::for_udp(PORT, interface_set::only(1))).has_value());
        CheckOwner(LOOKUP, dispatch_key::for_udp(udp_port(PORT.value() + 1), interface_set::only(1)));

        //  Another key may then take the place on that interface.

        CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(PORT, interface_set::only(1)), BINDING);
        CHECK_EQUAL(3, dispatcher.size());
    }

    TEST(FrameDispatcherTests, OverlappingKeysAreInUse)
    {
        CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(PORT), SOCKET);
        CheckBind(BindCode::IN_USE, dispatch_key::for_udp(PORT), LOOKUP);
        CheckBind(BindCode::IN_USE, dispatch_key::for_udp(PORT, interface_set::only(1)), LOOKUP);

        CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(udp_port(PORT.value() + 1), interface_set::only(1)), SOCKET);
        CheckBind(BindCode::IN_USE, dispatch_key::for_udp(udp_port(PORT.value() + 1), interface_set::only(1)), LOOKUP);
        CheckBind(BindCode::IN_USE, dispatch_key::for_udp(udp_port(PORT.value() + 1)), LOOKUP);

        //  Another interface, or another protocol, doesn't overlap.

        CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(udp_port(PORT.value() + 1), interface_set::only(2)), LOOKUP);
        CheckBind(BindCode::SUCCESS, dispatch_key::for_echo(PORT.value()), LOOKUP);

        CheckOwner(SOCKET, dispatch_key::for_udp(PORT, interface_set::only(1)));
        CheckOwner(SOCKET, dispatch_key::for_udp(udp_port(PORT.value() + 1), interface_set::only(1)));
        CheckOwner(LOOKUP, dispatch_key::for_udp(udp_port(PORT.value() + 1), interface_set::only(2)));
        CHECK_EQUAL(4, dispatcher.size());
    }

    TEST(FrameDispatcherTests, AnInterfacesKeyWinsOverAReservedOneOnThatInterfaceAlone)
    {
        CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(RESERVED_PORT), control_block_id());
        CheckBind(BindCode::IN_USE, dispatch_key::for_udp(RESERVED_PORT), SOCKET);
        CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(RESERVED_PORT, interface_set::only(1)), BINDING);
        CheckBind(BindCode::IN_USE, dispatch_key::for_udp(RESERVED_PORT, interface_set::only(1)), SOCKET);

        CheckOwner(BINDING, dispatch_key::for_udp(RESERVED_PORT, interface_set::only(1)));
        CheckOwner(control_block_id(), dispatch_key::for_udp(RESERVED_PORT, interface_set::only(0)));

        dispatcher.unbind(BINDING);
        CheckOwner(control_block_id(), dispatch_key::for_udp(RESERVED_PORT, interface_set::only(1)));
    }

    TEST(FrameDispatcherTests, AnInterfacesKeyWinsWhicheverEntryComesFirst)
    {
        //  The reserved key takes the first entry, or one after the interface's that a freed key left behind.

        CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(PORT), SOCKET);
        CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(RESERVED_PORT), control_block_id());
        dispatcher.unbind(SOCKET);
        CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(RESERVED_PORT, interface_set::only(1)), BINDING);

        CheckOwner(BINDING, dispatch_key::for_udp(RESERVED_PORT, interface_set::only(1)));
        CheckOwner(control_block_id(), dispatch_key::for_udp(RESERVED_PORT, interface_set::only(0)));
    }

    TEST(FrameDispatcherTests, UnbindRemovesEveryKeyOfThatOwnerAndNoOther)
    {
        control_block_id successor = SOCKET;

        successor.generation_++;

        CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(PORT), SOCKET);
        CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(udp_port(PORT.value() + 1)), SOCKET);
        CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(udp_port(PORT.value() + 2)), LOOKUP);
        CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(udp_port(PORT.value() + 3)), successor);

        dispatcher.unbind(SOCKET);

        CHECK_FALSE(dispatcher.find(dispatch_key::for_udp(PORT)).has_value());
        CHECK_FALSE(dispatcher.find(dispatch_key::for_udp(udp_port(PORT.value() + 1))).has_value());
        CheckOwner(LOOKUP, dispatch_key::for_udp(udp_port(PORT.value() + 2)));
        CheckOwner(successor, dispatch_key::for_udp(udp_port(PORT.value() + 3)));
        CHECK_EQUAL(2, dispatcher.size());

        //  A freed key can be bound again.

        CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(PORT), LOOKUP);
    }

    TEST(FrameDispatcherTests, AReservedKeyCannotBeUnbound)
    {
        CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(RESERVED_PORT), control_block_id());
        dispatcher.unbind(control_block_id());

        CheckOwner(control_block_id(), dispatch_key::for_udp(RESERVED_PORT));
        CHECK_EQUAL(1, dispatcher.size());
    }

    TEST(FrameDispatcherTests, UnbindingAKeyRemovesOnlyTheEntryBoundWithIt)
    {
        CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(RESERVED_PORT), control_block_id());
        CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(RESERVED_PORT, interface_set::only(0)), BINDING);
        CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(PORT, interface_set::only(0)), BINDING);
        CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(PORT, interface_set::only(1)), SOCKET);

        dispatcher.unbind(dispatch_key::for_udp(PORT, interface_set::only(0).with(1)));
        dispatcher.unbind(dispatch_key::for_udp(udp_port(PORT.value() + 1), interface_set::only(0)));
        CHECK_EQUAL(4, dispatcher.size());

        dispatcher.unbind(dispatch_key::for_udp(RESERVED_PORT, interface_set::only(0)));
        CheckOwner(control_block_id(), dispatch_key::for_udp(RESERVED_PORT, interface_set::only(0)));
        CheckOwner(BINDING, dispatch_key::for_udp(PORT, interface_set::only(0)));
        CheckOwner(SOCKET, dispatch_key::for_udp(PORT, interface_set::only(1)));

        dispatcher.unbind(dispatch_key::for_udp(RESERVED_PORT));
        CHECK_FALSE(dispatcher.find(dispatch_key::for_udp(RESERVED_PORT, interface_set::only(0))).has_value());
        CHECK_EQUAL(2, dispatcher.size());
    }

    TEST(FrameDispatcherTests, InUseMatchesWhatBindWouldRefuseOnTheKeysInterfaces)
    {
        CHECK_FALSE(dispatcher.in_use(dispatch_key::for_udp(PORT)));

        CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(RESERVED_PORT), control_block_id());
        CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(PORT, interface_set::only(1)), SOCKET);

        CHECK_TRUE(dispatcher.in_use(dispatch_key::for_udp(RESERVED_PORT)));
        CHECK_TRUE(dispatcher.in_use(dispatch_key::for_udp(PORT)));
        CHECK_TRUE(dispatcher.in_use(dispatch_key::for_udp(PORT, interface_set::only(1).with(2))));
        CHECK_FALSE(dispatcher.in_use(dispatch_key::for_udp(PORT, interface_set::only(2))));
        CHECK_FALSE(dispatcher.in_use(dispatch_key::for_echo(PORT.value())));
        CHECK_FALSE(dispatcher.in_use(dispatch_key::for_udp(udp_port(PORT.value() + 1))));

        dispatcher.unbind(SOCKET);
        CHECK_FALSE(dispatcher.in_use(dispatch_key::for_udp(PORT)));
    }

    TEST(FrameDispatcherTests, EveryEntryCanBeUsedThenItIsFull)
    {
        CHECK_EQUAL(0, dispatcher.size());

        for (uint16_t i = 0; i < frame_dispatcher::ENTRIES; i++)
        {
            CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(udp_port(static_cast<uint16_t>(PORT.value() + i))), SOCKET);
        }

        CHECK_EQUAL(frame_dispatcher::ENTRIES, dispatcher.size());
        CheckBind(BindCode::FULL, dispatch_key::for_echo(1), LOOKUP);

        //  A key in use is reported even when the table is full.

        CheckBind(BindCode::IN_USE, dispatch_key::for_udp(PORT), LOOKUP);
    }

    TEST(FrameDispatcherTests, TcpKeysNameAConnectionOrAListenersPort)
    {
        const dispatch_key connection = dispatch_key::for_tcp(CONNECTION, interface_set::only(1));
        const dispatch_key listener = dispatch_key::for_tcp_listener(tcp_port(80));

        CHECK_EQUAL(ipv4_header::PROTOCOL_TCP, connection.protocol_);
        CHECK_EQUAL(80, connection.local_);
        CHECK_TRUE(connection.interfaces_ == interface_set::only(1));
        CHECK_TRUE(*connection.connection_ == CONNECTION);
        CHECK_EQUAL(ipv4_header::PROTOCOL_TCP, listener.protocol_);
        CHECK_EQUAL(80, listener.local_);
        CHECK_TRUE(listener.interfaces_.is_every());
        CHECK_FALSE(listener.connection_.has_value());

        CHECK_FALSE(dispatch_key::for_tcp(CONNECTION) == dispatch_key::for_tcp(OTHER_CONNECTION));
        CHECK_FALSE(dispatch_key::for_tcp(CONNECTION) == listener);
        CHECK_FALSE(listener == dispatch_key::for_udp(udp_port(80)));
    }

    TEST(FrameDispatcherTests, ASegmentFindsItsConnectionBeforeItsListener)
    {
        //  Whichever was bound first.

        CheckBind(BindCode::SUCCESS, dispatch_key::for_tcp(CONNECTION), SOCKET);
        CheckBind(BindCode::SUCCESS, dispatch_key::for_tcp_listener(tcp_port(80)), LOOKUP);
        CheckBind(BindCode::SUCCESS, dispatch_key::for_tcp(OTHER_CONNECTION), BINDING);

        CheckOwner(SOCKET, dispatch_key::for_tcp(CONNECTION, interface_set::only(0)));
        CheckOwner(BINDING, dispatch_key::for_tcp(OTHER_CONNECTION, interface_set::only(0)));

        dispatcher.unbind(BINDING);
        CheckOwner(LOOKUP, dispatch_key::for_tcp(OTHER_CONNECTION, interface_set::only(0)));

        dispatcher.unbind(LOOKUP);
        CHECK_FALSE(dispatcher.find(dispatch_key::for_tcp(OTHER_CONNECTION, interface_set::only(0))).has_value());
        CheckOwner(SOCKET, dispatch_key::for_tcp(CONNECTION, interface_set::only(0)));
    }

    TEST(FrameDispatcherTests, TheSameAddressesOnAnotherInterfaceAreAnotherConnection)
    {
        CheckBind(BindCode::SUCCESS, dispatch_key::for_tcp(CONNECTION, interface_set::only(0)), SOCKET);
        CheckBind(BindCode::SUCCESS, dispatch_key::for_tcp_listener(tcp_port(80)), LOOKUP);
        CheckOwner(LOOKUP, dispatch_key::for_tcp(CONNECTION, interface_set::only(1)));

        CheckBind(BindCode::SUCCESS, dispatch_key::for_tcp(CONNECTION, interface_set::only(1)), BINDING);
        CheckOwner(SOCKET, dispatch_key::for_tcp(CONNECTION, interface_set::only(0)));
        CheckOwner(BINDING, dispatch_key::for_tcp(CONNECTION, interface_set::only(1)));

        CheckBind(BindCode::IN_USE, dispatch_key::for_tcp(CONNECTION, interface_set::only(1)), LOOKUP);
    }

    TEST(FrameDispatcherTests, AListenersPortTakesBothFamiliesAndConnectionsAreToldApart)
    {
        const tcp_endpoints ipv6 = {.local_ = {.ip_address_ = *ip_address::from_string("::ffff:10.0.2.15"), .port_ = CONNECTION.local_.port_},
                                    .remote_ = {.ip_address_ = *ip_address::from_string("::ffff:10.0.2.2"), .port_ = CONNECTION.remote_.port_}};

        CheckBind(BindCode::SUCCESS, dispatch_key::for_tcp_listener(tcp_port(80)), LOOKUP);
        CheckBind(BindCode::SUCCESS, dispatch_key::for_tcp(CONNECTION), SOCKET);

        CheckOwner(SOCKET, dispatch_key::for_tcp(CONNECTION, interface_set::only(0)));
        CheckOwner(LOOKUP, dispatch_key::for_tcp(ipv6, interface_set::only(0)));

        CheckBind(BindCode::SUCCESS, dispatch_key::for_tcp(ipv6), BINDING);
        CheckOwner(BINDING, dispatch_key::for_tcp(ipv6, interface_set::only(0)));
        CheckOwner(SOCKET, dispatch_key::for_tcp(CONNECTION, interface_set::only(0)));
    }

    TEST(FrameDispatcherTests, AListenerSharesItsPortWithConnectionsButNotWithAnotherListener)
    {
        CheckBind(BindCode::SUCCESS, dispatch_key::for_tcp_listener(tcp_port(80)), LOOKUP);
        CheckBind(BindCode::SUCCESS, dispatch_key::for_tcp(CONNECTION), SOCKET);
        CheckBind(BindCode::SUCCESS, dispatch_key::for_tcp(OTHER_CONNECTION), BINDING);
        CheckBind(BindCode::SUCCESS, dispatch_key::for_udp(udp_port(80)), SOCKET);

        CheckBind(BindCode::IN_USE, dispatch_key::for_tcp(CONNECTION), LOOKUP);
        CheckBind(BindCode::IN_USE, dispatch_key::for_tcp_listener(tcp_port(80)), SOCKET);
        CHECK_EQUAL(4, dispatcher.size());
    }

    TEST(FrameDispatcherTests, InUseTellsAConnectionFromAListener)
    {
        CheckBind(BindCode::SUCCESS, dispatch_key::for_tcp(CONNECTION), SOCKET);

        CHECK_TRUE(dispatcher.in_use(dispatch_key::for_tcp(CONNECTION)));
        CHECK_FALSE(dispatcher.in_use(dispatch_key::for_tcp(OTHER_CONNECTION)));
        CHECK_FALSE(dispatcher.in_use(dispatch_key::for_tcp_listener(tcp_port(80))));

        CheckBind(BindCode::SUCCESS, dispatch_key::for_tcp_listener(tcp_port(80)), LOOKUP);
        CHECK_TRUE(dispatcher.in_use(dispatch_key::for_tcp_listener(tcp_port(80))));

        dispatcher.unbind(SOCKET);
        CHECK_FALSE(dispatcher.in_use(dispatch_key::for_tcp(CONNECTION)));
        CHECK_TRUE(dispatcher.in_use(dispatch_key::for_tcp_listener(tcp_port(80))));
    }

    TEST(FrameDispatcherTests, EveryResultCodeHasItsName)
    {
        CHECK_TRUE(frame_dispatcher::to_string(BindCode::SUCCESS) == minstd::string_view("success"));
        CHECK_TRUE(frame_dispatcher::to_string(BindCode::IN_USE) == minstd::string_view("in use"));
        CHECK_TRUE(frame_dispatcher::to_string(BindCode::FULL) == minstd::string_view("full"));
    }
} // namespace
