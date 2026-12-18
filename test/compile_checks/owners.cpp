// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//  Only a stack makes an owner, and an owner can't be copied, so none can reach another stack's control block or close
//      one twice.  One left unused closes at once, so that is an error with -Werror=unused-result.

#include "minimaltcpip.h"

#include <utility>

minimaltcpip::udp_socket opened(minimaltcpip::network_stack &stack)
{
    return minstd::move(*stack.open_udp(minimaltcpip::udp_port()));
}

minimaltcpip::attached_interface attached(minimaltcpip::network_stack &stack, minimaltcpip::network_interface &interface)
{
    return minstd::move(*stack.attach(interface));
}

minimaltcpip::tcp_connection connected(minimaltcpip::network_stack &stack)
{
    return minstd::move(*stack.connect_tcp({.ip_address_ = minimaltcpip::ipv4_address(10, 0, 2, 2), .port_ = minimaltcpip::tcp_port(80)}, {},
                                           minimaltcpip::stack_time()));
}

minimaltcpip::tcp_listener listening(minimaltcpip::network_stack &stack)
{
    return minstd::move(*stack.listen_tcp(minimaltcpip::tcp_port(80), {}));
}

void use_owners(minimaltcpip::network_stack &stack, minimaltcpip::udp_socket &socket, minimaltcpip::lookup &resolving,
                minimaltcpip::echo &pinging, minimaltcpip::attached_interface &attachment, minimaltcpip::network_interface &interface,
                minimaltcpip::tcp_connection &connection, minimaltcpip::tcp_listener &listener)
{
    (void)connection.status();
    (void)listener.port();
    (void)stack;
    (void)socket.port();
    (void)resolving.status();
    (void)pinging.status();
    (void)attachment.configuration();
    (void)interface;

#if CASE == 1   //  expect: is private within this context
    minimaltcpip::udp_socket made(stack, socket.id(), socket.port());
#endif
#if CASE == 2   //  expect: use of deleted function
    minimaltcpip::udp_socket copy(socket);
#endif
#if CASE == 3   //  expect: use of deleted function
    minimaltcpip::udp_socket &same = socket;

    socket = same;
#endif
#if CASE == 4   //  expect: ignoring returned value of type 'minimaltcpip::udp_socket'
    opened(stack);
#endif
#if CASE == 5   //  expect: is private within this context
    minimaltcpip::lookup made(stack, resolving.id());
#endif
#if CASE == 6   //  expect: use of deleted function
    minimaltcpip::lookup copy(resolving);
#endif
#if CASE == 7   //  expect: is private within this context
    minimaltcpip::echo made(stack, pinging.id());
#endif
#if CASE == 8   //  expect: use of deleted function
    minimaltcpip::echo copy(pinging);
#endif
#if CASE == 9   //  expect: is private within this context
    minimaltcpip::attached_interface made(stack, attachment.id());
#endif
#if CASE == 10  //  expect: use of deleted function
    minimaltcpip::attached_interface copy(attachment);
#endif
#if CASE == 11  //  expect: ignoring returned value of type 'minimaltcpip::attached_interface'
    attached(stack, interface);
#endif
#if CASE == 12  //  expect: is private within this context
    minimaltcpip::tcp_connection made(stack, connection.id());
#endif
#if CASE == 13  //  expect: use of deleted function
    minimaltcpip::tcp_connection copy(connection);
#endif
#if CASE == 14  //  expect: ignoring returned value of type 'minimaltcpip::tcp_connection'
    connected(stack);
#endif
#if CASE == 15  //  expect: is private within this context
    minimaltcpip::tcp_listener made(stack, listener.id(), listener.port());
#endif
#if CASE == 16  //  expect: use of deleted function
    minimaltcpip::tcp_listener copy(listener);
#endif
#if CASE == 17  //  expect: ignoring returned value of type 'minimaltcpip::tcp_listener'
    listening(stack);
#endif
}
