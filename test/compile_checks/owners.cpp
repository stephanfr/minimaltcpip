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

void use_owners(minimaltcpip::network_stack &stack, minimaltcpip::udp_socket &socket, minimaltcpip::lookup &resolving,
                minimaltcpip::echo &pinging)
{
    (void)stack;
    (void)socket.port();
    (void)resolving.status();
    (void)pinging.status();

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
}
