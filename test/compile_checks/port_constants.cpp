// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//  A port constant outside 0-65535 doesn't compile.

#include "port_number.h"

void make_ports()
{
    (void)minimaltcpip::udp_port(0);
    (void)minimaltcpip::udp_port(65535);
    (void)minimaltcpip::tcp_port(65535);

#if CASE == 1   //  expect: port_out_of_range
    (void)minimaltcpip::udp_port(65536);
#endif
#if CASE == 2   //  expect: port_out_of_range
    (void)minimaltcpip::udp_port(-1);
#endif
#if CASE == 3   //  expect: port_out_of_range
    (void)minimaltcpip::tcp_port(65536);
#endif
}
