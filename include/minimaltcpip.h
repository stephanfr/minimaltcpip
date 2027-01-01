// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

//  The library's public header: include this one, and start with minimaltcpip::network_stack.
//
//      A header not included here is internal.  network_stack.h needs some of those for its data members, so their
//      names are visible too, but only the library may use them.

//  The stack, its interfaces and its limits

#include "interface_configuration.h"
#include "link_device.h"
#include "network_interface.h"
#include "interface_group.h"
#include "network_stack.h"
#include "network_stack_limits.h"
#include "stack_platform.h"
#include "stack_counters.h"
#include "stack_key.h"
#include "stack_state.h"
#include "stack_time.h"

//  Addresses, ports and bytes

#include "ip_address.h"
#include "ipv4_address.h"
#include "ipv6_address.h"
#include "mac_address.h"
#include "net_bytes.h"
#include "port_number.h"

//  What the stack's calls take, return and report

#include "address_claim.h"
#include "completion_signals.h"
#include "control_block.h"
#include "dhcp.h"
#include "dhcpv6.h"
#include "dns.h"
#include "dns_lookup.h"
#include "icmp_echo.h"
#include "ipv6_interface.h"
#include "stack_owners.h"
#include "udp_socket_block.h"

//  The packets in an interface's frames

#include "arp.h"
#include "ethernet.h"
#include "icmp.h"
#include "icmpv6.h"
#include "ip_datagram.h"
#include "ip_endpoints.h"
#include "ip_packet.h"
#include "ipv4.h"
#include "ipv6.h"
#include "mld_messages.h"
#include "neighbour_messages.h"
#include "tcp.h"
#include "udp.h"
