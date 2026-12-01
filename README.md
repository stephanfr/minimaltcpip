# minimaltcpip

A minimal TCP/IP stack for bare-metal C++.  It depends on no operating system: its caller gives it network
interfaces, frames, the time and a random seed, and serialises every call.

## Using the library

Put `include` on the include path, and include only `minimaltcpip.h`.  Everything is in namespace `minimaltcpip`, and
`network_stack` is where to start:

```cpp
#include <minimaltcpip.h>

minimaltcpip::network_stack stack;      //  some 50 KB: give it static storage, never a task stack
```

The headers `minimaltcpip.h` doesn't include are internal.  `network_stack.h` needs some of them for its data members,
so their names are visible too, but only the library may use them.

## How it works

`network_stack` (`include/network_stack.h`) is the stack.  A received frame goes through three parts:

- **`frame_classifier`** decides what to do with it from the frame and the addresses in use.  It changes nothing, so
  it can be tested by itself.
- **`network_stack::execute()`** does what was decided: it answers, reassembles, observes or dispatches.
- **`frame_dispatcher`** finds the control block that owns the packet's port or echo identifier.

Everything the stack sends goes out through **`ipv4_output`**.  It chooses the route, and holds a datagram while ARP
resolves its next hop.  It reads the stack's `ipv4_links`, which only the stack changes, so it can be tested by itself
too.

A control block (`icmp_echo`, `dns_lookup` or `udp_socket`) meets the `control_block` concept in
`include/control_block.h`.  Each call to one returns a `step`: the counters to add to and anything that
completed.  `network_stack::take_completion()` reports what completed, so a caller can wake only the task waiting for
it.

## Testing

Run the tests with `make test`, and with the address and undefined-behavior sanitizers with `make asan`.
