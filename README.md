# minimaltcpip

A minimal IPv4 and IPv6 stack for bare-metal C++: Ethernet, ARP, IPv4 and IPv6 with reassembly, Neighbour Discovery and
SLAAC, ICMP echo, UDP, TCP, DHCP and DHCPv6 clients for each interface, and a DNS resolver.  It depends on no operating
system.  Its caller gives it memory, a random key, network interfaces and a `stack_platform`: the OS's mutex, wait
queues and clock.  Any task may call it, and it takes its own lock.

- [Building](#building)
- [The rules](#the-rules)
- [Starting a stack](#starting-a-stack)
- [The platform](#the-platform)
- [The network loop](#the-network-loop)
- [Completions](#completions)
- [Interface groups](#interface-groups)
- [Lookups, sockets and echoes](#lookups-sockets-and-echoes)
- [TCP](#tcp)
- [Limits](#limits)
- [How it works](#how-it-works)
- [Testing](#testing)

## Building

The library is C++20 with no exceptions, no RTTI and no standard library: `minimalclib`, `minimalstdio` and
`minimalstdlib` stand in for it, beside it in `deps/`.

- `make` builds `lib/aarch64/libminimaltcpip.a` for AArch64 with the Arm GNU Toolchain 15.2.
- `make native` builds `lib/x64/libminimaltcpip.a` for the host (`lib/arm64` on an Arm host).

Put `include` on the include path, and include only `minimaltcpip.h`.  Everything is in namespace `minimaltcpip`, and
`network_stack` is where to start.  The examples below are written as if after `using namespace minimaltcpip;`.  Headers
that `minimaltcpip.h` doesn't include are internal.  `network_stack.h` needs some of them for its data members, so their
names are visible too, but only the library may use them.

Every fallible call returns a result from minimalstdlib's `<result>`, marked `[[nodiscard]]`, with a code enum whose
first value is `SUCCESS`.  Reading a failed result's value calls the hook set with `minstd::set_failure_hook()` and
then fails, so test the result first.  `network_stack::to_string()` names the stack's codes and states.

## The rules

**Any task may call it.**  The stack takes its own lock, from the `stack_platform` given to `create()`, for each call
that needs it, and lets go before it returns, so no caller ever holds it.  The same goes for every owner it gave out
(`attached_interface`, `udp_socket`, `lookup`, `echo`, `tcp_connection`, `tcp_listener`).  Some calls never take it,
and are safe from any task or core: the stack's `completions()`, `interface_progress_of()`, `count()` and
`statistics()`, and an owner's `completions()`, `take_events()` and `signal_index()`, the `state()` of an `echo` or
`lookup`, and the `progress()` of a `tcp_connection` or `attached_interface`.  A `tcp_connection`'s `send()` and
`receive()` don't either, for one task sending and one receiving: see [Without the lock](#without-the-lock).  Nor do a
`udp_socket`'s `receive()` and `take_error()`, for one task receiving: see [A UDP client](#a-udp-client).  An
interrupt calls nothing that takes the lock, and the network task never waits on an owner, which only it can complete.

**The time is the platform's.**  The stack reads the `stack_platform`'s monotonic clock, in milliseconds, under its
lock, so no call is given the time.  A wait's deadline is a `stack_time` counted from `stack.now()`, and intervals are
`milliseconds`, so a time and an interval can't be swapped.

**Memory is allocated once.**  `create()` takes two allocations from a `memory_resource`, and nothing after that: the
stack, 93 KB with the default [limits](#limits), and its TCP connections' buffers, by default a 16 KB send buffer and a
16 KB receive buffer for each of its eight connections.  Their sizes are `create()`'s, so one build can give a board
with little memory small ones and another large ones:
`create(resource, key, platform, {.send_ = 65536, .receive_ = 65536})`.  A size no connection could use, a send buffer
of 0 or a receive buffer under twice `MAX_TCP_READ`, is refused, `BAD_BUFFER_SIZES`.  The resource and the platform
must outlive the stack.  Everything else is fixed: see [Limits](#limits).

**Owners close themselves.**  The stack's `attach()`, an [interface group](#interface-groups)'s `open_udp()`,
`start_lookup()`, `start_echo()`, `connect_tcp()` and `listen_tcp()`, and a listener's `accept()` each return a
move-only owner, which holds its slot until it is closed or destroyed, from any task.  Close or destroy every owner
before the stack.

**Interfaces outlive their attachment.**  The stack keeps a reference to an attached interface until its
`attached_interface` is closed.  A `transmit()` is called with the stack's lock held, from any task.

**Frames received are not kept.**  A frame an interface's `receive()` gives is let go once the stack has read it.  An
`attached_interface`'s `neighbours()` is a copy of its ARP cache, and its `ipv6_neighbours()` of its neighbour cache.

**What is received is read where it lies.**  A connection's `receive()` gives a view of its receive buffer, and a
socket's a reference to the datagram in its queue, so neither is copied to the task's stack.  Both are valid until the
next `receive()` on the same owner, or its `close()`: copy what must last longer.  What is being read isn't free yet, so
call `receive()` again, until `EMPTY`, once done with it.  A reader with less room than a view may hold says so,
`receive(most)`, and the next call goes on where that view ended.

**Big values.**  An `ethernet_frame` and a `received_datagram` are each about 1.5 KB, which is a lot to copy onto a
task's stack.  The stack itself builds each frame it sends in its own memory.

## Starting a stack

The key is 32 random bytes.  Everything the stack must keep hard to guess comes from it: DNS ids and ports, DHCP and
DHCPv6 transaction ids, ephemeral ports.  Use a secure source, and new bytes at every start.  `from_bytes()` refuses all
zeros, as from a source that failed.

```cpp
const stack_key::parse_result key = stack_key::from_bytes(random.view());        //  'random': 32 secure bytes

if (!key)
{
    return;
}

network_stack::create_result created = network_stack::create(resource, *key, platform);   //  see below

if (!created)
{
    return;                                                                      //  OUT_OF_MEMORY
}

network_stack &stack = **created;                                                //  'created' owns it
```

An interface is a `network_interface`: a `link_device`, which has a MAC address, an MTU once known, whether its link is
up, a count of the times it came up, and `transmit()`, that can also `receive()` frames and say when it has some.
`attach()` gives back an `attached_interface`, its owner, with no address yet.  Give it a static one or start DHCP:

```cpp
network_stack::attach_result eth0 = stack.attach(eth0_device);
network_stack::attach_result wlan0 = stack.attach(wlan0_device);

if (eth0 && wlan0)
{
    (void)eth0->configure({.ip_address_ = ipv4_address(192, 168, 1, 50),
                           .prefix_length_ = 24,
                           .gateway_ip_address_ = ipv4_address(192, 168, 1, 1),
                           .dns_server_ip_address_ = ipv4_address(192, 168, 1, 1)});

    (void)wlan0->start_dhcp();
}
```

`attach()` is `ALREADY_ATTACHED` for an interface attached already, and `TABLE_FULL` past
`network_stack_limits::MAX_NETWORK_INTERFACES`.  Neither address is used at once.  A static one is used once ARP finds
no other host has it (RFC 5227), up to `address_claim::MAX_CHECK_TIME`, 7 s, later, and a leased one once DHCP has a
lease and ARP has checked it.  Until then the interface's `configuration()` is `NO_ADDRESS`.  Its `ADDRESS_CHANGED`
completion says when that changes, and its `progress()`, which needs no lock, gives its address state.  `configure()`
or `start_dhcp()` again replaces what it had: its address goes out of use at once.

A link that comes up again may be on another network, so its address goes out of use until ARP has checked it again.
The stack notices that by itself.

To give a lease back, call `begin_release()`, then keep running the loop until the interface's `RELEASED` completion.
A DHCP RELEASE is unicast, so it may wait up to `network_stack::MAX_RELEASE_WAIT` for ARP to find the server.  The
interface stays attached, with no address.  Closing the `attached_interface` instead detaches the interface at once
and sends nothing.  A task that must wait for an interface another task may close can watch it by id, without the
owner or the lock: `interface_progress_of(id)` reads detached once it is closed.

IPv6 is off until `start_ipv6()`, and each family is started, changed and stopped without touching the other:

```cpp
(void)wlan0->start_ipv6({});                                                     //  link-local, then what routers say

(void)eth0->start_ipv6({.address_ = *ipv6_address::from_prefix_string("2001:db8:1::50/64"),
                        .gateway_ = *ipv6_address::from_string("fe80::1"),
                        .dns_server_ = *ipv6_address::from_string("2001:db8:1::53")});
```

With no settings, an interface makes a link-local address, then follows what routers advertise: an address from each
prefix that allows one (SLAAC, RFC 4862), and DHCPv6 (RFC 8415) when a router sets the managed flag, or only DNS
servers from it when a router sets just the other-configuration flag.  A static address is used beside those, and a
gateway beside the routers that advertise.  With `autoconfigure_ = false`, advertisements are ignored, so only what was
given is used.  Each address is used only once Neighbour Discovery finds no other host has it, up to two seconds later,
and `ADDRESS_CHANGED` comes each time one is made, comes into use or goes.  `start_ipv6()` is `MTU_TOO_SMALL` on a link
that carries less than 1280 bytes, and `BAD_GATEWAY` for a gateway that is neither link-local nor in the static
address's prefix.

Addresses are made from a secret (RFC 7217), not from the MAC.  Give `identifier_secret_` the same bytes at every start,
from something the board keeps, and an interface has the same addresses on a network after each start.  Without one
they are new each time.  Whoever knows the secret can work them out.

`ipv6()` says how far IPv6 reaches, and lists the addresses, where each came from and its state, the routers, the DNS
server, the routers' flags and the DHCPv6 client's lease.  A router that sets the managed flag on a link where no lease
comes means a DHCPv6 server that doesn't answer:

```cpp
const attached_interface::ipv6_status_result status = eth0->ipv6();

if (status && (status->state_ == ipv6_state::GLOBAL))
{
    for (const ipv6_addresses::entry &address : status->addresses_)
    {
        show(address.prefix_, address.source_, address.state_);
    }
}
```

`stop_ipv6()` turns IPv6 off at once, sending a DHCPv6 RELEASE if there is a lease.  A link that comes up again starts
IPv6 again by itself, and checks every address again.

## The platform

`stack_platform`, in `stack_platform.h`, is what the stack needs from an OS: a mutex, wait queues, a doorbell for the
network task and a clock.  Implement it once for the OS and give it to `create()`:

```cpp
class os_platform final : public stack_platform
{
public:
    void lock() override { mutex_.lock(); }
    void unlock() override { mutex_.unlock(); }

    void wait(uint32_t queue, const wait_condition &condition, milliseconds timeout) override
    {
        queues_[queue].wait([&]() { return condition.ready(); }, timeout);
    }
    void wake_all(uint32_t queue) override { queues_[queue].wake_all(); }

    void ring() override { doorbell_.set(); }
    void sleep(milliseconds timeout) override { doorbell_.wait(timeout); }

    stack_time now() const override { return stack_time(milliseconds(os::monotonic_ms())); }

private:
    os::mutex mutex_;                                                  //  a mutex a task blocks on
    array<os::wait_queue, network_stack::WAIT_QUEUES> queues_;         //  tasks sleep on one until a condition holds
    os::event doorbell_;                                               //  wakes the network task, from an interrupt too
};
```

`wait()` checks the condition under the queue's own lock, so a `wake_all()` after it holds is never missed, and waking
for nothing is harmless.  `ring()` must be safe from an interrupt, since an interface's activity rings it, and a ring
while nobody sleeps is kept for the next `sleep()`.  No timeout is longer than an hour.  The stack never takes the lock
twice, and calls `wait()`, `wake_all()` and `ring()` without it.  `test/src/pthread_platform.h` is one over POSIX
threads.  The atomics the stack's lock-free calls use are 32-bit, so any target with 32-bit atomics will do.

## The network loop

One task runs the stack:

```cpp
for (;;) { stack.run_once(); }
```

`run_once()` is the only way frames and time reach the stack.  It reads each attached interface, runs the timers, then
sleeps until the next is due, an interface has frames, or `IDLE_WAKE` passes.  It lets go of the lock after every
`LOCKED_FRAMES` frames, so no task waits long behind it.  Any call, as it lets go of the lock, wakes the tasks waiting
on the owners it completed something for, and rings the network task if it left the stack something due sooner than
the task meant to look.

It takes frames from each attached `network_interface`'s `receive()`: a driver whose frames arrive elsewhere, in an
interrupt or a ring, queues them there and tells its activity listener, which rings the network task.  For each frame
it answers ARP, Neighbour Discovery and pings, learns from routers' advertisements, answers multicast listener queries,
reassembles fragments, and hands what is for a socket, a lookup, an echo or a DHCP or DHCPv6 client to it, or to a TCP
connection or listener.  Then it runs every timer: ARP and neighbour retries and expiry, datagrams held for either,
address checks, router solicitations, routers' and prefixes' lifetimes, multicast listener reports, releases, DHCP,
DHCPv6 and DNS retries, leases, the redirect and path MTU caches, and TCP's retransmissions, delayed ACKs, window probes
and TIME-WAIT.

## Completions

Lookups and echoes settle by themselves, and datagrams and segments arrive while nobody is reading.  Each event is a
completion for one owner, signalled to it as one of these:

| Event | Meaning |
|---|---|
| `SETTLED` | a lookup or echo reached a final state, or a TCP connection ended |
| `RECEIVED` | a socket has datagrams to read, or a TCP connection has bytes or the peer's FIN |
| `ERROR_REPORTED` | an ICMP error about what a socket or connection sent, or a TCP segment sent `TCP_R1` times |
| `ADDRESS_CHANGED` | an interface's IPv4 address came into or went out of use, or an IPv6 address was made, came into use or went |
| `RELEASED` | an interface's release was sent or given up, so it has no address, or it was closed |
| `CONNECTED` | a TCP connection's handshake finished |
| `SENDABLE` | after a `send()` found too little room, a TCP connection has more, or was shut down |
| `ACCEPTABLE` | a TCP listener has a connection to accept |

There are three ways to hear of them.

**Wait on the owner.**  An owner's `wait()` sleeps until something completes for it and takes the events, as
`take_events()` does.  Each owner has a count of its own, `completions()`, and a platform queue, at its
`signal_index()`, so a completion wakes only the tasks waiting on that owner:

```cpp
const completion_events events = name.wait(stack.now() + milliseconds(5000));   //  empty at the deadline

if (events.contains(completion_event::SETTLED))
{
    report(name.status());
}
```

Another owner of the same slot can move the count, so a waiter may wake for nothing.  `wait_until()` instead calls a
check until it returns true, sleeping on the owner between tries, and is false once the deadline passes.  The check
runs without the lock, so it may call anything: a lookup's `state()`, a connection's `send()` and `receive()` or a
socket's `receive()`, which take no lock, or a `status()`, which does.  The stack publishes the `state()` of an `echo`
or `lookup`, the `progress()` of a `tcp_connection`, its state and ending, and of an `attached_interface`, before it
signals the change, so a check that reads it never misses one, and a task waiting for a lookup, an echo, a datagram,
or a connection to open, close, take more or give more never takes the lock until it is done:

```cpp
const bool settled = name.wait_until(deadline, [&]() { return name.state() != lookup_state::WAITING; });
```

**Wait on the count.**  The stack's `completions()` advances with every completion.  Its `wait_any()` calls a check as
`wait_until()` does, sleeping on the count, for a task waiting on several owners or on an interface watched by id.
Every completion wakes every such waiter.

**Poll.**  A program that never waits reads each owner's `take_events()` after each pass of the loop.

## Interface groups

Lookups, sockets, echoes and connections are opened on an `interface_group`: the interfaces they may use, in order.
`stack.interfaces()` is every attached interface, those attached later too, in the order they took their slots.
`stack.group()` lists some:

```cpp
network_stack::group_result wired = stack.group({*eth0});
network_stack::group_result wired_first = stack.group({*eth0, *wlan0});
network_stack::group_result from_50 = stack.group({{*eth0, ipv4_address(192, 168, 1, 50)}});

if (!wired)
{
    return;                                                                      //  DETACHED
}

network_stack::open_udp_result opened = wired->open_udp(udp_port(5000));
```

What sends picks one member that is up and has an address of the destination's family in use: the one whose subnet holds
the destination, the most specific first and then in member order, else the first with a gateway or, for IPv6, a router.
A group selects; it doesn't spread traffic, and an open connection keeps the member it chose.  A lookup asks a DNS
server through the member that has it.  A socket or a listener receives only what comes in on its members, so sockets on
groups with no member in common can share a port.

A link-local IPv6 address, under `fe80::/10`, is another host's on each link, so only a group with one member that has
IPv6 on can send to one: with more it is `AMBIGUOUS_LINK`, even while the others are down.  Send to one on a group of
that interface alone, as `wired` is.  A `reply()` and a TCP connection keep the link they began on.

A member given an address, of either family, is pinned: it is used only while its interface has that address in use, and
only for that family, and a socket or a listener on it receives nothing while it doesn't.  A member detached later is
left out of the group and of what was opened on it, and an interface attached again in its slot is not the member.
`group()` is `DETACHED` for a member detached already, and `TOO_MANY_MEMBERS` past
`network_stack_limits::MAX_NETWORK_INTERFACES`.  A group is a value that owns nothing: what it opens keeps what it
needs, so it may be dropped at once, but it must not outlive the stack.

## Lookups, sockets and echoes

### A lookup

```cpp
network_stack::start_lookup_result started = stack.interfaces().start_lookup("example.com");

if (started)
{
    lookup &name = *started;

    //  ... after its SETTLED completion:

    const lookup_status status = name.status();

    if (status.state_ == lookup_state::RESOLVED)
    {
        use(status.addresses_.front());
    }

    name.close();
}
```

A lookup asks a DNS server given to `configure()` or `start_ipv6()` before one learned from DHCP, DHCPv6 or a router,
IPv4's before IPv6's, and asks it for an address of each family its group reaches past the link with: with IPv6 off, an
A query alone.  It ends by itself, `TIMED_OUT` after `dns_lookup::ATTEMPTS` queries.  `localhost`, a cached answer, a
bad name and having no server settle it at once, and `localhost` is always `127.0.0.1`.

### A UDP client

```cpp
network_stack::open_udp_result opened = stack.interfaces().open_udp(udp_port());              //  an ephemeral port

if (opened)
{
    udp_socket &socket = *opened;

    const udp_endpoint echo_server = {.ip_address_ = server, .port_ = udp_port(7)};
    const udp_socket::send_result sent = socket.send(echo_server, request.view());

    //  ... after its RECEIVED completion, read until it is empty:

    for (;;)
    {
        const udp_socket::receive_result received = socket.receive();

        if (!received)
        {
            break;                                                               //  EMPTY
        }

        handle(received->source_, received->payload_.view());
    }

    //  ... and after ERROR_REPORTED:

    const udp_socket::error_result error = socket.take_error();

    if (error)
    {
        warn(error->reporter_, error->type_, error->code_);
    }
}
```

`send()` succeeds once the datagram is handed to the interface, or held while ARP or Neighbour Discovery finds the next
hop.  It is `TOO_LONG` past `MAX_UDP_PAYLOAD` or the path's MTU, since the stack sends no fragments.  A socket queues up
to four datagrams and drops the rest.  `RECEIVED` follows a `receive()` that found or left the queue empty, not one that
left others behind, so read until `EMPTY`.  The datagram it gives is valid until the next `receive()` or `close()`.

`receive()` and `take_error()` don't take the stack's lock, so one task may receive while the network task adds to the
queue: the queue is a ring with the stack adding and that task taking, and the latest error a triple buffer.  A socket
has at most one receiving task, and neither call may race `close()`.  `send()`, `reply()` and `close()` take the lock.

`take_error()` gives the latest ICMP or ICMPv6 error about what the socket sent, once.  Its `kind_` names the error for
either family, and its `type_` and `code_` are as they came.  After "fragmentation needed", or "packet too big", its
`path_mtu_` is the largest datagram the stack now sends to that host, for ten minutes.

### A UDP server

A port given to `open_udp()` is that port.  Answer each request with `reply()`.  It sends from the address the request
was sent to, out of the interface it came in on, so a client that asked one of several addresses hears from that one:

```cpp
network_stack::open_udp_result opened = stack.interfaces().open_udp(udp_port(5000));

//  ... for each datagram received:

(void)opened->reply(*received, answer.view());
```

A request sent to a broadcast is answered from the address of the interface it came in on.  `reply()` is `NO_ROUTE`
once that interface is detached or has lost the address.

### An echo

```cpp
const network_stack::echo_request request = {.sequence_ = 1, .payload_length_ = 56};

network_stack::start_echo_result pinged = stack.interfaces().start_echo(host, request, milliseconds(1000));

if (pinged)
{
    echo &ping = *pinged;

    //  ... after its SETTLED completion:

    report(ping.status());                          //  REPLIED, UNREACHABLE, TIMED_OUT, ...: and when it was answered

    ping.close();
}
```

The timeout must be between 1 ms and `MAX_ECHO_TIMEOUT`, 60 s.

## TCP

A connection is a `tcp_connection`, from `connect_tcp()` or from a listener's `accept()`.  Both kinds work the same once
open.  Its completions say when to act:

| Event | Then |
|---|---|
| `CONNECTED` | the handshake finished; only a connection from `connect_tcp()` reports it |
| `RECEIVED` | read until `EMPTY` or `END`: there are bytes, or the peer has finished |
| `SENDABLE` | send what didn't fit |
| `ERROR_REPORTED` | `take_error()`: the connection goes on |
| `SETTLED` | it has ended, and `status().ending_` says how |

### Connecting

```cpp
const tcp_endpoint echo_server = {.ip_address_ = server, .port_ = tcp_port(7)};

network_stack::connect_tcp_result opened = stack.interfaces().connect_tcp(echo_server, {});
```

What is sent before `CONNECTED` waits for the handshake.  A connection refused or never answered is `SETTLED`, ending
`REFUSED`, `UNREACHABLE` or `TIMED_OUT`.  The options are named fields: `give_up_after_` is R2, how long the
connection waits for something new to be acknowledged before it gives up, 100 s by default.  A SYN is sent again for
at least 3 minutes whatever it says.  `no_delay_` turns off Nagle's algorithm.  To connect from one address rather than
the route's, connect on a group whose member is pinned to it: `BAD_LOCAL_ADDRESS` if that address isn't in use.

### Listening

```cpp
network_stack::listen_tcp_result listening = stack.interfaces().listen_tcp(tcp_port(7), {});
```

A listener takes connections to its port on every member of its group.  After its `ACCEPTABLE` completion, accept until
`EMPTY`:

```cpp
for (;;)
{
    tcp_listener::accept_result accepted = listening->accept();

    if (!accepted)
    {
        break;                                                                   //  EMPTY
    }

    serve(minstd::move(*accepted));
}
```

`accept()` hands out connections in the order their handshakes finished, already established, so they report no
`CONNECTED`.  Each one waiting to be accepted holds one of the stack's connections, and closing the listener resets
them.  When every connection is in use, a SYN takes the place of the oldest half-open one, or is dropped, so a flood
of SYNs can't keep out a connection that finishes its handshake.

### Sending

```cpp
while (sent < data.length())
{
    const tcp_connection::send_result queued = connection.send(data.subview(sent));

    if (!queued)
    {
        break;                                                                   //  FULL: wait for SENDABLE
    }

    sent += *queued;
}
```

`send()` copies what fits into the connection's send buffer, 16 KB by default, and says how much, so it may take less
than all.  When none fits it is `FULL`, and `SENDABLE` follows once there is room, or at a `shutdown()`, and `SETTLED`
instead if the connection ends.  It is `CLOSING` after `shutdown()`, and `CLOSED` once the connection has ended.  The
network task sends what is queued the next time it runs.  It waits for a full segment while data is unacknowledged,
unless `no_delay_` is set, and paces what it sends by the peer's window and the congestion window.

### Receiving

```cpp
for (;;)
{
    const tcp_connection::receive_result received = connection.receive();

    if (!received)
    {
        break;                                                                   //  EMPTY: wait for RECEIVED, or END
    }

    handle(*received);
}
```

`receive()` gives the oldest bytes received, up to `MAX_TCP_READ`, 2 KB, where they lie in the connection's buffer.
They are valid until the next `receive()` or `close()`, and only then is their room offered to the peer again.  A read
also stops where the buffer wraps, so it can be short with more to come.  It is `EMPTY` with nothing to
read, and `END` once the peer has finished and everything it sent has been read.  `RECEIVED` follows a `receive()` that
found nothing, not one that left more, so read until `EMPTY`.  Reading makes room, and the network task tells the peer
once the window it knows of would at least double.  It is `CLOSED` once the connection ended in any other way, a reset
for one, and `status().ending_` says which.  Urgent data is read in line: `status().urgent_` is how much to read to
reach the urgent pointer.

### Without the lock

`send()` and `receive()` don't take the stack's lock, so one task may send while another receives and the network task
runs.  Each connection's buffers are rings, with one task adding and one taking at each end, so neither side waits for
the other.  A connection has at most one sending task and one receiving task, and neither call may race `close()`.  A
task waiting to send or receive makes the attempt in `wait_until()`'s check, so a `RECEIVED` or `SENDABLE` between an
attempt and its sleep isn't missed.

A send or receive that leaves the network task something to do, data to send or a window to offer, rings the platform.

### Closing

```cpp
(void)connection.shutdown();                                                     //  a FIN after what is queued

//  ... read until END, then:

connection.close();
```

`shutdown()` sends a FIN after what is queued, and the connection can still read.  `close()`, or destroying the owner,
hands the connection to the stack, which finishes the close alone: it sends what is queued and the FIN, waits for them
to be acknowledged, and, if this end finished first, keeps the connection in TIME-WAIT for 120 s.  Data that arrives
after the owner has gone is lost, so the peer gets a RST, as it does if something received was never read.  It gets one
too if it keeps its window closed and takes nothing more for R2, 100 s unless `connect_tcp()` was given another.
`abort()` ends the connection at once, with a RST if the peer expects more.  It is then `SETTLED`, for another task that
may be waiting on it, as it is after a `shutdown()` in SYN-SENT, before the peer has answered, which ends it too.

### Errors

```cpp
const tcp_connection::error_result error = connection.take_error();

if (error && (error->reason_ == tcp_error_reason::ICMP_ERROR))
{
    warn(error->reporter_, error->type_, error->code_);
}
```

An ICMP error about a segment the connection has in flight is reported, not acted on, except for two.  Protocol or port
unreachable before the handshake finishes ends the connection, `UNREACHABLE`.  Fragmentation needed, or packet too big,
lowers the connection's segment size to the path's.  A segment sent `TCP_R1`, 3, times without an acknowledgment is
reported too, as `RETRANSMITTING`.  The stack then forgets any redirect to that host and asks ARP or Neighbour Discovery
for the next hop again.  `take_error()` gives the latest error once.  A connection gives up only at R2: `SETTLED`,
ending `TIMED_OUT`.

### Long links

A connection moves at most a window each round trip, so over a long link its speed is the smallest of both ends'
buffers divided by the round trip.  The default 16 KB is plenty on a local network, but carries only 1.3 Mbit/s over
100 ms.  Larger buffers, given to `create()`, are all it takes:

| Each buffer | 1 ms | 20 ms | 100 ms |
|---|---|---|---|
| 16 KB | 131 Mbit/s | 6.6 | 1.3 |
| 64 KB | 524 | 26 | 5.2 |
| 256 KB | 2,097 | 105 | 21 |

Those are the most there can be.  In the tests a connection with 256 KB buffers reaches 83% of it over 100 ms.  What
the stack does for such links needs no setting:

- **Window scaling** (RFC 7323) lets a window pass 64 KB.  Every SYN offers it, and it is on if the peer's does too.
- **Selective acknowledgments** (RFC 2018, RFC 6675) tell the sender exactly what is missing, so many losses are
  repaired in one round trip.  With a peer that has none, each loss takes one (RFC 6582).  `TCP_OUT_OF_ORDER_RANGES`
  is how many ranges past a gap a receiver keeps, so raise it with the buffers.
- **The first window** is ten segments (RFC 6928).
- **A full interface** isn't a loss.  What its transmit ring refuses stays queued and goes a millisecond later, so a
  window may be larger than the ring.

Losses still halve the congestion window, which then grows by a segment each round trip (RFC 5681).  On a long link that
loses packets steadily, that and not the buffers sets the speed: one lost in 500 leaves about 3 Mbit/s over 100 ms.

## Handing over to another stack

A stack can hand what it is doing to another, such as a newer version of the program in another process, and its peers
notice no more than a pause.  `save()` writes to a `state_sink`, and `restore()` reads from a `state_source`:

```cpp
old_stack.save(sink);                                       //  then never use it again: two stacks would answer the peers

//  ... in the other program, once the new stack has the same interfaces attached, in the same order:

const network_stack::restore_result restored = new_stack.restore(source, owners);
```

Addresses, leases, routers, TCP connections and listeners go on, each connection with what it had to send and what was
received and not read.  `owners`, a `restored_owners`, is given each `tcp_connection` and `tcp_listener` that had an owner,
and `id()` is what it was, so whoever kept the id knows which it is.  Waiting tasks should look again at whatever they
wait for.  Echoes, lookups and UDP sockets don't go along: start them again.  Nor does what the stack only remembers to
be quicker, such as ARP's answers, or its counters.

Both need the same clock.  A link that came up in between is noticed by its `link_ups()`, which must go on counting from
what it was, and its addresses are checked again.  The state isn't trusted: a stack that refuses it, `OTHER_LAYOUT` for another
version's or `BAD_STATE` for a damaged one, is as new.

## Limits

Each of these is a default in `network_stack_limits.h`, where the timeouts and retry counts are too.  To change any,
put a `minimaltcpip_config.h` on the include path that declares again only what changes:

```cpp
namespace minimaltcpip
{
    struct configured_limits : default_limits
    {
        static constexpr uint32_t MAX_TCP_CONNECTIONS = 2;
        static constexpr size_t   TCP_SEND_BUFFER = 4096;
        static constexpr size_t   TCP_RECEIVE_BUFFER = 4096;
    };
}
```

Build the library with it as well as your code: `make CONFIG_DIR=` the directory that holds it.  The limits
are compiled into the library, so a build of yours that saw other ones would disagree with it about the size of
everything, and `create()` refuses it, `LIMITS_DIFFER`.  `network_stack_limits.h` checks what a value must be with
`static_assert`.  `test/small_config` holds the limits of a small board, one interface, two TCP connections with 4 KB
buffers and so on, with which the stack takes 43 KB.  `test/long_link_config` holds those for a
[long link](#long-links).

| What | How many |
|---|---|
| Interfaces | 4, each with one IPv4 address and up to 4 IPv6 ones, the link-local one among them |
| Echoes, lookups, UDP sockets at once | 8, 4, 4 |
| Datagrams queued on a socket | 4 |
| TCP connections, listeners | 8, accepted, connected and half-open together; 4 |
| Each TCP connection's buffers | 16 KB to send, 16 KB to receive, unless `create()` is given others: the most it has in flight each way |
| Text past a gap a connection keeps | 4 ranges |
| Ranges a connection remembers its peer holds past a gap | 16 |
| TCP connections in TIME-WAIT | 32, for 120 s, holding no buffers |
| ARP entries per interface | 16, of which other hosts' requests can take 4; kept 5 minutes, or while in use and still answering |
| IPv6 neighbours per interface | 16, of which other hosts' solicitations can take 4; kept while they answer when asked |
| Routers, prefixes and DNS servers that routers advertise, per interface | 2, 4 and 2, each for the lifetime it was given |
| Datagrams held for ARP or Neighbour Discovery, across all interfaces | 4 |
| Datagrams being reassembled | 4, of either family, for up to 60 s |
| Routes learned from redirects, path MTUs | 8 each, of either family, for 10 minutes |
| DNS cache | 16 names, with an address of each family, kept at most a day |
| Ephemeral ports | 49152 to 65535 |

What it doesn't do:

- **No multicast sockets or forwarding.**  It takes only datagrams sent to one of its addresses or to a broadcast, and
  joins only the groups IPv6 needs: every node's, and each of its addresses' solicited-node group.
- **No fragmenting.**  Every IPv4 datagram goes out with "don't fragment" set, and nothing fragments IPv6 on the way,
  so one too long for the path is `TOO_LONG`.  Fragments received are reassembled.  A path MTU below 552 for IPv4, or
  1280 for IPv6, isn't believed, so a path that really carries less isn't usable.
- **IPv6:** no temporary addresses (RFC 8981), router preferences or more-specific routes (RFC 4191), DNS search lists
  (RFC 8106), flow labels, IPsec or path MTU probing (RFC 8899).  An address carries no zone: the group says which link.
  TCP's progress doesn't count as an answer from a neighbour (RFC 4861 7.3.1), so one in use is asked now and then.
- **DHCPv6:** one address, the first of the first IA_NA, and DNS servers.  No prefix delegation, temporary addresses,
  reconfiguration by the server, rapid commit or authentication (RFC 8415).
- **TCP** (RFC 9293), of what Appendix B lists: no keep-alives (MAY-5), no ECN (SHLD-8), no TTL or Diffserv set
  per connection (MUST-48, 49), no source routes (MUST-51 to 53), and IP options are ignored (MUST-50).  No
  timestamps (SHLD-4, RFC 7323), which matter near 1 Gbit/s, and no CUBIC (RFC 9438) or tail loss
  probes (RFC 8985).  No SYN cookies (RFC 4987): a SYN flood evicts half-open connections instead.  No TCP Fast Open.
- **DNS:** no TCP, so an answer that needs it is `TRUNCATED` (RFC 7766 5).  A lookup asks one server, retried every
  2 s with no backoff (RFC 1123 6.1.3.3).
- **UDP:** IP options aren't passed to or from a socket (RFC 1122 4.1.3.2), and a socket keeps only the latest ICMP
  error (RFC 1122 4.1.3.3).
- **Routing:** for IPv4, one gateway per interface, with no dead gateway detection (RFC 1122 3.3.1.4).  For IPv6, the
  routers that advertise and one given, a router that answers before one that doesn't (RFC 4861 6.3.6).  A redirected
  route that fails falls back to them.
- **IP options** are accepted and skipped, so an echo reply doesn't reverse a source route (RFC 1122 3.2.2.6).
- **DHCP:** no option overload (RFC 2131 4.1), and the first DISCOVER goes out at once, with no random wait (RFC 2131
  4.4.1).

## How it works

`network_stack` (`include/network_stack.h`) is the stack.  A received frame goes through three parts:

- **`frame_classifier`** decides what to do with it from the frame and the addresses in use.  It changes nothing, so
  it can be tested by itself.
- **`network_stack::execute()`** does what was decided: it answers, reassembles, observes or dispatches.
- **`frame_dispatcher`** finds the control block that owns the packet's port or echo identifier, or for TCP the
  connection with its addresses and ports, then the listener on its port.

Everything the stack sends goes out through **`ip_output`**, which passes it to `ipv4_output` or `ipv6_output` by its
address.  That one chooses the route, checks the path's MTU, and holds a datagram while ARP or Neighbour Discovery
resolves its next hop.  Each works from links that the stack sets up, so all three can be tested by themselves too.

Each owner holds a `control_block_id`: a kind, a slot and a generation, so an old id never reaches the slot's next
owner.  The control block in the slot (`icmp_echo`, `dns_lookup`, `udp_socket_block`, `tcp_connection_block`, or an
interface's DHCP and DHCPv6 clients and address claim) meets the `control_block` concept in `include/control_block.h`.
It never calls the stack back: each call returns a `step`, with the counters to add to and anything that completed, and
the stack signals that to the block's owner.

IPv6 on an interface is an `ipv6_link`: its addresses (`ipv6_addresses`), made and checked as RFC 4862 says, its
neighbours (`neighbour_cache`), what its routers advertise (`router_list`), and beside it the groups it reports
(`mld_reporter`).  Each is single-threaded, and the stack polls it with the time.

A UDP socket is a `udp_socket_block`: a `ring_queue` of datagrams and a `latest_value` for its latest error, each
safe for the stack adding and the socket's receiver taking without a lock.

A TCP connection is a `tcp_connection_block`, which runs RFC 9293 3.10 for one connection and sends through the
stack.  Its buffers are byte rings, each safe for one task adding and another taking without a lock, its initial
sequence numbers come from ChaCha20 keyed by the stack's key (RFC 6528), and its timers are deadlines that `run_once()`
runs.  When its owner closes it, the stack keeps it until it
finishes.  One in TIME-WAIT moves to the `tcp_time_wait_table`, which keeps only what it needs to answer the peer.

## Testing

`make test` runs the tests on the host, `make asan` runs them with the address and undefined-behavior sanitizers, and
`make tsan` with the thread sanitizer.  All three also run the compile checks in `test/compile_checks`, which prove that
misuse, such as an ignored result or a port past 65535, doesn't compile, and check that the examples above, all but the
platform, the loop, the hand-over and the limits, are the code `test/src/readme_examples_test.cpp` and
`test/src/network_stack_tcp_test.cpp` run.  Among the tests, two stacks pass a megabyte each way over a link that drops,
duplicates, damages and delays frames, and a fuzz test sends a stack random and mangled frames, TCP among them, for
100,000 rounds.  Another does the same over IPv6, with routers' advertisements, Neighbour Discovery, multicast listener
queries and DHCPv6 among them, and TCP's tests run over each family.  A stream over a simulated 100 ms link, with 256 KB
buffers, checks how fast it goes and how fast losses are repaired.  Threaded stress tests race the lock-free completion
signals, alone and in a stack over POSIX threads (`pthread_platform`), with a network thread, a feeder, readers
receiving on their sockets without the lock, and a task opening lookups and waiting for them.  Two stacks linked by
their interfaces pass 400 KB each way, a writer and a reader at each end without the lock, and the byte and datagram
rings and the triple buffer are raced on their own.  `make tsan` checks those races too.  A test in which a seed
decides everything runs connections over a link that loses, delays and reorders, and hands either stack over to a new one
at any moment.  Elsewhere the stack runs on
`test_platform`, which fails a test whose stack takes its lock twice, on a clock the test sets: such a test feeds frames
and runs the timers itself, through `network_stack_test_access`.  Every test that takes the stack's completions also
checks that each owner's published state matches its status.
