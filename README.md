# minimaltcpip

A minimal IPv4 stack for bare-metal C++: Ethernet, ARP, IPv4 with reassembly, ICMP echo, UDP, TCP, a DHCP client per
interface and a DNS resolver.  It depends on no operating system.  Its caller gives it memory, a random key, network
interfaces, frames and the time, and runs every call one at a time.

- [Building](#building)
- [The rules](#the-rules)
- [Starting a stack](#starting-a-stack)
- [The network loop](#the-network-loop)
- [Completions](#completions)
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
`network_stack` is where to start.  Headers that `minimaltcpip.h` doesn't include are internal.  `network_stack.h`
needs some of them for its data members, so their names are visible too, but only the library may use them.

Every fallible call returns a result from minimalstdlib's `<result>`, marked `[[nodiscard]]`, with a code enum whose
first value is `SUCCESS`.  Reading a failed result's value calls the hook set with `minstd::set_failure_hook()` and
then fails, so test the result first.  `network_stack::to_string()` names the stack's codes and states.

## The rules

**One caller at a time.**  The stack is single-threaded.  Serialise every call into it, and into every owner it gave out
(`binding`, `udp_socket`, `lookup`, `echo`, `tcp_connection`, `tcp_listener`), with one lock.  Three reads are safe
without the lock, from any task or core: `completions()`, `count()` and `statistics()`.

**The caller gives it the time.**  The stack never reads a clock.  Pass `now` as a `stack_time`: milliseconds on any
monotonic clock, from any start.  Intervals are `milliseconds`, so a time and an interval can't be swapped.

**Memory is allocated once.**  `create()` takes the stack's 316 KB from a `memory_resource`, and nothing after that.
Most of it is TCP's: a 16 KB send buffer and a 16 KB receive buffer for each of its eight connections.
The resource must outlive the stack.  Everything else is fixed: see [Limits](#limits).

**Owners close themselves.**  `bind()`, `start_dhcp()`, `open_udp()`, `start_lookup()`, `start_echo()`, `connect_tcp()`,
`listen_tcp()` and a listener's `accept()` each return a move-only owner, which holds its slot until it is closed or
destroyed.  Closing calls into the stack, so close or destroy an owner under the lock, and every owner before the stack.

**Interfaces outlive their bindings.**  The stack keeps a reference to a bound `link_device`.  Its `transmit()` is
called with the lock held, and may be called from any task.

**Some answers are borrowed.**  A `binding`'s `neighbours()` is valid only until the next call into the stack.  An
`ethernet_frame` given to `input()` is read during the call and not kept.

**Big values.**  An `ethernet_frame` and a `received_datagram` are each about 1.5 KB, and a UDP socket's `receive()`
returns one by value.  A TCP connection's returns up to 2 KB.  Leave room for them on the task's stack.

## Starting a stack

The key is 32 random bytes.  Everything the stack must keep hard to guess comes from it: DNS ids and ports, DHCP
transaction ids, ephemeral ports.  Use a secure source, and new bytes at every start.  `from_bytes()` refuses all
zeros, as from a source that failed.

```cpp
#include <minimaltcpip.h>

using namespace minimaltcpip;

const stack_key::parse_result key = stack_key::from_bytes(random.view());        //  'random': 32 secure bytes

if (!key)
{
    return;
}

network_stack::create_result created = network_stack::create(resource, *key);

if (!created)
{
    return;                                                                      //  OUT_OF_MEMORY
}

network_stack &stack = **created;                                                //  'created' owns it
```

An interface is anything that implements `link_device`: its MAC address, its MTU once known, whether its link is up,
a count of the times it came up, and `transmit()`.  Bind it with a static configuration or with DHCP:

```cpp
network_stack::bind_result bound = stack.bind(eth0,
                                              {.ip_address_ = ipv4_address(192, 168, 1, 50),
                                               .prefix_length_ = 24,
                                               .gateway_ip_address_ = ipv4_address(192, 168, 1, 1),
                                               .dns_server_ip_address_ = ipv4_address(192, 168, 1, 1)},
                                              now);

network_stack::bind_result leased = stack.start_dhcp(wlan0, now);
```

`bind()` checks the configuration before the interface, so `ALREADY_BOUND` and `TABLE_FULL` mean the configuration was
valid.  Neither address is used at once.  A static one is used once ARP finds no other host has it (RFC 5227), up to
`address_claim::MAX_CHECK_TIME`, 7 s, later, and a leased one once DHCP has a lease and ARP has checked it.  Until then
the binding's `configuration()` is `NO_ADDRESS`.  Its `ADDRESS_CHANGED` completion says when that changes.

A link that comes up again may be on another network, so its address goes out of use until ARP has checked it again.
The stack notices that by itself.

To give a lease back, call `begin_release()`, then keep running the loop until the binding's `RELEASED` completion.  A
DHCP RELEASE is unicast, so it may wait up to `network_stack::MAX_RELEASE_WAIT` for ARP to find the server.  Closing a
binding instead unbinds the interface at once and sends nothing.

## The network loop

One task runs the stack.  It gives it every frame, polls its timers, and sleeps until the next deadline:

```cpp
for (;;)
{
    stack_time next = NO_DEADLINE;

    {
        lock_guard guard(stack_lock);

        while (const optional<received_frame> received = eth0_driver.receive())  //  your driver
        {
            stack.input(eth0, ethernet_frame(received->bytes()), clock_now());
        }

        stack.poll(clock_now());
        next = stack.next_deadline();
    }

    wait_until(next);                      //  or until woken: see below
}
```

`input()` answers ARP and pings, reassembles fragments, and hands what is for a socket, a lookup, an echo or a DHCP
client to it, or to a TCP connection or listener.  `poll()` runs every timer: ARP retries and expiry, datagrams held
for ARP, address checks, releases, DHCP and DNS retries, leases, the redirect and path MTU caches, and TCP's
retransmissions, delayed ACKs, window probes and TIME-WAIT.

`next_deadline()` is `NO_DEADLINE` when nothing is pending.  Wake the loop early when:

- the interface has frames, or its link changed;
- another task called into the stack.  A send, a read, a lookup, an echo or a bind can start an ARP request, a
  retry or a delayed ACK whose deadline is earlier than the one the loop is sleeping until.

If a wake-up can be missed, wake at least every second or so anyway.

## Completions

Lookups and echoes settle by themselves, and datagrams and segments arrive while nobody is reading.  Each event is a
`completion`: which owner, by its `id()`, and what happened.

| Event | Meaning |
|---|---|
| `SETTLED` | a lookup or echo reached a final state, or a TCP connection ended |
| `RECEIVED` | a socket has datagrams to read, or a TCP connection has bytes or the peer's FIN |
| `ERROR_REPORTED` | an ICMP error about what a socket or connection sent, or a TCP segment sent `TCP_R1` times |
| `ADDRESS_CHANGED` | a binding's address came into or went out of use |
| `RELEASED` | a binding's release was sent or given up, and the interface unbound |
| `CONNECTED` | a TCP connection's handshake finished |
| `SENDABLE` | a TCP connection has room again after a `send()` found too little |
| `ACCEPTABLE` | a TCP listener has a connection to accept |

There are two ways to hear of them.

**Wait on the count.**  `completions()` advances with every completion, and needs no lock.  A task that started a
lookup reads it under the lock with the lookup's status, then sleeps until it moves.  This is how a kernel wakes only
the tasks whose state may have changed:

```cpp
uint32_t seen;
lookup_status status;

{
    lock_guard guard(stack_lock);

    status = name.status();
    seen = stack.completions();
}

if (status.state_ == lookup_state::WAITING)
{
    waiters.wait([&]() { return stack.completions() != seen; });                 //  then look again
}
```

The task that changed the count, usually the network loop, wakes the waiters after it lets go of the lock.

**Take them.**  `take_completion()` gives them one at a time, oldest first:

```cpp
for (;;)
{
    const network_stack::take_completion_result done = stack.take_completion();

    if (done)
    {
        deliver(done->which_, done->event_);                                     //  match on which_ == owner.id()
    }
    else if (done.result_code() == network_stack::take_completion_result_code::OVERFLOWED)
    {
        recheck_everything();                                                    //  some were lost
    }
    else
    {
        break;                                                                   //  EMPTY
    }
}
```

The queue holds twice as many completions as there are owners.  If it fills, new ones are dropped, and the next take
returns `OVERFLOWED` once before what is left.  Then re-check every owner: read each socket and connection, send what
waits, accept on each listener, and look at each lookup's, echo's and connection's status.

## Lookups, sockets and echoes

### A lookup

```cpp
network_stack::start_lookup_result started = stack.start_lookup("example.com", now);

if (started)
{
    lookup &name = *started;

    //  ... after its SETTLED completion:

    const lookup_status status = name.status();

    if (status.state_ == lookup_state::RESOLVED)
    {
        use(*status.address_);
    }

    name.close();
}
```

A lookup asks the DNS server of the first interface that is up and has one.  It ends by itself, `TIMED_OUT` after
`dns_lookup::ATTEMPTS` queries.  `localhost`, a cached answer, a bad name and having no server settle it at once, and
`localhost` is always `127.0.0.1`.

### A UDP client

```cpp
network_stack::open_udp_result opened = stack.open_udp(udp_port());              //  an ephemeral port

if (opened)
{
    udp_socket &socket = *opened;

    const udp_endpoint echo_server = {.ip_address_ = server, .port_ = udp_port(7)};
    const udp_socket::send_result sent = socket.send(echo_server, request.view(), now);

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
}
```

`send()` succeeds once the datagram is handed to the interface, or held while ARP finds the next hop.  It is
`TOO_LONG` past `MAX_UDP_PAYLOAD` or the path's MTU, since every datagram goes out with "don't fragment" set.  A
socket queues up to four datagrams and drops the rest.  Reading one that leaves others behind reports `RECEIVED` again,
so one read per `RECEIVED` is enough, but reading until `EMPTY` is simpler.

`take_error()` gives the latest ICMP error about what the socket sent, once.  After "fragmentation needed", its
`path_mtu_` is the largest datagram the stack now sends to that host, for ten minutes.

### A UDP server

A port given to `open_udp()` is that port.  Answer each request with `reply()`.  It sends from the address the request
was sent to, out of the interface it came in on, so a client that asked one of several addresses hears from that one:

```cpp
network_stack::open_udp_result opened = stack.open_udp(udp_port(5000));

//  ... for each datagram received:

(void)opened->reply(*received, answer.view(), now);
```

A request sent to a broadcast is answered from the address of the interface it came in on.  `reply()` is `NO_ROUTE`
once that binding is closed or has lost the address.

### An echo

```cpp
const network_stack::echo_request request = {.sequence_ = 1, .payload_length_ = 56};

network_stack::start_echo_result pinged = stack.start_echo(host, request, milliseconds(1000), now);

if (pinged)
{
    echo &ping = *pinged;

    //  ... after its SETTLED completion:

    const echo_status status = ping.status();       //  REPLIED, UNREACHABLE, TIMED_OUT, ...: and when it was answered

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

network_stack::connect_tcp_result opened = stack.connect_tcp(echo_server, {}, now);
```

What is sent before `CONNECTED` waits for the handshake.  A connection refused or never answered is `SETTLED`, ending
`REFUSED`, `UNREACHABLE` or `TIMED_OUT`.  The options are named fields: `give_up_after_` is R2, how long the
connection waits for something new to be acknowledged before it gives up, 100 s by default.  A SYN is sent again for
at least 3 minutes whatever it says.  `no_delay_` turns off Nagle's algorithm, and `local_address_` picks one of the
stack's addresses instead of the route's.

### Listening

```cpp
network_stack::listen_tcp_result listening = stack.listen_tcp(tcp_port(7), {});
```

A listener takes connections to its port on every interface.  After its `ACCEPTABLE` completion, accept until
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
    const tcp_connection::send_result queued = connection.send(data.subview(sent), now);

    if (!queued)
    {
        break;                                                                   //  FULL: wait for SENDABLE
    }

    sent += *queued;
}
```

`send()` copies what fits into the connection's 16 KB send buffer and says how much, so it may take less than all.
When none fits it is `FULL`, and `SENDABLE` follows once there is room.  It is `CLOSING` after `shutdown()`, and
`CLOSED` once the connection has ended.  The stack decides when to send: it waits for a full segment while data is
unacknowledged, unless `no_delay_` is set, and paces what it sends by the peer's window and the congestion window.

### Receiving

```cpp
for (;;)
{
    const tcp_connection::receive_result received = connection.receive(now);

    if (!received)
    {
        break;                                                                   //  EMPTY, or END
    }

    handle(received->view());
}
```

`receive()` returns the oldest bytes received, up to `MAX_TCP_READ`, 2 KB, by value.  It is `EMPTY` with nothing to
read, and `END` once the peer has finished and everything it sent has been read.  Reading makes room, and the peer hears
of it once the window it knows of would at least double.  It is `CLOSED` once the connection ended in any other way, a
reset for one, and `status().ending_` says which.  Urgent data is read in line: `status().urgent_` is how much to read
to reach the urgent pointer.

### Closing

```cpp
(void)connection.shutdown(now);                                                  //  a FIN after what is queued

//  ... read until END, then:

connection.close();
```

`shutdown()` sends a FIN after what is queued, and the connection can still read.  `close()`, or destroying the owner,
hands the connection to the stack, which finishes the close alone: it sends what is queued and the FIN, waits for them
to be acknowledged, and, if this end finished first, keeps the connection in TIME-WAIT for 60 s.  Data that arrives
after the owner has gone is lost, so the peer gets a RST, as it does if something received was never read.  `abort()`
ends the connection at once, with a RST if the peer expects more.

### Errors

```cpp
const tcp_connection::error_result error = connection.take_error();

if (error && (error->reason_ == tcp_error_reason::ICMP_ERROR))
{
    warn(error->reporter_, error->type_, error->code_);
}
```

An ICMP error about a segment the connection has in flight is reported, not acted on, except for two.  Protocol or port
unreachable before the handshake finishes ends the connection, `UNREACHABLE`.  Fragmentation needed lowers the
connection's segment size to the path's.  A segment sent `TCP_R1`, 3, times without an acknowledgment is reported too,
as `RETRANSMITTING`.  The stack then forgets any redirect to that host and asks ARP for the next hop again.
`take_error()` gives the latest error once. A connection gives up only at R2: `SETTLED`, ending `TIMED_OUT`.

## Limits

Each of these is in `network_stack_limits.h`.  Changing one changes the stack's size.

| What | How many |
|---|---|
| Interfaces, each with one binding | 4 |
| Echoes, lookups, UDP sockets at once | 8, 4, 4 |
| Datagrams queued on a socket | 4 |
| TCP connections, listeners | 8, accepted, connected and half-open together; 4 |
| Each TCP connection's buffers | 16 KB to send, 16 KB to receive, so its window is at most 16 KB |
| Text past a gap a connection keeps | 4 ranges |
| TCP connections in TIME-WAIT | 32, for 60 s, holding no buffers |
| ARP entries per interface | 16, of which other hosts' requests can take 4 |
| Datagrams held for ARP, across all interfaces | 4 |
| Datagrams being reassembled | 4, for up to 60 s |
| Routes learned from redirects, path MTUs | 8 each, for 10 minutes |
| DNS cache | 16 names, kept at most a day |
| Ephemeral ports | 49152 to 65535 |

What it doesn't do:

- **No IPv6, multicast or forwarding.**  It takes only datagrams sent to one of its addresses or to a broadcast.
- **No fragmenting.**  Every datagram goes out with "don't fragment" set, and one too long for the path is `TOO_LONG`.
  Fragments received are reassembled.
- **TCP** (RFC 9293), of what Appendix B lists: no keep-alives (MAY-5), no ECN (SHLD-8), no TTL or Diffserv set
  per connection (MUST-48, 49), no source routes (MUST-51 to 53), and IP options are ignored (MUST-50).  No
  timestamps (SHLD-4, RFC 7323), window scaling or SACK (RFC 2018), which windows of 16 KB don't need.  No SYN
  cookies (RFC 4987): a SYN flood evicts half-open connections instead.  No TCP Fast Open.
- **DNS:** no TCP, so an answer that needs it is `TRUNCATED` (RFC 7766 5).  One server per interface, retried every
  2 s with no backoff (RFC 1123 6.1.3.3).
- **UDP:** IP options aren't passed to or from a socket (RFC 1122 4.1.3.2), and a socket keeps only the latest ICMP
  error (RFC 1122 4.1.3.3).
- **Routing:** one gateway per interface, with no dead gateway detection (RFC 1122 3.3.1.4).  A redirected route
  that fails falls back to it.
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

Everything the stack sends goes out through **`ipv4_output`**.  It chooses the route, checks the path's MTU, and holds
a datagram while ARP resolves its next hop.  It reads the stack's `ipv4_links`, which only the stack changes, so it can
be tested by itself too.

Each owner holds a `control_block_id`: a kind, a slot and a generation, so an old id never reaches the slot's next
owner.  The control block in the slot (`icmp_echo`, `dns_lookup`, `udp_socket_block`, `tcp_connection_block`, or a
binding's DHCP client and address claim) meets the `control_block` concept in `include/control_block.h`.  It never calls
the stack back: each call returns a `step`, with the counters to add to and anything that completed, and the stack
queues that for `take_completion()`.

A TCP connection is a `tcp_connection_block`, which runs RFC 9293 3.10 for one connection and sends through the
stack.  Its buffers are byte rings, its initial sequence numbers come from ChaCha20 keyed by the stack's key (RFC
6528), and its timers are deadlines that `poll()` runs.  When its owner closes it, the stack keeps it until it
finishes.  One in TIME-WAIT moves to the `tcp_time_wait_table`, which keeps only what it needs to answer the peer.

## Testing

`make test` runs the tests on the host, and `make asan` runs them with the address and undefined-behavior sanitizers.
Both also run the compile checks in `test/compile_checks`, which prove that misuse, such as an ignored result or a
port past 65535, doesn't compile, and check that the TCP examples above are the code
`test/src/network_stack_tcp_test.cpp` runs.  Among the tests, two stacks pass a megabyte each way over a link that
drops, duplicates, damages and delays frames, and a fuzz test sends a stack random and mangled frames, TCP among them,
for 100,000 rounds.
