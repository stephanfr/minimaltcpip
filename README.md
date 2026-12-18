# minimaltcpip

A minimal IPv4 stack for bare-metal C++: Ethernet, ARP, IPv4 with reassembly, ICMP echo, UDP, TCP, a DHCP client per
interface and a DNS resolver.  It depends on no operating system.  Its caller gives it memory, a random key, network
interfaces, frames and the time, and runs every call one at a time.  On an OS with tasks, `shared_stack` does that
over the OS's own mutex, wait queues and clock.

- [Building](#building)
- [The rules](#the-rules)
- [Starting a stack](#starting-a-stack)
- [Sharing it between tasks](#sharing-it-between-tasks)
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
(`binding`, `udp_socket`, `lookup`, `echo`, `tcp_connection`, `tcp_listener`), with one lock.  Some reads are safe
without the lock, from any task or core: the stack's `completions()`, `take_signalled()`, `binding_progress_of()`,
`count()` and `statistics()`, and an owner's `completions()`, `take_events()` and `signal_index()`, the `state()` of an
`echo` or `lookup`, and the `progress()` of a `tcp_connection` or `binding`.  A `tcp_connection`'s `send()` and `receive()`
need no lock either, for one task sending and one receiving: see [Without the lock](#without-the-lock).  Nor do a
`udp_socket`'s `receive()` and `take_error()`, for one task receiving: see [A UDP client](#a-udp-client).  `shared_stack`
keeps this rule for you: see [Sharing it between tasks](#sharing-it-between-tasks).

To have the stack check the rule, give it a `serialization_check` with `set_serialization_check()`: every call that needs
the lock, an owner's included, then asks it whether the calling task holds the lock, and a call without it is a
contract violation.  The lock-free reads never ask.

**The caller gives it the time.**  The stack never reads a clock.  Pass `now` as a `stack_time`: milliseconds on any
monotonic clock, from any start.  Intervals are `milliseconds`, so a time and an interval can't be swapped.

**Memory is allocated once.**  `create()` takes two allocations from a `memory_resource`, and nothing after that: the
stack, 70 KB with the default [limits](#limits), and its TCP connections' buffers, by default a 16 KB send buffer and a
16 KB receive buffer for each of its eight connections.  Their sizes are `create()`'s, so one build can give a board
with little memory small ones and another large ones: `create(resource, key, {.send_ = 65536, .receive_ = 65536})`.  A
size no connection could use, a send buffer of 0 or a receive buffer under twice `MAX_TCP_READ`, is refused,
`BAD_BUFFER_SIZES`.  The resource must outlive the stack.  Everything else is fixed: see [Limits](#limits).

**Owners close themselves.**  `bind()`, `start_dhcp()`, `open_udp()`, `start_lookup()`, `start_echo()`, `connect_tcp()`,
`listen_tcp()` and a listener's `accept()` each return a move-only owner, which holds its slot until it is closed or
destroyed.  Closing calls into the stack, so close or destroy an owner under the lock, and every owner before the stack.

**Interfaces outlive their bindings.**  The stack keeps a reference to a bound `link_device`.  Its `transmit()` is
called with the lock held, and may be called from any task.

**Some answers are borrowed.**  A `binding`'s `neighbours()` is valid only until the next call into the stack.  An
`ethernet_frame` given to `input()` is read during the call and not kept.

**What is received is read where it lies.**  A connection's `receive()` gives a view of its receive buffer, and a
socket's a reference to the datagram in its queue, so neither is copied to the task's stack.  Both are valid until the
next `receive()` on the same owner, or its `close()`: copy what must last longer.  What is being read isn't free yet, so
call `receive()` again, until `EMPTY`, once done with it.

**Big values.**  An `ethernet_frame` and a `received_datagram` are each about 1.5 KB, which is a lot to copy onto a
task's stack.  The stack itself builds each frame it sends in its own memory.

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
the binding's `configuration()` is `NO_ADDRESS`.  Its `ADDRESS_CHANGED` completion says when that changes, and its
`progress()`, which needs no lock, gives its address state.

A link that comes up again may be on another network, so its address goes out of use until ARP has checked it again.
The stack notices that by itself.

To give a lease back, call `begin_release()`, then keep running the loop until the binding's `RELEASED` completion.  A
DHCP RELEASE is unicast, so it may wait up to `network_stack::MAX_RELEASE_WAIT` for ARP to find the server.  Closing a
binding instead unbinds the interface at once and sends nothing.  A task that must wait for a binding another task may
close can watch it by id, without the owner or the lock: `binding_progress_of(id)` reads unbound once it is closed,
released, or replaced by another `bind()`.

## Sharing it between tasks

`shared_stack<Primitives>`, in `shared_stack.h`, shares a stack between an OS's tasks.  It holds the lock, runs the
network loop, and puts a task to sleep until what it waits for may have changed, using the OS's own primitives.
`Primitives` names them and adapts their calls:

```cpp
struct os_primitives
{
    using mutex_type = os::mutex;                  //  a mutex a task blocks on
    using wait_queue_type = os::wait_queue;        //  tasks sleep on it until a condition holds
    using doorbell_type = os::event;               //  wakes the network task, from an interrupt too

    static void lock(os::mutex &mutex) { mutex.lock(); }
    static void unlock(os::mutex &mutex) { mutex.unlock(); }
    static bool held(const os::mutex &mutex) { return mutex.owner() == os::current_task(); }      //  optional

    template <typename Ready>
    static void wait(os::wait_queue &queue, Ready &&ready, milliseconds timeout) { queue.wait(ready, timeout); }
    static void wake_all(os::wait_queue &queue) { queue.wake_all(); }

    static void ring(os::event &event) { event.set(); }
    static void sleep(os::event &event, milliseconds timeout) { event.wait(timeout); }

    static stack_time now() { return stack_time(milliseconds(os::monotonic_ms())); }
};
```

Each type is default-constructible: wrap one that must be created, such as a FreeRTOS semaphore, in a class that
creates it.  `wait()` checks `ready()` under the queue's own lock, so a `wake_all()` after it holds is never missed.
`ring()` must be safe from an interrupt, since an interface's activity rings it, and a ring while nobody sleeps is kept
for the next `sleep()`.  With `held()`, whether the calling task holds the mutex, `shared_stack` gives the stack a
`serialization_check`, so a call made outside `lock()` is caught.  The concept `stack_primitives` checks the signatures.
`test/src/pthread_primitives.h` is one over POSIX threads.  The atomics the stack's lock-free reads use are 32-bit, so
any target with 32-bit atomics will do.

```cpp
shared_stack<os_primitives> shared(*stack);        //  the stack must outlive it

(void)shared.attach(eth0);                         //  once bound; fails only past MAX_NETWORK_INTERFACES

for (;;) { shared.run_once(); }                    //  the network task

optional<lookup> name;                             //  any task
lookup_status status;

{
    auto locked = shared.lock();                   //  calls the stack as a pointer

    name.emplace(move(*locked->start_lookup("example.com", os_primitives::now())));
}

shared.wait_unlocked(*name, os_primitives::now() + milliseconds(5000), [&]()
                     { return name->state() != lookup_state::WAITING; });          //  no lock

{
    auto locked = shared.lock();

    status = name->status();
    name->close();
}
```

`run_once()` reads each attached interface, polls the stack's timers, then sleeps until the next is due, an interface
has frames, or `IDLE_WAKE` passes.  It lets go of the lock after every `LOCKED_FRAMES` frames, so no task waits long
behind it.  Letting go of `lock()` wakes the tasks waiting on the owners that the calls under it completed something
for, and rings the network task if they left the stack something due sooner.  `wait_until()` runs its attempt under the
lock until it returns true, sleeping on the owner between tries, and returns false once the deadline passes; an attempt
must not lock again.  `wait_unlocked()` does the same with a check that takes no lock, so it may call only the lock-free
calls, such as a lookup's `state()`, a connection's `send()` and `receive()`, or a socket's `receive()`: a task waiting
for a lookup, an echo, a datagram, or a connection to open, close, take more or give more never takes the lock until it
is done.  A connection's `send()` or
`receive()` that leaves the network task something to do rings it.  `wait_until_any()` wakes on any owner's completion, for a task waiting on several, and
`wait_any_unlocked()` is its lock-free twin, as for a binding watched by id.

[The network loop](#the-network-loop) and [Completions](#completions) describe what it does, for a caller that would
rather do it itself.

## The network loop

Without `shared_stack`, one task runs the stack.  It gives it every frame, polls its timers, and sleeps until the next
deadline:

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
  retry or a delayed ACK whose deadline is earlier than the one the loop is sleeping until.  To wake it only then,
  keep the time the loop will wake at beside the lock, set by the loop as it lets go, and have the other task compare
  `next_deadline()` with it before letting go itself.

If a wake-up can be missed, wake at least every second or so anyway.

## Completions

Lookups and echoes settle by themselves, and datagrams and segments arrive while nobody is reading.  Each event is a
completion for one owner, signalled to it as one of these:

| Event | Meaning |
|---|---|
| `SETTLED` | a lookup or echo reached a final state, or a TCP connection ended |
| `RECEIVED` | a socket has datagrams to read, or a TCP connection has bytes or the peer's FIN |
| `ERROR_REPORTED` | an ICMP error about what a socket or connection sent, or a TCP segment sent `TCP_R1` times |
| `ADDRESS_CHANGED` | a binding's address came into or went out of use |
| `RELEASED` | a binding's release was sent or given up, or it was closed: the interface is unbound |
| `CONNECTED` | a TCP connection's handshake finished |
| `SENDABLE` | after a `send()` found too little room, a TCP connection has more, or was shut down |
| `ACCEPTABLE` | a TCP listener has a connection to accept |

There are three ways to hear of them.

**Wait on the count.**  `completions()` advances with every completion, and needs no lock.  A task that started a
lookup reads it under the lock with the lookup's status, then sleeps until it moves.  It is the simplest way to wait,
though every completion wakes every waiter:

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

**Wait on the owner.**  This is what `shared_stack::wait_until()` does.  Each owner has a count of its own,
`completions()`, which needs no lock either.  With a wait queue per owner, at its `signal_index()`, a completion wakes only the tasks waiting on that owner.  After letting go of
the lock, a task calls `take_signalled()` and wakes the queue of each owner it names.  Any task can do it, so whichever
lets go next wakes the waiters:

```cpp
seen = name.completions();                                                       //  under the lock, with the status

queues[name.signal_index()].wait([&]() { return name.completions() != seen; });

//  ... and every task, after letting go of the lock:

stack.take_signalled().for_each([&](uint32_t index) { queues[index].wake_all(); });
```

Another owner of the same slot can move the count, so a waiter may wake for nothing and must look again.  An owner's
`take_events()` gives the events completed for it since its last take, as a set, so they never overflow.

The status to look at can need no lock either.  The stack publishes the `state()` of an `echo` or `lookup`, the
`progress()` of a `tcp_connection`, its state and ending, and of a `binding`, before it signals the change.  A task that reads the count and
then the state sees the change either in the state or as a count that moves:

```cpp
seen = name.completions();                                                       //  no lock: the count first
if (name.state() == lookup_state::WAITING)
{
    queues[name.signal_index()].wait([&]() { return name.completions() != seen; });
}
```

**Poll.**  A program with one task needn't wait at all.  After each pass of the loop, `take_signalled()` names the
owners something happened to, by `signal_index()`, and each owner's `take_events()` says what.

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
socket queues up to four datagrams and drops the rest.  `RECEIVED` follows a `receive()` that found or left the queue
empty, not one that left others behind, so read until `EMPTY`.  The datagram it gives is valid until the next
`receive()` or `close()`.

`receive()` and `take_error()` don't take the stack's lock, so one task may receive while the network task adds to the
queue: the queue is a ring with the stack adding and that task taking, and the latest error a triple buffer.  A socket
has at most one receiving task, and neither call may race `close()`.  `send()`, `reply()` and `close()` take the lock.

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
    const tcp_connection::send_result queued = connection.send(data.subview(sent));

    if (!queued)
    {
        break;                                                                   //  FULL: wait for SENDABLE
    }

    sent += *queued;
}
```

`send()` copies what fits into the connection's send buffer, 16 KB by default, and says how much, so it may take less than all.
When none fits it is `FULL`, and `SENDABLE` follows once there is room, or at a `shutdown()`, and `SETTLED` instead if
the connection ends.  It is `CLOSING` after `shutdown()`, and `CLOSED` once the connection has ended.  The network task
sends what is queued at its next `poll()`.  It waits for a full segment while data is unacknowledged, unless
`no_delay_` is set, and paces what it sends by the peer's window and the congestion window.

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
task sharing the stack through `shared_stack` makes the attempt in `wait_unlocked()`'s check, so a `RECEIVED` or
`SENDABLE` between an attempt and its sleep isn't missed.

A send or receive that leaves the network task something to do, data to send or a window to offer, wakes it through
the `network_activity_listener` given to `set_activity_listener()`, which `shared_stack` sets to its doorbell.

### Closing

```cpp
(void)connection.shutdown(now);                                                  //  a FIN after what is queued

//  ... read until END, then:

connection.close();
```

`shutdown()` sends a FIN after what is queued, and the connection can still read.  `close()`, or destroying the owner,
hands the connection to the stack, which finishes the close alone: it sends what is queued and the FIN, waits for them
to be acknowledged, and, if this end finished first, keeps the connection in TIME-WAIT for 120 s.  Data that arrives
after the owner has gone is lost, so the peer gets a RST, as it does if something received was never read.  It gets one
too if it keeps its window closed and takes nothing more for R2, 100 s unless `connect()` was given another.  `abort()`
ends the connection at once, with a RST if the peer expects more.  It is then `SETTLED`, for another task that may be
waiting on it, as it is after a `shutdown()` in SYN-SENT, before the peer has answered, which ends it too.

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
buffers and so on, with which the stack takes 39 KB.  `test/long_link_config` holds those for a
[long link](#long-links).

| What | How many |
|---|---|
| Interfaces, each with one binding | 4 |
| Echoes, lookups, UDP sockets at once | 8, 4, 4 |
| Datagrams queued on a socket | 4 |
| TCP connections, listeners | 8, accepted, connected and half-open together; 4 |
| Each TCP connection's buffers | 16 KB to send, 16 KB to receive, unless `create()` is given others: the most it has in flight each way |
| Text past a gap a connection keeps | 4 ranges |
| Ranges a connection remembers its peer holds past a gap | 16 |
| TCP connections in TIME-WAIT | 32, for 120 s, holding no buffers |
| ARP entries per interface | 16, of which other hosts' requests can take 4; kept 5 minutes, or while in use and still answering |
| Datagrams held for ARP, across all interfaces | 4 |
| Datagrams being reassembled | 4, for up to 60 s |
| Routes learned from redirects, path MTUs | 8 each, for 10 minutes |
| DNS cache | 16 names, kept at most a day |
| Ephemeral ports | 49152 to 65535 |

What it doesn't do:

- **No IPv6, multicast or forwarding.**  It takes only datagrams sent to one of its addresses or to a broadcast.
- **No fragmenting.**  Every datagram goes out with "don't fragment" set, and one too long for the path is `TOO_LONG`.
  Fragments received are reassembled.  A path MTU below 552 isn't believed, so a path that really carries less isn't
  usable.
- **TCP** (RFC 9293), of what Appendix B lists: no keep-alives (MAY-5), no ECN (SHLD-8), no TTL or Diffserv set
  per connection (MUST-48, 49), no source routes (MUST-51 to 53), and IP options are ignored (MUST-50).  No
  timestamps (SHLD-4, RFC 7323), which matter near 1 Gbit/s, and no CUBIC (RFC 9438) or tail loss
  probes (RFC 8985).  No SYN cookies (RFC 4987): a SYN flood evicts half-open connections instead.  No TCP Fast Open.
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
signals that to the block's owner.

A UDP socket is a `udp_socket_block`: a `ring_queue` of datagrams and a `latest_value` for its latest error, each
safe for the stack adding and the socket's receiver taking without a lock.

A TCP connection is a `tcp_connection_block`, which runs RFC 9293 3.10 for one connection and sends through the
stack.  Its buffers are byte rings, each safe for one task adding and another taking without a lock, its initial
sequence numbers come from ChaCha20 keyed by the stack's key (RFC 6528), and its timers are deadlines that `poll()`
runs.  When its owner closes it, the stack keeps it until it
finishes.  One in TIME-WAIT moves to the `tcp_time_wait_table`, which keeps only what it needs to answer the peer.

## Testing

`make test` runs the tests on the host, `make asan` runs them with the address and undefined-behavior sanitizers, and
`make tsan` with the thread sanitizer.  All three also run the compile checks in `test/compile_checks`, which prove
that misuse, such as an ignored result or a port past 65535, doesn't compile, and check that the TCP examples above are
the code `test/src/network_stack_tcp_test.cpp` runs.  Among the tests, two stacks pass a megabyte each way over a link that
drops, duplicates, damages and delays frames, and a fuzz test sends a stack random and mangled frames, TCP among them,
for 100,000 rounds.  A stream over a simulated 100 ms link, with 256 KB buffers, checks how fast it goes and how fast
losses are repaired.  Threaded stress tests race the lock-free completion signals, alone and in a `shared_stack` over
POSIX threads, with a network thread, a feeder, readers receiving on their sockets without the lock, and a task opening
lookups and waiting for them without the lock.  Two `shared_stack`s linked by their interfaces pass 400 KB each way, a
writer and a reader at each end without the lock, and the byte and datagram rings and the triple buffer are raced on
their own.  `make tsan` checks those races too.  Every test that takes the stack's completions also checks that each
owner's published state matches its status.
