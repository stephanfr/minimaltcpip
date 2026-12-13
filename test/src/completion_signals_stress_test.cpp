// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "completion_signals.h"
#include "fed_interface.h"
#include "network_stack_test_access.h"
#include "pthread_primitives.h"
#include "stack_test_support.h"
#include "thread_test_support.h"

#include <sched.h>

//  Threads racing the lock-free completion signals: the signals alone, then a stack shared through shared_stack over
//      POSIX threads.  Run them under `make tsan` to have the races checked as well as the results.

namespace
{
    using namespace minimaltcpip;

    constexpr uint32_t EVENT_KINDS = static_cast<uint32_t>(completion_event::ACCEPTABLE) + 1;

    completion_event EventFor(uint32_t round)
    {
        return static_cast<completion_event>(round % EVENT_KINDS);
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(CompletionSignalsStressTests)
    {};
#pragma GCC diagnostic pop

    //  The writer signals each slot once a round and waits for every owner to take it, so nothing collapses: each owner
    //      must see its sequence move by exactly one and take exactly that round's event.  A waker takes the signalled
    //      mask throughout, as a kernel's tasks would.

    TEST(CompletionSignalsStressTests, HandedOffEventsArriveOnceAndInOrder)
    {
        constexpr uint32_t SLOTS = 4;
        constexpr uint32_t ROUNDS = 4000;
        constexpr uint32_t GENERATION = 7;

        completion_signals<SLOTS> signals;
        minstd::array<uint32_t, SLOTS> acknowledged{};
        Failures failures;
        Flag done;

        auto writer = [&]()
        {
            for (uint32_t round = 0; round < ROUNDS; round++)
            {
                for (uint32_t slot = 0; slot < SLOTS; slot++)
                {
                    signals.signal(slot, GENERATION, EventFor(round));
                }

                for (uint32_t slot = 0; slot < SLOTS; slot++)
                {
                    while (__atomic_load_n(&acknowledged[slot], __ATOMIC_ACQUIRE) <= round)
                    {
                        sched_yield();
                    }
                }
            }

            done.Set();
        };

        struct Owner
        {
            void operator()()
            {
                uint32_t seen = 0;

                for (uint32_t round = 0; round < ROUNDS; round++)
                {
                    uint32_t now;

                    while ((now = signals_.sequence(slot_)) == seen)
                    {
                        sched_yield();
                    }

                    if (now != round + 1)
                    {
                        failures_.Add();
                    }

                    seen = now;

                    if (!(signals_.take_events(slot_, GENERATION) == completion_events().add(EventFor(round))))
                    {
                        failures_.Add();
                    }

                    __atomic_store_n(&acknowledged_[slot_], round + 1, __ATOMIC_RELEASE);
                }
            }

            completion_signals<SLOTS> &signals_;
            minstd::array<uint32_t, SLOTS> &acknowledged_;
            Failures &failures_;
            uint32_t slot_;
        };

        auto waker = [&]()
        {
            while (!done.IsSet())
            {
                signals.take_signalled().for_each([&](uint32_t index)
                                                  {
                                                      if ((index >= SLOTS) || (signals.sequence(index) == 0))
                                                      {
                                                          failures.Add();
                                                      } });
                sched_yield();
            }
        };

        minstd::array<Owner, SLOTS> owners = {{{signals, acknowledged, failures, 0},
                                               {signals, acknowledged, failures, 1},
                                               {signals, acknowledged, failures, 2},
                                               {signals, acknowledged, failures, 3}}};

        Thread owner_0(owners[0]);
        Thread owner_1(owners[1]);
        Thread owner_2(owners[2]);
        Thread owner_3(owners[3]);
        Thread waking(waker);
        Thread writing(writer);

        writing.Join();
        waking.Join();
        owner_0.Join();
        owner_1.Join();
        owner_2.Join();
        owner_3.Join();

        CHECK_EQUAL(0, failures.Count());

        for (uint32_t slot = 0; slot < SLOTS; slot++)
        {
            CHECK_EQUAL(ROUNDS, signals.sequence(slot));
        }
    }

    //  One slot changes hands between two generations at random.  Each generation is only ever signalled events of
    //      its own half, so an owner taking one of the other half took another owner's.

    TEST(CompletionSignalsStressTests, AnOwnerNeverTakesAnotherGenerationsEvents)
    {
        constexpr uint32_t SIGNALS = 20000;
        constexpr uint32_t FIRST = 11;
        constexpr uint32_t SECOND = 12;

        //  The odd-numbered events for the first, the even for the second.

        constexpr auto IS_FIRSTS = [](completion_event event)
        { return (static_cast<uint32_t>(event) % 2) == 1; };

        completion_signals<1> signals;
        Failures failures;
        Flag done;
        uint32_t taken_firsts = 0;
        uint32_t taken_seconds = 0;

        auto writer = [&]()
        {
            Random random(0x2545F491);

            for (uint32_t i = 0; i < SIGNALS; i++)
            {
                const uint32_t pick = random.Next();
                const bool firsts = (pick & 1) != 0;
                const uint32_t kind = 2 * ((pick >> 1) % (EVENT_KINDS / 2)) + (firsts ? 1 : 0);

                signals.signal(0, firsts ? FIRST : SECOND, static_cast<completion_event>(kind));
            }

            done.Set();
        };

        auto owner = [&](uint32_t generation, bool firsts, uint32_t &taken)
        {
            for (bool last = false; !last;)
            {
                last = done.IsSet();

                const completion_events events = signals.take_events(0, generation);

                for (uint32_t kind = 0; kind < EVENT_KINDS; kind++)
                {
                    const completion_event event = static_cast<completion_event>(kind);

                    if (events.contains(event))
                    {
                        taken++;

                        if (IS_FIRSTS(event) != firsts)
                        {
                            failures.Add();
                        }
                    }
                }
            }
        };

        auto first_owner = [&]()
        { owner(FIRST, true, taken_firsts); };

        auto second_owner = [&]()
        { owner(SECOND, false, taken_seconds); };

        Thread firsts(first_owner);
        Thread seconds(second_owner);
        Thread writing(writer);

        writing.Join();
        firsts.Join();
        seconds.Join();

        CHECK_EQUAL(0, failures.Count());
        CHECK_EQUAL(SIGNALS, signals.sequence(0));
        CHECK_TRUE(taken_firsts + taken_seconds > 0);
    }

    //  Wakers race to take the signalled mask while slots are signalled at random.  Between them and a last take,
    //      every slot signalled is named, and a slot is never named before its sequence has moved.

    TEST(CompletionSignalsStressTests, EverySignalledSlotIsNamedToSomeWaker)
    {
        constexpr uint32_t SLOTS = 64;
        constexpr uint32_t SIGNALS = 20000;
        constexpr uint32_t WAKERS = 3;

        completion_signals<SLOTS> signals;
        minstd::array<bool, SLOTS> written{};
        minstd::array<minstd::array<bool, SLOTS>, WAKERS> named{};
        Failures failures;
        Flag done;

        auto writer = [&]()
        {
            Random random(0x9E3779B9);

            for (uint32_t i = 0; i < SIGNALS; i++)
            {
                const uint32_t slot = random.Next() % SLOTS;

                written[slot] = true;
                signals.signal(slot, 1, EventFor(i));
            }

            done.Set();
        };

        struct Waker
        {
            void operator()()
            {
                for (bool last = false; !last;)
                {
                    last = done_.IsSet();

                    signals_.take_signalled().for_each([&](uint32_t index)
                                                       {
                                                           if (signals_.sequence(index) == 0)
                                                           {
                                                               failures_.Add();
                                                           }

                                                           named_[index] = true; });
                }
            }

            completion_signals<SLOTS> &signals_;
            minstd::array<bool, SLOTS> &named_;
            Failures &failures_;
            Flag &done_;
        };

        minstd::array<Waker, WAKERS> wakers = {{{signals, named[0], failures, done},
                                                {signals, named[1], failures, done},
                                                {signals, named[2], failures, done}}};

        Thread waker_0(wakers[0]);
        Thread waker_1(wakers[1]);
        Thread waker_2(wakers[2]);
        Thread writing(writer);

        writing.Join();
        waker_0.Join();
        waker_1.Join();
        waker_2.Join();

        minstd::array<bool, SLOTS> remaining{};

        signals.take_signalled().for_each([&](uint32_t index)
                                          { remaining[index] = true; });

        for (uint32_t slot = 0; slot < SLOTS; slot++)
        {
            const bool any = named[0][slot] || named[1][slot] || named[2][slot] || remaining[slot];

            CHECK_EQUAL_TEXT(written[slot], any, "a signalled slot was never named, or one never signalled was");
        }

        CHECK_EQUAL(0, failures.Count());
    }

    //  The stack as an OS runs it, through shared_stack over POSIX threads.  A network thread calls run_once(); a feeder
    //      gives the interface datagrams for four sockets, each read by a thread of its own that waits on its owner;
    //      a lookup thread opens and closes lookups, so slots change generation meanwhile, and waits for each without
    //      the lock.  A wait that times out with a
    //      datagram due is a lost wake-up.

    const ipv4_address HOST(10, 0, 2, 15);
    const ipv4_address PEER(10, 0, 2, 2);
    const mac_address HOST_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x01);
    const mac_address PEER_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x02);

    using PthreadStack = shared_stack<pthread_primitives>;

    constexpr uint32_t SOCKETS = network_stack_test_access::MAX_UDP_SOCKETS;
    constexpr uint32_t DATAGRAMS = 1500;           //  to each socket
    constexpr uint32_t LOOKUPS = 1500;
    constexpr milliseconds WAIT_TIMEOUT(5000);     //  far past any wait a datagram due should take, even under TSan

    constexpr size_t PAYLOAD = 64;

    uint8_t PayloadByte(uint8_t marker, uint32_t sequence, size_t offset)
    {
        return static_cast<uint8_t>(marker + (sequence * 3) + offset);
    }

    //  Its payload names the socket and its place in that socket's stream, so a reader sees a datagram torn, lost,
    //      repeated or out of order.

    ethernet_frame DatagramTo(uint16_t port, uint8_t marker, uint32_t sequence)
    {
        minstd::array<uint8_t, PAYLOAD> payload = {};

        for (size_t i = 0; i < PAYLOAD; i++)
        {
            payload[i] = PayloadByte(marker, sequence, i);
        }

        return udp_datagram_for({.source_ = PEER, .destination_ = HOST}, 1, {.source_ = udp_port(9000), .destination_ = udp_port(port)}, byte_view(payload))
            .to_frame({.source_ = PEER_MAC, .destination_ = HOST_MAC});
    }

    //  A bound interface, attached, and a socket on ports 5000 up.  The clock is skipped through the address check.

    class SharedStackUnderTest
    {
    public:
        SharedStackUnderTest()
        {
            {
                const PthreadStack::guard locked = shared_.lock();
                network_stack::bind_result bound = locked->bind(nic_, {.ip_address_ = HOST, .prefix_length_ = 24}, pthread_primitives::now());

                CHECK_TRUE(bound.has_value());
                binding_.emplace(minstd::move(*bound));

                for (uint32_t step = 0; (step < 16) && !binding_->configuration(); step++)
                {
                    const stack_time now = pthread_primitives::now();
                    const stack_time next = locked->next_deadline();

                    if (next > now)
                    {
                        pthread_primitives::advance(next - now);
                    }

                    locked->poll(pthread_primitives::now());
                }

                CHECK_TRUE(binding_->configuration().has_value());

                for (uint32_t i = 0; i < SOCKETS; i++)
                {
                    network_stack::open_udp_result opened = locked->open_udp(udp_port(static_cast<uint16_t>(5000 + i)));

                    CHECK_TRUE(opened.has_value());
                    sockets_[i].emplace(minstd::move(*opened));
                }
            }

            CHECK_TRUE(shared_.attach(nic_).has_value());
        }

        ~SharedStackUnderTest()
        {
            shared_.detach(nic_);

            {
                const PthreadStack::guard locked = shared_.lock();

                for (minstd::optional<udp_socket> &socket : sockets_)
                {
                    socket.reset();
                }

                binding_.reset();
            }

            CHECK_EQUAL(0, network_stack_test_access::owners(stack_));
        }

        PthreadStack &Shared()
        {
            return shared_;
        }

        network_stack &Stack()
        {
            return stack_;
        }

        fed_interface &Nic()
        {
            return nic_;
        }

        udp_socket &Socket(uint32_t index)
        {
            return *sockets_[index];
        }

    private:
        network_stack::create_result owner_ = create_test_stack();
        network_stack &stack_ = **owner_;
        PthreadStack shared_{stack_};
        fed_interface nic_{HOST_MAC};
        minstd::optional<binding> binding_;
        minstd::array<minstd::optional<udp_socket>, SOCKETS> sockets_;
    };

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(SharedStackConcurrencyTests)
    {};
#pragma GCC diagnostic pop

    TEST(SharedStackConcurrencyTests, OwnersWokenByTheirOwnSignalsMissNoDatagram)
    {
        SharedStackUnderTest under_test;
        PthreadStack &shared = under_test.Shared();
        minstd::array<uint32_t, SOCKETS> received{};
        Failures failures;
        Failures lost_wakes;
        Flag stop;

        auto network = [&]()
        {
            while (!stop.IsSet())
            {
                shared.run_once();
            }
        };

        //  Holds no socket more than its queue takes, so none is dropped and each reader expects exactly DATAGRAMS.

        auto feeder = [&]()
        {
            minstd::array<uint32_t, SOCKETS> sent{};

            for (uint32_t total = 0; total < SOCKETS * DATAGRAMS;)
            {
                bool fed = false;

                for (uint32_t i = 0; i < SOCKETS; i++)
                {
                    if ((sent[i] < DATAGRAMS) && (sent[i] - __atomic_load_n(&received[i], __ATOMIC_ACQUIRE) < network_stack_test_access::UDP_QUEUE_DEPTH) &&
                        under_test.Nic().feed(DatagramTo(static_cast<uint16_t>(5000 + i), static_cast<uint8_t>(i), sent[i])))
                    {
                        sent[i]++;
                        total++;
                        fed = true;
                    }
                }

                if (!fed)
                {
                    sched_yield();
                }
            }
        };

        struct Reader
        {
            void operator()()
            {
                udp_socket &socket = under_test_.Socket(index_);

                while (__atomic_load_n(&received_[index_], __ATOMIC_RELAXED) < DATAGRAMS)
                {
                    uint32_t read = 0;

                    //  No lock: receiving races the network thread adding to the socket's queue.

                    const uint32_t next = __atomic_load_n(&received_[index_], __ATOMIC_RELAXED);
                    const bool got = under_test_.Shared().wait_unlocked(socket, pthread_primitives::now() + WAIT_TIMEOUT, [&]()
                                                                        {
                                                                            for (udp_socket::receive_result datagram = socket.receive(); datagram; datagram = socket.receive())
                                                                            {
                                                                                const byte_view payload = datagram->payload_.view();

                                                                                for (size_t i = 0; i < PAYLOAD; i++)
                                                                                {
                                                                                    if ((payload.length() != PAYLOAD) || (payload[i] != PayloadByte(static_cast<uint8_t>(index_), next + read, i)))
                                                                                    {
                                                                                        failures_.Add();
                                                                                        break;
                                                                                    }
                                                                                }

                                                                                read++;
                                                                            }

                                                                            return read > 0; });

                    if (!got)
                    {
                        lost_wakes_.Add();
                    }

                    __atomic_fetch_add(&received_[index_], read, __ATOMIC_RELEASE);

                    //  No lock: the events taken race the network thread's next completion.

                    const completion_events events = socket.take_events();

                    if (!events.empty() && !events.contains(completion_event::RECEIVED))
                    {
                        failures_.Add();
                    }
                }
            }

            SharedStackUnderTest &under_test_;
            minstd::array<uint32_t, SOCKETS> &received_;
            Failures &failures_;
            Failures &lost_wakes_;
            uint32_t index_;
        };

        //  Each lookup of localhost settles at once in a slot that was another lookup's a moment before.

        auto lookups = [&]()
        {
            for (uint32_t i = 0; i < LOOKUPS; i++)
            {
                minstd::optional<lookup> name;

                {
                    const PthreadStack::guard locked = shared.lock();
                    network_stack::start_lookup_result started = locked->start_lookup("localhost", pthread_primitives::now());

                    if (started)
                    {
                        name.emplace(minstd::move(*started));
                    }
                }

                if (!name)
                {
                    failures.Add();
                    continue;
                }

                const bool settled = shared.wait_unlocked(*name, pthread_primitives::now() + WAIT_TIMEOUT, [&]()
                                                          { return name->state() == lookup_state::RESOLVED; });

                if (!settled || (name->completions() == 0) || !name->take_events().contains(completion_event::SETTLED))
                {
                    failures.Add();
                }

                const PthreadStack::guard locked = shared.lock();

                name->close();
            }
        };

        minstd::array<Reader, SOCKETS> readers = {{{under_test, received, failures, lost_wakes, 0},
                                                   {under_test, received, failures, lost_wakes, 1},
                                                   {under_test, received, failures, lost_wakes, 2},
                                                   {under_test, received, failures, lost_wakes, 3}}};

        Thread networking(network);
        Thread reader_0(readers[0]);
        Thread reader_1(readers[1]);
        Thread reader_2(readers[2]);
        Thread reader_3(readers[3]);
        Thread looking_up(lookups);
        Thread feeding(feeder);

        feeding.Join();
        looking_up.Join();
        reader_0.Join();
        reader_1.Join();
        reader_2.Join();
        reader_3.Join();

        const uint64_t udp_received = under_test.Stack().count(stack_counters::UDP_RECEIVED);

        //  A frame rings the network thread out of its sleep.

        stop.Set();
        CHECK_TRUE(under_test.Nic().feed(DatagramTo(6000, 0, 0)));
        networking.Join();

        CHECK_EQUAL(0, failures.Count());
        CHECK_EQUAL(0, lost_wakes.Count());

        for (uint32_t i = 0; i < SOCKETS; i++)
        {
            CHECK_EQUAL(DATAGRAMS, received[i]);
        }

        CHECK_EQUAL(0, under_test.Stack().count(stack_counters::UDP_QUEUE_DROPS));
        CHECK_EQUAL(SOCKETS * DATAGRAMS, udp_received);
    }
} // namespace
