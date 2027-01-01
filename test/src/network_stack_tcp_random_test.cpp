// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "ip_family_support.h"
#include "minimaltcpip.h"
#include "network_stack_test_access.h"
#include "simulated_link.h"
#include "stack_test_support.h"
#include "state_pipe.h"

#include <algorithm>
#include <array>
#include <functional>
#include <optional>
#include <utility>

//  Two stacks and the tasks that use them, over a link where anything may happen: loss, duplicates, reordering, a path
//      MTU that moves, outages, full interfaces, connections shut down, closed or aborted at any moment, and stacks
//      replaced by others that take over what they were doing.  A seed decides all of it and time is simulated, so a failure names its seed and happens again.
//
//      After each step every connection must hold to what Check() says, and each must come to an end.

#ifndef TCP_RANDOM_SEEDS
#define TCP_RANDOM_SEEDS 1000
#endif

#ifndef TCP_RANDOM_FIRST_SEED
#define TCP_RANDOM_FIRST_SEED 1
#endif

namespace
{
    using namespace minimaltcpip;

    using Access = network_stack_test_access;
    using Counter = network_stack::counter;
    using Code = tcp_connection_result_code;
    using State = tcp_state;
    using Ending = tcp_ending;

    enum class Side : uint32_t
    {
        CLIENT,
        SERVER
    };

    const minstd::array<mac_address, 2> MACS = {mac_address(0x02, 0x54, 0x4E, 0x00, 0x00, 0x01), mac_address(0x02, 0x54, 0x4E, 0x00, 0x00, 0x02)};
    const tcp_port HTTP(80);

    constexpr uint32_t MAX_PAIRS = 3;
    constexpr uint32_t MAX_STREAM = 120000;
    constexpr milliseconds STUCK_AFTER{1200000};        //  longer than any timer a live connection waits for
    constexpr milliseconds ALL_FREED_AFTER{900000};

    constexpr size_t Index(Side side)
    {
        return static_cast<size_t>(side);
    }

    constexpr Side Other(Side side)
    {
        return (side == Side::CLIENT) ? Side::SERVER : Side::CLIENT;
    }

    bool Connecting(State state)
    {
        return (state == State::SYN_SENT) || (state == State::SYN_RECEIVED);
    }

    bool Over(State state)
    {
        return (state == State::CLOSED) || (state == State::TIME_WAIT);
    }

    template <typename RESULT>
    auto Started(RESULT &&result)
    {
        CHECK_TRUE(result.has_value());
        return minstd::move(*result);
    }

    //  What a seed makes of the link and of the interfaces.

    struct Conditions
    {
        uint32_t drop_per_mille_ = 0;
        uint32_t duplicate_per_mille_ = 0;
        uint32_t least_delay_ = 0;
        uint32_t jitter_ = 0;
        uint32_t mtu_falls_per_mille_ = 0;      //  the chance, as each frame is carried, that the path MTU moves
        uint32_t mtu_falls_after_loss_per_mille_ = 0;       //  so that recoveries meet it
        uint32_t outage_per_mille_ = 0;         //  the chance, likewise, that the link goes down
        uint32_t full_per_mille_ = 0;           //  the chance, at each step, that an interface is full
        uint32_t interface_room_ = queued_interface::CAPACITY;
        bool sack_ = true;
        uint32_t replaced_per_mille_ = 0;       //  the chance, at each step, that a stack hands over to a new one

        static Conditions From(die &dice)
        {
            constexpr uint32_t ROOMS[] = {2, 8, 32, queued_interface::CAPACITY};

            return {.drop_per_mille_ = dice.below(2) * dice.below(80),
                    .duplicate_per_mille_ = dice.below(2) * dice.below(40),
                    .least_delay_ = dice.below(60),
                    .jitter_ = dice.below(2) * dice.below(40),
                    .mtu_falls_per_mille_ = dice.below(2) * dice.below(40),
                    .mtu_falls_after_loss_per_mille_ = dice.below(2) * dice.below(700),
                    .outage_per_mille_ = dice.below(2) * dice.below(3),
                    .full_per_mille_ = dice.below(2) * dice.below(100),
                    .interface_room_ = ROOMS[dice.below(4)],
                    .sack_ = dice.below(2) == 0,
                    .replaced_per_mille_ = dice.below(2) * dice.below(30)};
        }
    };

    //  What the runs met, to show that the test does what it is for.

    struct Tally
    {
        uint64_t recoveries_ = 0;
        uint64_t timeouts_ = 0;
        uint64_t path_mtu_errors_ = 0;
        uint64_t refused_ = 0;
        uint64_t slept_to_send_ = 0;
        uint64_t slept_to_receive_ = 0;
        uint64_t completed_ = 0;                //  connections whose streams both arrived whole
        uint64_t replaced_ = 0;                 //  stacks, with a connection open
        uint64_t given_up_ = 0;                 //  connections the link lost too much of for too long
    };

    //  A task in an owner's wait_until(): it tries, then sleeps until its owner completes something.

    class Task
    {
    public:
        enum class Outcome : uint32_t
        {
            FINISHED,
            SLEEPS,
            PAUSES              //  does something else for a while, then tries again
        };

        template <typename ATTEMPT>
        void Run(const control_block_owner &owner, stack_time now, ATTEMPT &&attempt)
        {
            while (!finished_ && (now >= resumes_) && !Asleep(owner))
            {
                seen_ = owner.completions();

                const Outcome outcome = attempt();

                finished_ = (outcome == Outcome::FINISHED);
                asleep_ = (outcome == Outcome::SLEEPS);
            }
        }

        Outcome PauseUntil(stack_time when)
        {
            resumes_ = when;

            return Outcome::PAUSES;
        }

        //  As a client is told to look again when what it uses was replaced.

        void Wake()
        {
            asleep_ = false;
        }

        bool Asleep(const control_block_owner &owner) const
        {
            return asleep_ && (owner.completions() == seen_);
        }

        bool Finished() const
        {
            return finished_;
        }

        stack_time NextLook() const
        {
            return (finished_ || asleep_) ? NO_DEADLINE : resumes_;
        }

    private:
        uint32_t seen_ = 0;
        bool asleep_ = false;
        bool finished_ = false;
        stack_time resumes_;
    };

    //  One end of a connection and the tasks that share it: one writes its stream and shuts down, one reads and checks
    //      the peer's, two wait for the handshake and the end, and one may end it early.

    class End
    {
    public:
        enum class Interruption : uint32_t
        {
            NONE,
            SHUTDOWN,
            ABORT,
            CLOSE
        };

        struct Plan
        {
            uint32_t length_ = 0;
            uint32_t write_pause_per_mille_ = 0;
            uint32_t read_pause_per_mille_ = 0;
            Interruption interruption_ = Interruption::NONE;
            stack_time interrupt_at_;

            static Plan From(die &dice, stack_time now)
            {
                constexpr Interruption INTERRUPTIONS[] = {Interruption::NONE, Interruption::NONE, Interruption::NONE, Interruption::NONE,
                                                          Interruption::SHUTDOWN, Interruption::ABORT, Interruption::ABORT, Interruption::CLOSE};
                constexpr uint32_t PAUSES[] = {0, 0, 20, 200};

                return {.length_ = dice.below(5) * dice.below(MAX_STREAM / 4),
                        .write_pause_per_mille_ = PAUSES[dice.below(4)],
                        .read_pause_per_mille_ = PAUSES[dice.below(4)],
                        .interruption_ = INTERRUPTIONS[dice.below(8)],
                        .interrupt_at_ = now + milliseconds(dice.below(2) ? dice.below(400) : dice.below(5000))};
            }
        };

        End(Side side, tcp_connection &&connection, const Plan &plan, uint64_t seed)
            : side_(side),
              connection_(minstd::move(connection)),
              endpoints_(connection_.status().endpoints_),
              plan_(plan),
              dice_(seed)
        {
        }

        Side Where() const
        {
            return side_;
        }

        control_block_id Id() const
        {
            return connection_.id();
        }

        //  The same connection, from the stack that took over.

        void Adopt(tcp_connection &&connection)
        {
            connection_ = minstd::move(connection);

            for (Task *const task : {&handshake_, &writer_, &reader_, &ending_})
            {
                task->Wake();
            }
        }

        tcp_port ClientPort() const
        {
            return (side_ == Side::CLIENT) ? endpoints_.local_.port_ : endpoints_.remote_.port_;
        }

        void Run(stack_time now, Tally &tally)
        {
            if (gone_)
            {
                return;
            }

            handshake_.Run(connection_, now, [&]()
                           { return Connecting(connection_.progress().state_) ? Task::Outcome::SLEEPS : Task::Outcome::FINISHED; });
            writer_.Run(connection_, now, [&]()
                        { return Write(now, tally); });
            reader_.Run(connection_, now, [&]()
                        { return Read(now, tally); });
            ending_.Run(connection_, now, [&]()
                        { return Over(connection_.progress().state_) ? Task::Outcome::FINISHED : Task::Outcome::SLEEPS; });

            if (now >= plan_.interrupt_at_)
            {
                Interrupt(now);
            }
        }

        stack_time NextLook() const
        {
            if (gone_)
            {
                return NO_DEADLINE;
            }

            const stack_time interrupts = (plan_.interruption_ == Interruption::NONE) ? NO_DEADLINE : plan_.interrupt_at_;

            return minstd::min(interrupts, minstd::min(writer_.NextLook(), reader_.NextLook()));
        }

        //  What is wrong with it now, or empty.  A task that sleeps while there is something for it was not woken.

        minstd::string_view Wrong() const
        {
            if (gone_)
            {
                return {};
            }

            const tcp_status status = connection_.status();
            const bool closed = (status.state_ == State::CLOSED);
            const bool reset = (status.ending_ != Ending::OPEN) && (status.ending_ != Ending::CLOSED);

            if (handshake_.Asleep(connection_) && !Connecting(status.state_))
            {
                return "a task sleeps though the handshake is over";
            }

            if (ending_.Asleep(connection_) && Over(status.state_))
            {
                return "a task sleeps though the connection has ended";
            }

            const bool waits_to_shut_down = (sent_ == plan_.length_) && Connecting(status.state_);
            const bool has_room = (status.queued_ < network_stack_limits::TCP_SEND_BUFFER) && !waits_to_shut_down;

            if (writer_.Asleep(connection_) && (closed || shut_down_ || has_room))
            {
                return "a sender sleeps though it would hear something";
            }

            if (reader_.Asleep(connection_) && (reset || status.peer_finished_ || (status.readable_ > 0)))
            {
                return "a receiver sleeps though it would hear something";
            }

            if (!Over(status.state_) && !Connecting(status.state_) && (status.congestion_window_ < status.send_mss_))
            {
                return "the congestion window holds no segment";
            }

            return {};
        }

        //  From now on it may send nothing from its stream.

        void NoteClosed()
        {
            closed_ = closed_ || (!gone_ && (connection_.progress().state_ == State::CLOSED));
        }

        bool Closed() const
        {
            return closed_;
        }

        bool Gone() const
        {
            return gone_;
        }

        //  Ended, or with nothing to say to a peer that has gone, which it then can't know.  A FIN not yet acknowledged
        //      still has something to say: it goes again until it is, or R2 ends the connection.

        bool Settled(bool peer_gone) const
        {
            const State state = connection_.progress().state_;
            const bool fin_unacknowledged = (state == State::FIN_WAIT_1) || (state == State::CLOSING) || (state == State::LAST_ACK);

            return gone_ || Over(state) || (peer_gone && (connection_.status().queued_ == 0) && !fin_unacknowledged);
        }

        bool Interrupted() const
        {
            return interrupted_;
        }

        Ending HowItEnded() const
        {
            return connection_.progress().ending_;
        }

        size_t Sent() const
        {
            return sent_;
        }

        size_t Received() const
        {
            return received_;
        }

        bool PeerEnded() const
        {
            return peer_ended_;
        }

        //  Changes whenever anything comes of it.

        uint64_t Progress() const
        {
            return (static_cast<uint64_t>(sent_ + received_) << 8) | (gone_ ? 0xFFU : static_cast<uint32_t>(connection_.progress().state_));
        }

        void Close()
        {
            if (!gone_)
            {
                connection_.close();
                gone_ = true;
            }
        }

    private:
        Side side_;
        tcp_connection connection_;
        tcp_endpoints endpoints_;
        Plan plan_;
        die dice_;
        Task handshake_;
        Task writer_;
        Task reader_;
        Task ending_;
        size_t sent_ = 0;
        size_t received_ = 0;
        bool shut_down_ = false;
        bool peer_ended_ = false;
        bool interrupted_ = false;
        bool closed_ = false;
        bool gone_ = false;

        uint32_t Salt(Side side) const
        {
            return (static_cast<uint32_t>(ClientPort().value()) * 2) + static_cast<uint32_t>(side);
        }

        Task::Outcome Write(stack_time now, Tally &tally)
        {
            while (sent_ < plan_.length_)
            {
                byte_buffer<2048> bytes;
                const size_t length = minstd::min<size_t>(plan_.length_ - sent_, 1 + dice_.below(2048));

                for (size_t i = 0; i < length; i++)
                {
                    bytes.append(stream_byte(Salt(side_), sent_ + i));
                }

                const tcp_connection::send_result taken = connection_.send(bytes.view());

                if (!taken && (taken.result_code() == Code::FULL))
                {
                    tally.slept_to_send_++;
                    return Task::Outcome::SLEEPS;
                }

                if (!taken)
                {
                    return Task::Outcome::FINISHED;
                }

                sent_ += *taken;

                if (dice_.per_mille(plan_.write_pause_per_mille_))
                {
                    return writer_.PauseUntil(now + milliseconds(1 + dice_.below(700)));
                }
            }

            //  A shutdown() before then would end the connection with nothing sent.

            if (Connecting(connection_.progress().state_))
            {
                return Task::Outcome::SLEEPS;
            }

            (void)at(now, connection_).shutdown();
            shut_down_ = true;

            return Task::Outcome::FINISHED;
        }

        Task::Outcome Read(stack_time now, Tally &tally)
        {
            for (;;)
            {
                const tcp_connection::receive_result bytes = connection_.receive();

                if (!bytes && (bytes.result_code() == Code::EMPTY))
                {
                    tally.slept_to_receive_++;
                    return Task::Outcome::SLEEPS;
                }

                if (!bytes)
                {
                    peer_ended_ = (bytes.result_code() == Code::END);
                    return Task::Outcome::FINISHED;
                }

                for (size_t i = 0; i < bytes->length(); i++)
                {
                    if ((*bytes)[i] != stream_byte(Salt(Other(side_)), received_ + i))
                    {
                        FAIL("a byte is out of place");
                    }
                }

                received_ += bytes->length();

                if (dice_.per_mille(plan_.read_pause_per_mille_))
                {
                    return reader_.PauseUntil(now + milliseconds(1 + dice_.below(1500)));
                }
            }
        }

        void Interrupt(stack_time now)
        {
            const Interruption interruption = plan_.interruption_;

            plan_.interruption_ = Interruption::NONE;

            switch (interruption)
            {
            case Interruption::NONE:
                return;

            case Interruption::SHUTDOWN:
                (void)at(now, connection_).shutdown();
                shut_down_ = true;
                return;

            case Interruption::ABORT:
                at(now, connection_).abort();
                break;

            case Interruption::CLOSE:
                Close();
                break;
            }

            interrupted_ = true;
        }
    };

    //  Frames on their way, each due at its time.  Of two due together, the one sent first arrives first.

    class InFlight
    {
    public:
        struct Arrival
        {
            stack_time when_;
            uint64_t order_ = 0;
            uint32_t slot_ = 0;
            Side to_ = Side::CLIENT;
        };

        InFlight()
        {
            for (uint32_t i = 0; i < CAPACITY; i++)
            {
                free_[i] = i;
            }
        }

        void Put(const ethernet_frame &frame, Side to, stack_time when)
        {
            CHECK_TRUE(count_ < CAPACITY);

            const uint32_t slot = free_[count_];

            frames_[slot] = frame;
            arrivals_[count_++] = {.when_ = when, .order_ = ++order_, .slot_ = slot, .to_ = to};
        }

        stack_time Next() const
        {
            return (count_ > 0) ? arrivals_[Earliest()].when_ : NO_DEADLINE;
        }

        //  For Next() to have given a time.  Its frame() is valid until the next Put().

        Arrival Take()
        {
            const uint32_t which = Earliest();
            const Arrival taken = arrivals_[which];

            arrivals_[which] = arrivals_[--count_];
            free_[count_] = taken.slot_;

            return taken;
        }

        const ethernet_frame &Frame(const Arrival &arrival) const
        {
            return frames_[arrival.slot_];
        }

    private:
        static constexpr uint32_t CAPACITY = 2048;

        minstd::array<ethernet_frame, CAPACITY> frames_;
        minstd::array<uint32_t, CAPACITY> free_;            //  those from count_ on are free
        minstd::array<Arrival, CAPACITY> arrivals_;
        uint32_t count_ = 0;
        uint64_t order_ = 0;

        uint32_t Earliest() const
        {
            uint32_t earliest = 0;

            for (uint32_t i = 1; i < count_; i++)
            {
                const Arrival &one = arrivals_[i];
                const Arrival &best = arrivals_[earliest];

                if ((one.when_ < best.when_) || ((one.when_ == best.when_) && (one.order_ < best.order_)))
                {
                    earliest = i;
                }
            }

            return earliest;
        }
    };

    //  One seed's run.

    class World
    {
    public:
        World(uint64_t seed, ip_family family, Tally &tally)
            : seed_(seed),
              family_(family),
              tally_(tally),
              dice_(seed * 0x9E3779B97F4A7C15ULL),
              conditions_(Conditions::From(dice_)),
              stacks_{create_test_stack(test_key(static_cast<uint8_t>(seed)), platforms_[0]),
                      create_test_stack(test_key(static_cast<uint8_t>(seed + 100)), platforms_[1])},
              interfaces_{queued_interface(MACS[0], conditions_.interface_room_), queued_interface(MACS[1], conditions_.interface_room_)},
              pairs_(1 + dice_.below(MAX_PAIRS))
        {
        }

        void Run()
        {
            for (size_t i = 0; i < 2; i++)
            {
                bound_[i].emplace(Attach(i));
            }

            while (!(has_address(*bound_[0], family_) && has_address(*bound_[1], family_)))
            {
                Step();
            }

            listener_.emplace(Started(Stack(Index(Side::SERVER)).interfaces().listen_tcp(HTTP, {})));

            for (uint32_t i = 0; i < pairs_; i++)
            {
                Add(Side::CLIENT, Started(at(now_, Stack(Index(Side::CLIENT)).interfaces()).connect_tcp({.ip_address_ = addresses_[Index(Side::SERVER)], .port_ = HTTP}, {.no_delay_ = dice_.below(2) == 0})));
            }

            progressed_ = now_;

            while (!AllSettled())
            {
                Step();
                CheckProgress();
            }

            CheckOutcomes();

            listener_->close();

            for (minstd::optional<End> &end : ends_)
            {
                if (end)
                {
                    end->Close();
                }
            }

            const stack_time freed_by = now_ + ALL_FREED_AFTER;

            while (now_ < freed_by)
            {
                Step(freed_by);
            }

            for (size_t i = 0; i < 2; i++)
            {
                Insist(Access::connections(Stack(i)) == 0, "a closed connection still holds its slot");
                tally_.recoveries_ += Stack(i).count(Counter::TCP_FAST_RETRANSMITS);
                tally_.timeouts_ += Stack(i).count(Counter::TCP_RETRANSMITTED);
                tally_.refused_ += interfaces_[i].refused();
            }
        }

    private:
        uint64_t seed_;
        const ip_family family_;
        const minstd::array<ip_address, 2> addresses_ = {host_address(family_, 15), host_address(family_, 2)};
        const uint32_t least_path_mtu_ = (family_ == ip_family::IPV4) ? path_mtu_cache::MIN_MTU : ipv6_header::MINIMUM_MTU;
        Tally &tally_;
        die dice_;
        Conditions conditions_;
        minstd::array<test_platform, 2> platforms_;
        minstd::array<network_stack::create_result, 2> stacks_;
        minstd::array<queued_interface, 2> interfaces_;
        minstd::array<minstd::optional<attached_interface>, 2> bound_;
        uint32_t pairs_;
        minstd::array<uint32_t, 2> rings_seen_{};        //  each platform's rings when the network task last looked
        minstd::array<stack_time, 2> full_until_{};
        InFlight in_flight_;
        minstd::optional<tcp_listener> listener_;
        Task acceptor_;
        minstd::array<minstd::optional<End>, 2 * MAX_PAIRS + 2> ends_;
        uint32_t path_mtu_ = 1500;
        stack_time mtu_falls_at_ = NO_DEADLINE;
        stack_time down_until_;
        stack_time now_ = stack_time(milliseconds(0));
        stack_time progressed_;
        uint64_t progress_ = 0;

        network_stack &Stack(size_t side)
        {
            return **stacks_[side];
        }

        void Insist(bool holds, minstd::string_view otherwise) const
        {
            if (!holds)
            {
                FAIL(StringFromFormat("seed %lu over IPv%d, at %ld ms: %.*s", static_cast<unsigned long>(seed_), (family_ == ip_family::IPV4) ? 4 : 6,
                                      static_cast<long>(duration_cast<milliseconds>(now_.time_since_epoch()).count()), static_cast<int>(otherwise.size()),
                                      otherwise.data())
                         .asCharString());
            }
        }

        attached_interface Attach(size_t side)
        {
            return attach_host(at(now_, Stack(side)), interfaces_[side], addresses_[side]);
        }

        void Add(Side side, tcp_connection &&connection)
        {
            for (minstd::optional<End> &end : ends_)
            {
                if (!end)
                {
                    end.emplace(side, minstd::move(connection), End::Plan::From(dice_, now_), (seed_ << 8) + dice_.below(1U << 30));
                    return;
                }
            }

            Insist(false, "more connections than were opened");
        }

        //  Every owner that is held must come back, and nothing else.

        class Successor : public restored_owners
        {
        public:
            Successor(World &world, Side side)
                : world_(world),
                  side_(side)
            {
            }

            void take(tcp_listener &&listener) override
            {
                world_.Insist((side_ == Side::SERVER) && world_.listener_ && (world_.listener_->id() == listener.id()), "a listener nobody had came back");
                *world_.listener_ = minstd::move(listener);
                world_.acceptor_.Wake();
                taken_++;
            }

            void take(tcp_connection &&connection) override
            {
                for (minstd::optional<End> &end : world_.ends_)
                {
                    if (end && !end->Gone() && (end->Where() == side_) && (end->Id() == connection.id()))
                    {
                        end->Adopt(minstd::move(connection));
                        taken_++;
                        return;
                    }
                }

                world_.Insist(false, "a connection nobody had came back");
            }

            uint32_t Taken() const
            {
                return taken_;
            }

        private:
            World &world_;
            Side side_;
            uint32_t taken_ = 0;
        };

        void ReplaceStack(Side side)
        {
            static state_pipe pipe;

            const size_t i = Index(side);
            uint32_t held = ((side == Side::SERVER) && listener_ && (listener_->id() != control_block_id())) ? 1 : 0;

            for (const minstd::optional<End> &end : ends_)
            {
                held += (end && !end->Gone() && (end->Where() == side)) ? 1 : 0;
            }

            pipe.clear();
            at(now_, Stack(i)).save(pipe);
            Carry(side);

            network_stack::create_result next = create_test_stack(test_key(static_cast<uint8_t>(dice_.below(200) + 1)), platforms_[i]);
            attached_interface bound = Started(attach(**next, interfaces_[i]));
            Successor successor(*this, side);

            //  The old one's owners close as the new ones replace them, which it says nothing of to anyone.

            Insist((*next)->restore(pipe, successor).has_value(), "a stack couldn't take over");
            Insist(pipe.read_all(), "a stack left some of the state unread");
            Insist(successor.Taken() == held, "an owner was lost");
            tally_.replaced_ += (held > 0) ? 1 : 0;

            bound_[i].emplace(minstd::move(bound));
            stacks_[i] = minstd::move(next);
        }

        //  What is done without time passing, then what the next moment brings.

        void Step(stack_time no_later_than = NO_DEADLINE)
        {
            Accept();

            for (minstd::optional<End> &end : ends_)
            {
                if (end)
                {
                    end->Run(now_, tally_);
                }
            }

            Check();
            Carry(Side::CLIENT);
            Carry(Side::SERVER);

            if (listener_ && dice_.per_mille(conditions_.replaced_per_mille_))
            {
                ReplaceStack((dice_.below(2) == 0) ? Side::CLIENT : Side::SERVER);
                Check();
            }

            for (minstd::optional<End> &end : ends_)
            {
                if (end && !Access::holds_datagrams(Stack(Index(end->Where()))))        //  which it may have sent while open
                {
                    end->NoteClosed();
                }
            }

            Advance(no_later_than);

            while (in_flight_.Next() <= now_)
            {
                const InFlight::Arrival arrival = in_flight_.Take();
                const size_t to = Index(arrival.to_);

                input(Stack(to), interfaces_[to], in_flight_.Frame(arrival), now_);
                Check();
            }

            for (size_t i = 0; i < 2; i++)
            {
                if (TakeRing(i) || (next_deadline(Stack(i)) <= now_))
                {
                    poll(Stack(i), now_);
                }
            }

            Check();
        }

        //  Whether the stack rang its network task since it last looked.

        bool Rung(size_t i) const
        {
            return platforms_[i].rings_ != rings_seen_[i];
        }

        bool TakeRing(size_t i)
        {
            const bool rung = Rung(i);

            rings_seen_[i] = platforms_[i].rings_;

            return rung;
        }

        void Accept()
        {
            if (!listener_)
            {
                return;
            }

            acceptor_.Run(*listener_, now_, [&]()
                          {
                              for (tcp_listener::accept_result accepted = listener_->accept(); accepted; accepted = listener_->accept())
                              {
                                  Add(Side::SERVER, minstd::move(*accepted));
                              }

                              return Task::Outcome::SLEEPS; });
        }

        //  A rung network task usually runs at once, but may be late enough that more arrives first.

        void Advance(stack_time no_later_than)
        {
            const bool rung = Rung(0) || Rung(1);

            if (rung && (dice_.below(4) != 0))
            {
                return;
            }

            stack_time next = minstd::min(no_later_than, in_flight_.Next());

            next = minstd::min(next, minstd::min(next_deadline(Stack(0)), next_deadline(Stack(1))));
            next = rung ? minstd::min<stack_time>(next, now_ + milliseconds(5)) : next;

            for (const minstd::optional<End> &end : ends_)
            {
                next = end ? minstd::min(next, end->NextLook()) : next;
            }

            if ((next == NO_DEADLINE) && listener_ && AllSettled())     //  by what this step noticed, such as a peer closed
            {
                return;
            }

            Insist(next != NO_DEADLINE, "nothing will ever happen again");

            now_ = minstd::max(now_, next);

            for (size_t i = 0; i < 2; i++)
            {
                if (dice_.per_mille(conditions_.full_per_mille_))
                {
                    full_until_[i] = now_ + milliseconds(1 + dice_.below(30));
                }

                interfaces_[i].set_full(now_ < full_until_[i]);
            }
        }

        void Carry(Side from)
        {
            queued_interface &interface = interfaces_[Index(from)];

            for (queued_interface::take_result frame = interface.take(); frame; frame = interface.take())
            {
                CheckSent(from, *frame);
                ChangeTheLink();

                if ((now_ < down_until_) || dice_.per_mille(conditions_.drop_per_mille_))
                {
                    if (dice_.per_mille(conditions_.mtu_falls_after_loss_per_mille_))
                    {
                        mtu_falls_at_ = now_ + milliseconds(dice_.below(2 * conditions_.least_delay_ + 1));
                    }

                    continue;
                }

                const minstd::optional<ip_packet> packet = packet_in(*frame);

                if (packet && (packet->bytes().length() > path_mtu_))
                {
                    tally_.path_mtu_errors_++;
                    Put(TooBig(from, *frame), from);
                    continue;
                }

                for (uint32_t copies = dice_.per_mille(conditions_.duplicate_per_mille_) ? 2 : 1; copies > 0; copies--)
                {
                    Put(conditions_.sack_ ? *frame : WithoutSack(from, *frame), Other(from));
                }
            }
        }

        void Put(const ethernet_frame &frame, Side to)
        {
            in_flight_.Put(frame, to, now_ + milliseconds(conditions_.least_delay_ + dice_.below(conditions_.jitter_ + 1)));
        }

        void ChangeTheLink()
        {
            if (now_ >= mtu_falls_at_)
            {
                path_mtu_ = least_path_mtu_ + dice_.below(path_mtu_ - least_path_mtu_ + 1);
                mtu_falls_at_ = NO_DEADLINE;
            }

            if (dice_.per_mille(conditions_.mtu_falls_per_mille_))
            {
                path_mtu_ = least_path_mtu_ + dice_.below(1501 - least_path_mtu_);
            }

            if (dice_.per_mille(conditions_.outage_per_mille_))
            {
                down_until_ = now_ + milliseconds(dice_.below(8000));
            }
        }

        //  The router's answer to a datagram that doesn't fit, with the MTU that would.

        ethernet_frame TooBig(Side from, const ethernet_frame &original) const
        {
            return error_about(original, {.kind_ = icmp_error_kind::PACKET_TOO_BIG, .mtu_ = path_mtu_}, addresses_[Index(Other(from))])
                .to_frame({.source_ = MACS[Index(Other(from))], .destination_ = MACS[Index(from)]});
        }

        //  A SYN as from a host that has no selective acknowledgment, so recovery is NewReno's.

        static ethernet_frame WithoutSack(Side from, const ethernet_frame &frame)
        {
            const minstd::optional<tcp_segment> segment = segment_in(frame);

            if (!segment || !segment->control().syn_)
            {
                return frame;
            }

            return tcp_segment_for(packet_in(frame)->endpoints(), 1,
                                   {.ports_ = {.source_ = segment->source_port(), .destination_ = segment->destination_port()},
                                    .sequence_ = segment->sequence(),
                                    .acknowledgment_ = segment->acknowledgment(),
                                    .control_ = segment->control(),
                                    .window_ = segment->window(),
                                    .mss_ = segment->mss(),
                                    .window_shift_ = segment->window_shift()},
                                   byte_view())
                .to_frame({.source_ = MACS[Index(from)], .destination_ = MACS[Index(Other(from))]});
        }

        void CheckSent(Side from, const ethernet_frame &frame) const
        {
            if (!holds_tcp(frame))
            {
                return;
            }

            const minstd::optional<tcp_segment> segment = segment_in(frame);

            Insist(segment.has_value(), "a malformed segment was sent");

            const tcp_port client_port = (from == Side::CLIENT) ? segment->source_port() : segment->destination_port();

            for (const minstd::optional<End> &end : ends_)
            {
                if (end && (end->Where() == from) && (end->ClientPort() == client_port))
                {
                    Insist(!end->Closed() || segment->payload().empty(), "a closed connection sent data");
                }
            }
        }

        void Check()
        {
            for (const minstd::optional<End> &end : ends_)
            {
                const minstd::string_view wrong = end ? end->Wrong() : minstd::string_view();

                Insist(wrong.empty(), wrong);
            }

            for (size_t i = 0; i < 2; i++)
            {
                Insist(Access::dispatcher_agrees(Stack(i)), "the dispatcher disagrees with the connections");
                Insist(Access::published_states_agree(Stack(i)), "an owner's published state is stale");
            }
        }

        using PeerResult = minstd::optional<minstd::reference_wrapper<const End>>;

        PeerResult PeerOf(const End &end) const
        {
            for (const minstd::optional<End> &other : ends_)
            {
                if (other && (other->Where() != end.Where()) && (other->ClientPort() == end.ClientPort()))
                {
                    return minstd::reference_wrapper<const End>(*other);
                }
            }

            return minstd::nullopt;
        }

        bool AllSettled() const
        {
            for (const minstd::optional<End> &end : ends_)
            {
                const PeerResult peer = end ? PeerOf(*end) : minstd::nullopt;

                if (end && !end->Settled(peer && (peer->get().Gone() || peer->get().Closed())))
                {
                    return false;
                }
            }

            return true;
        }

        void CheckProgress()
        {
            uint64_t progress = 0;

            for (const minstd::optional<End> &end : ends_)
            {
                progress = (progress * 31) + (end ? end->Progress() : 0);
            }

            if (progress != progress_)
            {
                progress_ = progress;
                progressed_ = now_;
            }

            Insist(now_ < progressed_ + STUCK_AFTER, "a connection is stuck");
        }

        //  A full interface loses what it refuses and nothing sends again, as an ACK.

        bool Lossy() const
        {
            return (conditions_.drop_per_mille_ > 0) || (conditions_.outage_per_mille_ > 0) || (conditions_.full_per_mille_ > 0);
        }

        //  Whatever a FIN followed arrived whole, and nothing ends badly unless an end or the link made it.

        void CheckOutcomes()
        {
            for (const minstd::optional<End> &end : ends_)
            {
                const PeerResult peer = end ? PeerOf(*end) : minstd::nullopt;

                if (!peer)
                {
                    continue;
                }

                Insist(!end->PeerEnded() || (end->Received() == peer->get().Sent()), "the stream ended before all of it arrived");

                if (Lossy() && ((end->HowItEnded() == Ending::TIMED_OUT) || (peer->get().HowItEnded() == Ending::TIMED_OUT)))
                {
                    tally_.given_up_++;
                }
                else if (!end->Interrupted() && !peer->get().Interrupted())
                {
                    Insist(end->HowItEnded() == Ending::CLOSED, "a connection was lost");
                    tally_.completed_ += (end->PeerEnded() && (end->Where() == Side::CLIENT)) ? 1 : 0;
                }
            }
        }
    };

    struct TcpRandomTests : public Utest
    {
        const ip_family family_;

        explicit TcpRandomTests(ip_family family)
            : family_(family)
        {
        }
    };

    TEST_EACH_FAMILY(TcpRandomTests, WhateverHappensEveryConnectionSendsWakesItsTasksAndEnds)
    {
        Tally tally;

        for (uint64_t seed = TCP_RANDOM_FIRST_SEED; seed < TCP_RANDOM_FIRST_SEED + TCP_RANDOM_SEEDS; seed++)
        {
            World(seed, family_, tally).Run();
        }

        if (TCP_RANDOM_SEEDS < 100)
        {
            return;         //  too few to have met everything
        }

        CHECK_TRUE(tally.recoveries_ > 0);
        CHECK_TRUE(tally.timeouts_ > 0);
        CHECK_TRUE(tally.path_mtu_errors_ > 0);
        CHECK_TRUE(tally.refused_ > 0);
        CHECK_TRUE(tally.slept_to_send_ > 0);
        CHECK_TRUE(tally.slept_to_receive_ > 0);
        CHECK_TRUE(tally.replaced_ > 0);
        CHECK_TRUE(tally.completed_ > TCP_RANDOM_SEEDS / 2);
        CHECK_TRUE(tally.given_up_ < TCP_RANDOM_SEEDS / 100);
    }
} // namespace
