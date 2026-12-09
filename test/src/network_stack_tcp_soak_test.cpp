// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "minimaltcpip.h"
#include "network_stack_test_access.h"
#include "stack_test_support.h"

#include <array>
#include <optional>
#include <utility>

namespace
{
    using namespace minimaltcpip;

    using Counter = network_stack::counter;
    using Code = tcp_connection_result_code;

    const ipv4_address CLIENT(10, 0, 2, 15);
    const ipv4_address SERVER(10, 0, 2, 2);
    const mac_address CLIENT_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x01);
    const mac_address SERVER_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x02);
    const tcp_port HTTP(80);

    constexpr size_t STREAM_LENGTH = 1024 * 1024;
    constexpr size_t CHUNK = 4096;

    template <typename RESULT>
    auto Started(RESULT &&result)
    {
        CHECK_TRUE(result.has_value());
        return minstd::move(*result);
    }

    //  The byte at 'position' of the stream 'salt' names: no short period, so a segment put in the wrong place shows.

    uint8_t StreamByte(uint32_t salt, size_t position)
    {
        return static_cast<uint8_t>(((static_cast<uint32_t>(position) + salt) * 0x9E3779B1U) >> 24);
    }

    //  xorshift64*: the same seed throws the same dice.

    class Die
    {
    public:
        explicit Die(uint64_t seed)
            : state_(seed | 1)
        {
        }

        uint32_t Below(uint32_t limit)
        {
            state_ ^= state_ >> 12;
            state_ ^= state_ << 25;
            state_ ^= state_ >> 27;

            return static_cast<uint32_t>(((state_ * 0x2545F4914F6CDD1DULL) >> 32) % limit);
        }

        bool PerMille(uint32_t chance)
        {
            return Below(1000) < chance;
        }

    private:
        uint64_t state_;
    };

    //  One stack's network interface: what it transmits waits here for the link.

    class Interface : public link_device
    {
    public:
        static constexpr uint32_t CAPACITY = 64;

        using take_result = minstd::reference_result<minstd::simple_success_or_failure, const ethernet_frame>;

        explicit Interface(const mac_address &address)
            : address_(address)
        {
        }

        mac_address address() const override
        {
            return address_;
        }

        minstd::optional<uint32_t> mtu() const override
        {
            return 1500;
        }

        bool link_up() const override
        {
            return true;
        }

        uint32_t link_ups() const override
        {
            return 1;
        }

        transmit_result transmit(const ethernet_frame &frame) override
        {
            if (count_ >= CAPACITY)
            {
                return minstd::unexpected(transmit_result_code::FULL);
            }

            frames_[count_++] = frame;

            return {};
        }

        take_result Take()
        {
            if (taken_ >= count_)
            {
                taken_ = count_ = 0;
                return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
            }

            return frames_[taken_++];
        }

    private:
        mac_address address_;
        minstd::array<ethernet_frame, CAPACITY> frames_;
        uint32_t count_ = 0;
        uint32_t taken_ = 0;
    };

    //  The wire between the two: it drops, duplicates and damages frames, and holds each for up to MAX_DELAY, so frames
    //      sent close together arrive out of order.  Damage flips one bit inside an IPv4 datagram, which its checksums
    //      always catch.

    class LossyLink
    {
    public:
        static constexpr uint32_t DROP_PER_MILLE = 20;
        static constexpr uint32_t DUPLICATE_PER_MILLE = 10;
        static constexpr uint32_t DAMAGE_PER_MILLE = 10;
        static constexpr int64_t MAX_DELAY = 20;
        static constexpr uint32_t CAPACITY = 256;

        enum class Tally : uint32_t
        {
            CARRIED,
            DROPPED,
            DUPLICATED,
            DAMAGED,
            REORDERED,
            SIZE
        };

        explicit LossyLink(uint64_t seed)
            : die_(seed)
        {
        }

        //  Puts what 'from' transmitted on the wire, toward 'to'.

        void Carry(Interface &from, bool to_server, stack_time now)
        {
            for (Interface::take_result frame = from.Take(); frame; frame = from.Take())
            {
                if (die_.PerMille(DROP_PER_MILLE))
                {
                    Add(Tally::DROPPED);
                    continue;
                }

                const uint32_t copies = die_.PerMille(DUPLICATE_PER_MILLE) ? 2 : 1;

                Add(Tally::DUPLICATED, copies - 1);

                for (uint32_t copy = 0; copy < copies; copy++)
                {
                    Put(die_.PerMille(DAMAGE_PER_MILLE) ? Damaged(*frame) : *frame, to_server, now);
                }
            }
        }

        //  Hands each frame due by 'now' to its stack, earliest first.

        void Deliver(network_stack &client, Interface &client_interface, network_stack &server, Interface &server_interface, stack_time now)
        {
            for (minstd::optional<size_t> next = Earliest(); next && (slots_[*next].arrives_ <= now); next = Earliest())
            {
                Slot &slot = slots_[*next];

                slot.used_ = false;
                Add(Tally::CARRIED);

                if (slot.order_ < delivered_order_)
                {
                    Add(Tally::REORDERED);
                }

                delivered_order_ = (slot.order_ > delivered_order_) ? slot.order_ : delivered_order_;

                if (slot.to_server_)
                {
                    server.input(server_interface, slot.frame_, now);
                }
                else
                {
                    client.input(client_interface, slot.frame_, now);
                }
            }
        }

        minstd::optional<stack_time> NextArrival() const
        {
            const minstd::optional<size_t> next = Earliest();

            return next ? minstd::optional<stack_time>(slots_[*next].arrives_) : minstd::nullopt;
        }

        uint64_t Count(Tally which) const
        {
            return tallies_[static_cast<size_t>(which)];
        }

    private:
        struct Slot
        {
            ethernet_frame frame_;
            stack_time arrives_;
            uint64_t order_ = 0;
            bool to_server_ = false;
            bool used_ = false;
        };

        Die die_;
        minstd::array<Slot, CAPACITY> slots_{};
        minstd::array<uint64_t, static_cast<size_t>(Tally::SIZE)> tallies_{};
        uint64_t sent_order_ = 0;
        uint64_t delivered_order_ = 0;

        void Add(Tally which, uint64_t by = 1)
        {
            tallies_[static_cast<size_t>(which)] += by;
        }

        void Put(const ethernet_frame &frame, bool to_server, stack_time now)
        {
            for (Slot &slot : slots_)
            {
                if (!slot.used_)
                {
                    slot = {.frame_ = frame,
                            .arrives_ = now + milliseconds(die_.Below(MAX_DELAY + 1)),
                            .order_ = ++sent_order_,
                            .to_server_ = to_server,
                            .used_ = true};
                    return;
                }
            }

            FAIL("the link is full");
        }

        ethernet_frame Damaged(const ethernet_frame &frame)
        {
            const ipv4_header::parse_result ip = ipv4_header::parse(frame);

            if (!ip)
            {
                return frame;
            }

            byte_buffer<ETHERNET_MAX_FRAME> bytes;

            bytes.append(frame.bytes());

            const size_t offset = ethernet_header::SIZE + (die_.Below(ip->total_length() / 2) * 2);
            const uint16_t word = bytes.view().be16(offset);

            bytes.put_be16(offset, static_cast<uint16_t>(word ^ (1U << die_.Below(16))));
            Add(Tally::DAMAGED);

            return ethernet_frame(bytes.view());
        }

        //  The frame due first; of two due together, the one sent first.

        minstd::optional<size_t> Earliest() const
        {
            minstd::optional<size_t> earliest;

            for (size_t i = 0; i < slots_.size(); i++)
            {
                if (slots_[i].used_ &&
                    (!earliest || (slots_[i].arrives_ < slots_[*earliest].arrives_) ||
                     ((slots_[i].arrives_ == slots_[*earliest].arrives_) && (slots_[i].order_ < slots_[*earliest].order_))))
                {
                    earliest = i;
                }
            }

            return earliest;
        }
    };

    //  One end of the transfer: writes its stream as the send buffer takes it, then shuts down, and reads and checks the
    //      peer's.

    class Endpoint
    {
    public:
        Endpoint(uint32_t salt, uint32_t peer_salt)
            : salt_(salt),
              peer_salt_(peer_salt)
        {
        }

        void Attach(tcp_connection &&connection)
        {
            connection_.emplace(minstd::move(connection));
        }

        bool Attached() const
        {
            return connection_.has_value();
        }

        void Run(stack_time now)
        {
            if (!connection_)
            {
                return;
            }

            Write(now);
            Read(now);
        }

        bool Finished() const
        {
            return shut_down_ && peer_ended_;
        }

        size_t Received() const
        {
            return received_;
        }

        const tcp_connection &Connection() const
        {
            return *connection_;
        }

    private:
        uint32_t salt_;
        uint32_t peer_salt_;
        minstd::optional<tcp_connection> connection_;
        size_t sent_ = 0;
        size_t received_ = 0;
        bool shut_down_ = false;
        bool peer_ended_ = false;

        void Write(stack_time now)
        {
            while (sent_ < STREAM_LENGTH)
            {
                byte_buffer<CHUNK> bytes;
                const size_t length = ((STREAM_LENGTH - sent_) < CHUNK) ? (STREAM_LENGTH - sent_) : CHUNK;

                for (size_t i = 0; i < length; i++)
                {
                    bytes.append(StreamByte(salt_, sent_ + i));
                }

                const tcp_connection::send_result taken = connection_->send(bytes.view(), now);

                if (!taken)
                {
                    CHECK_EQUAL(static_cast<int>(Code::FULL), static_cast<int>(taken.result_code()));
                    return;
                }

                sent_ += *taken;

                if (*taken < length)
                {
                    return;
                }
            }

            if (!shut_down_)
            {
                CHECK_TRUE(connection_->shutdown(now).has_value());
                shut_down_ = true;
            }
        }

        void Read(stack_time now)
        {
            for (;;)
            {
                const tcp_connection::receive_result bytes = connection_->receive(now);

                if (!bytes)
                {
                    if (bytes.result_code() == Code::END)
                    {
                        CHECK_EQUAL(STREAM_LENGTH, received_);
                        peer_ended_ = true;
                    }
                    else
                    {
                        CHECK_EQUAL(static_cast<int>(Code::EMPTY), static_cast<int>(bytes.result_code()));
                    }

                    return;
                }

                for (size_t i = 0; i < bytes->length(); i++)
                {
                    if (bytes->view()[i] != StreamByte(peer_salt_, received_ + i))
                    {
                        CHECK_EQUAL(StreamByte(peer_salt_, received_ + i), bytes->view()[i]);
                        return;
                    }
                }

                received_ += bytes->length();
                CHECK_TRUE(received_ <= STREAM_LENGTH);
            }
        }
    };

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(TcpSoakTests)
    {
        static network_stack::configuration Configuration(ipv4_address address)
        {
            network_stack::configuration configuration;

            configuration.ip_address_ = address;
            configuration.prefix_length_ = 24;

            return configuration;
        }

        static void Drain(network_stack &stack)
        {
            while (stack.take_completion())
            {
            }
        }

        //  A megabyte each way over a link that 'seed' makes lossy, both ends then shutting down, with no reset and
        //      every damaged frame discarded.  Returns the link, so a test can check it did what it should.

        static LossyLink Soak(uint64_t seed)
        {
            network_stack::create_result client_owner = create_test_stack(test_key(static_cast<uint8_t>(seed)));
            network_stack::create_result server_owner = create_test_stack(test_key(static_cast<uint8_t>(seed + 100)));
            network_stack &client = **client_owner;
            network_stack &server = **server_owner;
            Interface client_interface{CLIENT_MAC};
            Interface server_interface{SERVER_MAC};
            LossyLink link(seed);
            stack_time now = At(0);

            const binding client_binding = Started(client.bind(client_interface, Configuration(CLIENT), now));
            const binding server_binding = Started(server.bind(server_interface, Configuration(SERVER), now));
            tcp_listener listener = Started(server.listen_tcp(HTTP, {}));
            minstd::optional<tcp_connection> connecting;
            Endpoint client_end(1, 2);
            Endpoint server_end(2, 1);

            for (uint32_t steps = 0; !client_end.Finished() || !server_end.Finished(); steps++)
            {
                CHECK_TRUE(steps < 2000000);
                CHECK_TRUE(now < At(600000));

                if (!connecting && client_binding.address_status() && (*client_binding.address_status() == network_stack::address_state::IN_USE) &&
                    server_binding.address_status() && (*server_binding.address_status() == network_stack::address_state::IN_USE))
                {
                    connecting.emplace(Started(client.connect_tcp({.ip_address_ = SERVER, .port_ = HTTP}, {}, now)));
                }

                if (connecting && !client_end.Attached() && (connecting->status().state_ == tcp_state::ESTABLISHED))
                {
                    client_end.Attach(minstd::move(*connecting));
                }

                if (!server_end.Attached())
                {
                    tcp_listener::accept_result accepted = listener.accept();

                    if (accepted)
                    {
                        server_end.Attach(minstd::move(*accepted));
                    }
                }

                client_end.Run(now);
                server_end.Run(now);
                Drain(client);
                Drain(server);

                link.Carry(client_interface, true, now);
                link.Carry(server_interface, false, now);

                stack_time next = (client.next_deadline() < server.next_deadline()) ? client.next_deadline() : server.next_deadline();
                const minstd::optional<stack_time> arrival = link.NextArrival();

                next = (arrival && (*arrival < next)) ? *arrival : next;
                now = (next > now) ? next : now;

                link.Deliver(client, client_interface, server, server_interface, now);
                client.poll(now);
                server.poll(now);
            }

            CHECK_EQUAL(STREAM_LENGTH, client_end.Received());
            CHECK_EQUAL(STREAM_LENGTH, server_end.Received());
            CHECK_EQUAL(0, client.count(Counter::TCP_RESETS_SENT) + server.count(Counter::TCP_RESETS_SENT));
            CHECK_EQUAL(0, client.count(Counter::TCP_RESETS_RECEIVED) + server.count(Counter::TCP_RESETS_RECEIVED));
            CHECK_TRUE(client.count(Counter::TCP_OUT_OF_ORDER) + server.count(Counter::TCP_OUT_OF_ORDER) > 0);
            CHECK_TRUE(client.count(Counter::TCP_FAST_RETRANSMITS) + server.count(Counter::TCP_FAST_RETRANSMITS) > 0);
            CHECK_EQUAL(link.Count(LossyLink::Tally::DAMAGED), client.count(Counter::TCP_MALFORMED) + server.count(Counter::TCP_MALFORMED) +
                                                                   client.count(Counter::IP_MALFORMED) + server.count(Counter::IP_MALFORMED));
            CHECK_TRUE(network_stack_test_access::dispatcher_agrees(client));
            CHECK_TRUE(network_stack_test_access::dispatcher_agrees(server));

            return link;
        }
    };
#pragma GCC diagnostic pop

    TEST(TcpSoakTests, AMegabyteEachWayArrivesWholeOverALossyLink)
    {
        for (uint64_t seed = 1; seed <= 5; seed++)
        {
            const LossyLink link = Soak(seed);

            CHECK_TRUE(link.Count(LossyLink::Tally::DROPPED) > 0);
            CHECK_TRUE(link.Count(LossyLink::Tally::DUPLICATED) > 0);
            CHECK_TRUE(link.Count(LossyLink::Tally::DAMAGED) > 0);
            CHECK_TRUE(link.Count(LossyLink::Tally::REORDERED) > 0);
        }
    }
} // namespace
