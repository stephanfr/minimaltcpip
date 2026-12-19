// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "minimaltcpip.h"
#include "network_stack_test_access.h"
#include "simulated_link.h"
#include "stack_test_support.h"

#include <array>
#include <optional>
#include <utility>

namespace
{
    using namespace minimaltcpip;

    using Counter = network_stack::counter;
    using Code = tcp_connection_result_code;
    using Interface = queued_interface;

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

    //  The wire between the two: it drops, duplicates and damages frames, and holds each for up to MAX_DELAY, so frames
    //      sent close together arrive out of order.  Damage flips one bit inside an IPv4 datagram, which its checksums
    //      always catch.  A segment arriving again, a duplicate or an answer to one, may find its connection closed by
    //      the first and draw a RST, which the link counts as explained; any other RST is not.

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
            EXPLAINED_RESETS,
            SIZE
        };

        explicit LossyLink(uint64_t seed)
            : die_(seed)
        {
        }

        //  Puts what 'from' transmitted on the wire, toward 'to'.

        void Carry(Interface &from, bool to_server, stack_time now)
        {
            for (Interface::take_result frame = from.take(); frame; frame = from.take())
            {
                if (die_.per_mille(DROP_PER_MILLE))
                {
                    Add(Tally::DROPPED);
                    continue;
                }

                const uint32_t copies = die_.per_mille(DUPLICATE_PER_MILLE) ? 2 : 1;

                Add(Tally::DUPLICATED, copies - 1);

                for (uint32_t copy = 0; copy < copies; copy++)
                {
                    const minstd::optional<ethernet_frame> damaged = die_.per_mille(DAMAGE_PER_MILLE) ? Damaged(*frame) : minstd::nullopt;

                    Put({.frame_ = damaged.value_or(*frame), .to_server_ = to_server, .damaged_ = damaged.has_value()}, now);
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
                Add(Tally::DAMAGED, slot.damaged_ ? 1 : 0);

                if (slot.order_ < delivered_order_)
                {
                    Add(Tally::REORDERED);
                }

                delivered_order_ = (slot.order_ > delivered_order_) ? slot.order_ : delivered_order_;

                network_stack &stack = slot.to_server_ ? server : client;
                const minstd::optional<Sighting> sighting = slot.damaged_ ? minstd::nullopt : SightingOf(slot);
                const uint64_t resets = stack.count(Counter::TCP_RESETS_SENT);

                input(stack, slot.to_server_ ? server_interface : client_interface, slot.frame_, now);

                if (sighting && Seen(*sighting))
                {
                    Add(Tally::EXPLAINED_RESETS, stack.count(Counter::TCP_RESETS_SENT) - resets);
                }

                if (sighting)
                {
                    seen_[sightings_++ % seen_.size()] = *sighting;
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
        static constexpr size_t SIGHTINGS = 256;

        struct Slot
        {
            ethernet_frame frame_;
            stack_time arrives_;
            uint64_t order_ = 0;
            bool to_server_ = false;
            bool damaged_ = false;
            bool used_ = false;
        };

        struct Sighting
        {
            bool to_server_ = false;
            uint32_t sequence_ = 0;
            uint32_t acknowledgment_ = 0;
            size_t length_ = 0;
            tcp_control control_;

            bool operator==(const Sighting &) const = default;
        };

        die die_;
        minstd::array<Slot, CAPACITY> slots_{};
        minstd::array<uint64_t, static_cast<size_t>(Tally::SIZE)> tallies_{};
        uint64_t sent_order_ = 0;
        uint64_t delivered_order_ = 0;
        minstd::array<Sighting, SIGHTINGS> seen_{};
        uint64_t sightings_ = 0;

        void Add(Tally which, uint64_t by = 1)
        {
            tallies_[static_cast<size_t>(which)] += by;
        }

        //  'carried' gives the frame, its direction and whether it was damaged; the link gives the rest.

        void Put(Slot carried, stack_time now)
        {
            for (Slot &slot : slots_)
            {
                if (!slot.used_)
                {
                    slot = carried;
                    slot.arrives_ = now + milliseconds(die_.below(MAX_DELAY + 1));
                    slot.order_ = ++sent_order_;
                    slot.used_ = true;
                    return;
                }
            }

            FAIL("the link is full");
        }

        //  Empty for a frame that holds no IPv4 datagram, which the link leaves alone.

        minstd::optional<ethernet_frame> Damaged(const ethernet_frame &frame)
        {
            const ipv4_header::parse_result ip = ipv4_header::parse(frame);

            if (!ip)
            {
                return minstd::nullopt;
            }

            byte_buffer<ETHERNET_MAX_FRAME> bytes;

            bytes.append(frame.bytes());

            const size_t offset = ethernet_header::SIZE + (die_.below(ip->total_length() / 2) * 2);
            const uint16_t word = bytes.view().be16(offset);

            bytes.put_be16(offset, static_cast<uint16_t>(word ^ (1U << die_.below(16))));

            return ethernet_frame(bytes.view());
        }

        static minstd::optional<Sighting> SightingOf(const Slot &slot)
        {
            const ipv4_header::parse_result ip = ipv4_header::parse(slot.frame_);
            const tcp_segment::parse_result segment = (ip && (ip->protocol() == ipv4_header::PROTOCOL_TCP))
                                                          ? tcp_segment::parse(*ip)
                                                          : tcp_segment::parse_result(minstd::unexpected(tcp_segment::parse_result_code::TOO_SHORT));

            if (!segment)
            {
                return minstd::nullopt;
            }

            return Sighting{.to_server_ = slot.to_server_,
                            .sequence_ = segment->sequence().value(),
                            .acknowledgment_ = segment->acknowledgment().value(),
                            .length_ = segment->payload().length(),
                            .control_ = segment->control()};
        }

        bool Seen(const Sighting &sighting) const
        {
            const size_t held = (sightings_ < seen_.size()) ? static_cast<size_t>(sightings_) : seen_.size();

            for (size_t i = 0; i < held; i++)
            {
                if (seen_[i] == sighting)
                {
                    return true;
                }
            }

            return false;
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

    //  A send or a read that leaves the stack work to do rings it, so the loop polls before moving time on.

    //  Whether a stack rang its network task since the last take.

    class Bell
    {
    public:
        explicit Bell(const test_platform &platform)
            : platform_(platform),
              seen_(platform.rings_)
        {
        }

        bool Take()
        {
            const bool rung = platform_.rings_ != seen_;

            seen_ = platform_.rings_;

            return rung;
        }

    private:
        const test_platform &platform_;
        uint32_t seen_;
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
            Read();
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
                    bytes.append(stream_byte(salt_, sent_ + i));
                }

                const tcp_connection::send_result taken = connection_->send(bytes.view());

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
                CHECK_TRUE(at(now, *connection_).shutdown().has_value());
                shut_down_ = true;
            }
        }

        void Read()
        {
            for (;;)
            {
                const tcp_connection::receive_result bytes = connection_->receive();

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
                    if ((*bytes)[i] != stream_byte(peer_salt_, received_ + i))
                    {
                        CHECK_EQUAL(stream_byte(peer_salt_, received_ + i), (*bytes)[i]);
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

        //  A megabyte each way over a link that 'seed' makes lossy, both ends then shutting down, with no reset and
        //      every damaged frame discarded.  Returns the link, so a test can check it did what it should.

        static LossyLink Soak(uint64_t seed)
        {
            test_platform client_platform;
            test_platform server_platform;
            network_stack::create_result client_owner = create_test_stack(test_key(static_cast<uint8_t>(seed)), client_platform);
            network_stack::create_result server_owner = create_test_stack(test_key(static_cast<uint8_t>(seed + 100)), server_platform);
            network_stack &client = **client_owner;
            network_stack &server = **server_owner;
            Bell client_bell(client_platform);
            Bell server_bell(server_platform);

            Interface client_interface{CLIENT_MAC};
            Interface server_interface{SERVER_MAC};
            LossyLink link(seed * 0x9E3779B97F4A7C15ULL);           //  a die keeps only odd seeds: 2 and 3 would throw alike
            stack_time now = At(0);

            const attached_interface client_binding = attach_static(client, client_interface, Configuration(CLIENT), now);
            const attached_interface server_binding = attach_static(server, server_interface, Configuration(SERVER), now);
            tcp_listener listener = Started(server.interfaces().listen_tcp(HTTP, {}));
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
                    connecting.emplace(Started(at(now, client.interfaces()).connect_tcp({.ip_address_ = SERVER, .port_ = HTTP}, {})));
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

                link.Carry(client_interface, true, now);
                link.Carry(server_interface, false, now);

                stack_time next = (next_deadline(client) < next_deadline(server)) ? next_deadline(client) : next_deadline(server);
                const minstd::optional<stack_time> arrival = link.NextArrival();

                const bool client_rung = client_bell.Take();
                const bool server_rung = server_bell.Take();

                next = (arrival && (*arrival < next)) ? *arrival : next;
                now = ((next > now) && !client_rung && !server_rung) ? next : now;

                link.Deliver(client, client_interface, server, server_interface, now);
                poll(client, now);
                poll(server, now);
            }

            CHECK_EQUAL(STREAM_LENGTH, client_end.Received());
            CHECK_EQUAL(STREAM_LENGTH, server_end.Received());
            const uint64_t resets = client.count(Counter::TCP_RESETS_SENT) + server.count(Counter::TCP_RESETS_SENT);

            CHECK_EQUAL(link.Count(LossyLink::Tally::EXPLAINED_RESETS), resets);
            CHECK_TRUE(client.count(Counter::TCP_RESETS_RECEIVED) + server.count(Counter::TCP_RESETS_RECEIVED) <= resets);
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
