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

//  Built, with the library, against test/long_link_config/minimaltcpip_config.h: one stream, client to server, over a link
//      with a round trip of 100 ms.  Time is simulated, so what is measured is exact.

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

    constexpr milliseconds ONE_WAY{50};
    constexpr size_t MEGABYTE = 1024 * 1024;
    constexpr size_t WINDOW = network_stack_limits::TCP_RECEIVE_BUFFER;

    template <typename RESULT>
    auto Started(RESULT &&result)
    {
        CHECK_TRUE(result.has_value());
        return minstd::move(*result);
    }

    uint8_t StreamByte(size_t position)
    {
        return static_cast<uint8_t>((static_cast<uint32_t>(position) * 0x9E3779B1U) >> 24);
    }

    //  As small as a driver's transmit ring, so a window's worth doesn't fit it.

    class Interface : public link_device
    {
    public:
        static constexpr uint32_t CAPACITY = 32;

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
            if (count_ == CAPACITY)
            {
                refused_++;

                return minstd::unexpected(transmit_result_code::FULL);
            }

            frames_[count_++] = frame;

            return {};
        }

        template <typename CARRY>
        void Drain(const CARRY &carry)
        {
            for (uint32_t i = 0; i < count_; i++)
            {
                carry(frames_[i]);
            }

            count_ = 0;
        }

        uint32_t Refused() const
        {
            return refused_;
        }

    private:
        mac_address address_;
        minstd::array<ethernet_frame, CAPACITY> frames_;
        uint32_t count_ = 0;
        uint32_t refused_ = 0;
    };

    //  Frames on their way to one end, each ONE_WAY behind its sending.

    class Wire
    {
    public:
        void Put(const ethernet_frame &frame, stack_time now)
        {
            CHECK_TRUE(count_ < CAPACITY);
            slots_[(first_ + count_++) % CAPACITY] = {.frame_ = frame, .arrives_ = now + ONE_WAY};
        }

        minstd::optional<stack_time> NextArrival() const
        {
            return (count_ > 0) ? minstd::optional<stack_time>(slots_[first_].arrives_) : minstd::nullopt;
        }

        void Deliver(network_stack &stack, Interface &interface, stack_time now)
        {
            while ((count_ > 0) && (slots_[first_].arrives_ <= now))
            {
                input(stack, interface, slots_[first_].frame_, now);
                first_ = (first_ + 1) % CAPACITY;
                count_--;
            }
        }

    private:
        static constexpr size_t CAPACITY = 1024;

        struct Slot
        {
            ethernet_frame frame_;
            stack_time arrives_;
        };

        minstd::array<Slot, CAPACITY> slots_;
        size_t first_ = 0;
        size_t count_ = 0;
    };

    //  The client's frame without the options on its SYN, as from a host that has none.

    ethernet_frame WithoutOptions(const ethernet_frame &frame, bool sack, bool scaling)
    {
        const ipv4_header::parse_result ip = ipv4_header::parse(frame);

        if (!ip || (ip->protocol() != ipv4_header::PROTOCOL_TCP))
        {
            return frame;
        }

        const tcp_segment::parse_result segment = tcp_segment::parse(*ip);

        if (!segment || !segment->control().syn_)
        {
            return frame;
        }

        return tcp_segment_for({.source_ = ip->source(), .destination_ = ip->destination()}, 1,
                               {.ports_ = {.source_ = segment->source_port(), .destination_ = segment->destination_port()},
                                .sequence_ = segment->sequence(),
                                .acknowledgment_ = segment->acknowledgment(),
                                .control_ = segment->control(),
                                .window_ = segment->window(),
                                .mss_ = segment->mss(),
                                .window_shift_ = scaling ? segment->window_shift() : minstd::nullopt,
                                .sack_permitted_ = sack && segment->sack_permitted()},
                               byte_view())
            .to_frame({.source_ = CLIENT_MAC, .destination_ = SERVER_MAC});
    }

    struct Conditions
    {
        size_t length_ = 0;
        bool sack_ = true;
        bool scaling_ = true;
        size_t burst_after_ = SIZE_MAX;         //  where in the stream every other segment starts to be lost
        uint32_t burst_losses_ = 0;             //  how many are
        uint32_t lose_every_ = 0;               //  data segments: one in this many is lost, if not 0
        size_t pause_at_ = SIZE_MAX;            //  where the reader stops for two seconds
    };

    struct Outcome
    {
        milliseconds steady_{0};                //  what the middle half of the stream took
        uint64_t timeouts_ = 0;
        uint64_t recoveries_ = 0;
        uint32_t lost_ = 0;
        uint32_t refused_ = 0;
    };

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(TcpLongLinkTests)
    {
        static network_stack::configuration Configuration(ipv4_address address)
        {
            network_stack::configuration configuration;

            configuration.ip_address_ = address;
            configuration.prefix_length_ = 24;

            return configuration;
        }

        static size_t Write(tcp_connection &connection, size_t sent, size_t length)
        {
            while (sent < length)
            {
                byte_buffer<4096> bytes;

                for (size_t i = 0; (i < 4096) && ((sent + i) < length); i++)
                {
                    bytes.append(StreamByte(sent + i));
                }

                const tcp_connection::send_result taken = connection.send(bytes.view());

                if (!taken)
                {
                    break;
                }

                sent += *taken;
            }

            return sent;
        }

        static size_t Read(tcp_connection &connection, size_t received, size_t limit)
        {
            while (received < limit)
            {
                const tcp_connection::receive_result bytes = connection.receive();

                if (!bytes)
                {
                    break;
                }

                for (size_t i = 0; i < bytes->length(); i++)
                {
                    if ((*bytes)[i] != StreamByte(received + i))
                    {
                        CHECK_EQUAL(StreamByte(received + i), (*bytes)[i]);
                    }
                }

                received += bytes->length();
            }

            return received;
        }

        //  Sends a stream under 'conditions', checks that it arrives whole, and says how that went.

        static Outcome Send(const Conditions &conditions)
        {
            network_stack::create_result client_owner = create_test_stack(test_key(1));
            network_stack::create_result server_owner = create_test_stack(test_key(101));
            network_stack &client = **client_owner;
            network_stack &server = **server_owner;
            Interface client_interface{CLIENT_MAC};
            Interface server_interface{SERVER_MAC};
            static Wire to_server;
            static Wire to_client;
            stack_time now = At(0);

            const attached_interface client_attached = attach_static(client, client_interface, Configuration(CLIENT), now);
            const attached_interface server_attached = attach_static(server, server_interface, Configuration(SERVER), now);
            tcp_listener listener = Started(server.interfaces().listen_tcp(HTTP, {}));
            minstd::optional<tcp_connection> sender;
            minstd::optional<tcp_connection> receiver;
            minstd::optional<tcp_sequence> origin;          //  the stream's first byte
            uint8_t shift = 0;
            tcp_sequence furthest;
            uint32_t segments = 0;
            size_t sent = 0;
            size_t received = 0;
            stack_time quarter;
            stack_time three_quarters;
            minstd::optional<stack_time> resumes;
            Outcome outcome;

            const auto Segment = [](const ethernet_frame &frame) -> minstd::optional<tcp_segment>
            {
                const ipv4_header::parse_result ip = ipv4_header::parse(frame);

                if (!ip || (ip->protocol() != ipv4_header::PROTOCOL_TCP))
                {
                    return minstd::nullopt;
                }

                const tcp_segment::parse_result segment = tcp_segment::parse(*ip);

                return segment ? minstd::optional<tcp_segment>(*segment) : minstd::nullopt;
            };

            //  Only a segment that goes for the first time is lost, so what is measured is how losses are found.

            const auto Lost = [&](const ethernet_frame &frame)
            {
                const minstd::optional<tcp_segment> segment = Segment(frame);

                if (segment && segment->control().syn_)
                {
                    origin = segment->sequence() + 1;
                    furthest = *origin;
                }

                if (!segment || segment->payload().empty() || (segment->sequence() < furthest))
                {
                    return false;
                }

                furthest = segment->sequence() + segment->length();
                segments++;

                const bool in_burst = ((segment->sequence() - *origin) >= conditions.burst_after_) && (outcome.lost_ < conditions.burst_losses_);

                return (in_burst && ((segments % 2) == 0)) || ((conditions.lose_every_ > 0) && ((segments % conditions.lose_every_) == 0));
            };

            //  What the receiver offers never reaches past its buffer.

            const auto CheckOffer = [&](const ethernet_frame &frame)
            {
                if (const minstd::optional<tcp_segment> segment = Segment(frame))
                {
                    if (segment->control().syn_)
                    {
                        CHECK_EQUAL(conditions.scaling_, segment->window_shift().has_value());
                        shift = segment->window_shift().value_or(0);

                        return;
                    }

                    const size_t offered = (segment->acknowledgment() - *origin) + (static_cast<size_t>(segment->window()) << shift);

                    CHECK_TRUE(offered <= received + WINDOW);
                }
            };

            while (received < conditions.length_)
            {
                CHECK_TRUE(now < At(600000));

                if (!sender && client_attached.address_status() && (*client_attached.address_status() == network_stack::address_state::IN_USE) &&
                    server_attached.address_status() && (*server_attached.address_status() == network_stack::address_state::IN_USE))
                {
                    sender.emplace(Started(at(now, client.interfaces()).connect_tcp({.ip_address_ = SERVER, .port_ = HTTP}, {})));
                }

                if (!receiver)
                {
                    tcp_listener::accept_result accepted = listener.accept();

                    if (accepted)
                    {
                        receiver.emplace(minstd::move(*accepted));
                    }
                }

                if (sender)
                {
                    sent = Write(*sender, sent, conditions.length_);
                }

                if (receiver && (!resumes || (now >= *resumes)))
                {
                    const size_t before = received;

                    received = Read(*receiver, received, resumes ? SIZE_MAX : conditions.pause_at_);

                    if (!resumes && (received >= conditions.pause_at_))
                    {
                        resumes = now + milliseconds(2000);
                    }

                    quarter = (before < conditions.length_ / 4) ? now : quarter;
                    three_quarters = (before < 3 * (conditions.length_ / 4)) ? now : three_quarters;
                }

                poll(client, now);
                poll(server, now);

                client_interface.Drain([&](const ethernet_frame &frame)
                {
                    if (Lost(frame))
                    {
                        outcome.lost_++;
                    }
                    else
                    {
                        to_server.Put(WithoutOptions(frame, conditions.sack_, conditions.scaling_), now);
                    }
                });
                server_interface.Drain([&](const ethernet_frame &frame)
                {
                    CheckOffer(frame);
                    to_client.Put(frame, now);
                });

                stack_time next = (next_deadline(client) < next_deadline(server)) ? next_deadline(client) : next_deadline(server);

                for (const minstd::optional<stack_time> &other : {to_server.NextArrival(), to_client.NextArrival(), resumes})
                {
                    next = (other && (*other > now) && (*other < next)) ? *other : next;
                }

                now = (next > now) ? next : now;
                to_server.Deliver(server, server_interface, now);
                to_client.Deliver(client, client_interface, now);
            }

            to_server = Wire();
            to_client = Wire();

            outcome.steady_ = three_quarters - quarter;
            outcome.timeouts_ = client.count(Counter::TCP_RETRANSMITTED);
            outcome.recoveries_ = client.count(Counter::TCP_FAST_RETRANSMITS);
            outcome.refused_ = client_interface.Refused();

            return outcome;
        }
    };
#pragma GCC diagnostic pop

    //  The most there can be is a window each round trip: 5 s for the middle half of 25 MB.

    TEST(TcpLongLinkTests, AWindowGoesEachRoundTripThoughItIsMoreThanTheInterfaceHolds)
    {
        const size_t length = 25 * MEGABYTE;
        const Outcome outcome = Send({.length_ = length});
        const milliseconds least = milliseconds(static_cast<int64_t>((length / 2) * 2 * ONE_WAY.count() / WINDOW));

        CHECK_TRUE(outcome.steady_ * 4 <= least * 5);
        CHECK_TRUE(outcome.refused_ > 0);
        CHECK_EQUAL(0U, outcome.timeouts_ + outcome.recoveries_);
    }

    TEST(TcpLongLinkTests, ABurstOfLossesIsRepairedFasterWithSackThanWithout)
    {
        constexpr uint32_t LOSSES = 12;

        Conditions conditions = {.length_ = 4 * MEGABYTE};
        const milliseconds clean = Send(conditions).steady_;

        conditions.burst_after_ = 2 * MEGABYTE;
        conditions.burst_losses_ = LOSSES;

        const Outcome with_sack = Send(conditions);

        conditions.sack_ = false;

        const Outcome without = Send(conditions);

        CHECK_EQUAL(LOSSES, with_sack.lost_);
        CHECK_EQUAL(LOSSES, without.lost_);
        CHECK_EQUAL(0U, with_sack.timeouts_);

        //  What the losses cost, over the same stream without any.

        CHECK_TRUE(without.steady_ - clean >= 3 * (with_sack.steady_ - clean));
    }

    TEST(TcpLongLinkTests, ScatteredLossesAreRepairedWithoutATimeout)
    {
        const Outcome outcome = Send({.length_ = 8 * MEGABYTE, .lose_every_ = 500});

        CHECK_TRUE(outcome.lost_ > 5);
        CHECK_EQUAL(0U, outcome.timeouts_);
    }

    //  The buffers then have room for more than the window can offer.

    TEST(TcpLongLinkTests, APeerWithoutScalingGetsTheLargestUnscaledWindow)
    {
        const size_t length = 4 * MEGABYTE;
        const Outcome outcome = Send({.length_ = length, .scaling_ = false});
        const milliseconds least = milliseconds(static_cast<int64_t>((length / 2) * 2 * ONE_WAY.count() / UINT16_MAX));

        CHECK_TRUE((outcome.steady_ >= least) && (outcome.steady_ * 4 <= least * 5));
        CHECK_EQUAL(0U, outcome.timeouts_ + outcome.recoveries_);

        (void)Send({.length_ = length, .scaling_ = false, .pause_at_ = length / 2});
    }

    TEST(TcpLongLinkTests, AReaderThatStopsClosesTheWindowAndOpensItAgain)
    {
        const Outcome outcome = Send({.length_ = 4 * MEGABYTE, .pause_at_ = 2 * MEGABYTE});

        CHECK_EQUAL(0U, outcome.timeouts_ + outcome.recoveries_);
    }
} // namespace
