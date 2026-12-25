// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "address_claim_test_access.h"
#include "arp_test_access.h"
#include "frame_editor.h"
#include "minimaltcpip.h"
#include "network_stack_test_access.h"
#include "stack_test_support.h"

#include <array>
#include <string.h>

#include <optional>

namespace
{
    using namespace minimaltcpip;

    using Counter = network_stack::counter;
    using AddressState = network_stack::address_state;
    using EchoState = network_stack::echo_state;
    using StartEchoCode = network_stack::start_echo_result_code;
    using ConfigureCode = network_stack::configure_result_code;
    using InterfaceCode = network_stack::interface_result_code;

    //  Long enough that no echo times out unless a test means it to.

    constexpr milliseconds ECHO_TIMEOUT = network_stack::MAX_ECHO_TIMEOUT;

    //  What a start or an open made; fails the test if it made nothing.

    template <typename RESULT>
    auto Started(RESULT &&result)
    {
        CHECK_TRUE(result.has_value());
        return minstd::move(*result);
    }

    const ipv4_address HOST(10, 0, 2, 15);
    const ipv4_address PEER(10, 0, 2, 2);
    const ipv4_address SILENT(10, 0, 2, 99);
    const ipv4_address REMOTE(198, 51, 100, 7);
    const mac_address HOST_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x01);
    const mac_address PEER_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x02);
    const mac_address INTRUDER_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x09);

    constexpr uint8_t UNKNOWN_PROTOCOL = 253;                   //  reserved for experiments (RFC 3692)

    //  Records what the stack transmits.  A link device is all the stack needs.

    class FakeInterface : public link_device
    {
    public:
        static constexpr uint32_t CAPACITY = 16;

        explicit FakeInterface(const mac_address &address)
            : ip_address_(address)
        {
        }

        mac_address address() const override
        {
            return ip_address_;
        }

        minstd::optional<uint32_t> mtu() const override
        {
            return mtu_value;
        }

        bool link_up() const override
        {
            return link_is_up;
        }

        uint32_t link_ups() const override
        {
            return link_up_count;
        }

        //  Up again, however briefly it was down.

        void ComeUp()
        {
            link_is_up = true;
            link_up_count++;
        }

        transmit_result transmit(const ethernet_frame &frame) override
        {
            if (!link_is_up)
            {
                return minstd::unexpected(transmit_result_code::LINK_DOWN);
            }

            if (count >= CAPACITY)
            {
                return minstd::unexpected(transmit_result_code::FULL);
            }

            frames[count++] = frame;

            return {};
        }

        //  The oldest frame not yet taken.

        using take_result = minstd::reference_result<minstd::simple_success_or_failure, const ethernet_frame>;

        take_result Take()
        {
            if (taken >= count)
            {
                return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
            }

            return frames[taken++];
        }

        uint32_t Pending() const
        {
            return count - taken;
        }

        bool link_is_up = true;
        uint32_t link_up_count = 1;
        minstd::optional<uint32_t> mtu_value = 1500;
        minstd::array<ethernet_frame, CAPACITY> frames;
        uint32_t count = 0;
        uint32_t taken = 0;

    private:
        mac_address ip_address_;
    };

    //  Builds what the peer at 10.0.2.2 would send.

    const arp_addresses PEER_ASKS_FOR_HOST = {.sender_mac_address_ = PEER_MAC, .sender_ip_address_ = PEER, .target_mac_address_ = mac_address(), .target_ip_address_ = HOST};

    ethernet_frame ArpFrame(uint16_t operation, const arp_addresses &addresses)
    {
        return arp_packet{operation, addresses}.to_frame();
    }

    //  An echo carrying bytes 0, 1, 2, ... of 'payload_length'.

    ethernet_frame IcmpFrame(ipv4_address source, ipv4_address destination, uint8_t type, uint16_t identifier, uint16_t sequence,
                             size_t payload_length)
    {
        minstd::array<uint8_t, icmp_message::MAX_ECHO_DATA> data;

        for (size_t i = 0; i < payload_length; i++)
        {
            data[i] = static_cast<uint8_t>(i);
        }

        return icmp_echo_datagram_for({.source_ = source, .destination_ = destination}, 77,
                                      {.type_ = type, .identifier_ = identifier, .sequence_ = sequence}, byte_view(data).first(payload_length))
            .to_frame({.source_ = PEER_MAC, .destination_ = HOST_MAC});
    }

    //  An ICMP error from 'source' quoting the datagram in 'original'; for fragmentation needed, with the next hop's MTU.

    ethernet_frame IcmpErrorFrame(ipv4_address source, uint8_t type, uint8_t code, const ethernet_frame &original, uint16_t next_hop_mtu = 0)
    {
        const byte_view quoted = original.payload().first(ipv4_header::SIZE + icmp_message::HEADER_SIZE);
        byte_buffer<icmp_message::HEADER_SIZE> header;

        header.append(type);
        header.append(code);
        header.append_zeros(icmp_message::HEADER_SIZE - 2);
        header.put_be16(6, next_hop_mtu);
        header.put_be16(2, checksum_finish(checksum_add(checksum_add(0, header.view()), quoted)));

        return ip_datagram(ipv4_header::PROTOCOL_ICMP, {.source_ = source, .destination_ = HOST}, 78,
                           {.header_ = header.view(), .data_ = quoted})
            .to_frame({.source_ = PEER_MAC, .destination_ = HOST_MAC});
    }

    bool IsArpRequestFor(const ethernet_frame &frame, ipv4_address target)
    {
        const ethernet_header::parse_result header = ethernet_header::parse(frame);

        if (!header || (header->destination() != ETHERNET_BROADCAST) || (header->source() != HOST_MAC) ||
            (header->ethertype() != ethernet_header::ETHERTYPE_ARP))
        {
            return false;
        }

        const arp_packet::parse_result packet = arp_packet::parse(frame);

        return packet && (packet->operation() == arp_packet_test_access::REQUEST) && (packet->sender_hardware() == HOST_MAC) &&
               (packet->sender_address() == HOST) && (packet->target_address() == target);
    }

    //  The ICMP message in a frame the stack sent to 'destination_mac', if it is one.

    minstd::optional<icmp_message> SentIcmp(const FakeInterface::take_result &frame, const mac_address &destination_mac, ipv4_address destination)
    {
        if (!frame)
        {
            return minstd::nullopt;
        }

        const ethernet_header::parse_result ethernet = ethernet_header::parse(*frame);

        if (!ethernet || (ethernet->destination() != destination_mac) || (ethernet->source() != HOST_MAC) ||
            (ethernet->ethertype() != ethernet_header::ETHERTYPE_IPV4))
        {
            return minstd::nullopt;
        }

        const ipv4_header::parse_result ip = ipv4_header::parse(*frame);

        if (!ip || (ip->protocol() != ipv4_header::PROTOCOL_ICMP) || (ip->source() != HOST) || (ip->destination() != destination) ||
            (ip->ttl() != ipv4_header::DEFAULT_TTL))
        {
            return minstd::nullopt;
        }

        const icmp_message::parse_result message = icmp_message::parse(*ip);

        return message ? minstd::optional<icmp_message>(*message) : minstd::nullopt;
    }

    //  Checks the lock-free progress() agrees.

    AddressState StatusOf(const attached_interface &bound)
    {
        const attached_interface::address_status_result status = bound.address_status();

        CHECK_TRUE(status.has_value());
        CHECK_TRUE(bound.progress().attached_);
        CHECK_EQUAL(static_cast<int>(*status), static_cast<int>(bound.progress().address_));
        return *status;
    }

    //  Polls 'stack' through the address check of 'bound', just bound to 'nic': probed, then announced twice.  Empties
    //      the interface of what that sent; the time the check ended.

    stack_time Checked(network_stack &stack, FakeInterface &nic, const attached_interface &bound)
    {
        stack_time now;

        nic.count = nic.taken = 0;

        for (uint32_t sent = 0; sent < address_claim_test_access::PROBE_NUM + address_claim_test_access::ANNOUNCE_NUM; sent++)
        {
            now = next_deadline(stack);
            poll(stack, now);
        }

        CHECK_EQUAL(address_claim_test_access::PROBE_NUM + address_claim_test_access::ANNOUNCE_NUM, nic.count);
        CHECK_EQUAL(static_cast<int>(AddressState::IN_USE), static_cast<int>(StatusOf(bound)));
        nic.count = nic.taken = 0;

        return now;
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(NetworkStackConfigurationTests)
    {
        network_stack::create_result owner = create_test_stack();
        network_stack &stack = **owner;
        FakeInterface nic{HOST_MAC};

        void teardown() override
        {
            CHECK_TRUE(network_stack_test_access::dispatcher_agrees(stack));
            CHECK_TRUE(network_stack_test_access::published_states_agree(stack));
        }
    };

    TEST_GROUP(NetworkStackTests)
    {
        network_stack::create_result owner = create_test_stack();
        network_stack &stack = **owner;
        FakeInterface nic{HOST_MAC};
        ethernet_frame frame;
        stack_time now = At(1000);
        minstd::optional<attached_interface> bound;

        void setup() override
        {
            network_stack::configuration configuration;

            configuration.ip_address_ = HOST;
            configuration.prefix_length_ = 24;
            configuration.gateway_ip_address_ = PEER;

            Bind(configuration);
        }

        void teardown() override
        {
            CHECK_TRUE(network_stack_test_access::dispatcher_agrees(stack));
            CHECK_TRUE(network_stack_test_access::published_states_agree(stack));
        }

        //  Answers the stack's ARP request for 'address' as 'mac'.

        void AnswerArp(ipv4_address address, const mac_address &mac)
        {
            const FakeInterface::take_result sent = nic.Take();

            CHECK_TRUE(sent.has_value());
            CHECK_TRUE(IsArpRequestFor(*sent, address));
            input(stack, nic, ArpFrame(arp_packet_test_access::REPLY, {.sender_mac_address_ = mac, .sender_ip_address_ = address, .target_mac_address_ = HOST_MAC, .target_ip_address_ = HOST}), now);
        }

        //  Binds 'configuration' at 'now' in place of what was bound, then polls through its address check.

        void Bind(const network_stack::configuration &configuration)
        {
            bound.reset();
            bound.emplace(attach_static(stack, nic, configuration, now));
            now = Checked(stack, nic, *bound);
        }

        //  The peer's MAC, learned as the peer asking for ours.

        void LearnPeer()
        {
            input(stack, nic, ArpFrame(arp_packet_test_access::REQUEST, PEER_ASKS_FOR_HOST), now);
            CHECK_TRUE(nic.Take().has_value());
        }

        uint64_t Count(Counter counter)
        {
            return stack.count(counter);
        }
    };

    TEST_GROUP(NetworkStackHostileInputTests)
    {
        network_stack::create_result owner = create_test_stack();
        network_stack &stack = **owner;
        FakeInterface nic{HOST_MAC};
        ethernet_frame frame;
        minstd::optional<attached_interface> bound;

        void setup() override
        {
            network_stack::configuration configuration;

            configuration.ip_address_ = HOST;
            configuration.prefix_length_ = 24;
            bound.emplace(attach_static(stack, nic, configuration, At(0)));
            (void)Checked(stack, nic, *bound);
        }

        void teardown() override
        {
            CHECK_TRUE(network_stack_test_access::dispatcher_agrees(stack));
            CHECK_TRUE(network_stack_test_access::published_states_agree(stack));
        }
    };

    //  A static address another host may already have, or claim later.

    TEST_GROUP(NetworkStackStatisticsTests)
    {
        network_stack::create_result owner = create_test_stack();
        network_stack &stack = **owner;
        FakeInterface nic{HOST_MAC};

        void teardown() override
        {
            CHECK_TRUE(network_stack_test_access::dispatcher_agrees(stack));
            CHECK_TRUE(network_stack_test_access::published_states_agree(stack));
        }
    };

    //  Who completed, and with what.

    TEST_GROUP(NetworkStackCompletionTests)
    {
        network_stack::create_result owner = create_test_stack();
        network_stack &stack = **owner;
        FakeInterface nic{HOST_MAC};
        network_stack::configuration configuration;
        stack_time now = At(0);
        minstd::optional<attached_interface> bound;

        void setup() override
        {
            configuration.ip_address_ = HOST;
            configuration.prefix_length_ = 24;
            configuration.gateway_ip_address_ = PEER;

            bound.emplace(attach_static(stack, nic, configuration, At(0)));
            now = Checked(stack, nic, *bound);
            take_completions(stack);
        }

        void teardown() override
        {
            CHECK_TRUE(network_stack_test_access::dispatcher_agrees(stack));
            CHECK_TRUE(network_stack_test_access::published_states_agree(stack));
        }

        void FeedDatagram(udp_port port)
        {
            const minstd::array<uint8_t, 1> payload = {1};

            input(stack, nic, udp_datagram_for({.source_ = PEER, .destination_ = HOST}, 1, {.source_ = udp_port(9000), .destination_ = port}, byte_view(payload)).to_frame({.source_ = PEER_MAC, .destination_ = HOST_MAC}), now);
        }

        void FeedClaim(stack_time at)
        {
            input(stack, nic, ArpFrame(arp_packet_test_access::REQUEST, {.sender_mac_address_ = INTRUDER_MAC, .sender_ip_address_ = HOST, .target_mac_address_ = mac_address(), .target_ip_address_ = HOST}), at);
        }
    };

    TEST_GROUP(NetworkStackStaticAddressTests)
    {
        network_stack::create_result owner = create_test_stack();
        network_stack &stack = **owner;
        FakeInterface nic{HOST_MAC};
        network_stack::configuration configuration;
        minstd::optional<attached_interface> bound;

        void setup() override
        {
            configuration.ip_address_ = HOST;
            configuration.prefix_length_ = 24;
            configuration.gateway_ip_address_ = PEER;
        }

        void teardown() override
        {
            CHECK_TRUE(network_stack_test_access::dispatcher_agrees(stack));
            CHECK_TRUE(network_stack_test_access::published_states_agree(stack));
        }

        void Feed(const arp_addresses &addresses, stack_time now, uint16_t operation = arp_packet_test_access::REQUEST)
        {
            input(stack, nic, ArpFrame(operation, addresses), now);
        }

        //  Binds 'configuration' at 'now' in place of what was bound.

        void Bind(stack_time now)
        {
            bound.reset();
            bound.emplace(attach_static(stack, nic, configuration, now));
        }

        //  As Bind(), then polls through the address check; the time it ended.

        stack_time BindChecked(stack_time now)
        {
            Bind(now);
            return Checked(stack, nic, *bound);
        }

        bool Configured()
        {
            const attached_interface::configuration_result in_use = bound->configuration();

            return in_use && (in_use->ip_address_ == HOST);
        }
    };
#pragma GCC diagnostic pop

    TEST(NetworkStackStatisticsTests, EveryCounterHasItsDescriptorsName)
    {
        for (uint32_t i = 0; i < stack_statistics::SIZE; i++)
        {
            const Counter which = static_cast<Counter>(i);

            CHECK_TRUE(network_stack::to_string(which) == stack.statistics().describe(which).name_);
        }

        CHECK_TRUE(network_stack::to_string(Counter::FRAMES_RECEIVED) == minstd::string_view("frames_received"));
        CHECK_TRUE(network_stack::to_string(Counter::IP_RECEIVED) == minstd::string_view("ip_received"));
        CHECK_TRUE(network_stack::to_string(Counter::DNS_CACHE_HITS) == minstd::string_view("dns_cache_hits"));
        CHECK_TRUE(network_stack::to_string(Counter::COUNT) == minstd::string_view("unknown"));
    }

    TEST(NetworkStackStatisticsTests, NamesAreUniqueAndDescriptionsArePresent)
    {
        for (uint32_t i = 0; i < stack_statistics::SIZE; i++)
        {
            const stack_statistics::descriptor_type &descriptor = stack_statistics::describe(static_cast<Counter>(i));

            CHECK_FALSE(descriptor.description_.empty());

            for (uint32_t j = i + 1; j < stack_statistics::SIZE; j++)
            {
                CHECK_FALSE(descriptor.name_ == stack_statistics::describe(static_cast<Counter>(j)).name_);
            }
        }
    }

    TEST(NetworkStackStatisticsTests, CountReportsWhatTheTableHolds)
    {
        network_stack::configuration configuration;

        configuration.ip_address_ = HOST;
        configuration.prefix_length_ = 24;

        const attached_interface bound = attach_static(stack, nic, configuration, At(0));
        const stack_time now = Checked(stack, nic, bound);

        input(stack, nic, ArpFrame(arp_packet_test_access::REQUEST, PEER_ASKS_FOR_HOST), now);
        input(stack, nic, ArpFrame(arp_packet_test_access::REQUEST, PEER_ASKS_FOR_HOST), now);

        CHECK_EQUAL(2, stack.count(Counter::FRAMES_RECEIVED));
        CHECK_EQUAL(2, stack.count(Counter::ARP_REPLIES_SENT));

        uint32_t visits = 0;

        stack.statistics().for_each([&](const stack_statistics::descriptor_type &descriptor, uint64_t value) {
            CHECK_EQUAL(stack.count(descriptor.which_), value);
            visits++;
        });

        CHECK_EQUAL(stack_statistics::SIZE, visits);
    }

    TEST(NetworkStackStatisticsTests, CounterChangesAreCheckedAgainstASnapshot)
    {
        network_stack::configuration configuration;

        configuration.ip_address_ = HOST;
        configuration.prefix_length_ = 24;

        const attached_interface bound = attach_static(stack, nic, configuration, At(0));

        const counter_values before_probe = counter_snapshot(stack);

        check_counter_changes(before_probe, stack);

        poll(stack, next_deadline(stack));
        check_counter_changes(before_probe, stack, counter_change{Counter::ARP_PROBES_SENT});

        //  From a snapshot whose counters aren't all zero, each moving by more than one.

        const stack_time now = next_deadline(stack);
        const counter_values before_requests = counter_snapshot(stack);

        input(stack, nic, ArpFrame(arp_packet_test_access::REQUEST, PEER_ASKS_FOR_HOST), now);
        input(stack, nic, ArpFrame(arp_packet_test_access::REQUEST, PEER_ASKS_FOR_HOST), now);
        check_counter_changes(before_requests, stack, counter_change{Counter::FRAMES_RECEIVED, 2},
                              counter_change{Counter::ARP_RECEIVED, 2});
    }

    TEST(NetworkStackCompletionTests, TheCounterMovesWithEveryCompletion)
    {
        for (uint32_t i = 0; i < 2 * network_stack_limits::MAX_CONTROL_BLOCKS; i++)
        {
            const uint32_t before = stack.completions();
            lookup resolving = Started(at(now, stack.interfaces()).start_lookup("a..b"));

            CHECK_EQUAL(before + 1, stack.completions());

            resolving.close();
            CHECK_EQUAL(before + 1, stack.completions());
        }
    }

    TEST(NetworkStackCompletionTests, AnEchoSettlesOnce)
    {
        echo echo = Started(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 1, .payload_length_ = 0}, 1ms));

        check_no_completions(stack);
        poll(stack, now + 1ms);

        CHECK_EQUAL(static_cast<int>(EchoState::TIMED_OUT), static_cast<int>(echo.status().state_));
        check_only_completion(stack, echo.id(), completion_event::SETTLED);

        poll(stack, now + 2ms);
        echo.close();
        check_no_completions(stack);
    }

    TEST(NetworkStackCompletionTests, ALookupSettlesOnce)
    {
        lookup resolving = Started(at(now, stack.interfaces()).start_lookup("a..b"));

        check_only_completion(stack, resolving.id(), completion_event::SETTLED);

        resolving.close();
        check_no_completions(stack);
    }

    TEST(NetworkStackCompletionTests, ASocketSaysWhenItHasDatagramsToRead)
    {
        udp_socket other = Started(stack.interfaces().open_udp(udp_port(5001)));
        udp_socket socket = Started(stack.interfaces().open_udp(udp_port(5000)));

        CHECK_FALSE(other.id() == socket.id());

        for (uint32_t i = 0; i < network_stack_test_access::UDP_QUEUE_DEPTH; i++)
        {
            FeedDatagram(udp_port(5000));
        }

        check_only_completion(stack, socket.id(), completion_event::RECEIVED);

        //  Dropped, as the queue is full.

        FeedDatagram(udp_port(5000));
        check_no_completions(stack);

        //  Until a receive leaves the queue empty, more datagrams say nothing: the receiver is still reading.

        CHECK_TRUE(socket.receive().has_value());
        FeedDatagram(udp_port(5000));
        check_no_completions(stack);

        for (uint32_t i = 0; i < network_stack_test_access::UDP_QUEUE_DEPTH; i++)
        {
            CHECK_TRUE(socket.receive().has_value());
            check_no_completions(stack);
        }

        FeedDatagram(udp_port(5000));
        check_only_completion(stack, socket.id(), completion_event::RECEIVED);
        CHECK_TRUE(socket.receive().has_value());
        CHECK_EQUAL(static_cast<int>(receive_udp_result_code::EMPTY), static_cast<int>(socket.receive().result_code()));

        FeedDatagram(udp_port(5000));
        check_only_completion(stack, socket.id(), completion_event::RECEIVED);
    }

    TEST(NetworkStackCompletionTests, ReceivingUntilEmptyOnEachCompletionReadsThemAll)
    {
        udp_socket socket = Started(stack.interfaces().open_udp(udp_port(5000)));
        uint32_t read = 0;

        for (uint32_t round = 0; round < 3; round++)
        {
            FeedDatagram(udp_port(5000));
            FeedDatagram(udp_port(5000));

            const completion_log log = take_completions(stack);

            CHECK_EQUAL(1, log.size());
            CHECK_TRUE(log[0].which_ == socket.id());
            CHECK_TRUE(log[0].events_ == completion_events().add(completion_event::RECEIVED));

            for (udp_socket::receive_result received = socket.receive(); received; received = socket.receive())
            {
                read++;
            }
        }

        CHECK_EQUAL(6U, read);
        check_no_completions(stack);
    }

    TEST(NetworkStackCompletionTests, ASocketReportsEachError)
    {
        udp_socket other = Started(stack.interfaces().open_udp(udp_port(5001)));
        udp_socket socket = Started(stack.interfaces().open_udp(udp_port(5000)));
        const ip_datagram sent = udp_datagram_for({.source_ = HOST, .destination_ = PEER}, 1, {.source_ = udp_port(5000), .destination_ = udp_port(7)}, byte_view());
        const ethernet_frame error = icmp_error_datagram_for({.source_ = PEER, .destination_ = HOST}, 2,
                                                             {.type_ = icmp_message::DESTINATION_UNREACHABLE, .code_ = icmp_message::CODE_PORT_UNREACHABLE}, sent.bytes())
                                         .to_frame({.source_ = PEER_MAC, .destination_ = HOST_MAC});

        CHECK_FALSE(other.id() == socket.id());

        for (uint32_t i = 0; i < 2; i++)
        {
            input(stack, nic, error, now);
            check_only_completion(stack, socket.id(), completion_event::ERROR_REPORTED);
        }
    }

    TEST(NetworkStackCompletionTests, AStaticAddressChangesWhenClaimedSuspendedAndLost)
    {
        //  Suspended by the link coming up again, then claimed once checked.

        nic.ComeUp();
        poll(stack, now += 1ms);
        check_only_completion(stack, bound->id(), completion_event::ADDRESS_CHANGED);

        for (uint32_t round = 0; round < address_claim_test_access::PROBE_NUM + 1; round++)
        {
            check_no_completions(stack);
            now = next_deadline(stack);
            poll(stack, now);
        }

        CHECK_EQUAL(static_cast<int>(AddressState::IN_USE), static_cast<int>(StatusOf(*bound)));
        check_only_completion(stack, bound->id(), completion_event::ADDRESS_CHANGED);

        //  Defended, then lost.

        FeedClaim(now + 1ms);
        check_no_completions(stack);
        FeedClaim(now + 2ms);
        check_only_completion(stack, bound->id(), completion_event::ADDRESS_CHANGED);
        CHECK_EQUAL(static_cast<int>(AddressState::CONFLICT), static_cast<int>(StatusOf(*bound)));
    }

    TEST(NetworkStackCompletionTests, AConflictFoundWhileProbingChangesTheAddress)
    {
        bound.reset();
        take_completions(stack);
        bound.emplace(attach_static(stack, nic, configuration, now));
        poll(stack, next_deadline(stack));
        check_no_completions(stack);

        FeedClaim(now + 1500ms);
        check_only_completion(stack, bound->id(), completion_event::ADDRESS_CHANGED);
    }

    TEST(NetworkStackCompletionTests, ClosingAnInterfaceTellsWhoeverWatchesItById)
    {
        const control_block_id watched = bound->id();

        bound.reset();
        check_only_completion(stack, watched, completion_event::RELEASED);
        CHECK_FALSE(stack.interface_progress_of(watched).attached_);
    }

    TEST(NetworkStackCompletionTests, AnInterfacesIdChangesWithEachAttachment)
    {
        const control_block_id first = bound->id();

        CHECK_TRUE(first.generation_ != 0);
        bound.reset();
        bound.emplace(attach_static(stack, nic, configuration, now));

        const control_block_id second = bound->id();

        CHECK_TRUE(first.slot_ == second.slot_);
        CHECK_FALSE(first == second);

        //  An address change names the interface that has the address now.

        FeedClaim(now + 1500ms);
        check_only_completion(stack, second, completion_event::ADDRESS_CHANGED);
    }

    //  Gives out up to 'allowed_' allocations, and counts what it gave and took back.

    class CountingResource : public minstd::pmr::memory_resource
    {
    public:
        uint32_t allowed_ = UINT32_MAX;
        uint32_t given_ = 0;
        uint32_t returned_ = 0;
        size_t outstanding_ = 0;            //  bytes given and not returned

    private:
        void *do_allocate(size_t bytes, size_t alignment) override
        {
            if (given_ == allowed_)
            {
                return nullptr;
            }

            given_++;
            outstanding_ += bytes;

            return memory_.allocate(bytes, alignment);
        }

        void do_deallocate(void *block, size_t bytes, size_t alignment) override
        {
            CHECK_TRUE(bytes <= outstanding_);
            returned_++;
            outstanding_ -= bytes;
            memory_.deallocate(block, bytes, alignment);
        }

        bool do_is_equal(const minstd::pmr::memory_resource &other) const noexcept override
        {
            return this == &other;
        }

        minstd::pmr::malloc_free_wrapper_memory_resource memory_;
    };

    //  Only create() makes one, so it can't be on a task stack or without a key.

    static_assert(!minstd::is_constructible_v<network_stack> && !minstd::is_constructible_v<network_stack, const stack_key &>);

    TEST(NetworkStackConfigurationTests, AStackIsTwoAllocationsThatItsOwnerReturns)
    {
        CountingResource resource;

        {
            network_stack::create_result created = network_stack::create(resource, test_key(), shared_test_platform());

            CHECK_TRUE(created.has_value());
            CHECK_TRUE(static_cast<bool>(*created));
            CHECK_EQUAL(sizeof(network_stack) + (network_stack_limits::MAX_TCP_CONNECTIONS * (network_stack_limits::TCP_SEND_BUFFER + network_stack_limits::TCP_RECEIVE_BUFFER)), resource.outstanding_);

            //  Moving its owner leaves it where it is.

            network_stack &created_stack = **created;
            minstd::unique_ptr<network_stack> moved = minstd::move(*created);

            POINTERS_EQUAL(&created_stack, moved.get());

            network_stack::configuration configuration;

            configuration.ip_address_ = HOST;
            configuration.prefix_length_ = 24;
            const attached_interface bound = attach_static(created_stack, nic, configuration, At(0));

            (void)Checked(created_stack, nic, bound);
            CHECK_TRUE(created_stack.interfaces().open_udp(udp_port(0)).has_value());
            CHECK_EQUAL(2U, resource.given_);
            CHECK_EQUAL(0U, resource.returned_);
        }

        CHECK_EQUAL(2U, resource.given_);
        CHECK_EQUAL(2U, resource.returned_);
        CHECK_EQUAL(0U, resource.outstanding_);
    }

    //  With no memory for the buffers, or for the stack after them: what was given is returned.

    TEST(NetworkStackConfigurationTests, WithNoMemoryThereIsNoStack)
    {
        for (const uint32_t allowed : {0U, 1U})
        {
            CountingResource resource;

            resource.allowed_ = allowed;

            const network_stack::create_result created = network_stack::create(resource, test_key(), shared_test_platform());

            CHECK_EQUAL(static_cast<int>(network_stack::create_result_code::OUT_OF_MEMORY), static_cast<int>(created.result_code()));
            CHECK_EQUAL(allowed, resource.given_);
            CHECK_EQUAL(allowed, resource.returned_);
        }
    }

    //  Every slot's connection, not only the first's: each takes as much to send as its buffer holds.

    TEST(NetworkStackConfigurationTests, EachConnectionHasBuffersOfTheSizesGiven)
    {
        constexpr uint32_t CONNECTIONS = network_stack_limits::MAX_TCP_CONNECTIONS;
        CountingResource resource;
        network_stack::create_result created = network_stack::create(resource, test_key(), shared_test_platform(), {.send_ = 5000, .receive_ = 70000});

        CHECK_TRUE(created.has_value());

        network_stack &sized = **created;

        CHECK_EQUAL(5000U, sized.buffer_sizes().send_);
        CHECK_EQUAL(70000U, sized.buffer_sizes().receive_);
        CHECK_EQUAL(sizeof(network_stack) + (CONNECTIONS * 75000), resource.outstanding_);

        network_stack::configuration configuration;

        configuration.ip_address_ = HOST;
        configuration.prefix_length_ = 24;

        const attached_interface bound = attach_static(sized, nic, configuration, At(0));
        const stack_time now = Checked(sized, nic, bound);
        static const minstd::array<uint8_t, 6000> data{};
        minstd::array<minstd::optional<tcp_connection>, CONNECTIONS> connections;

        for (minstd::optional<tcp_connection> &connection : connections)
        {
            connection.emplace(Started(at(now, sized.interfaces()).connect_tcp({.ip_address_ = PEER, .port_ = tcp_port(80)}, {})));

            const tcp_connection::send_result taken = connection->send(byte_view(data));

            CHECK_TRUE(taken.has_value());
            CHECK_EQUAL(5000U, *taken);
        }
    }

    //  Refused before anything is allocated.

    TEST(NetworkStackConfigurationTests, BufferSizesNoConnectionCouldUseAreRefused)
    {
        constexpr size_t LEAST_RECEIVE = 2 * network_stack_limits::MAX_TCP_READ;
        const tcp_buffer_sizes refused[] = {{.send_ = 0, .receive_ = LEAST_RECEIVE},
                                            {.send_ = 1, .receive_ = LEAST_RECEIVE - 1},
                                            {.send_ = ring_indices::MAX_CAPACITY + 1, .receive_ = LEAST_RECEIVE},
                                            {.send_ = 1, .receive_ = tcp_connection_block::MAX_RECEIVE_BUFFER + 1}};

        for (const tcp_buffer_sizes &sizes : refused)
        {
            CountingResource resource;
            const network_stack::create_result created = network_stack::create(resource, test_key(), shared_test_platform(), sizes);

            CHECK_EQUAL(static_cast<int>(network_stack::create_result_code::BAD_BUFFER_SIZES), static_cast<int>(created.result_code()));
            CHECK_EQUAL(0U, resource.given_);
        }

        CountingResource resource;

        CHECK_TRUE(network_stack::create(resource, test_key(), shared_test_platform(), {.send_ = 1, .receive_ = LEAST_RECEIVE}).has_value());
        CHECK_TRUE(network_stack::to_string(network_stack::create_result_code::BAD_BUFFER_SIZES) == minstd::string_view("bad TCP buffer sizes"));
    }

    //  As a caller built with other limits than the library would: nothing is allocated.

    TEST(NetworkStackConfigurationTests, ACallerBuiltWithOtherLimitsGetsNoStack)
    {
        CountingResource resource;

        const network_stack::create_result created = network_stack::create(resource, test_key(), shared_test_platform(), {}, network_stack_limits::SIGNATURE + 1);

        CHECK_EQUAL(static_cast<int>(network_stack::create_result_code::LIMITS_DIFFER), static_cast<int>(created.result_code()));
        CHECK_EQUAL(0U, resource.given_);
        CHECK_TRUE(network_stack::to_string(network_stack::create_result_code::LIMITS_DIFFER) == minstd::string_view("limits differ"));
    }

    TEST(NetworkStackConfigurationTests, EachRefusalNamesItsReason)
    {
        network_stack::configuration configuration;
        attached_interface bound = Started(attach(stack, nic));
        const auto refusal = [&]() { return static_cast<int>(at(At(0), bound).configure(configuration).result_code()); };

        configuration.prefix_length_ = 24;

        const minstd::array<ipv4_address, 8> bad = {ipv4_address(), ipv4_address::broadcast(), ipv4_address(224, 0, 0, 1), ipv4_address(10, 0, 2, 255),
                                                    ipv4_address(10, 0, 2, 0), ipv4_address(0, 1, 2, 3), ipv4_address(127, 0, 0, 1), ipv4_address(240, 0, 0, 1)};

        for (const ipv4_address &address : bad)
        {
            configuration.ip_address_ = address;
            CHECK_EQUAL(static_cast<int>(ConfigureCode::BAD_ADDRESS), refusal());
        }

        configuration.ip_address_ = HOST;

        const minstd::array<uint32_t, 2> bad_prefixes = {0, 33};

        for (uint32_t prefix : bad_prefixes)
        {
            configuration.prefix_length_ = prefix;
            CHECK_EQUAL(static_cast<int>(ConfigureCode::BAD_PREFIX), refusal());
        }

        configuration.prefix_length_ = 24;
        configuration.gateway_ip_address_ = ipv4_address(10, 0, 3, 1);
        CHECK_EQUAL(static_cast<int>(ConfigureCode::BAD_GATEWAY), refusal());

        configuration.gateway_ip_address_ = PEER;

        for (const ipv4_address &server : {ipv4_address(127, 0, 0, 1), ipv4_address(10, 0, 2, 255), HOST})
        {
            configuration.dns_server_ip_address_ = server;
            CHECK_EQUAL(static_cast<int>(ConfigureCode::BAD_DNS_SERVER), refusal());
        }

        configuration.dns_server_ip_address_ = REMOTE;
        CHECK_TRUE(at(At(0), bound).configure(configuration).has_value());

        CHECK_EQUAL(static_cast<int>(network_stack::attach_result_code::ALREADY_ATTACHED), static_cast<int>(attach(stack, nic).result_code()));

        bound.close();
        CHECK_EQUAL(static_cast<int>(ConfigureCode::DETACHED), refusal());
        CHECK_EQUAL(static_cast<int>(InterfaceCode::DETACHED), static_cast<int>(at(At(0), bound).start_dhcp().result_code()));
    }

    //  10.0.2.14/31 and 10.0.2.15/31 are the two ends of a link (RFC 3021): neither is a network address or a
    //      broadcast.

    TEST(NetworkStackConfigurationTests, ASlash31ReachesTheOtherEndDirectly)
    {
        const ipv4_address other_end(10, 0, 2, 14);
        network_stack::configuration configuration;

        configuration.ip_address_ = HOST;
        configuration.prefix_length_ = 31;
        configuration.gateway_ip_address_ = other_end;

        attached_interface bound = attach_static(stack, nic, configuration, At(0));
        const stack_time now = Checked(stack, nic, bound);

        CHECK_EQUAL(static_cast<int>(EchoState::WAITING), static_cast<int>(Started(at(now, stack.interfaces()).start_echo(other_end, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT)).status().state_));
        CHECK_TRUE(IsArpRequestFor(*nic.Take(), other_end));

        //  An echo request to the address a /30 would call the broadcast is answered: it is ours.

        input(stack, nic, IcmpFrame(other_end, HOST, icmp_message::ECHO_REQUEST, 1, 1, 8), now);
        CHECK_EQUAL(1U, stack.count(Counter::ICMP_ECHOES_ANSWERED));

        configuration.ip_address_ = other_end;
        configuration.gateway_ip_address_ = HOST;
        bound.close();
        bound = attach_static(stack, nic, configuration, now);

        configuration.gateway_ip_address_ = PEER;
        CHECK_EQUAL(static_cast<int>(ConfigureCode::BAD_GATEWAY), static_cast<int>(at(now, bound).configure(configuration).result_code()));
    }

    TEST(NetworkStackConfigurationTests, ASlash32SendsEverythingThroughItsGateway)
    {
        network_stack::configuration configuration;

        configuration.ip_address_ = HOST;
        configuration.prefix_length_ = 32;
        configuration.gateway_ip_address_ = HOST;

        attached_interface bound = Started(attach(stack, nic));

        CHECK_EQUAL(static_cast<int>(ConfigureCode::BAD_GATEWAY), static_cast<int>(at(At(0), bound).configure(configuration).result_code()));

        configuration.gateway_ip_address_ = PEER;
        CHECK_TRUE(at(At(0), bound).configure(configuration).has_value());

        const stack_time now = Checked(stack, nic, bound);
        const minstd::array<ipv4_address, 3> destinations = {SILENT, PEER, REMOTE};

        //  Each waits on the one ARP request for the gateway, however near its address.

        for (const ipv4_address &destination : destinations)
        {
            CHECK_EQUAL(static_cast<int>(EchoState::WAITING),
                        static_cast<int>(Started(at(now, stack.interfaces()).start_echo(destination, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT)).status().state_));
        }

        CHECK_EQUAL(1U, nic.Pending());
        CHECK_TRUE(IsArpRequestFor(*nic.Take(), PEER));
        CHECK_EQUAL(1U, stack.count(Counter::ARP_REQUESTS_SENT));

        input(stack, nic, ArpFrame(arp_packet_test_access::REPLY, {.sender_mac_address_ = PEER_MAC, .sender_ip_address_ = PEER, .target_mac_address_ = HOST_MAC, .target_ip_address_ = HOST}), now);
        CHECK_EQUAL(3U, nic.Pending());

        for (uint32_t i = 0; i < 3; i++)
        {
            const ethernet_header::parse_result header = ethernet_header::parse(*nic.Take());

            CHECK_TRUE(header.has_value() && (header->destination() == PEER_MAC));
        }
    }

    TEST(NetworkStackConfigurationTests, AttachesUpToTheTableAndCloses)
    {
        minstd::array<FakeInterface, network_stack::MAX_BINDINGS> others = {FakeInterface(HOST_MAC), FakeInterface(HOST_MAC), FakeInterface(HOST_MAC),
                                                                           FakeInterface(HOST_MAC)};
        minstd::array<minstd::optional<attached_interface>, network_stack::MAX_BINDINGS> held;
        network_stack::configuration configuration;

        configuration.prefix_length_ = 24;

        for (uint32_t i = 0; i < network_stack::MAX_BINDINGS; i++)
        {
            configuration.ip_address_ = ipv4_address(10, 0, static_cast<uint8_t>(i), 15);
            held[i].emplace(attach_static(stack, others[i], configuration, At(0)));
            (void)Checked(stack, others[i], *held[i]);
        }

        configuration.ip_address_ = HOST;
        CHECK_EQUAL(static_cast<int>(network_stack::attach_result_code::TABLE_FULL), static_cast<int>(attach(stack, nic).result_code()));

        held[2]->close();

        attached_interface bound = attach_static(stack, nic, configuration, At(0));

        (void)Checked(stack, nic, bound);
        CHECK_EQUAL(HOST.value(), bound.configuration()->ip_address_.value());
        CHECK_EQUAL(2U, bound.id().slot_);

        configuration.ip_address_ = ipv4_address(10, 0, 2, 16);
        CHECK_TRUE(at(At(0), bound).configure(configuration).has_value());
        (void)Checked(stack, nic, bound);
        CHECK_EQUAL(ipv4_address(10, 0, 2, 16).value(), bound.configuration()->ip_address_.value());
    }

    TEST(NetworkStackConfigurationTests, IgnoresFramesFromUnboundInterfaces)
    {
        ethernet_frame frame;

        input(stack, nic, ArpFrame(arp_packet_test_access::REQUEST, PEER_ASKS_FOR_HOST), At(0));

        CHECK_EQUAL(0U, nic.count);
        CHECK_EQUAL(0U, stack.count(Counter::FRAMES_RECEIVED));
    }

    TEST(NetworkStackTests, EchoResolvesTheNextHopThenCompletes)
    {
        echo slot = Started(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 1, .payload_length_ = 56}, ECHO_TIMEOUT));

        CHECK_EQUAL(static_cast<int>(EchoState::WAITING), static_cast<int>(slot.status().state_));
        CHECK_EQUAL(static_cast<int>(EchoState::WAITING), static_cast<int>(slot.state()));
        CHECK_EQUAL(1U, nic.Pending());
        CHECK_EQUAL(1U, Count(Counter::ARP_REQUESTS_SENT));
        CHECK_EQUAL(ETHERNET_MIN_FRAME, nic.frames[0].length());

        AnswerArp(PEER, PEER_MAC);

        const FakeInterface::take_result sent = nic.Take();

        CHECK_TRUE(sent.has_value());
        const minstd::optional<icmp_message> message = SentIcmp(sent, PEER_MAC, PEER);

        CHECK_TRUE(message.has_value());
        CHECK_EQUAL(icmp_message::ECHO_REQUEST, message->type());
        CHECK_EQUAL(1, message->sequence());
        CHECK_EQUAL(56U, message->payload().length());

        take_completions(stack);

        now += 3ms;
        input(stack, nic, IcmpFrame(PEER, HOST, icmp_message::ECHO_REPLY, message->identifier(), 1, 56), now);

        const network_stack::echo_status status = slot.status();

        CHECK_EQUAL(static_cast<int>(EchoState::REPLIED), static_cast<int>(status.state_));
        CHECK_EQUAL(static_cast<int>(EchoState::REPLIED), static_cast<int>(slot.state()));
        CHECK_TRUE(status.responder_ == PEER);
        CHECK_EQUAL(3ms, status.answered_ - status.sent_);
        check_only_completion(stack, slot.id(), completion_event::SETTLED);
        CHECK_EQUAL(1U, Count(Counter::ICMP_ECHO_REPLIES));
        CHECK_EQUAL(1U, Count(Counter::IP_SENT));

        slot.close();
        CHECK_EQUAL(static_cast<int>(EchoState::CLOSED), static_cast<int>(slot.status().state_));
        CHECK_EQUAL(static_cast<int>(EchoState::CLOSED), static_cast<int>(slot.state()));
    }

    TEST(NetworkStackTests, ResolvedNeighboursAreNotAskedAgain)
    {
        LearnPeer();

        const echo slot = Started(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 2, .payload_length_ = 0}, ECHO_TIMEOUT));
        const FakeInterface::take_result sent = nic.Take();

        const minstd::optional<icmp_message> message = SentIcmp(sent, PEER_MAC, PEER);

        CHECK_TRUE(message.has_value());
        CHECK_EQUAL(0U, Count(Counter::ARP_REQUESTS_SENT));
        CHECK_EQUAL(static_cast<int>(EchoState::WAITING), static_cast<int>(slot.status().state_));
    }

    TEST(NetworkStackTests, RepliesOnlyMatchTheirEcho)
    {
        LearnPeer();

        const echo slot = Started(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 5, .payload_length_ = 8}, ECHO_TIMEOUT));

        const FakeInterface::take_result sent = nic.Take();
        const minstd::optional<icmp_message> message = SentIcmp(sent, PEER_MAC, PEER);

        CHECK_TRUE(message.has_value());

        auto feed_unmatched = [&](const ethernet_frame &input_frame)
        {
            const counter_values before = counter_snapshot(stack);

            input(stack, nic, input_frame, now);
            check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                                  counter_change{Counter::ICMP_RECEIVED});
        };

        feed_unmatched(IcmpFrame(PEER, HOST, icmp_message::ECHO_REPLY, message->identifier(), 6, 8));
        feed_unmatched(IcmpFrame(PEER, HOST, icmp_message::ECHO_REPLY, message->identifier() + 1, 5, 8));
        feed_unmatched(IcmpFrame(PEER, HOST, icmp_message::ECHO_REPLY, message->identifier(), 5, 9));
        feed_unmatched(IcmpFrame(ipv4_address(10, 0, 2, 3), HOST, icmp_message::ECHO_REPLY, message->identifier(), 5, 8));

        CHECK_EQUAL(static_cast<int>(EchoState::WAITING), static_cast<int>(slot.status().state_));
        CHECK_EQUAL(0U, Count(Counter::ICMP_ECHO_REPLIES));
    }

    TEST(NetworkStackTests, AnswersArpRequestsForItsAddressOnly)
    {
        counter_values before = counter_snapshot(stack);

        input(stack, nic, ArpFrame(arp_packet_test_access::REQUEST, {.sender_mac_address_ = PEER_MAC, .sender_ip_address_ = PEER, .target_mac_address_ = mac_address(), .target_ip_address_ = ipv4_address(10, 0, 2, 77)}), now);
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::ARP_RECEIVED});

        CHECK_EQUAL(0U, nic.Pending());

        before = counter_snapshot(stack);
        input(stack, nic, ArpFrame(arp_packet_test_access::REQUEST, PEER_ASKS_FOR_HOST), now);
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::ARP_RECEIVED},
                              counter_change{Counter::ARP_REPLIES_SENT});

        const FakeInterface::take_result sent = nic.Take();

        CHECK_TRUE(sent.has_value());

        const ethernet_header::parse_result header = ethernet_header::parse(*sent);

        CHECK_TRUE(header.has_value());
        CHECK_TRUE(header->destination() == PEER_MAC);

        const arp_packet::parse_result packet = arp_packet::parse(*sent);

        CHECK_TRUE(packet.has_value());
        CHECK_EQUAL(arp_packet_test_access::REPLY, packet->operation());
        CHECK_TRUE(packet->sender_hardware() == HOST_MAC);
        CHECK_EQUAL(HOST.value(), packet->sender_address().value());
        CHECK_TRUE(packet->target_hardware() == PEER_MAC);
        CHECK_EQUAL(PEER.value(), packet->target_address().value());
        CHECK_EQUAL(1U, Count(Counter::ARP_REPLIES_SENT));

        //  Asked for us, so the asker was learned.

        const arp_cache::lookup_result learned = arp_cache(*bound->neighbours()).lookup(PEER, now, arp_cache::entry_use::OTHERS);

        CHECK_TRUE(learned.has_value());
        CHECK_TRUE(*learned == PEER_MAC);
    }

    TEST(NetworkStackTests, ArpFromOthersDoesNotFillTheCache)
    {
        input(stack, nic, ArpFrame(arp_packet_test_access::REQUEST, {.sender_mac_address_ = PEER_MAC, .sender_ip_address_ = PEER, .target_mac_address_ = mac_address(), .target_ip_address_ = ipv4_address(10, 0, 2, 77)}), now);
        input(stack, nic, ArpFrame(arp_packet_test_access::REPLY, {.sender_mac_address_ = PEER_MAC, .sender_ip_address_ = PEER, .target_mac_address_ = HOST_MAC, .target_ip_address_ = ipv4_address(10, 0, 2, 77)}), now);

        CHECK_FALSE(arp_cache(*bound->neighbours()).lookup(PEER, now, arp_cache::entry_use::OTHERS).has_value());
    }

    TEST(NetworkStackTests, MadeUpHostsDontPushOutTheNeighbourWeSendThrough)
    {
        LearnPeer();
        const echo first = Started(at(now, stack.interfaces()).start_echo(REMOTE, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT));

        //  More than the cache holds, all on the subnet.  Some ask for our address, then send to a closed port, which an
        //      error answers.  The others' pings need replies.

        const minstd::array<uint8_t, 1> payload = {1};

        for (uint32_t i = 0; i < 2 * arp_cache_test_access::ENTRIES; i++)
        {
            const ipv4_address made_up(10, 0, 2, static_cast<uint8_t>(100 + i));

            now += network_stack::ICMP_ERROR_INTERVAL;
            input(stack, nic, ArpFrame(arp_packet::REQUEST, {.sender_mac_address_ = INTRUDER_MAC, .sender_ip_address_ = made_up, .target_mac_address_ = mac_address(), .target_ip_address_ = HOST}), now);
            input(stack, nic, udp_datagram_for({.source_ = made_up, .destination_ = HOST}, 1, {.source_ = udp_port(9000), .destination_ = udp_port(5000)}, byte_view(payload)).to_frame({.source_ = INTRUDER_MAC, .destination_ = HOST_MAC}), now);
            input(stack, nic, IcmpFrame(ipv4_address(made_up.value() + 2 * arp_cache_test_access::ENTRIES), HOST, icmp_message::ECHO_REQUEST, 1, 1, 8), now);
            nic.count = nic.taken = 0;
        }

        CHECK_EQUAL(2 * arp_cache_test_access::ENTRIES, Count(Counter::ICMP_ERRORS_SENT));

        const echo second = Started(at(now, stack.interfaces()).start_echo(REMOTE, {.sequence_ = 2, .payload_length_ = 0}, ECHO_TIMEOUT));
        CHECK_TRUE(SentIcmp(nic.Take(), PEER_MAC, REMOTE).has_value());
    }

    TEST(NetworkStackTests, ProbesAndClaimsOnOurAddressTeachNothing)
    {
        input(stack, nic, ArpFrame(arp_packet_test_access::REQUEST, {.sender_mac_address_ = PEER_MAC, .sender_ip_address_ = ipv4_address(), .target_mac_address_ = mac_address(), .target_ip_address_ = HOST}), now);
        CHECK_TRUE(nic.Take().has_value()); //  a probe for our address is answered

        input(stack, nic, ArpFrame(arp_packet_test_access::REPLY, {.sender_mac_address_ = PEER_MAC, .sender_ip_address_ = HOST, .target_mac_address_ = HOST_MAC, .target_ip_address_ = HOST}), now);

        CHECK_FALSE(arp_cache(*bound->neighbours()).lookup(HOST, now, arp_cache::entry_use::OTHERS).has_value());
        CHECK_FALSE(arp_cache(*bound->neighbours()).lookup(ipv4_address(), now, arp_cache::entry_use::OTHERS).has_value());
    }

    TEST(NetworkStackTests, AnswersEchoRequestsToItsAddress)
    {
        LearnPeer();

        input(stack, nic, IcmpFrame(PEER, HOST, icmp_message::ECHO_REQUEST, 0x1234, 9, 1000), now);

        const FakeInterface::take_result sent = nic.Take();

        CHECK_TRUE(sent.has_value());
        const minstd::optional<icmp_message> message = SentIcmp(sent, PEER_MAC, PEER);

        CHECK_TRUE(message.has_value());
        CHECK_EQUAL(icmp_message::ECHO_REPLY, message->type());
        CHECK_EQUAL(0x1234, message->identifier());
        CHECK_EQUAL(9, message->sequence());
        CHECK_EQUAL(1000U, message->payload().length());

        for (size_t i = 0; i < message->payload().length(); i++)
        {
            CHECK_EQUAL(static_cast<uint8_t>(i), message->payload()[i]);
        }

        CHECK_EQUAL(1U, Count(Counter::ICMP_ECHOES_ANSWERED));
    }

    TEST(NetworkStackTests, RefusesDestinationsNoHostCanAnswerFrom)
    {
        const minstd::array<ipv4_address, 7> nowhere = {
            ipv4_address(),
            ipv4_address(0, 1, 2, 3),
            ipv4_address(224, 0, 0, 1),
            ipv4_address(240, 0, 0, 1),
            ipv4_address(127, 0, 0, 1),
            HOST,                        //  there is no loopback
            ipv4_address(10, 0, 2, 0),   //  the subnet itself
        };
        const minstd::array<ipv4_address, 2> broadcasts = {ipv4_address::broadcast(), ipv4_address(10, 0, 2, 255)};
        const minstd::array<uint8_t, 4> payload = {1, 2, 3, 4};
        udp_socket socket = Started(stack.interfaces().open_udp(udp_port(0)));

        LearnPeer();

        //  An echo can't go to a broadcast either: its replies come from the hosts, not the address it went to.

        for (const ipv4_address &destination : nowhere)
        {
            CHECK_EQUAL(static_cast<int>(StartEchoCode::BAD_DESTINATION),
                        static_cast<int>(at(now, stack.interfaces()).start_echo(destination, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT).result_code()));

            CHECK_EQUAL(static_cast<int>(network_stack::send_udp_result_code::BAD_DESTINATION),
                        static_cast<int>(at(now, socket).send({.ip_address_ = destination, .port_ = udp_port(7)}, byte_view(payload)).result_code()));
        }

        for (const ipv4_address &destination : broadcasts)
        {
            CHECK_EQUAL(static_cast<int>(StartEchoCode::BAD_DESTINATION),
                        static_cast<int>(at(now, stack.interfaces()).start_echo(destination, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT).result_code()));
        }

        CHECK_EQUAL(0U, nic.Pending());

        for (const ipv4_address &destination : broadcasts)
        {
            CHECK_TRUE(at(now, socket).send({.ip_address_ = destination, .port_ = udp_port(7)}, byte_view(payload)).has_value());

            const FakeInterface::take_result sent = nic.Take();

            CHECK_TRUE(sent.has_value());
            CHECK_TRUE(ethernet_header::parse(*sent).value().destination() == ETHERNET_BROADCAST);
        }
    }

    TEST(NetworkStackTests, DropsDatagramsFromSourcesNoHostCanHave)
    {
        const minstd::array<ipv4_address, 6> impossible = {
            ipv4_address(10, 0, 2, 255), //  the subnet's broadcast: a reply would go to every host on it
            ipv4_address(10, 0, 2, 0),   //  the subnet itself
            HOST,
            ipv4_address(127, 0, 0, 1),
            ipv4_address(0, 1, 2, 3),
            ipv4_address(240, 0, 0, 1),
        };

        LearnPeer();

        for (const ipv4_address &source : impossible)
        {
            input(stack, nic, IcmpFrame(source, HOST, icmp_message::ECHO_REQUEST, 1, 1, 8), now);
        }

        CHECK_EQUAL(0U, nic.Pending());
        CHECK_EQUAL(0U, Count(Counter::ICMP_ECHOES_ANSWERED));
        CHECK_EQUAL(sizeof(impossible) / sizeof(impossible[0]), Count(Counter::IP_MALFORMED));
    }

    TEST(NetworkStackTests, IgnoresEchoRequestsToBroadcasts)
    {
        LearnPeer();

        counter_values before = counter_snapshot(stack);

        input(stack, nic, IcmpFrame(PEER, ipv4_address(10, 0, 2, 255), icmp_message::ECHO_REQUEST, 1, 1, 8), now);
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                              counter_change{Counter::ICMP_RECEIVED});

        before = counter_snapshot(stack);
        input(stack, nic, IcmpFrame(PEER, ipv4_address::broadcast(), icmp_message::ECHO_REQUEST, 1, 2, 8), now);
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                              counter_change{Counter::ICMP_RECEIVED});

        CHECK_EQUAL(0U, nic.Pending());
        CHECK_EQUAL(2U, Count(Counter::ICMP_RECEIVED));
        CHECK_EQUAL(0U, Count(Counter::ICMP_ECHOES_ANSWERED));
    }

    TEST(NetworkStackTests, OffLinkDestinationsGoThroughTheGateway)
    {
        CHECK_TRUE(at(now, stack.interfaces()).start_echo(REMOTE, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT).has_value());

        AnswerArp(PEER, PEER_MAC);

        const FakeInterface::take_result sent = nic.Take();
        const minstd::optional<icmp_message> message = SentIcmp(sent, PEER_MAC, REMOTE);

        CHECK_TRUE(message.has_value());
    }

    TEST(NetworkStackTests, NoGatewayMeansNoRoute)
    {
        network_stack::configuration configuration;

        configuration.ip_address_ = HOST;
        configuration.prefix_length_ = 24;
        Bind(configuration);

        CHECK_EQUAL(static_cast<int>(StartEchoCode::NO_ROUTE),
                    static_cast<int>(at(now, stack.interfaces()).start_echo(REMOTE, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT).result_code()));
        CHECK_EQUAL(0U, nic.Pending());
        CHECK_EQUAL(1U, Count(Counter::IP_NO_ROUTE));
    }

    TEST(NetworkStackTests, ThereIsNoRouteToAnIpv6Destination)
    {
        const ip_address ipv6 = *ip_address::from_string("2001:db8::2");
        udp_socket socket = Started(stack.interfaces().open_udp(udp_port(5000)));
        const counter_values before = counter_snapshot(stack);

        CHECK_EQUAL(static_cast<int>(StartEchoCode::NO_ROUTE),
                    static_cast<int>(at(now, stack.interfaces()).start_echo(ipv6, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT).result_code()));
        CHECK_EQUAL(static_cast<int>(network_stack::send_udp_result_code::NO_ROUTE),
                    static_cast<int>(at(now, socket).send({.ip_address_ = ipv6, .port_ = udp_port(53)}, byte_view()).result_code()));
        CHECK_EQUAL(static_cast<int>(network_stack::connect_tcp_result_code::NO_ROUTE),
                    static_cast<int>(at(now, stack.interfaces()).connect_tcp({.ip_address_ = ipv6, .port_ = tcp_port(80)}, {}).result_code()));

        //  Neither does a pin to an address the interface doesn't have.

        CHECK_EQUAL(static_cast<int>(network_stack::connect_tcp_result_code::BAD_LOCAL_ADDRESS),
                    static_cast<int>(at(now, *stack.group({{*bound, ipv6}})).connect_tcp({.ip_address_ = PEER, .port_ = tcp_port(80)}, {}).result_code()));

        CHECK_EQUAL(0U, nic.Pending());
        check_counter_changes(before, stack, counter_change{Counter::IP_NO_ROUTE, 2});
    }

    TEST(NetworkStackTests, UnansweredArpRetriesThenFailsTheEcho)
    {
        counter_values before = counter_snapshot(stack);
        const echo slot = Started(at(now, stack.interfaces()).start_echo(SILENT, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT));

        check_counter_changes(before, stack, counter_change{Counter::ARP_REQUESTS_SENT});

        take_completions(stack);

        CHECK_EQUAL(now + arp_cache_test_access::RETRY_INTERVAL, next_deadline(stack));

        before = counter_snapshot(stack);

        for (stack_time t = now; t <= now + 5 * arp_cache_test_access::RETRY_INTERVAL; t += 100ms)
        {
            poll(stack, t);
        }

        check_counter_changes(before, stack, counter_change{Counter::ARP_REQUESTS_SENT, arp_cache_test_access::MAX_REQUESTS - 1}, counter_change{Counter::ARP_FAILURES},
                              counter_change{Counter::HELD_FRAMES_DROPPED});
        CHECK_EQUAL(arp_cache_test_access::MAX_REQUESTS, nic.Pending());

        while (nic.Pending() > 0)
        {
            const FakeInterface::take_result request = nic.Take();

            CHECK_TRUE(IsArpRequestFor(*request, SILENT));
        }

        CHECK_EQUAL(static_cast<int>(EchoState::UNRESOLVED), static_cast<int>(slot.status().state_));
        check_only_completion(stack, slot.id(), completion_event::SETTLED);
        CHECK_EQUAL(1U, Count(Counter::ARP_FAILURES));
        CHECK_EQUAL(1U, Count(Counter::HELD_FRAMES_DROPPED));
        CHECK_EQUAL(NO_DEADLINE, next_deadline(stack));
    }

    TEST(NetworkStackTests, AClosedEchoStillHeldForArpLeavesItsSlotAlone)
    {
        LearnPeer();

        echo abandoned = Started(at(now, stack.interfaces()).start_echo(SILENT, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT));
        const control_block_id abandoned_id = abandoned.id();

        abandoned.close();

        const echo reused = Started(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 2, .payload_length_ = 0}, ECHO_TIMEOUT));

        CHECK_FALSE(abandoned_id == reused.id());

        for (stack_time t = now; t <= now + 5 * arp_cache_test_access::RETRY_INTERVAL; t += 100ms)
        {
            poll(stack, t);
        }

        CHECK_EQUAL(1U, Count(Counter::ARP_FAILURES));
        CHECK_EQUAL(1U, Count(Counter::HELD_FRAMES_DROPPED));
        CHECK_EQUAL(static_cast<int>(EchoState::WAITING), static_cast<int>(reused.status().state_));
    }

    TEST(NetworkStackTests, ErrorsQuotingAnEchoCompleteIt)
    {
        LearnPeer();

        const echo slot = Started(at(now, stack.interfaces()).start_echo(REMOTE, {.sequence_ = 3, .payload_length_ = 0}, ECHO_TIMEOUT));
        const FakeInterface::take_result sent = nic.Take();

        const counter_values before = counter_snapshot(stack);

        input(stack, nic, IcmpErrorFrame(PEER, icmp_message::DESTINATION_UNREACHABLE, 1, *sent), now + 1ms);
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                              counter_change{Counter::ICMP_RECEIVED}, counter_change{Counter::ICMP_ERRORS_RECEIVED});

        const network_stack::echo_status status = slot.status();

        CHECK_EQUAL(static_cast<int>(EchoState::UNREACHABLE), static_cast<int>(status.state_));
        CHECK_EQUAL(icmp_message::DESTINATION_UNREACHABLE, status.error_type_);
        CHECK_EQUAL(1, status.error_code_);
        CHECK_TRUE(status.responder_ == PEER);
        CHECK_EQUAL(1U, Count(Counter::ICMP_ERRORS_RECEIVED));
    }

    TEST(NetworkStackTests, WithMoreHostsToFindThanRoomTheOldestEchoIsNotSent)
    {
        minstd::array<minstd::optional<echo>, network_stack_test_access::MAX_HELD_FRAMES + 1> slots;
        for (uint32_t i = 0; i <= network_stack_test_access::MAX_HELD_FRAMES; i++)
        {
            const uint64_t dropped = (i < network_stack_test_access::MAX_HELD_FRAMES) ? 0 : 1;
            const counter_values before = counter_snapshot(stack);

            take_completions(stack);
            slots[i].emplace(Started(at(now, stack.interfaces()).start_echo(ipv4_address(10, 0, 2, static_cast<uint8_t>(100 + i)), {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT)));
            check_counter_changes(before, stack, counter_change{Counter::ARP_REQUESTS_SENT}, counter_change{Counter::HELD_FRAMES_DROPPED, dropped});
        }

        CHECK_EQUAL(static_cast<int>(EchoState::NOT_SENT), static_cast<int>(slots[0]->status().state_));
        check_only_completion(stack, slots[0]->id(), completion_event::SETTLED);

        for (uint32_t i = 1; i <= network_stack_test_access::MAX_HELD_FRAMES; i++)
        {
            CHECK_EQUAL(static_cast<int>(EchoState::WAITING), static_cast<int>(slots[i]->status().state_));
        }
    }

    TEST(NetworkStackTests, PingsFromUnknownHostsTakeNoRoomFromWhatWeSend)
    {
        minstd::array<minstd::optional<echo>, network_stack_test_access::MAX_HELD_FRAMES> slots;

        for (uint32_t i = 0; i < network_stack_test_access::MAX_HELD_FRAMES; i++)
        {
            input(stack, nic, IcmpFrame(ipv4_address(10, 0, 2, static_cast<uint8_t>(200 + i)), HOST, icmp_message::ECHO_REQUEST, 1, 1, 8), now);
            slots[i].emplace(Started(at(now, stack.interfaces()).start_echo(ipv4_address(10, 0, 2, static_cast<uint8_t>(100 + i)), {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT)));
        }

        for (const minstd::optional<echo> &slot : slots)
        {
            CHECK_EQUAL(static_cast<int>(EchoState::WAITING), static_cast<int>(slot->status().state_));
        }

        //  The latest is still answered, once its host is found.

        nic.taken = nic.count;
        input(stack, nic, ArpFrame(arp_packet::REPLY, {.sender_mac_address_ = INTRUDER_MAC, .sender_ip_address_ = ipv4_address(10, 0, 2, 203), .target_mac_address_ = HOST_MAC, .target_ip_address_ = HOST}), now);

        const minstd::optional<icmp_message> reply = SentIcmp(nic.Take(), INTRUDER_MAC, ipv4_address(10, 0, 2, 203));

        CHECK_TRUE(reply.has_value());
        CHECK_EQUAL(icmp_message::ECHO_REPLY, reply->type());
    }

    TEST(NetworkStackTests, EchoSlotsRunOut)
    {
        LearnPeer();

        minstd::array<minstd::optional<echo>, network_stack_test_access::MAX_ECHOES> echoes;
        for (uint32_t i = 0; i < network_stack_test_access::MAX_ECHOES; i++)
        {
            echoes[i].emplace(Started(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = static_cast<uint16_t>(i), .payload_length_ = 0}, ECHO_TIMEOUT)));
        }

        CHECK_EQUAL(static_cast<int>(StartEchoCode::NO_FREE_SLOT), static_cast<int>(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 99, .payload_length_ = 0}, ECHO_TIMEOUT).result_code()));

        echoes[3]->close();
        CHECK_TRUE(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 99, .payload_length_ = 0}, ECHO_TIMEOUT).has_value());
        CHECK_EQUAL(static_cast<int>(StartEchoCode::TOO_LONG),
                    static_cast<int>(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 100, .payload_length_ = network_stack::MAX_ECHO_PAYLOAD + 1}, ECHO_TIMEOUT).result_code()));
    }

    TEST(NetworkStackTests, AnEchoTimesOut)
    {
        LearnPeer();

        const stack_time deadline = now + 500ms;
        const echo slot = Started(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 1, .payload_length_ = 0}, 500ms));
        const minstd::optional<icmp_message> request = SentIcmp(nic.Take(), PEER_MAC, PEER);

        CHECK_TRUE(request.has_value());
        CHECK_TRUE(next_deadline(stack) == deadline);

        poll(stack, deadline - 1ms);
        CHECK_EQUAL(static_cast<int>(EchoState::WAITING), static_cast<int>(slot.status().state_));

        take_completions(stack);
        poll(stack, deadline);
        CHECK_EQUAL(static_cast<int>(EchoState::TIMED_OUT), static_cast<int>(slot.status().state_));
        check_only_completion(stack, slot.id(), completion_event::SETTLED);
        CHECK_TRUE(next_deadline(stack) > deadline);

        //  A reply too late changes nothing.

        input(stack, nic, IcmpFrame(PEER, HOST, icmp_message::ECHO_REPLY, request->identifier(), 1, 0), deadline + 1ms);
        CHECK_EQUAL(static_cast<int>(EchoState::TIMED_OUT), static_cast<int>(slot.status().state_));
        CHECK_EQUAL(0U, Count(Counter::ICMP_ECHO_REPLIES));
    }

    TEST(NetworkStackTests, AnEchoNeedsATimeoutItCanKeep)
    {
        const minstd::array<milliseconds, 3> unkept = {0ms, -1ms, network_stack::MAX_ECHO_TIMEOUT + 1ms};

        LearnPeer();

        for (const milliseconds timeout : unkept)
        {
            CHECK_EQUAL(static_cast<int>(StartEchoCode::BAD_TIMEOUT),
                        static_cast<int>(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 1, .payload_length_ = 0}, timeout).result_code()));
        }

        CHECK_EQUAL(0U, nic.Pending());

        const echo shortest = Started(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 1, .payload_length_ = 0}, 1ms));
        const echo longest = Started(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 2, .payload_length_ = 0}, network_stack::MAX_ECHO_TIMEOUT));

        CHECK_EQUAL(2U, nic.Pending());
    }

    //  It takes no slot and settles nothing.

    TEST(NetworkStackTests, AnEchoTheInterfaceRefusesFailsToStart)
    {
        LearnPeer();
        take_completions(stack);
        nic.count = FakeInterface::CAPACITY;

        for (uint32_t i = 0; i <= network_stack_test_access::MAX_ECHOES; i++)
        {
            CHECK_EQUAL(static_cast<int>(StartEchoCode::NOT_SENT),
                        static_cast<int>(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT).result_code()));
        }

        check_no_completions(stack);
        CHECK_EQUAL(network_stack_test_access::MAX_ECHOES + 1, Count(Counter::TRANSMIT_FAILURES));

        nic.count = nic.taken = 0;

        const echo sent = Started(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT));

        CHECK_EQUAL(static_cast<int>(EchoState::WAITING), static_cast<int>(sent.status().state_));
        CHECK_EQUAL(1U, nic.Pending());
    }

    TEST(NetworkStackTests, AnEchoClosesWhenDestroyedAndOnce)
    {
        LearnPeer();

        const uint32_t binding_only = network_stack_test_access::owners(stack);

        {
            const echo waiting = Started(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT));

            CHECK_EQUAL(binding_only + 1, network_stack_test_access::owners(stack));
        }

        CHECK_EQUAL(binding_only, network_stack_test_access::owners(stack));

        echo first = Started(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 2, .payload_length_ = 0}, ECHO_TIMEOUT));

        first.close();
        CHECK_TRUE(first.id() == control_block_id());
        CHECK_EQUAL(static_cast<int>(EchoState::CLOSED), static_cast<int>(first.status().state_));

        //  Closing it again leaves alone the echo that took its slot.

        const echo second = Started(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 3, .payload_length_ = 0}, ECHO_TIMEOUT));

        first.close();
        CHECK_EQUAL(static_cast<int>(EchoState::WAITING), static_cast<int>(second.status().state_));
        CHECK_EQUAL(binding_only + 1, network_stack_test_access::owners(stack));
    }

    TEST(NetworkStackTests, AMovedEchoIsClosedOnlyByItsNewOwner)
    {
        LearnPeer();

        const uint32_t binding_only = network_stack_test_access::owners(stack);
        echo first = Started(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT));
        echo second = minstd::move(first);

        first.close();
        CHECK_EQUAL(static_cast<int>(EchoState::CLOSED), static_cast<int>(first.status().state_));
        CHECK_EQUAL(static_cast<int>(EchoState::WAITING), static_cast<int>(second.status().state_));

        //  Assigning closes the one it held.

        echo other = Started(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 2, .payload_length_ = 0}, ECHO_TIMEOUT));
        const control_block_id held = second.id();
        const control_block_id taken = other.id();

        second = minstd::move(other);
        CHECK_TRUE(second.id() == taken);
        CHECK_FALSE(second.id() == held);
        CHECK_EQUAL(binding_only + 1, network_stack_test_access::owners(stack));
        CHECK_TRUE(network_stack_test_access::dispatcher_agrees(stack));
    }

    TEST(NetworkStackTests, AClosedEchoCannotReachTheEchoReusingItsSlot)
    {
        LearnPeer();

        echo finished = Started(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT));

        finished.close();

        const echo successor = Started(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 2, .payload_length_ = 0}, ECHO_TIMEOUT));

        CHECK_EQUAL(static_cast<int>(EchoState::CLOSED), static_cast<int>(finished.status().state_));
        finished.close();
        CHECK_EQUAL(static_cast<int>(EchoState::WAITING), static_cast<int>(successor.status().state_));
    }

    TEST(NetworkStackTests, ALateReplyToAFinishedEchoLeavesItsSuccessorWaiting)
    {
        LearnPeer();

        echo finished = Started(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 1, .payload_length_ = 8}, ECHO_TIMEOUT));
        const minstd::optional<icmp_message> late = SentIcmp(nic.Take(), PEER_MAC, PEER);

        finished.close();

        const echo successor = Started(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 1, .payload_length_ = 8}, ECHO_TIMEOUT));
        const minstd::optional<icmp_message> request = SentIcmp(nic.Take(), PEER_MAC, PEER);

        CHECK_TRUE(late.has_value());
        CHECK_TRUE(request.has_value());
        CHECK(late->identifier() != request->identifier());

        input(stack, nic, IcmpFrame(PEER, HOST, icmp_message::ECHO_REPLY, late->identifier(), 1, 8), now);
        CHECK_EQUAL(static_cast<int>(EchoState::WAITING), static_cast<int>(successor.status().state_));

        input(stack, nic, IcmpFrame(PEER, HOST, icmp_message::ECHO_REPLY, request->identifier(), 1, 8), now);
        CHECK_EQUAL(static_cast<int>(EchoState::REPLIED), static_cast<int>(successor.status().state_));
    }

    TEST(NetworkStackTests, WithItsOnlyLinkDownAnEchoHasNoRoute)
    {
        LearnPeer();
        nic.link_is_up = false;

        CHECK_EQUAL(static_cast<int>(StartEchoCode::NO_ROUTE),
                    static_cast<int>(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT).result_code()));
        CHECK_EQUAL(1U, Count(Counter::IP_NO_ROUTE));
        CHECK_EQUAL(0U, Count(Counter::TRANSMIT_FAILURES));
    }

    TEST(NetworkStackTests, ClosingTheInterfaceDropsHeldFrames)
    {
        const echo slot = Started(at(now, stack.interfaces()).start_echo(SILENT, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT));

        bound->close();
        CHECK_EQUAL(static_cast<int>(EchoState::NOT_SENT), static_cast<int>(slot.status().state_));
        CHECK_EQUAL(NO_DEADLINE, next_deadline(stack));
        CHECK_EQUAL(static_cast<int>(InterfaceCode::DETACHED), static_cast<int>(bound->neighbours().result_code()));
    }

    TEST(NetworkStackHostileInputTests, EachMalformationIsCountedAndIgnored)
    {
        constexpr size_t IP = frame_editor::IP;
        frame_editor edited;

        auto frame_for_us = [&]()
        { edited = frame_editor(IcmpFrame(PEER, HOST, icmp_message::ECHO_REQUEST, 1, 1, 8)); };

        frame_for_us();
        edited.flip(0, 0x02); //  another station's MAC
        input(stack, nic, edited.frame(), At(0));
        CHECK_EQUAL(1U, stack.count(Counter::FRAMES_NOT_FOR_US));

        frame_for_us();
        edited.set_be16(ethernet_header::ETHERTYPE_OFFSET, 0x86DD); //  IPv6
        input(stack, nic, edited.frame(), At(0));
        CHECK_EQUAL(1U, stack.count(Counter::UNKNOWN_ETHERTYPES));

        frame_for_us();
        edited.flip(IP + 10, 0x01); //  IP checksum
        input(stack, nic, edited.frame(), At(0));
        edited.set_length(ethernet_header::SIZE + 10); //  truncated
        input(stack, nic, edited.frame(), At(0));
        CHECK_EQUAL(2U, stack.count(Counter::IP_MALFORMED));

        input(stack, nic, IcmpFrame(PEER, ipv4_address(10, 0, 2, 16), icmp_message::ECHO_REQUEST, 1, 1, 8), At(0));
        CHECK_EQUAL(1U, stack.count(Counter::IP_NOT_FOR_US));

        frame_for_us();

        const ethernet_frame whole = edited.frame();

        CHECK_TRUE(ipv4_header::parse(whole).has_value());
        edited.set_be16(IP + 2, ipv4_header::SIZE + icmp_message::HEADER_SIZE + 7);
        edited.set_be16(IP + 6, 0x2000); //  more fragments, in a length that isn't a multiple of 8
        edited.reseal_ipv4();
        input(stack, nic, edited.frame(), At(0));
        CHECK_EQUAL(1U, stack.count(Counter::IP_FRAGMENTS_DROPPED));

        frame_for_us();
        edited.set(IP + 9, UNKNOWN_PROTOCOL);
        edited.reseal_ipv4();
        input(stack, nic, edited.frame(), At(0));
        CHECK_EQUAL(1U, stack.count(Counter::IP_UNKNOWN_PROTOCOLS));

        frame_for_us();
        edited.flip(IP + ipv4_header::SIZE + icmp_message::HEADER_SIZE, 0xFF); //  echo data the ICMP checksum covers
        input(stack, nic, edited.frame(), At(0));
        CHECK_EQUAL(1U, stack.count(Counter::ICMP_MALFORMED));

        edited = frame_editor(ArpFrame(arp_packet_test_access::REQUEST, PEER_ASKS_FOR_HOST));
        edited.set(ethernet_header::SIZE + 4, 8);
        input(stack, nic, edited.frame(), At(0));
        CHECK_EQUAL(1U, stack.count(Counter::ARP_MALFORMED));

        CHECK_EQUAL(0U, nic.count);
        CHECK_EQUAL(0U, stack.count(Counter::ICMP_ECHOES_ANSWERED));
    }

    TEST(NetworkStackStaticAddressTests, TheAddressIsUsedOnlyOnceProbedThenAnnounced)
    {
        Bind(At(0));
        CHECK_EQUAL(static_cast<int>(AddressState::CHECKING), static_cast<int>(StatusOf(*bound)));
        CHECK_EQUAL(static_cast<int>(InterfaceCode::NO_ADDRESS), static_cast<int>(bound->configuration().result_code()));
        CHECK(next_deadline(stack) <= At(0) + address_claim_test_access::PROBE_WAIT);

        //  Until the check is over the address is neither answered for nor sent from.

        Feed(PEER_ASKS_FOR_HOST, At(0));
        CHECK_EQUAL(0U, nic.Pending());
        CHECK_EQUAL(static_cast<int>(StartEchoCode::NO_ROUTE),
                    static_cast<int>(at(At(0), stack.interfaces()).start_echo(PEER, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT).result_code()));

        take_completions(stack);

        stack_time now = At(0);

        for (uint32_t probe = 0; probe < address_claim_test_access::PROBE_NUM; probe++)
        {
            now = next_deadline(stack);
            poll(stack, now);

            const arp_packet::parse_result sent = arp_packet::parse(*nic.Take());

            CHECK_TRUE(sent.has_value());
            CHECK_TRUE(sent->sender_address().is_unspecified());
            CHECK_TRUE(sent->target_address() == HOST);
            CHECK_FALSE(Configured());
        }

        CHECK_EQUAL(now + address_claim_test_access::ANNOUNCE_WAIT, next_deadline(stack));
        now = next_deadline(stack);
        poll(stack, now);

        const arp_packet::parse_result announcement = arp_packet::parse(*nic.Take());

        CHECK_TRUE(announcement.has_value());
        CHECK_TRUE((announcement->sender_address() == HOST) && (announcement->target_address() == HOST));
        CHECK_TRUE(Configured());
        CHECK_EQUAL(static_cast<int>(AddressState::IN_USE), static_cast<int>(StatusOf(*bound)));
        check_only_completion(stack, bound->id(), completion_event::ADDRESS_CHANGED);

        poll(stack, now + address_claim_test_access::ANNOUNCE_INTERVAL);
        CHECK_EQUAL(address_claim_test_access::PROBE_NUM, stack.count(Counter::ARP_PROBES_SENT));
        CHECK_EQUAL(address_claim_test_access::ANNOUNCE_NUM, stack.count(Counter::ARP_ANNOUNCEMENTS_SENT));
        CHECK_EQUAL(NO_DEADLINE, next_deadline(stack));

        Feed(PEER_ASKS_FOR_HOST, now + address_claim_test_access::ANNOUNCE_INTERVAL);
        CHECK_EQUAL(1U, stack.count(Counter::ARP_REPLIES_SENT));
    }

    TEST(NetworkStackStaticAddressTests, AnAddressAnotherHostAnswersForOrProbesIsNeverUsed)
    {
        const arp_addresses answer = {.sender_mac_address_ = INTRUDER_MAC, .sender_ip_address_ = HOST, .target_mac_address_ = HOST_MAC, .target_ip_address_ = ipv4_address()};
        const arp_addresses probe = {.sender_mac_address_ = INTRUDER_MAC, .sender_ip_address_ = ipv4_address(), .target_mac_address_ = mac_address(), .target_ip_address_ = HOST};
        const struct
        {
            const arp_addresses &addresses_;
            uint16_t operation_;
        } conflicts[] = {{answer, arp_packet_test_access::REPLY}, {probe, arp_packet_test_access::REQUEST}};

        for (uint32_t i = 0; i < 2; i++)
        {
            Bind(At(0));
            poll(stack, next_deadline(stack));

            take_completions(stack);

            Feed(conflicts[i].addresses_, At(1500), conflicts[i].operation_);
            CHECK_EQUAL(static_cast<int>(AddressState::CONFLICT), static_cast<int>(StatusOf(*bound)));
            CHECK_EQUAL(i + 1, stack.count(Counter::ADDRESS_CONFLICTS));
            check_only_completion(stack, bound->id(), completion_event::ADDRESS_CHANGED);
            CHECK_EQUAL(NO_DEADLINE, next_deadline(stack));
            CHECK_FALSE(Configured());
        }

        //  Nothing more is sent from or for it, and attaching again checks afresh.

        nic.count = nic.taken = 0;
        poll(stack, At(100000));
        CHECK_EQUAL(0U, nic.Pending());

        BindChecked(At(100000));
        CHECK_TRUE(Configured());
    }

    TEST(NetworkStackStaticAddressTests, AClaimOnTheAddressIsDefendedOnceAnIntervalThenGivenUp)
    {
        const stack_time claimed = BindChecked(At(0));
        const arp_addresses claim = {.sender_mac_address_ = INTRUDER_MAC, .sender_ip_address_ = HOST, .target_mac_address_ = mac_address(), .target_ip_address_ = HOST};
        const stack_time first = claimed + 100ms;

        Feed(claim, first);
        CHECK_EQUAL(address_claim_test_access::ANNOUNCE_NUM + 1, stack.count(Counter::ARP_ANNOUNCEMENTS_SENT));
        CHECK_TRUE(Configured());

        Feed(claim, first + address_claim_test_access::DEFEND_INTERVAL);
        CHECK_EQUAL(address_claim_test_access::ANNOUNCE_NUM + 2, stack.count(Counter::ARP_ANNOUNCEMENTS_SENT));
        CHECK_TRUE(Configured());
        CHECK_EQUAL(0U, stack.count(Counter::ADDRESS_CONFLICTS));

        //  A datagram waiting on ARP goes with the address.

        const echo echo = Started(at(first + address_claim_test_access::DEFEND_INTERVAL, stack.interfaces()).start_echo(PEER, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT));

        Feed(claim, first + address_claim_test_access::DEFEND_INTERVAL + 1ms);
        CHECK_EQUAL(static_cast<int>(AddressState::CONFLICT), static_cast<int>(StatusOf(*bound)));
        CHECK_EQUAL(1U, stack.count(Counter::ADDRESS_CONFLICTS));
        CHECK_FALSE(Configured());
        CHECK_EQUAL(static_cast<int>(EchoState::NOT_SENT), static_cast<int>(echo.status().state_));
        CHECK_EQUAL(NO_DEADLINE, next_deadline(stack));
    }

    TEST(NetworkStackStaticAddressTests, NoAddressIsClaimedWhileTheLinkIsDown)
    {
        nic.link_is_up = false;
        Bind(At(0));

        stack_time now = At(0);

        while (next_deadline(stack) < At(60000))
        {
            now = next_deadline(stack);
            poll(stack, now);
        }

        CHECK_EQUAL(static_cast<int>(AddressState::CHECKING), static_cast<int>(StatusOf(*bound)));
        CHECK_FALSE(Configured());
        CHECK_EQUAL(0U, stack.count(Counter::ARP_PROBES_SENT));
        CHECK(stack.count(Counter::TRANSMIT_FAILURES) >= 30);

        nic.ComeUp();

        for (uint32_t round = 0; (round < 10) && !Configured(); round++)
        {
            poll(stack, next_deadline(stack));
        }

        CHECK_TRUE(Configured());
        CHECK_EQUAL(address_claim_test_access::PROBE_NUM, stack.count(Counter::ARP_PROBES_SENT));
        CHECK_EQUAL(0U, stack.count(Counter::ADDRESS_RECHECKS));
    }

    TEST(NetworkStackStaticAddressTests, AnAddressInUseIsCheckedAgainWhenTheLinkComesUp)
    {
        stack_time now = BindChecked(At(0));
        const echo held = Started(at(now, stack.interfaces()).start_echo(SILENT, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT));

        take_completions(stack);

        //  Down and up again between two polls.

        nic.link_is_up = false;
        nic.ComeUp();
        nic.count = nic.taken = 0;
        poll(stack, now += 1ms);

        CHECK_EQUAL(static_cast<int>(AddressState::CHECKING), static_cast<int>(StatusOf(*bound)));
        CHECK_FALSE(Configured());
        CHECK_EQUAL(1U, stack.count(Counter::ADDRESS_RECHECKS));
        CHECK_EQUAL(static_cast<int>(EchoState::NOT_SENT), static_cast<int>(held.status().state_));

        const completion_log completed = take_completions(stack);

        CHECK_EQUAL(2, completed.size());
        CHECK_TRUE(completed.contains(held.id(), completion_event::SETTLED));
        CHECK_TRUE(completed.contains(bound->id(), completion_event::ADDRESS_CHANGED));

        for (uint32_t round = 0; (round < 10) && !Configured(); round++)
        {
            now = next_deadline(stack);
            poll(stack, now);
        }

        CHECK_TRUE(Configured());
        CHECK_EQUAL(2 * address_claim_test_access::PROBE_NUM, stack.count(Counter::ARP_PROBES_SENT));
        CHECK_EQUAL(address_claim_test_access::PROBE_NUM + 1, nic.count);

        //  Polls without a link-up change nothing, however much later.

        poll(stack, now + 1ms);
        poll(stack, now + 60000ms);
        CHECK_EQUAL(1U, stack.count(Counter::ADDRESS_RECHECKS));
        CHECK_TRUE(Configured());
    }

    TEST(NetworkStackStaticAddressTests, WhateverIsCalledFirstAfterTheLinkComesUpDoesNotUseTheAddress)
    {
        const minstd::array<uint8_t, 1> payload = {1};
        udp_socket socket = Started(stack.interfaces().open_udp(udp_port(0)));
        stack_time now = At(0);

        configuration.dns_server_ip_address_ = PEER;

        const auto unused = [&](auto &&first_call)
        {
            now = BindChecked(now);
            input(stack, nic, ArpFrame(arp_packet::REQUEST, PEER_ASKS_FOR_HOST), now);
            nic.count = nic.taken = 0;
            nic.ComeUp();

            first_call();

            CHECK_EQUAL(0, nic.count);
            CHECK_EQUAL(static_cast<int>(AddressState::CHECKING), static_cast<int>(StatusOf(*bound)));
        };

        unused([&] { input(stack, nic, ArpFrame(arp_packet::REQUEST, PEER_ASKS_FOR_HOST), now); });
        unused([&] { (void)at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT); });
        unused([&] { (void)at(now, stack.interfaces()).start_lookup("peer.example"); });
        unused([&] { (void)at(now, socket).send({.ip_address_ = PEER, .port_ = udp_port(7)}, byte_view(payload)); });
    }

    TEST(NetworkStackStaticAddressTests, AnAddressTakenWhileTheLinkWasDownIsGivenUp)
    {
        const stack_time claimed = BindChecked(At(0));
        const arp_addresses answer = {.sender_mac_address_ = INTRUDER_MAC, .sender_ip_address_ = HOST, .target_mac_address_ = HOST_MAC, .target_ip_address_ = ipv4_address()};

        nic.ComeUp();
        poll(stack, claimed + 1ms);
        poll(stack, next_deadline(stack));
        Feed(answer, next_deadline(stack), arp_packet_test_access::REPLY);

        CHECK_EQUAL(static_cast<int>(AddressState::CONFLICT), static_cast<int>(StatusOf(*bound)));
        CHECK_EQUAL(1U, stack.count(Counter::ADDRESS_CONFLICTS));
        CHECK_FALSE(Configured());

        //  It stays unused when the link comes up again: only configuring it again checks it afresh.

        const uint64_t probes = stack.count(Counter::ARP_PROBES_SENT);

        nic.ComeUp();
        poll(stack, claimed + 100000ms);
        CHECK_EQUAL(static_cast<int>(AddressState::CONFLICT), static_cast<int>(StatusOf(*bound)));
        CHECK_EQUAL(NO_DEADLINE, next_deadline(stack));
        CHECK_EQUAL(probes, stack.count(Counter::ARP_PROBES_SENT));
    }

    TEST(NetworkStackStaticAddressTests, ClosingTheInterfaceEndsTheCheck)
    {
        Bind(At(0));
        bound->close();
        CHECK_EQUAL(static_cast<int>(InterfaceCode::DETACHED), static_cast<int>(bound->address_status().result_code()));
        CHECK_EQUAL(NO_DEADLINE, next_deadline(stack));

        poll(stack, At(0) + address_claim_test_access::MAX_CHECK_TIME);
        CHECK_EQUAL(0U, stack.count(Counter::ARP_PROBES_SENT));

        //  DHCP on the interface then has nothing to check until it has a lease.

        bound.emplace(attach_dhcp(stack, nic, At(0)));
        CHECK_EQUAL(static_cast<int>(AddressState::NONE), static_cast<int>(StatusOf(*bound)));
    }

    TEST(NetworkStackTests, ALinkBroadcastIsTakenOnlyWithAnIpBroadcastInIt)
    {
        const minstd::array<uint8_t, 4> payload = {1, 2, 3, 4};
        udp_socket socket = Started(stack.interfaces().open_udp(udp_port(5000)));
        const link_addresses to_everyone = {.source_ = PEER_MAC, .destination_ = ETHERNET_BROADCAST};
        const uint64_t not_for_us = Count(Counter::IP_NOT_FOR_US);

        LearnPeer();

        input(stack, nic, icmp_echo_datagram_for({.source_ = PEER, .destination_ = HOST}, 77,
                                                {.type_ = icmp_message::ECHO_REQUEST, .identifier_ = 1, .sequence_ = 1}, byte_view())
                             .to_frame(to_everyone), now);
        CHECK_EQUAL(0, nic.Pending());
        CHECK_EQUAL(0, Count(Counter::ICMP_ECHOES_ANSWERED));
        CHECK_EQUAL(not_for_us + 1, Count(Counter::IP_NOT_FOR_US));

        input(stack, nic, udp_datagram_for({.source_ = PEER, .destination_ = HOST}, 78, {.source_ = udp_port(9), .destination_ = udp_port(5000)}, byte_view(payload)).to_frame(to_everyone), now);
        CHECK_FALSE(socket.receive().has_value());
        CHECK_EQUAL(not_for_us + 2, Count(Counter::IP_NOT_FOR_US));

        for (const ipv4_address destination : {ipv4_address::broadcast(), HOST.subnet_broadcast(24)})
        {
            input(stack, nic, udp_datagram_for({.source_ = PEER, .destination_ = destination}, 79, {.source_ = udp_port(9), .destination_ = udp_port(5000)}, byte_view(payload)).to_frame(to_everyone), now);
            CHECK_TRUE(socket.receive().has_value());
        }

        CHECK_EQUAL(not_for_us + 2, Count(Counter::IP_NOT_FOR_US));
    }

    //  What a datagram may be on an interface with a smaller MTU than Ethernet's.

    constexpr uint32_t SMALL_MTU = 576;
    constexpr size_t LARGEST_PAYLOAD_ON_SMALL_MTU = SMALL_MTU - ipv4_header::SIZE - udp_datagram::HEADER_SIZE;

    TEST(NetworkStackTests, ADatagramOverTheMtuIsRefusedAndOneThatFitsGoesOut)
    {
        const minstd::array<uint8_t, LARGEST_PAYLOAD_ON_SMALL_MTU + 1> payload = {};
        udp_socket socket = Started(stack.interfaces().open_udp(udp_port(0)));
        const udp_endpoint peer = {.ip_address_ = PEER, .port_ = udp_port(7)};

        nic.mtu_value = SMALL_MTU;
        LearnPeer();

        CHECK_TRUE(at(now, socket).send(peer, byte_view(payload).first(LARGEST_PAYLOAD_ON_SMALL_MTU)).has_value());
        CHECK_EQUAL(1, nic.Pending());
        CHECK_EQUAL(SMALL_MTU, ipv4_header::parse(*nic.Take())->total_length());

        const uint64_t udp_sent = Count(Counter::UDP_SENT);

        CHECK_EQUAL(static_cast<int>(network_stack::send_udp_result_code::TOO_LONG),
                    static_cast<int>(at(now, socket).send(peer, byte_view(payload)).result_code()));
        CHECK_EQUAL(0, nic.Pending());
        CHECK_EQUAL(1, Count(Counter::IP_OVER_MTU));
        CHECK_EQUAL(udp_sent, Count(Counter::UDP_SENT));

        const echo fits = Started(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 1, .payload_length_ = SMALL_MTU - ipv4_header::SIZE - icmp_message::HEADER_SIZE}, ECHO_TIMEOUT));

        CHECK_EQUAL(static_cast<int>(EchoState::WAITING), static_cast<int>(fits.status().state_));
        CHECK_EQUAL(1, nic.Pending());
        CHECK_TRUE(nic.Take().has_value());

        CHECK_EQUAL(static_cast<int>(StartEchoCode::TOO_LONG),
                    static_cast<int>(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 2, .payload_length_ = SMALL_MTU - ipv4_header::SIZE - icmp_message::HEADER_SIZE + 1}, ECHO_TIMEOUT).result_code()));
        CHECK_EQUAL(0, nic.Pending());
        CHECK_EQUAL(2, Count(Counter::IP_OVER_MTU));
    }

    TEST(NetworkStackTests, ADatagramOverTheMtuAsksArpForNothing)
    {
        const uint64_t requests = Count(Counter::ARP_REQUESTS_SENT);

        nic.mtu_value = SMALL_MTU;

        CHECK_EQUAL(static_cast<int>(StartEchoCode::TOO_LONG),
                    static_cast<int>(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 1, .payload_length_ = SMALL_MTU}, ECHO_TIMEOUT).result_code()));
        CHECK_EQUAL(requests, Count(Counter::ARP_REQUESTS_SENT));
        CHECK_EQUAL(0, nic.Pending());
    }

    TEST(NetworkStackTests, ADatagramHeldForArpIsRefusedIfTheMtuShrinksMeanwhile)
    {
        const echo echo = Started(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 1, .payload_length_ = SMALL_MTU}, ECHO_TIMEOUT));

        nic.mtu_value = SMALL_MTU;
        AnswerArp(PEER, PEER_MAC);

        CHECK_EQUAL(static_cast<int>(EchoState::NOT_SENT), static_cast<int>(echo.status().state_));
        CHECK_EQUAL(0, nic.Pending());
        CHECK_EQUAL(1, Count(Counter::IP_OVER_MTU));
    }

    TEST(NetworkStackTests, AnEchoWhoseReplyWouldPassTheMtuIsNotAnswered)
    {
        LearnPeer();
        nic.mtu_value = SMALL_MTU;

        counter_values before = counter_snapshot(stack);

        input(stack, nic, IcmpFrame(PEER, HOST, icmp_message::ECHO_REQUEST, 1, 1, SMALL_MTU), now);
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                              counter_change{Counter::ICMP_RECEIVED}, counter_change{Counter::IP_OVER_MTU});

        CHECK_EQUAL(0, nic.Pending());
        CHECK_EQUAL(0, Count(Counter::ICMP_ECHOES_ANSWERED));
        CHECK_EQUAL(1, Count(Counter::IP_OVER_MTU));

        before = counter_snapshot(stack);
        input(stack, nic, IcmpFrame(PEER, HOST, icmp_message::ECHO_REQUEST, 1, 2, SMALL_MTU - ipv4_header::SIZE - icmp_message::HEADER_SIZE), now);
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                              counter_change{Counter::ICMP_RECEIVED}, counter_change{Counter::ICMP_ECHOES_ANSWERED},
                              counter_change{Counter::IP_SENT});

        CHECK_EQUAL(1, nic.Pending());
        CHECK_EQUAL(1, Count(Counter::ICMP_ECHOES_ANSWERED));
    }

    TEST(NetworkStackTests, AnMtuNotYetReportedLimitsDatagramsToWhatEveryHostTakes)
    {
        constexpr uint32_t EVERY_HOST_TAKES = 576; //  RFC 1122 3.3.3
        constexpr uint32_t LARGEST_ECHO = EVERY_HOST_TAKES - ipv4_header::SIZE - icmp_message::HEADER_SIZE;

        nic.mtu_value = minstd::nullopt;
        LearnPeer();

        const echo fits = Started(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 1, .payload_length_ = LARGEST_ECHO}, ECHO_TIMEOUT));

        CHECK_EQUAL(static_cast<int>(EchoState::WAITING), static_cast<int>(fits.status().state_));
        CHECK_EQUAL(1, nic.Pending());
        CHECK_EQUAL(EVERY_HOST_TAKES, ipv4_header::parse(*nic.Take())->total_length());

        CHECK_EQUAL(static_cast<int>(StartEchoCode::TOO_LONG),
                    static_cast<int>(at(now, stack.interfaces()).start_echo(PEER, {.sequence_ = 2, .payload_length_ = LARGEST_ECHO + 1}, ECHO_TIMEOUT).result_code()));
        CHECK_EQUAL(0, nic.Pending());
        CHECK_EQUAL(1, Count(Counter::IP_OVER_MTU));

        //  Nor is a reply larger.

        input(stack, nic, IcmpFrame(PEER, HOST, icmp_message::ECHO_REQUEST, 1, 1, LARGEST_ECHO + 1), now);
        CHECK_EQUAL(0, nic.Pending());
        CHECK_EQUAL(2, Count(Counter::IP_OVER_MTU));

        input(stack, nic, IcmpFrame(PEER, HOST, icmp_message::ECHO_REQUEST, 1, 2, LARGEST_ECHO), now);
        CHECK_EQUAL(1, nic.Pending());
        CHECK_EQUAL(1, Count(Counter::ICMP_ECHOES_ANSWERED));
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(AttachedInterfaceOwnerTests)
    {
        network_stack::create_result owner = create_test_stack();
        network_stack &stack = **owner;
        FakeInterface nic{HOST_MAC};
        FakeInterface other{HOST_MAC};
        network_stack::configuration configuration;

        void setup() override
        {
            configuration.ip_address_ = HOST;
            configuration.prefix_length_ = 24;
        }

        void teardown() override
        {
            CHECK_EQUAL(0, Owners());
            CHECK_TRUE(network_stack_test_access::dispatcher_agrees(stack));
            CHECK_TRUE(network_stack_test_access::published_states_agree(stack));
        }

        uint32_t Owners()
        {
            return network_stack_test_access::owners(stack);
        }

        //  Attaching it again detaches it again at once.

        bool Detached(link_device &interface)
        {
            return attach(stack, interface).has_value();
        }

        int CodeOf(const attached_interface::configuration_result &result)
        {
            return static_cast<int>(result.result_code());
        }
    };
#pragma GCC diagnostic pop

    TEST(AttachedInterfaceOwnerTests, AnInterfaceDetachesWhenDestroyedAndOnce)
    {
        {
            const attached_interface bound = attach_static(stack, nic, configuration, At(0));

            CHECK_FALSE(Detached(nic));
            CHECK_EQUAL(1, Owners());
        }

        CHECK_TRUE(Detached(nic));
        CHECK_EQUAL(0, Owners());

        attached_interface first = attach_static(stack, nic, configuration, At(0));

        first.close();
        CHECK_TRUE(first.id() == control_block_id());
        CHECK_EQUAL(static_cast<int>(InterfaceCode::DETACHED), CodeOf(first.configuration()));
        CHECK_EQUAL(static_cast<int>(InterfaceCode::DETACHED), static_cast<int>(first.address_status().result_code()));
        CHECK_EQUAL(static_cast<int>(InterfaceCode::DETACHED), static_cast<int>(first.dhcp().result_code()));
        CHECK_EQUAL(static_cast<int>(InterfaceCode::DETACHED), static_cast<int>(first.neighbours().result_code()));
        CHECK_EQUAL(static_cast<int>(InterfaceCode::DETACHED), static_cast<int>(at(At(0), first).begin_release().result_code()));

        //  Closing it again leaves alone the attachment that took its interface and its slot.

        const attached_interface second = attach_static(stack, nic, configuration, At(0));

        first.close();
        CHECK_EQUAL(static_cast<int>(InterfaceCode::NO_ADDRESS), CodeOf(second.configuration()));
        CHECK_FALSE(Detached(nic));
        CHECK_EQUAL(1, Owners());
    }

    TEST(AttachedInterfaceOwnerTests, AMovedInterfaceIsClosedOnlyByItsNewOwner)
    {
        attached_interface first = attach_static(stack, nic, configuration, At(0));
        const control_block_id id = first.id();
        attached_interface second = minstd::move(first);

        CHECK_TRUE(second.id() == id);
        CHECK_TRUE(first.id() == control_block_id());
        CHECK_EQUAL(static_cast<int>(InterfaceCode::DETACHED), CodeOf(first.configuration()));
        CHECK_EQUAL(static_cast<int>(InterfaceCode::NO_ADDRESS), CodeOf(second.configuration()));

        first.close();
        CHECK_FALSE(Detached(nic));
        CHECK_EQUAL(1, Owners());

        //  Assigning closes the one it held.

        attached_interface moved = attach_static(stack, other, configuration, At(0));

        second = minstd::move(moved);
        CHECK_TRUE(Detached(nic));
        CHECK_FALSE(Detached(other));
        CHECK_EQUAL(static_cast<int>(InterfaceCode::DETACHED), CodeOf(moved.configuration()));
        CHECK_EQUAL(1, Owners());
    }

    TEST(AttachedInterfaceOwnerTests, AnInterfaceAttachedWithoutAnAddressHasNone)
    {
        const attached_interface bare = Started(attach(stack, nic));

        CHECK_EQUAL(static_cast<int>(InterfaceCode::NO_ADDRESS), CodeOf(bare.configuration()));
        CHECK_EQUAL(static_cast<int>(AddressState::NONE), static_cast<int>(*bare.address_status()));
        CHECK_EQUAL(static_cast<int>(InterfaceCode::NOT_DHCP), static_cast<int>(bare.dhcp().result_code()));
        CHECK_TRUE(bare.neighbours().has_value());
        CHECK_TRUE(bare.progress().attached_);
        CHECK_EQUAL(static_cast<int>(AddressState::NONE), static_cast<int>(bare.progress().address_));
        CHECK_EQUAL(NO_DEADLINE, next_deadline(stack));
        CHECK_EQUAL(0U, nic.Pending());
    }

    //  A static address has no lease to give back, so it is released at once.

    TEST(AttachedInterfaceOwnerTests, AReleasedInterfaceStaysAttachedWithNoAddress)
    {
        attached_interface first = attach_static(stack, nic, configuration, At(0));
        const control_block_id id = first.id();

        CHECK_TRUE(at(At(0), first).begin_release().has_value());
        check_only_completion(stack, id, completion_event::RELEASED);
        CHECK_EQUAL(static_cast<int>(InterfaceCode::NO_ADDRESS), CodeOf(first.configuration()));
        CHECK_EQUAL(static_cast<int>(AddressState::NONE), static_cast<int>(*first.address_status()));
        CHECK_TRUE(first.progress().attached_);
        CHECK_TRUE(stack.interface_progress_of(id).attached_);
        CHECK_FALSE(Detached(nic));
        CHECK_EQUAL(NO_DEADLINE, next_deadline(stack));
        CHECK_EQUAL(1, Owners());

        //  Configured again, under the same id, it checks its address afresh.

        CHECK_TRUE(at(At(0), first).configure(configuration).has_value());
        CHECK_TRUE(first.id() == id);
        CHECK_EQUAL(static_cast<int>(AddressState::CHECKING), static_cast<int>(*first.address_status()));
    }

    TEST(AttachedInterfaceOwnerTests, AnInterfaceReadsDetachedByItsIdOnlyOnceClosed)
    {
        attached_interface closed = attach_static(stack, nic, configuration, At(0));
        const control_block_id closed_id = closed.id();

        CHECK_TRUE(stack.interface_progress_of(closed_id).attached_);
        CHECK_EQUAL(static_cast<int>(AddressState::CHECKING), static_cast<int>(stack.interface_progress_of(closed_id).address_));

        closed.close();
        CHECK_FALSE(stack.interface_progress_of(closed_id).attached_);
        CHECK_FALSE(closed.progress().attached_);

        attached_interface released = attach_static(stack, nic, configuration, At(0));
        const control_block_id released_id = released.id();

        CHECK_TRUE(at(At(0), released).begin_release().has_value());
        CHECK_TRUE(stack.interface_progress_of(released_id).attached_);
        CHECK_EQUAL(static_cast<int>(AddressState::NONE), static_cast<int>(stack.interface_progress_of(released_id).address_));

        //  The same slot attached again is another attachment.

        released.close();

        const attached_interface again = attach_static(stack, nic, configuration, At(0));

        CHECK_EQUAL(released_id.slot_, again.id().slot_);
        CHECK_FALSE(stack.interface_progress_of(released_id).attached_);
        CHECK_TRUE(again.progress().attached_);

        attached_interface moved = minstd::move(released);

        CHECK_FALSE(released.progress().attached_);
        CHECK_FALSE(moved.progress().attached_);
    }

    TEST(AttachedInterfaceOwnerTests, OnlyAnInterfaceOnDhcpHasAClient)
    {
        const attached_interface fixed = attach_static(stack, nic, configuration, At(0));
        const attached_interface leasing = attach_dhcp(stack, other, At(0));

        CHECK_EQUAL(static_cast<int>(InterfaceCode::NOT_DHCP), static_cast<int>(fixed.dhcp().result_code()));
        CHECK_EQUAL(static_cast<int>(dhcp_client::client_state::SELECTING), static_cast<int>(leasing.dhcp()->state_));

        //  With no lease yet, it has no address to check.

        CHECK_EQUAL(static_cast<int>(InterfaceCode::NO_ADDRESS), CodeOf(leasing.configuration()));
        CHECK_EQUAL(static_cast<int>(network_stack::address_state::NONE), static_cast<int>(*leasing.address_status()));
        CHECK_EQUAL(static_cast<int>(network_stack::address_state::CHECKING), static_cast<int>(*fixed.address_status()));
    }

    TEST(AttachedInterfaceOwnerTests, AConfigurationReplacesTheOneInPlaceUnlessRefused)
    {
        attached_interface bound = attach_static(stack, nic, configuration, At(0));
        stack_time now = Checked(stack, nic, bound);
        network_stack::configuration moved = configuration;

        take_completions(stack);
        moved.prefix_length_ = 40;
        CHECK_EQUAL(static_cast<int>(ConfigureCode::BAD_PREFIX), static_cast<int>(at(now, bound).configure(moved).result_code()));
        CHECK_TRUE(bound.configuration()->ip_address_ == HOST);
        check_no_completions(stack);

        //  Its address goes out of use at once, and the new one is checked.

        moved = configuration;
        moved.ip_address_ = ipv4_address(10, 0, 2, 16);
        CHECK_TRUE(at(now, bound).configure(moved).has_value());
        check_only_completion(stack, bound.id(), completion_event::ADDRESS_CHANGED);
        CHECK_EQUAL(static_cast<int>(InterfaceCode::NO_ADDRESS), CodeOf(bound.configuration()));

        now = Checked(stack, nic, bound);
        CHECK_TRUE(bound.configuration()->ip_address_ == moved.ip_address_);
        take_completions(stack);

        //  DHCP in its place drops the static address too.

        CHECK_TRUE(at(now, bound).start_dhcp().has_value());
        check_only_completion(stack, bound.id(), completion_event::ADDRESS_CHANGED);
        CHECK_EQUAL(static_cast<int>(dhcp_client::client_state::SELECTING), static_cast<int>(bound.dhcp()->state_));
        CHECK_EQUAL(1, Owners());
    }

    //  Two interfaces, the first with the default route, as the kernel's test NIC and WiFi can be.

    const mac_address SECOND_MAC(0x02, 0x54, 0x4E, 0x00, 0x01, 0x01);
    const mac_address SECOND_GATEWAY_MAC(0x02, 0x54, 0x4E, 0x00, 0x01, 0x02);
    const ipv4_address SECOND_ADDRESS(192, 168, 1, 50);
    const ipv4_address SECOND_GATEWAY(192, 168, 1, 1);
    const ipv4_address FAR_HOST(203, 0, 113, 9);

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(NetworkStackMultihomedTests)
    {
        network_stack::create_result owner = create_test_stack();
        network_stack &stack = **owner;
        FakeInterface first{HOST_MAC};
        FakeInterface second{SECOND_MAC};
        stack_time now = At(1000);
        minstd::optional<attached_interface> first_binding;
        minstd::optional<attached_interface> second_binding;

        void teardown() override
        {
            CHECK_TRUE(network_stack_test_access::dispatcher_agrees(stack));
            CHECK_TRUE(network_stack_test_access::published_states_agree(stack));
        }

        void BindBoth(ipv4_address second_gateway)
        {
            network_stack::configuration configuration;

            configuration.ip_address_ = HOST;
            configuration.prefix_length_ = 24;
            configuration.gateway_ip_address_ = PEER;
            first_binding.emplace(attach_static(stack, first, configuration, now));
            now = Checked(stack, first, *first_binding);

            configuration.ip_address_ = SECOND_ADDRESS;
            configuration.gateway_ip_address_ = second_gateway;
            second_binding.emplace(attach_static(stack, second, configuration, now));
            now = Checked(stack, second, *second_binding);
            first.taken = first.count = 0;
        }

        ethernet_frame PingFrom(ipv4_address source, uint16_t sequence)
        {
            return icmp_echo_datagram_for({.source_ = source, .destination_ = SECOND_ADDRESS}, 77,
                                          {.type_ = icmp_message::ECHO_REQUEST, .identifier_ = 5, .sequence_ = sequence}, byte_view())
                .to_frame({.source_ = SECOND_GATEWAY_MAC, .destination_ = SECOND_MAC});
        }

        //  To port 5000, through the second interface's gateway.

        ethernet_frame UdpFrom(ipv4_address source, ipv4_address destination)
        {
            const minstd::array<uint8_t, 4> request = {1, 2, 3, 4};

            return udp_datagram_for({.source_ = source, .destination_ = destination}, 78, {.source_ = udp_port(6000), .destination_ = udp_port(5000)},
                                    byte_view(request))
                .to_frame({.source_ = SECOND_GATEWAY_MAC, .destination_ = destination.is_broadcast() ? ETHERNET_BROADCAST : SECOND_MAC});
        }

        void LearnSecondGateway()
        {
            input(stack, second, ArpFrame(arp_packet_test_access::REQUEST, {.sender_mac_address_ = SECOND_GATEWAY_MAC,
                                                               .sender_ip_address_ = SECOND_GATEWAY,
                                                               .target_mac_address_ = mac_address(),
                                                               .target_ip_address_ = SECOND_ADDRESS}), now);
            CHECK_TRUE(second.Take().has_value());
        }

        //  What 'socket' received through the second interface.

        received_datagram Received(udp_socket &socket, ipv4_address source, ipv4_address destination)
        {
            input(stack, second, UdpFrom(source, destination), now);

            const udp_socket::receive_result received = socket.receive();

            CHECK_TRUE(received.has_value());

            return received ? *received : received_datagram();
        }

        void CheckReply(ipv4_address source, ipv4_address destination)
        {
            CHECK_EQUAL(0, first.Pending());
            CHECK_EQUAL(1, second.Pending());

            const FakeInterface::take_result sent = second.Take();

            CHECK_TRUE(sent.has_value());

            if (sent)
            {
                const ipv4_header::parse_result header = ipv4_header::parse(*sent);
                const udp_datagram::parse_result datagram = udp_datagram::parse(*header);

                CHECK_TRUE(ethernet_header::parse(*sent)->destination() == SECOND_GATEWAY_MAC);
                CHECK_TRUE(header->source() == source);
                CHECK_TRUE(header->destination() == destination);
                CHECK_EQUAL(udp_port(5000), datagram->source_port());
                CHECK_EQUAL(udp_port(6000), datagram->destination_port());
            }
        }

        void CheckReplyRefused(network_stack::send_udp_result_code expected, const udp_socket::send_result &result)
        {
            CHECK_EQUAL(static_cast<int>(expected), static_cast<int>(result.result_code()));
            CHECK_EQUAL(0, first.Pending());
            CHECK_EQUAL(0, second.Pending());
        }
    };
#pragma GCC diagnostic pop

    TEST(NetworkStackMultihomedTests, AnEchoIsAnsweredFromTheAddressAskedAndOutOfTheInterfaceItCameIn)
    {
        BindBoth(SECOND_GATEWAY);

        input(stack, second, ArpFrame(arp_packet_test_access::REQUEST, {.sender_mac_address_ = SECOND_GATEWAY_MAC,
                                                           .sender_ip_address_ = SECOND_GATEWAY,
                                                           .target_mac_address_ = mac_address(),
                                                           .target_ip_address_ = SECOND_ADDRESS}), now);
        CHECK_TRUE(second.Take().has_value());

        input(stack, second, PingFrom(FAR_HOST, 1), now);

        CHECK_EQUAL(0, first.Pending());
        CHECK_EQUAL(1, second.Pending());

        const ethernet_frame &reply = *second.Take();
        const ipv4_header::parse_result header = ipv4_header::parse(reply);

        CHECK_TRUE(header.has_value());
        CHECK_TRUE(ethernet_header::parse(reply)->destination() == SECOND_GATEWAY_MAC);
        CHECK_TRUE(header->source() == SECOND_ADDRESS);
        CHECK_TRUE(header->destination() == FAR_HOST);
        CHECK_EQUAL(icmp_message::ECHO_REPLY, icmp_message::parse(*header)->type());
    }

    TEST(NetworkStackMultihomedTests, ADatagramSaysWhereItWasSentAndWhichBindingItCameIn)
    {
        BindBoth(SECOND_GATEWAY);

        udp_socket socket = Started(stack.interfaces().open_udp(udp_port(5000)));

        const received_datagram to_us = Received(socket, FAR_HOST, SECOND_ADDRESS);

        CHECK_TRUE(to_us.source_.ip_address_ == FAR_HOST);
        CHECK_TRUE(to_us.destination_ == SECOND_ADDRESS);
        CHECK_TRUE(to_us.binding_ == second_binding->id());

        const received_datagram broadcast = Received(socket, SECOND_GATEWAY, ipv4_address::broadcast());

        CHECK_TRUE(broadcast.destination_ == ipv4_address::broadcast());
        CHECK_TRUE(broadcast.binding_ == second_binding->id());
    }

    TEST(NetworkStackMultihomedTests, AReplyLeavesFromTheAddressAskedAndOutOfTheInterfaceItCameIn)
    {
        const minstd::array<uint8_t, 4> answer = {5, 6, 7, 8};

        BindBoth(SECOND_GATEWAY);
        LearnSecondGateway();

        udp_socket socket = Started(stack.interfaces().open_udp(udp_port(5000)));
        const received_datagram request = Received(socket, FAR_HOST, SECOND_ADDRESS);

        CHECK_TRUE(at(now, socket).reply(request, byte_view(answer)).has_value());
        CheckReply(SECOND_ADDRESS, FAR_HOST);
    }

    TEST(NetworkStackMultihomedTests, AReplyToABroadcastComesFromTheAddressOfTheBindingItCameIn)
    {
        const minstd::array<uint8_t, 4> answer = {5, 6, 7, 8};

        BindBoth(SECOND_GATEWAY);
        LearnSecondGateway();

        udp_socket socket = Started(stack.interfaces().open_udp(udp_port(5000)));

        for (const ipv4_address &broadcast : {ipv4_address::broadcast(), SECOND_ADDRESS.subnet_broadcast(24)})
        {
            const received_datagram request = Received(socket, SECOND_GATEWAY, broadcast);

            CHECK_TRUE(at(now, socket).reply(request, byte_view(answer)).has_value());
            CheckReply(SECOND_ADDRESS, SECOND_GATEWAY);
        }
    }

    TEST(NetworkStackMultihomedTests, AReplyNeedsItsBindingAndTheAddressAsked)
    {
        const minstd::array<uint8_t, 4> answer = {5, 6, 7, 8};

        BindBoth(SECOND_GATEWAY);
        LearnSecondGateway();

        udp_socket socket = Started(stack.interfaces().open_udp(udp_port(5000)));
        const received_datagram request = Received(socket, FAR_HOST, SECOND_ADDRESS);

        //  An address of ours, but not this interface's.

        received_datagram elsewhere = request;

        elsewhere.destination_ = HOST;
        CheckReplyRefused(network_stack::send_udp_result_code::NO_ROUTE, at(now, socket).reply(elsewhere, byte_view(answer)));

        //  It has no IPv6 address, and no way to one.

        elsewhere.destination_ = ipv6_address::loopback();
        CheckReplyRefused(network_stack::send_udp_result_code::NO_ROUTE, at(now, socket).reply(elsewhere, byte_view(answer)));

        elsewhere = request;
        elsewhere.source_.ip_address_ = *ip_address::from_string("2001:db8::2");
        CheckReplyRefused(network_stack::send_udp_result_code::NO_ROUTE, at(now, socket).reply(elsewhere, byte_view(answer)));

        //  Closed, and then attached again, which is another attachment.

        network_stack::configuration configuration = *second_binding->configuration();

        second_binding.reset();
        CheckReplyRefused(network_stack::send_udp_result_code::NO_ROUTE, at(now, socket).reply(request, byte_view(answer)));

        second_binding.emplace(attach_static(stack, second, configuration, now));
        now = Checked(stack, second, *second_binding);
        LearnSecondGateway();
        second.taken = second.count;

        CheckReplyRefused(network_stack::send_udp_result_code::NO_ROUTE, at(now, socket).reply(request, byte_view(answer)));
    }

    TEST(NetworkStackMultihomedTests, AReplyIsRefusedForWhatASendWouldBe)
    {
        const minstd::array<uint8_t, network_stack::MAX_UDP_PAYLOAD + 1> too_long = {};
        const minstd::array<uint8_t, 4> answer = {5, 6, 7, 8};

        BindBoth(SECOND_GATEWAY);
        LearnSecondGateway();

        udp_socket socket = Started(stack.interfaces().open_udp(udp_port(5000)));
        const received_datagram request = Received(socket, FAR_HOST, SECOND_ADDRESS);

        CheckReplyRefused(network_stack::send_udp_result_code::TOO_LONG, at(now, socket).reply(request, byte_view(too_long)));

        second.mtu_value = 100;
        CheckReplyRefused(network_stack::send_udp_result_code::TOO_LONG, at(now, socket).reply(request, byte_view(too_long).first(100)));
        second.mtu_value = 1500;

        received_datagram no_port = request;

        no_port.source_.port_ = udp_port();
        CheckReplyRefused(network_stack::send_udp_result_code::BAD_PORT, at(now, socket).reply(no_port, byte_view(answer)));

        received_datagram from_broadcast = request;

        from_broadcast.source_.ip_address_ = ipv4_address::broadcast();
        CheckReplyRefused(network_stack::send_udp_result_code::BAD_DESTINATION, at(now, socket).reply(from_broadcast, byte_view(answer)));

        socket.close();
        CheckReplyRefused(network_stack::send_udp_result_code::CLOSED, at(now, socket).reply(request, byte_view(answer)));
    }

    //  That an echo to 'destination' from 'group' leaves by 'by', which asks ARP for 'hop', and not by 'not_by'.

    void CheckLeavesBy(const interface_group &group, ipv4_address destination, stack_time now, FakeInterface &by, ipv4_address hop, FakeInterface &not_by)
    {
        const echo sent = Started(at(now, group).start_echo(destination, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT));
        const FakeInterface::take_result request = by.Take();
        const arp_packet::parse_result asked = request ? arp_packet::parse(*request) : arp_packet::parse_result(minstd::unexpected(arp_packet::parse_result_code::TOO_SHORT));

        CHECK_TRUE(asked && (asked->operation() == arp_packet_test_access::REQUEST) && (asked->target_address() == hop));
        CHECK_EQUAL(0, not_by.Pending());
        CHECK_EQUAL(0, by.Pending());
    }

    TEST(NetworkStackMultihomedTests, AGroupSendsThroughTheGatewayOfItsFirstMember)
    {
        BindBoth(SECOND_GATEWAY);

        CheckLeavesBy(stack.interfaces(), FAR_HOST, now, first, PEER, second);
        CheckLeavesBy(*stack.group({*second_binding, *first_binding}), FAR_HOST, now, second, SECOND_GATEWAY, first);
    }

    TEST(NetworkStackMultihomedTests, OfTwoMembersOnTheDestinationsSubnetTheFirstSends)
    {
        network_stack::configuration configuration;

        configuration.ip_address_ = HOST;
        configuration.prefix_length_ = 24;
        first_binding.emplace(attach_static(stack, first, configuration, now));
        now = Checked(stack, first, *first_binding);

        configuration.ip_address_ = ipv4_address(10, 0, 2, 16);
        second_binding.emplace(attach_static(stack, second, configuration, now));
        now = Checked(stack, second, *second_binding);
        first.taken = first.count = 0;

        CheckLeavesBy(stack.interfaces(), SILENT, now, first, SILENT, second);
        CheckLeavesBy(*stack.group({*second_binding, *first_binding}), SILENT, now, second, SILENT, first);
    }

    TEST(NetworkStackMultihomedTests, AGroupUsesOnlyMembersThatAreUpAtTheirPinnedAddress)
    {
        BindBoth(SECOND_GATEWAY);

        const auto code = [&](const interface_group &group)
        { return static_cast<int>(at(now, group).start_echo(FAR_HOST, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT).result_code()); };

        CHECK_EQUAL(static_cast<int>(StartEchoCode::NO_ROUTE), code(*stack.group({{*second_binding, HOST}})));
        CheckLeavesBy(*stack.group({{*second_binding, SECOND_ADDRESS}}), FAR_HOST, now, second, SECOND_GATEWAY, first);

        //  A socket on the member pinned to another address receives nothing there.

        udp_socket pinned_elsewhere = Started(stack.group({{*second_binding, HOST}})->open_udp(udp_port(5000)));

        input(stack, second, UdpFrom(FAR_HOST, SECOND_ADDRESS), now);
        CHECK_EQUAL(static_cast<int>(receive_udp_result_code::EMPTY), static_cast<int>(pinned_elsewhere.receive().result_code()));
        pinned_elsewhere.close();

        udp_socket pinned_here = Started(stack.group({{*second_binding, SECOND_ADDRESS}})->open_udp(udp_port(5000)));

        (void)Received(pinned_here, FAR_HOST, SECOND_ADDRESS);
        second.taken = second.count;

        second.link_is_up = false;
        CHECK_EQUAL(static_cast<int>(StartEchoCode::NO_ROUTE), code(*stack.group({*second_binding})));
        CheckLeavesBy(*stack.group({*second_binding, *first_binding}), FAR_HOST, now, first, PEER, second);
    }

    TEST(NetworkStackMultihomedTests, SocketsAndListenersOnGroupsWithNoMemberInCommonShareAPort)
    {
        BindBoth(SECOND_GATEWAY);

        const interface_group first_only = *stack.group({*first_binding});
        const interface_group second_only = *stack.group({*second_binding});
        udp_socket on_first = Started(first_only.open_udp(udp_port(5000)));
        udp_socket on_second = Started(second_only.open_udp(udp_port(5000)));
        const tcp_listener listening_first = Started(first_only.listen_tcp(tcp_port(80), {}));
        const tcp_listener listening_second = Started(second_only.listen_tcp(tcp_port(80), {}));

        CHECK_EQUAL(static_cast<int>(network_stack::open_udp_result_code::PORT_IN_USE), static_cast<int>(stack.interfaces().open_udp(udp_port(5000)).result_code()));
        CHECK_EQUAL(static_cast<int>(network_stack::open_udp_result_code::PORT_IN_USE),
                    static_cast<int>(stack.group({*second_binding, *first_binding})->open_udp(udp_port(5000)).result_code()));
        CHECK_EQUAL(static_cast<int>(network_stack::listen_tcp_result_code::PORT_IN_USE),
                    static_cast<int>(stack.interfaces().listen_tcp(tcp_port(80), {}).result_code()));

        //  Each receives only what reaches it on its own member.

        (void)Received(on_second, FAR_HOST, SECOND_ADDRESS);
        CHECK_EQUAL(static_cast<int>(receive_udp_result_code::EMPTY), static_cast<int>(on_first.receive().result_code()));
    }

    TEST(NetworkStackMultihomedTests, ASocketOnAGroupDropsWhatReachesAnotherInterface)
    {
        BindBoth(SECOND_GATEWAY);

        udp_socket socket = Started(stack.group({*first_binding})->open_udp(udp_port(5000)));
        const uint64_t unreachable = stack.count(Counter::UDP_NO_PORT);

        input(stack, second, UdpFrom(FAR_HOST, SECOND_ADDRESS), now);

        CHECK_EQUAL(static_cast<int>(receive_udp_result_code::EMPTY), static_cast<int>(socket.receive().result_code()));
        CHECK_EQUAL(unreachable + 1, stack.count(Counter::UDP_NO_PORT));
    }

    TEST(NetworkStackMultihomedTests, TheDefaultGroupHoldsInterfacesAttachedLater)
    {
        network_stack::configuration configuration;

        configuration.ip_address_ = HOST;
        configuration.prefix_length_ = 24;
        first_binding.emplace(attach_static(stack, first, configuration, now));
        now = Checked(stack, first, *first_binding);

        udp_socket socket = Started(stack.interfaces().open_udp(udp_port(5000)));

        configuration.ip_address_ = SECOND_ADDRESS;
        configuration.gateway_ip_address_ = SECOND_GATEWAY;
        second_binding.emplace(attach_static(stack, second, configuration, now));
        now = Checked(stack, second, *second_binding);

        (void)Received(socket, FAR_HOST, SECOND_ADDRESS);

        //  And those attached again.

        second_binding.reset();
        second_binding.emplace(attach_static(stack, second, configuration, now));
        now = Checked(stack, second, *second_binding);

        (void)Received(socket, FAR_HOST, SECOND_ADDRESS);
    }

    TEST(NetworkStackMultihomedTests, AGroupLeavesOutAMemberDetachedLater)
    {
        BindBoth(SECOND_GATEWAY);

        const interface_group second_only = *stack.group({*second_binding});
        udp_socket socket = Started(second_only.open_udp(udp_port(5000)));

        second_binding.reset();

        CHECK_EQUAL(static_cast<int>(StartEchoCode::NO_ROUTE),
                    static_cast<int>(at(now, second_only).start_echo(FAR_HOST, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT).result_code()));

        //  The interface attached again, in the same place, is not the member.

        network_stack::configuration configuration;

        configuration.ip_address_ = SECOND_ADDRESS;
        configuration.prefix_length_ = 24;
        configuration.gateway_ip_address_ = SECOND_GATEWAY;
        second_binding.emplace(attach_static(stack, second, configuration, now));
        now = Checked(stack, second, *second_binding);

        input(stack, second, UdpFrom(FAR_HOST, SECOND_ADDRESS), now);
        CHECK_EQUAL(static_cast<int>(receive_udp_result_code::EMPTY), static_cast<int>(socket.receive().result_code()));

        //  Nor does it hold the port there.

        udp_socket successor = Started(stack.group({*second_binding})->open_udp(udp_port(5000)));

        (void)Received(successor, FAR_HOST, SECOND_ADDRESS);
    }

    TEST(NetworkStackMultihomedTests, AGroupIsRefusedADetachedMemberOrTooMany)
    {
        BindBoth(SECOND_GATEWAY);

        FakeInterface third{HOST_MAC};
        attached_interface closed = attach_static(stack, third, {.ip_address_ = ipv4_address(10, 0, 3, 15), .prefix_length_ = 24}, now);
        const attached_interface &kept = closed;
        const network_stack::group_result before = stack.group({kept});

        CHECK_TRUE(before.has_value());
        closed.close();

        CHECK_EQUAL(static_cast<int>(network_stack::group_result_code::DETACHED), static_cast<int>(stack.group({*first_binding, kept}).result_code()));
        CHECK_EQUAL(static_cast<int>(network_stack::group_result_code::TOO_MANY_MEMBERS),
                    static_cast<int>(stack.group({*first_binding, *second_binding, *first_binding, *second_binding, *first_binding}).result_code()));
        CHECK_TRUE(network_stack::to_string(network_stack::group_result_code::DETACHED) == minstd::string_view("member detached"));
    }

    TEST(NetworkStackMultihomedTests, AnEchoWithNoWayBackOnItsInterfaceIsNotSentByAnother)
    {
        BindBoth(ipv4_address());

        const uint64_t no_route = stack.count(Counter::IP_NO_ROUTE);

        input(stack, second, PingFrom(FAR_HOST, 1), now);

        CHECK_EQUAL(0, first.Pending());
        CHECK_EQUAL(0, second.Pending());
        CHECK_EQUAL(no_route + 1, stack.count(Counter::IP_NO_ROUTE));
    }

    TEST(NetworkStackMultihomedTests, ALookupAsksAServerWhoseLinkIsUp)
    {
        network_stack::configuration configuration;

        configuration.ip_address_ = HOST;
        configuration.prefix_length_ = 24;
        configuration.dns_server_ip_address_ = PEER;
        first_binding.emplace(attach_static(stack, first, configuration, now));
        now = Checked(stack, first, *first_binding);

        configuration.ip_address_ = SECOND_ADDRESS;
        configuration.dns_server_ip_address_ = SECOND_GATEWAY;
        second_binding.emplace(attach_static(stack, second, configuration, now));
        now = Checked(stack, second, *second_binding);
        input(stack, second, ArpFrame(arp_packet::REQUEST, {.sender_mac_address_ = SECOND_GATEWAY_MAC, .sender_ip_address_ = SECOND_GATEWAY, .target_mac_address_ = mac_address(), .target_ip_address_ = SECOND_ADDRESS}), now);
        second.taken = second.count;

        first.link_is_up = false;
        CHECK_TRUE(at(now, stack.interfaces()).start_lookup("peer.example").has_value());
        CHECK_EQUAL(1, second.Pending());
        CHECK_TRUE(ipv4_header::parse(*second.Take())->destination() == SECOND_GATEWAY);

        second.link_is_up = false;
        CHECK_EQUAL(static_cast<int>(network_stack::lookup_state::NO_SERVER),
                    static_cast<int>(Started(at(now, stack.interfaces()).start_lookup("peer.example")).status().state_));
    }

    TEST(NetworkStackMultihomedTests, ALookupIsNeverBroadcastEvenToAnotherInterfacesSubnet)
    {
        network_stack::configuration configuration;

        configuration.ip_address_ = HOST;
        configuration.prefix_length_ = 24;
        configuration.dns_server_ip_address_ = SECOND_ADDRESS.subnet_broadcast(24);
        first_binding.emplace(attach_static(stack, first, configuration, now));
        now = Checked(stack, first, *first_binding);

        configuration.ip_address_ = SECOND_ADDRESS;
        configuration.dns_server_ip_address_ = ipv4_address();
        second_binding.emplace(attach_static(stack, second, configuration, now));
        now = Checked(stack, second, *second_binding);
        first.taken = first.count = 0;

        CHECK_TRUE(at(now, stack.interfaces()).start_lookup("peer.example").has_value());

        CHECK_EQUAL(0, first.count);
        CHECK_EQUAL(0, second.count);
    }

    //  'datagram' cut into two fragments at 'split' bytes of what it carries, a multiple of 8.

    struct FragmentPair
    {
        ethernet_frame first_;
        ethernet_frame last_;
    };

    ethernet_frame FragmentOf(const ip_datagram &datagram, size_t offset, size_t length, bool more)
    {
        byte_buffer<ip_datagram::CAPACITY> packet;

        packet.append(datagram.bytes().first(ipv4_header::SIZE));
        packet.put_be16(2, static_cast<uint16_t>(ipv4_header::SIZE + length));
        packet.put_be16(6, static_cast<uint16_t>((more ? 0x2000 : 0) | (offset / 8)));
        packet.put_be16(10, 0);
        packet.put_be16(10, internet_checksum(packet.view()));
        packet.append(datagram.bytes().subview(ipv4_header::SIZE + offset, length));

        return ethernet_frame({.source_ = PEER_MAC, .destination_ = HOST_MAC}, ethernet_header::ETHERTYPE_IPV4, packet.view());
    }

    FragmentPair FragmentsOf(const ip_datagram &datagram, size_t split)
    {
        return {FragmentOf(datagram, 0, split, true), FragmentOf(datagram, split, datagram.length() - ipv4_header::SIZE - split, false)};
    }

    ip_datagram UdpToHost(udp_port port, size_t payload_length)
    {
        minstd::array<uint8_t, 256> payload{};

        for (size_t i = 0; i < sizeof(payload); i++)
        {
            payload[i] = static_cast<uint8_t>(i + 3);
        }

        return udp_datagram_for({.source_ = PEER, .destination_ = HOST}, 500, {.source_ = udp_port(9000), .destination_ = port}, byte_view(payload).first(payload_length));
    }

    TEST(NetworkStackTests, AFragmentedEchoIsAnsweredWhole)
    {
        minstd::array<uint8_t, 64> data{};

        for (size_t i = 0; i < sizeof(data); i++)
        {
            data[i] = static_cast<uint8_t>(i);
        }

        const ip_datagram request = icmp_echo_datagram_for({.source_ = PEER, .destination_ = HOST}, 77,
                                                           {.type_ = icmp_message::ECHO_REQUEST, .identifier_ = 4, .sequence_ = 9}, byte_view(data));
        const FragmentPair fragments = FragmentsOf(request, 32);

        LearnPeer();

        counter_values before = counter_snapshot(stack);

        input(stack, nic, fragments.last_, now);
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED});
        CHECK_EQUAL(0, nic.Pending());

        before = counter_snapshot(stack);
        input(stack, nic, fragments.first_, now);
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                              counter_change{Counter::IP_REASSEMBLED}, counter_change{Counter::ICMP_RECEIVED},
                              counter_change{Counter::ICMP_ECHOES_ANSWERED}, counter_change{Counter::IP_SENT});

        CHECK_EQUAL(1, Count(Counter::IP_REASSEMBLED));
        CHECK_EQUAL(1, nic.Pending());

        const ipv4_header::parse_result reply = ipv4_header::parse(*nic.Take());
        const icmp_message::parse_result message = icmp_message::parse(*reply);

        CHECK_TRUE(message.has_value());
        CHECK_EQUAL(icmp_message::ECHO_REPLY, message->type());
        CHECK_EQUAL(9, message->sequence());
        CHECK_TRUE(equal_bytes(message->payload(), byte_view(data)));
    }

    TEST(NetworkStackTests, AFragmentedDatagramReachesItsSocket)
    {
        udp_socket socket = Started(stack.interfaces().open_udp(udp_port(5000)));
        const ip_datagram datagram = UdpToHost(udp_port(5000), 200);
        const FragmentPair fragments = FragmentsOf(datagram, 104);

        input(stack, nic, fragments.first_, now);
        CHECK_FALSE(socket.receive().has_value());
        input(stack, nic, fragments.last_, now);

        const udp_socket::receive_result received = socket.receive();

        CHECK_TRUE(received.has_value());
        CHECK_TRUE(equal_bytes(received->payload_.view(), datagram.bytes().subview(ipv4_header::SIZE + udp_datagram::HEADER_SIZE)));
        CHECK_EQUAL(udp_port(9000), received->source_.port_);
    }

    TEST(NetworkStackTests, FragmentsThatContradictEachOtherAreCountedAndDeliverNothing)
    {
        udp_socket socket = Started(stack.interfaces().open_udp(udp_port(5000)));
        const ip_datagram datagram = UdpToHost(udp_port(5000), 200);

        input(stack, nic, FragmentOf(datagram, 0, 104, true), now);
        input(stack, nic, FragmentOf(datagram, 96, 112, false), now);

        CHECK_EQUAL(1, Count(Counter::IP_FRAGMENTS_DROPPED));
        CHECK_EQUAL(0, Count(Counter::IP_REASSEMBLED));
        CHECK_FALSE(socket.receive().has_value());
    }

    TEST(NetworkStackTests, FragmentsAreForgottenWhenTheAddressChanges)
    {
        const ip_datagram datagram = UdpToHost(udp_port(5000), 200);
        const FragmentPair fragments = FragmentsOf(datagram, 104);
        network_stack::configuration configuration;

        configuration.ip_address_ = HOST;
        configuration.prefix_length_ = 24;

        input(stack, nic, fragments.first_, now);
        Bind(configuration);
        input(stack, nic, fragments.last_, now);

        CHECK_EQUAL(0, Count(Counter::IP_REASSEMBLED));
    }

    TEST(NetworkStackTests, ADatagramThatNeverCompletesGetsTimeExceededIfItsFirstFragmentCame)
    {
        const ip_datagram datagram = UdpToHost(udp_port(5000), 200);

        LearnPeer();
        input(stack, nic, FragmentOf(datagram, 0, 104, true), now);

        const stack_time expires = now + ip_reassembler::TIMEOUT;

        input(stack, nic, ArpFrame(arp_packet_test_access::REQUEST, PEER_ASKS_FOR_HOST), expires - 1ms);
        nic.taken = nic.count;

        poll(stack, expires - 1ms);
        CHECK_EQUAL(0, nic.Pending());

        poll(stack, expires);
        CHECK_EQUAL(1, Count(Counter::IP_REASSEMBLY_TIMEOUTS));
        CHECK_EQUAL(1, Count(Counter::ICMP_ERRORS_SENT));
        CHECK_EQUAL(1, nic.Pending());

        const ipv4_header::parse_result error = ipv4_header::parse(*nic.Take());
        const icmp_message::parse_result message = icmp_message::parse(*error);

        CHECK_TRUE(message.has_value());
        CHECK_EQUAL(icmp_message::TIME_EXCEEDED, message->type());
        CHECK_EQUAL(icmp_message::CODE_REASSEMBLY_TIME_EXCEEDED, message->code());
        CHECK_EQUAL(ipv4_header::SIZE + 8, message->payload().length());
        CHECK_EQUAL(500, message->payload().be16(4));

        //  Without fragment zero there is nothing to quote.

        const stack_time later = expires + 1000ms;

        input(stack, nic, FragmentOf(datagram, 104, datagram.length() - ipv4_header::SIZE - 104, false), later);
        input(stack, nic, ArpFrame(arp_packet_test_access::REQUEST, PEER_ASKS_FOR_HOST), later + ip_reassembler::TIMEOUT);
        nic.taken = nic.count;
        poll(stack, later + ip_reassembler::TIMEOUT);
        CHECK_EQUAL(2, Count(Counter::IP_REASSEMBLY_TIMEOUTS));
        CHECK_EQUAL(0, nic.Pending());
    }

    TEST(NetworkStackTests, AClosedPortIsAnsweredWithPortUnreachable)
    {
        const ip_datagram datagram = UdpToHost(udp_port(5000), 20);

        LearnPeer();

        const counter_values before = counter_snapshot(stack);

        input(stack, nic, datagram.to_frame({.source_ = PEER_MAC, .destination_ = HOST_MAC}), now);
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                              counter_change{Counter::UDP_RECEIVED}, counter_change{Counter::UDP_NO_PORT},
                              counter_change{Counter::ICMP_ERRORS_SENT}, counter_change{Counter::IP_SENT});

        CHECK_EQUAL(1, Count(Counter::UDP_NO_PORT));
        CHECK_EQUAL(1, Count(Counter::ICMP_ERRORS_SENT));
        CHECK_EQUAL(1, nic.Pending());

        const ethernet_frame &sent = *nic.Take();
        const ipv4_header::parse_result error = ipv4_header::parse(sent);
        const icmp_message::parse_result message = icmp_message::parse(*error);

        CHECK_TRUE(ethernet_header::parse(sent)->destination() == PEER_MAC);
        CHECK_TRUE(error->source() == HOST);
        CHECK_TRUE(error->destination() == PEER);
        CHECK_TRUE(message.has_value());
        CHECK_EQUAL(icmp_message::DESTINATION_UNREACHABLE, message->type());
        CHECK_EQUAL(icmp_message::CODE_PORT_UNREACHABLE, message->code());
        CHECK_TRUE(equal_bytes(message->payload(), datagram.bytes().first(ipv4_header::SIZE + 8)));

        const icmp_quote::parse_result quote = icmp_quote::parse(*message);

        CHECK_TRUE(quote.has_value());
        CHECK_EQUAL(udp_port(9000), quote->source_port());
        CHECK_EQUAL(udp_port(5000), quote->destination_port());
    }

    TEST(NetworkStackTests, AnUnknownProtocolIsAnsweredWithProtocolUnreachable)
    {
        const minstd::array<uint8_t, 8> data = {1, 2, 3, 4, 5, 6, 7, 8};

        LearnPeer();

        const counter_values before = counter_snapshot(stack);

        input(stack, nic, ip_datagram(UNKNOWN_PROTOCOL, {.source_ = PEER, .destination_ = HOST}, 1, {.data_ = byte_view(data)}).to_frame({.source_ = PEER_MAC, .destination_ = HOST_MAC}), now);
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                              counter_change{Counter::IP_UNKNOWN_PROTOCOLS}, counter_change{Counter::ICMP_ERRORS_SENT},
                              counter_change{Counter::IP_SENT});

        const ipv4_header::parse_result error = ipv4_header::parse(*nic.Take());
        const icmp_message::parse_result message = icmp_message::parse(*error);

        CHECK_TRUE(message.has_value());
        CHECK_EQUAL(icmp_message::DESTINATION_UNREACHABLE, message->type());
        CHECK_EQUAL(icmp_message::CODE_PROTOCOL_UNREACHABLE, message->code());
    }

    TEST(NetworkStackTests, ASegmentForNoConnectionIsAnsweredWithAReset)
    {
        const tcp_ports ports = {.source_ = tcp_port(40000), .destination_ = tcp_port(80)};
        const link_addresses to_us = {.source_ = PEER_MAC, .destination_ = HOST_MAC};

        LearnPeer();

        //  From a host on the subnet, and from one beyond the gateway, which the RST goes back through.

        for (const ipv4_address from : {PEER, REMOTE})
        {
            const counter_values before = counter_snapshot(stack);

            input(stack, nic, tcp_segment_for({.source_ = from, .destination_ = HOST}, 1, {.ports_ = ports, .sequence_ = tcp_sequence(1000), .control_ = {.syn_ = true}}, {})
                                 .to_frame(to_us), now);
            check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                                  counter_change{Counter::TCP_RECEIVED}, counter_change{Counter::TCP_RESETS_SENT}, counter_change{Counter::IP_SENT});

            const FakeInterface::take_result sent = nic.Take();

            CHECK_TRUE(sent.has_value());
            CHECK_TRUE(ethernet_header::parse(sent->bytes())->destination() == PEER_MAC);

            const ipv4_header::parse_result packet = ipv4_header::parse(*sent);
            const tcp_segment::parse_result reset = tcp_segment::parse(*packet);

            CHECK_TRUE(reset.has_value());
            CHECK_TRUE(packet->source() == HOST);
            CHECK_TRUE(packet->destination() == from);
            CHECK_EQUAL(tcp_port(80), reset->source_port());
            CHECK_EQUAL(tcp_port(40000), reset->destination_port());
            CHECK_EQUAL(0U, reset->sequence().value());
            CHECK_EQUAL(1001U, reset->acknowledgment().value());
            CHECK_TRUE(reset->control() == (tcp_control{.ack_ = true, .rst_ = true}));
            CHECK_EQUAL(0U, nic.Pending());
        }
    }

    TEST(NetworkStackTests, AResetForNoConnectionIsNotAnswered)
    {
        LearnPeer();

        const counter_values before = counter_snapshot(stack);

        input(stack, nic, tcp_segment_for({.source_ = PEER, .destination_ = HOST}, 1, {.ports_ = {.source_ = tcp_port(40000), .destination_ = tcp_port(80)}, .control_ = {.rst_ = true}}, {})
                             .to_frame({.source_ = PEER_MAC, .destination_ = HOST_MAC}), now);
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                              counter_change{Counter::TCP_RECEIVED});
        CHECK_EQUAL(0U, nic.Pending());
    }

    TEST(NetworkStackTests, NoResetGoesToANextHopNotYetKnown)
    {
        const counter_values before = counter_snapshot(stack);

        input(stack, nic, tcp_segment_for({.source_ = PEER, .destination_ = HOST}, 1, {.ports_ = {.source_ = tcp_port(40000), .destination_ = tcp_port(80)}, .control_ = {.syn_ = true}}, {})
                             .to_frame({.source_ = PEER_MAC, .destination_ = HOST_MAC}), now);
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                              counter_change{Counter::TCP_RECEIVED});
        CHECK_EQUAL(0U, nic.Pending());
    }

    TEST(NetworkStackTests, AConnectionsSegmentLeavesFromItsAddress)
    {
        const minstd::array<uint8_t, 5> data = {'h', 'e', 'l', 'l', 'o'};
        const tcp_segment_fields fields = {.ports_ = {.source_ = tcp_port(80), .destination_ = tcp_port(40000)},
                                           .sequence_ = tcp_sequence(5000),
                                           .acknowledgment_ = tcp_sequence(1001),
                                           .control_ = {.ack_ = true},
                                           .window_ = 16384};

        LearnPeer();

        //  To a host on the subnet, and to one beyond the gateway, which it goes through.

        for (const ipv4_address to : {PEER, REMOTE})
        {
            const counter_values before = counter_snapshot(stack);

            CHECK_TRUE(network_stack_test_access::send_tcp(stack, 0, {.source_ = HOST, .destination_ = to}, fields, byte_view(data), now).has_value());
            check_counter_changes(before, stack, counter_change{Counter::TCP_SENT}, counter_change{Counter::IP_SENT});

            const FakeInterface::take_result sent = nic.Take();

            CHECK_TRUE(sent.has_value());
            CHECK_TRUE(ethernet_header::parse(sent->bytes())->destination() == PEER_MAC);

            const ipv4_header::parse_result packet = ipv4_header::parse(*sent);
            const tcp_segment::parse_result segment = tcp_segment::parse(*packet);

            CHECK_TRUE(segment.has_value());
            CHECK_TRUE(packet->source() == HOST);
            CHECK_TRUE(packet->destination() == to);
            CHECK_EQUAL(tcp_port(80), segment->source_port());
            CHECK_EQUAL(tcp_port(40000), segment->destination_port());
            CHECK_EQUAL(5000U, segment->sequence().value());
            CHECK_EQUAL(1001U, segment->acknowledgment().value());
            CHECK_TRUE(segment->control() == fields.control_);
            CHECK_EQUAL(16384, segment->window());
            CHECK_TRUE(equal_bytes(segment->payload(), byte_view(data)));
        }

        //  A connection's RST is one the stack sent.

        const counter_values before = counter_snapshot(stack);

        CHECK_TRUE(network_stack_test_access::send_tcp(stack, 0, {.source_ = HOST, .destination_ = PEER}, {.ports_ = fields.ports_, .control_ = {.rst_ = true}},
                                                       byte_view(), now)
                       .has_value());
        check_counter_changes(before, stack, counter_change{Counter::TCP_SENT}, counter_change{Counter::TCP_RESETS_SENT},
                              counter_change{Counter::IP_SENT});
        CHECK_TRUE(nic.Take().has_value());
    }

    TEST(NetworkStackTests, NoSegmentLeavesByALinkWithNoInterface)
    {
        LearnPeer();

        const counter_values before = counter_snapshot(stack);
        const control_block_sender::send_result sent =
            network_stack_test_access::send_tcp(stack, 1, {.source_ = HOST, .destination_ = PEER}, {.control_ = {.rst_ = true}}, byte_view(), now);

        CHECK_EQUAL(static_cast<int>(control_block_sender::send_result_code::NO_ROUTE), static_cast<int>(sent.result_code()));
        check_counter_changes(before, stack, counter_change{Counter::IP_NO_ROUTE});
        CHECK_EQUAL(0U, nic.Pending());
    }

    TEST(NetworkStackTests, NoErrorAnswersABroadcastAnErrorOrASourceThatIsNotOneHost)
    {
        const link_addresses to_everyone = {.source_ = PEER_MAC, .destination_ = ETHERNET_BROADCAST};
        const link_addresses to_us = {.source_ = PEER_MAC, .destination_ = HOST_MAC};
        const udp_ports ports = {.source_ = udp_port(9000), .destination_ = udp_port(5000)};
        const minstd::array<uint8_t, 8> data = {};

        LearnPeer();

        for (const ipv4_address destination : {ipv4_address::broadcast(), HOST.subnet_broadcast(24)})
        {
            input(stack, nic, udp_datagram_for({.source_ = PEER, .destination_ = destination}, 1, ports, byte_view(data)).to_frame(to_everyone), now);
        }

        input(stack, nic, udp_datagram_for({.source_ = ipv4_address(240, 0, 0, 1), .destination_ = HOST}, 1, ports, byte_view(data)).to_frame(to_us), now);

        //  An ICMP error whose fragments never complete.

        const ip_datagram error = icmp_error_datagram_for({.source_ = PEER, .destination_ = HOST}, 2,
                                                          {.type_ = icmp_message::DESTINATION_UNREACHABLE, .code_ = 1}, byte_view(data));

        input(stack, nic, FragmentOf(error, 0, 8, true), now);
        input(stack, nic, ArpFrame(arp_packet_test_access::REQUEST, PEER_ASKS_FOR_HOST), now + ip_reassembler::TIMEOUT);
        nic.taken = nic.count;
        poll(stack, now + ip_reassembler::TIMEOUT);

        CHECK_EQUAL(1, Count(Counter::IP_REASSEMBLY_TIMEOUTS));
        CHECK_EQUAL(0, nic.Pending());
        CHECK_EQUAL(0, Count(Counter::ICMP_ERRORS_SENT));
    }

    TEST(NetworkStackTests, ErrorsAreRateLimited)
    {
        const ethernet_frame frame = UdpToHost(udp_port(5000), 20).to_frame({.source_ = PEER_MAC, .destination_ = HOST_MAC});

        LearnPeer();

        input(stack, nic, frame, now);
        input(stack, nic, frame, now + network_stack::ICMP_ERROR_INTERVAL - 1ms);
        CHECK_EQUAL(1, Count(Counter::ICMP_ERRORS_SENT));
        CHECK_EQUAL(1, Count(Counter::ICMP_ERRORS_SUPPRESSED));
        CHECK_EQUAL(1, nic.Pending());

        input(stack, nic, frame, now + network_stack::ICMP_ERROR_INTERVAL);
        CHECK_EQUAL(2, Count(Counter::ICMP_ERRORS_SENT));
        CHECK_EQUAL(2, nic.Pending());
    }

    TEST(NetworkStackTests, AnErrorToAnUnknownNeighbourCostsNoArp)
    {
        const uint64_t requests = Count(Counter::ARP_REQUESTS_SENT);

        input(stack, nic, UdpToHost(udp_port(5000), 20).to_frame({.source_ = PEER_MAC, .destination_ = HOST_MAC}), now);

        CHECK_EQUAL(0, nic.Pending());
        CHECK_EQUAL(requests, Count(Counter::ARP_REQUESTS_SENT));
        CHECK_EQUAL(1, Count(Counter::ICMP_ERRORS_SUPPRESSED));
    }

    TEST(NetworkStackTests, ADatagramTheInterfaceRefusesIsNotSent)
    {
        LearnPeer();

        udp_socket socket = Started(stack.interfaces().open_udp(udp_port(0)));
        const minstd::array<uint8_t, 1> payload = {1};

        //  The interface refuses it.

        nic.count = FakeInterface::CAPACITY;

        counter_values before = counter_snapshot(stack);

        CHECK_EQUAL(static_cast<int>(network_stack::send_udp_result_code::NOT_SENT),
                    static_cast<int>(at(now, socket).send({.ip_address_ = PEER, .port_ = udp_port(7)}, byte_view(payload)).result_code()));
        check_counter_changes(before, stack, counter_change{Counter::UDP_SENT}, counter_change{Counter::TRANSMIT_FAILURES});

        //  A newer one takes the place of one waiting for ARP.  The newer one is held, so it succeeds.

        nic.count = nic.taken = 0;

        for (uint32_t i = 0; i < network_stack_test_access::MAX_HELD_FRAMES; i++)
        {
            CHECK_TRUE(at(now, socket).send({.ip_address_ = SILENT, .port_ = udp_port(7)}, byte_view(payload)).has_value());
        }

        before = counter_snapshot(stack);
        CHECK_TRUE(at(now, socket).send({.ip_address_ = SILENT, .port_ = udp_port(7)}, byte_view(payload)).has_value());
        check_counter_changes(before, stack, counter_change{Counter::UDP_SENT}, counter_change{Counter::HELD_FRAMES_DROPPED});
    }

    TEST(NetworkStackTests, AfterFragmentationNeededALargerDatagramToThatHostIsTooLong)
    {
        constexpr uint16_t PATH_MTU = 1000;
        constexpr size_t LARGEST_PAYLOAD = PATH_MTU - ipv4_header::SIZE - udp_datagram::HEADER_SIZE;

        const minstd::array<uint8_t, 1400> payload = {};
        udp_socket socket = Started(stack.interfaces().open_udp(udp_port(5000)));
        const udp_endpoint remote = {.ip_address_ = REMOTE, .port_ = udp_port(7)};

        LearnPeer();

        CHECK_TRUE(at(now, socket).send(remote, byte_view(payload)).has_value());

        const ethernet_frame sent = *nic.Take();

        input(stack, nic, IcmpErrorFrame(PEER, icmp_message::DESTINATION_UNREACHABLE, icmp_message::CODE_FRAGMENTATION_NEEDED, sent, PATH_MTU), now);

        const udp_socket::error_result error = socket.take_error();

        CHECK_TRUE(error.has_value());
        CHECK_TRUE(error->kind_ == icmp_error_kind::PACKET_TOO_BIG);
        CHECK_EQUAL(icmp_message::CODE_FRAGMENTATION_NEEDED, error->code_);
        CHECK_TRUE(error->path_mtu_ == uint32_t(PATH_MTU));

        CHECK_EQUAL(static_cast<int>(network_stack::send_udp_result_code::TOO_LONG),
                    static_cast<int>(at(now, socket).send(remote, byte_view(payload).first(LARGEST_PAYLOAD + 1)).result_code()));
        CHECK_EQUAL(0, nic.Pending());
        CHECK_EQUAL(static_cast<int>(StartEchoCode::TOO_LONG),
                    static_cast<int>(at(now, stack.interfaces()).start_echo(REMOTE, {.sequence_ = 1, .payload_length_ = PATH_MTU}, ECHO_TIMEOUT).result_code()));

        CHECK_TRUE(at(now, socket).send(remote, byte_view(payload).first(LARGEST_PAYLOAD)).has_value());
        CHECK_EQUAL(PATH_MTU, ipv4_header::parse(*nic.Take())->total_length());

        //  Another host's path is its own.

        CHECK_TRUE(at(now, socket).send({.ip_address_ = PEER, .port_ = udp_port(7)}, byte_view(payload)).has_value());
        CHECK_EQUAL(1, nic.Pending());
    }

    TEST(NetworkStackTests, ARouterThatGivesNoMtuLimitsThePathToThePlateauBelowTheDatagram)
    {
        const minstd::array<uint8_t, 1400> payload = {};
        udp_socket socket = Started(stack.interfaces().open_udp(udp_port(5000)));
        const udp_endpoint remote = {.ip_address_ = REMOTE, .port_ = udp_port(7)};

        LearnPeer();

        CHECK_TRUE(at(now, socket).send(remote, byte_view(payload)).has_value());

        const ethernet_frame sent = *nic.Take();

        input(stack, nic, IcmpErrorFrame(PEER, icmp_message::DESTINATION_UNREACHABLE, icmp_message::CODE_FRAGMENTATION_NEEDED, sent), now);

        const udp_socket::error_result error = socket.take_error();

        CHECK_TRUE(error.has_value());
        CHECK_TRUE(error->path_mtu_ == 1006U);
        CHECK_EQUAL(static_cast<int>(network_stack::send_udp_result_code::TOO_LONG),
                    static_cast<int>(at(now, socket).send(remote, byte_view(payload).first(1006 - ipv4_header::SIZE - udp_datagram::HEADER_SIZE + 1)).result_code()));
    }

    TEST(NetworkStackTests, OnlyAnErrorAboutWhatAnOwnerSentTeachesAPathMtu)
    {
        const minstd::array<uint8_t, 1400> payload = {};
        udp_socket socket = Started(stack.interfaces().open_udp(udp_port(5000)));
        const udp_endpoint remote = {.ip_address_ = REMOTE, .port_ = udp_port(7)};

        LearnPeer();

        CHECK_TRUE(at(now, socket).send(remote, byte_view(payload)).has_value());

        const ethernet_frame sent = *nic.Take();

        socket.close();
        input(stack, nic, IcmpErrorFrame(PEER, icmp_message::DESTINATION_UNREACHABLE, icmp_message::CODE_FRAGMENTATION_NEEDED, sent, 1000), now);

        udp_socket reopened = Started(stack.interfaces().open_udp(udp_port(5000)));

        CHECK_TRUE(at(now, reopened).send(remote, byte_view(payload)).has_value());

        //  Nor does another error about it.

        input(stack, nic, IcmpErrorFrame(PEER, icmp_message::DESTINATION_UNREACHABLE, icmp_message::CODE_PORT_UNREACHABLE, *nic.Take(), 1000), now);

        const udp_socket::error_result error = reopened.take_error();

        CHECK_TRUE(error.has_value());
        CHECK_FALSE(error->path_mtu_.has_value());
        CHECK_TRUE(at(now, reopened).send(remote, byte_view(payload)).has_value());
    }

    TEST(NetworkStackTests, APathMtuIsForgottenAtTheEndOfItsLifetime)
    {
        const minstd::array<uint8_t, 1400> payload = {};
        udp_socket socket = Started(stack.interfaces().open_udp(udp_port(5000)));
        const udp_endpoint remote = {.ip_address_ = REMOTE, .port_ = udp_port(7)};

        LearnPeer();

        CHECK_TRUE(at(now, socket).send(remote, byte_view(payload)).has_value());

        const ethernet_frame sent = *nic.Take();

        input(stack, nic, IcmpErrorFrame(PEER, icmp_message::DESTINATION_UNREACHABLE, icmp_message::CODE_FRAGMENTATION_NEEDED, sent, 1000), now);

        poll(stack, now + path_mtu_cache::LIFETIME - 1ms);
        CHECK_FALSE(at(now + path_mtu_cache::LIFETIME - 1ms, socket).send(remote, byte_view(payload)).has_value());

        poll(stack, now + path_mtu_cache::LIFETIME);
        CHECK_TRUE(at(now + path_mtu_cache::LIFETIME, socket).send(remote, byte_view(payload)).has_value());
    }

    TEST(NetworkStackTests, ASocketIsToldOfAnErrorAboutWhatItSentOnce)
    {
        udp_socket socket = Started(stack.interfaces().open_udp(udp_port(5000)));
        udp_socket other = Started(stack.interfaces().open_udp(udp_port(5001)));
        const link_addresses to_us = {.source_ = PEER_MAC, .destination_ = HOST_MAC};
        const minstd::array<uint8_t, 1> none = {};

        auto error_about = [&](udp_port source_port)
        {
            const ip_datagram sent = udp_datagram_for({.source_ = HOST, .destination_ = PEER}, 1, {.source_ = source_port, .destination_ = udp_port(7)}, byte_view(none).first(0));

            return icmp_error_datagram_for({.source_ = PEER, .destination_ = HOST}, 2,
                                           {.type_ = icmp_message::DESTINATION_UNREACHABLE, .code_ = icmp_message::CODE_PORT_UNREACHABLE}, sent.bytes())
                .to_frame(to_us);
        };

        auto feed_error = [&](const ethernet_frame &input_frame)
        {
            const counter_values before = counter_snapshot(stack);

            input(stack, nic, input_frame, now);
            check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                                  counter_change{Counter::ICMP_RECEIVED}, counter_change{Counter::ICMP_ERRORS_RECEIVED});
        };

        take_completions(stack);

        feed_error(error_about(udp_port(5000)));
        check_only_completion(stack, socket.id(), completion_event::ERROR_REPORTED);
        CHECK_EQUAL(static_cast<int>(network_stack::receive_udp_result_code::EMPTY), static_cast<int>(other.take_error().result_code()));

        const udp_socket::error_result error = socket.take_error();

        CHECK_TRUE(error.has_value());
        CHECK_TRUE(error->destination_.ip_address_ == PEER);
        CHECK_EQUAL(udp_port(7), error->destination_.port_);
        CHECK_TRUE(error->reporter_ == PEER);
        CHECK_EQUAL(icmp_message::DESTINATION_UNREACHABLE, error->type_);
        CHECK_EQUAL(icmp_message::CODE_PORT_UNREACHABLE, error->code_);
        CHECK_FALSE(socket.take_error().has_value());

        //  About a port nobody has open; then one held when the socket closes doesn't reach its next owner.

        feed_error(error_about(udp_port(6000)));
        CHECK_FALSE(socket.take_error().has_value());

        feed_error(error_about(udp_port(5000)));
        socket.close();
        CHECK_EQUAL(static_cast<int>(network_stack::receive_udp_result_code::CLOSED), static_cast<int>(socket.take_error().result_code()));

        udp_socket reopened = Started(stack.interfaces().open_udp(udp_port(5000)));

        CHECK_FALSE(reopened.take_error().has_value());
    }

    TEST(NetworkStackMultihomedTests, AnErrorLeavesByTheInterfaceTheDatagramCameIn)
    {
        BindBoth(SECOND_GATEWAY);

        input(stack, second, ArpFrame(arp_packet_test_access::REQUEST, {.sender_mac_address_ = SECOND_GATEWAY_MAC,
                                                           .sender_ip_address_ = SECOND_GATEWAY,
                                                           .target_mac_address_ = mac_address(),
                                                           .target_ip_address_ = SECOND_ADDRESS}), now);
        CHECK_TRUE(second.Take().has_value());

        const minstd::array<uint8_t, 8> data = {};

        input(stack, second, udp_datagram_for({.source_ = FAR_HOST, .destination_ = SECOND_ADDRESS}, 1, {.source_ = udp_port(9000), .destination_ = udp_port(5000)}, byte_view(data))
                                .to_frame({.source_ = SECOND_GATEWAY_MAC, .destination_ = SECOND_MAC}), now);

        CHECK_EQUAL(0, first.Pending());
        CHECK_EQUAL(1, second.Pending());

        const ipv4_header::parse_result error = ipv4_header::parse(*second.Take());

        CHECK_TRUE(error->source() == SECOND_ADDRESS);
        CHECK_TRUE(error->destination() == FAR_HOST);
    }

    //  Another gateway on the host's subnet, and a host beyond it that shares REMOTE's /24.

    const ipv4_address BETTER_GATEWAY(10, 0, 2, 3);
    const mac_address BETTER_GATEWAY_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x03);
    const ipv4_address REMOTE_NEIGHBOUR(198, 51, 100, 8);

    struct RedirectSpec
    {
        ipv4_address from_ = PEER;
        ipv4_address to_ = HOST;
        ipv4_address gateway_ip_address_ = BETTER_GATEWAY;
        ipv4_address about_ = REMOTE;
        ipv4_address quoted_source_ = HOST;
        uint8_t code_ = 1;
    };

    ethernet_frame RedirectFrame(const RedirectSpec &spec, const mac_address &to_mac = HOST_MAC)
    {
        const minstd::array<uint8_t, 1> none = {};
        const ip_datagram quoted = udp_datagram_for({.source_ = spec.quoted_source_, .destination_ = spec.about_}, 1, {.source_ = udp_port(9000), .destination_ = udp_port(7)},
                                                    byte_view(none).first(0));
        byte_buffer<icmp_message::HEADER_SIZE> header;

        header.append(icmp_message::REDIRECT);
        header.append(spec.code_);
        header.append_be16(0);
        header.append_be32(spec.gateway_ip_address_.value());
        header.put_be16(2, checksum_finish(checksum_add(checksum_add(0, header.view()), quoted.bytes())));

        return ip_datagram(ipv4_header::PROTOCOL_ICMP, {.source_ = spec.from_, .destination_ = spec.to_}, 3, {.header_ = header.view(), .data_ = quoted.bytes()})
            .to_frame({.source_ = PEER_MAC, .destination_ = to_mac});
    }

    TEST(NetworkStackTests, AFragmentWaitingForTheRestIsADeadline)
    {
        CHECK_EQUAL(NO_DEADLINE, next_deadline(stack));

        input(stack, nic, FragmentOf(UdpToHost(udp_port(5000), 200), 0, 104, true), now);
        CHECK_EQUAL(now + ip_reassembler::TIMEOUT, next_deadline(stack));

        poll(stack, next_deadline(stack));
        CHECK_EQUAL(1, Count(Counter::IP_REASSEMBLY_TIMEOUTS));
        CHECK_EQUAL(NO_DEADLINE, next_deadline(stack));
    }

    TEST(NetworkStackTests, ALearnedRouteIsADeadline)
    {
        CHECK_EQUAL(NO_DEADLINE, next_deadline(stack));

        input(stack, nic, RedirectFrame({}), now);
        CHECK_EQUAL(1, Count(Counter::ICMP_REDIRECTS_ACCEPTED));
        CHECK_EQUAL(now + route_cache::LIFETIME, next_deadline(stack));

        poll(stack, next_deadline(stack));
        CHECK_EQUAL(NO_DEADLINE, next_deadline(stack));
    }

    TEST(NetworkStackTests, AHeldDatagramWhoseResolutionWasEvictedIsADeadline)
    {
        //  The reply to SILENT's ping waits for ARP.  Enough hosts then ask for us to push out SILENT's resolution.

        input(stack, nic, IcmpFrame(SILENT, HOST, icmp_message::ECHO_REQUEST, 1, 1, 8), now);

        for (uint32_t i = 0; i < arp_cache_test_access::ENTRIES; i++)
        {
            input(stack, nic, ArpFrame(arp_packet::REQUEST, {.sender_mac_address_ = INTRUDER_MAC, .sender_ip_address_ = ipv4_address(10, 0, 2, static_cast<uint8_t>(100 + i)), .target_mac_address_ = mac_address(), .target_ip_address_ = HOST}), now + 1ms);
            nic.count = nic.taken = 0;
        }

        CHECK_EQUAL(now + network_stack::HOLD_TIME, next_deadline(stack));

        poll(stack, next_deadline(stack));
        CHECK_EQUAL(1U, Count(Counter::HELD_FRAMES_DROPPED));
        CHECK_EQUAL(0U, Count(Counter::ARP_FAILURES));
        CHECK_EQUAL(now + 1ms + arp_cache_test_access::LIFETIME, next_deadline(stack));
    }

    TEST(NetworkStackTests, ARedirectMovesOnlyThatDestinationToTheNewGateway)
    {
        LearnPeer();
        input(stack, nic, RedirectFrame({}), now);
        CHECK_EQUAL(1, Count(Counter::ICMP_REDIRECTS_ACCEPTED));
        CHECK_EQUAL(0, nic.Pending());

        echo redirected = Started(at(now, stack.interfaces()).start_echo(REMOTE, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT));

        CHECK_EQUAL(1, nic.Pending());
        AnswerArp(BETTER_GATEWAY, BETTER_GATEWAY_MAC);
        CHECK_EQUAL(1, nic.Pending());

        const ethernet_frame &through_it = *nic.Take();

        CHECK_TRUE(ethernet_header::parse(through_it)->destination() == BETTER_GATEWAY_MAC);
        CHECK_TRUE(ipv4_header::parse(through_it)->destination() == REMOTE);
        redirected.close();

        const echo neighbour = Started(at(now, stack.interfaces()).start_echo(REMOTE_NEIGHBOUR, {.sequence_ = 2, .payload_length_ = 0}, ECHO_TIMEOUT));
        CHECK_EQUAL(1, nic.Pending());
        CHECK_TRUE(ethernet_header::parse(*nic.Take())->destination() == PEER_MAC);
    }

    TEST(NetworkStackTests, EveryRedirectCodeMovesOnlyTheHostAndOthersAreIgnored)
    {
        LearnPeer();
        input(stack, nic, ArpFrame(arp_packet_test_access::REQUEST, {.sender_mac_address_ = BETTER_GATEWAY_MAC, .sender_ip_address_ = BETTER_GATEWAY, .target_mac_address_ = mac_address(), .target_ip_address_ = HOST}), now);
        nic.taken = nic.count;

        uint16_t sequence = 1;

        for (uint8_t code = 0; code <= icmp_message::MAX_REDIRECT_CODE; code++)
        {
            network_stack::create_result owner = create_test_stack();
            network_stack &fresh = **owner;
            FakeInterface other{HOST_MAC};
            network_stack::configuration configuration;

            configuration.ip_address_ = HOST;
            configuration.prefix_length_ = 24;
            configuration.gateway_ip_address_ = PEER;

            const attached_interface fresh_binding = attach_static(fresh, other, configuration, At(1000));
            const stack_time checked = Checked(fresh, other, fresh_binding);

            input(fresh, other, ArpFrame(arp_packet_test_access::REQUEST, PEER_ASKS_FOR_HOST), checked);
            input(fresh, other, ArpFrame(arp_packet_test_access::REQUEST, {.sender_mac_address_ = BETTER_GATEWAY_MAC, .sender_ip_address_ = BETTER_GATEWAY, .target_mac_address_ = mac_address(), .target_ip_address_ = HOST}), checked);
            other.taken = other.count;

            input(fresh, other, RedirectFrame({.code_ = code}), checked);
            const echo redirected = Started(at(checked, fresh.interfaces()).start_echo(REMOTE, {.sequence_ = sequence++, .payload_length_ = 0}, ECHO_TIMEOUT));
            CHECK_TRUE(ethernet_header::parse(*other.Take())->destination() == BETTER_GATEWAY_MAC);
            const echo direct = Started(at(checked, fresh.interfaces()).start_echo(REMOTE_NEIGHBOUR, {.sequence_ = sequence++, .payload_length_ = 0}, ECHO_TIMEOUT));
            CHECK_TRUE(ethernet_header::parse(*other.Take())->destination() == PEER_MAC);
        }

        input(stack, nic, RedirectFrame({.code_ = icmp_message::MAX_REDIRECT_CODE + 1}), now);
        CHECK_EQUAL(1, Count(Counter::ICMP_REDIRECTS_IGNORED));
        const echo ignored = Started(at(now, stack.interfaces()).start_echo(REMOTE, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT));
        CHECK_TRUE(ethernet_header::parse(*nic.Take())->destination() == PEER_MAC);
    }

    TEST(NetworkStackTests, ARedirectThatFailsAnyCheckChangesNothing)
    {
        const minstd::array<RedirectSpec, 14> refused = {{
            {.from_ = BETTER_GATEWAY},                                  //  not the current first hop
            {.gateway_ip_address_ = ipv4_address(192, 168, 9, 1)},                 //  off the subnet
            {.gateway_ip_address_ = HOST},                                         //  ourselves
            {.gateway_ip_address_ = ipv4_address()},
            {.gateway_ip_address_ = ipv4_address::broadcast()},
            {.gateway_ip_address_ = ipv4_address(10, 0, 2, 255)},                  //  the subnet's broadcast
            {.gateway_ip_address_ = ipv4_address(10, 0, 2, 0)},                    //  the subnet's own address
            {.gateway_ip_address_ = ipv4_address(224, 0, 0, 1)},
            {.about_ = ipv4_address(10, 0, 2, 9)},                      //  on-link: no gateway to replace
            {.from_ = ipv4_address(10, 0, 2, 9), .about_ = ipv4_address(10, 0, 2, 9)}, //  even from that host itself
            {.about_ = ipv4_address::broadcast()},
            {.about_ = ipv4_address(224, 0, 0, 1)},
            {.quoted_source_ = ipv4_address(10, 0, 2, 77)},             //  about a datagram we didn't send
            {.to_ = ipv4_address(10, 0, 2, 255)},                       //  to everyone
        }};
        uint32_t ignored = 0;

        LearnPeer();

        for (const RedirectSpec &spec : refused)
        {
            const bool to_everyone = (spec.to_ != HOST);

            input(stack, nic, RedirectFrame(spec, to_everyone ? ETHERNET_BROADCAST : HOST_MAC), now);
            ignored++;
            CHECK_EQUAL(ignored, Count(Counter::ICMP_REDIRECTS_IGNORED));
        }

        CHECK_EQUAL(0, Count(Counter::ICMP_REDIRECTS_ACCEPTED));
        const echo unchanged = Started(at(now, stack.interfaces()).start_echo(REMOTE, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT));
        CHECK_TRUE(ethernet_header::parse(*nic.Take())->destination() == PEER_MAC);
    }

    TEST(NetworkStackTests, OnceRedirectedOnlyTheNewGatewayMayRedirectAgain)
    {
        const ipv4_address third(10, 0, 2, 4);

        LearnPeer();
        input(stack, nic, RedirectFrame({}), now);

        input(stack, nic, RedirectFrame({.gateway_ip_address_ = third}), now);
        CHECK_EQUAL(1, Count(Counter::ICMP_REDIRECTS_IGNORED));

        input(stack, nic, RedirectFrame({.from_ = BETTER_GATEWAY, .gateway_ip_address_ = third}), now);
        CHECK_EQUAL(2, Count(Counter::ICMP_REDIRECTS_ACCEPTED));

        const echo pinged = Started(at(now, stack.interfaces()).start_echo(REMOTE, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT));
        CHECK_TRUE(IsArpRequestFor(*nic.Take(), third));
    }

    TEST(NetworkStackTests, ARedirectedGatewayThatNeverAnswersArpIsGivenUp)
    {
        LearnPeer();
        input(stack, nic, RedirectFrame({}), now);

        echo lost = Started(at(now, stack.interfaces()).start_echo(REMOTE, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT));

        CHECK_TRUE(IsArpRequestFor(*nic.Take(), BETTER_GATEWAY));

        for (stack_time at = now; at <= now + network_stack::HOLD_TIME; at += 100ms)
        {
            poll(stack, at);
        }

        CHECK_EQUAL(static_cast<int>(EchoState::UNRESOLVED), static_cast<int>(lost.status().state_));
        lost.close();
        nic.taken = nic.count;

        input(stack, nic, ArpFrame(arp_packet_test_access::REQUEST, PEER_ASKS_FOR_HOST), now + network_stack::HOLD_TIME);
        CHECK_TRUE(nic.Take().has_value());

        const echo again = Started(at(now + network_stack::HOLD_TIME, stack.interfaces()).start_echo(REMOTE, {.sequence_ = 2, .payload_length_ = 0}, ECHO_TIMEOUT));
        CHECK_TRUE(ethernet_header::parse(*nic.Take())->destination() == PEER_MAC);
    }

    TEST(NetworkStackTests, ARedirectLastsItsLifetime)
    {
        LearnPeer();
        input(stack, nic, RedirectFrame({}), now);
        CHECK(next_deadline(stack) <= now + route_cache::LIFETIME);

        const stack_time expired = now + route_cache::LIFETIME;

        poll(stack, expired - 1ms);
        nic.taken = nic.count;
        input(stack, nic, ArpFrame(arp_packet_test_access::REQUEST, PEER_ASKS_FOR_HOST), expired - 1ms);
        nic.taken = nic.count;

        echo before = Started(at(expired - 1ms, stack.interfaces()).start_echo(REMOTE, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT));

        CHECK_TRUE(IsArpRequestFor(*nic.Take(), BETTER_GATEWAY));
        before.close();

        poll(stack, expired);
        nic.taken = nic.count;

        const echo after = Started(at(expired, stack.interfaces()).start_echo(REMOTE, {.sequence_ = 2, .payload_length_ = 0}, ECHO_TIMEOUT));
        CHECK_EQUAL(1, nic.Pending());
        CHECK_TRUE(ethernet_header::parse(*nic.Take())->destination() == PEER_MAC);
    }

    TEST(NetworkStackConfigurationTests, ARedirectMustNameAUnicastGatewayOnTheSubnetHoweverWideOrNarrow)
    {
        const ipv4_address wide_host(200, 0, 0, 1);
        const ipv4_address wide_gateway(200, 0, 0, 2);
        network_stack::configuration configuration;

        //  A /2 from 192.0.0.0 holds the multicast range.

        configuration.ip_address_ = wide_host;
        configuration.prefix_length_ = 2;
        configuration.gateway_ip_address_ = wide_gateway;

        attached_interface bound = attach_static(stack, nic, configuration, At(1000));
        stack_time now = Checked(stack, nic, bound);

        input(stack, nic, RedirectFrame({.from_ = wide_gateway, .to_ = wide_host, .gateway_ip_address_ = ipv4_address(224, 0, 0, 1), .about_ = ipv4_address(8, 8, 4, 4), .quoted_source_ = wide_host}), now);
        CHECK_EQUAL(1, stack.count(Counter::ICMP_REDIRECTS_IGNORED));

        //  A /32 has no subnet for another gateway to be on.

        configuration.ip_address_ = HOST;
        configuration.prefix_length_ = 32;
        configuration.gateway_ip_address_ = PEER;
        bound.close();
        bound = attach_static(stack, nic, configuration, now);
        now = Checked(stack, nic, bound);

        input(stack, nic, RedirectFrame({}), now);
        CHECK_EQUAL(2, stack.count(Counter::ICMP_REDIRECTS_IGNORED));
        CHECK_EQUAL(0, stack.count(Counter::ICMP_REDIRECTS_ACCEPTED));
    }

    TEST(NetworkStackTests, ARedirectIsForgottenWhenTheInterfaceIsConfiguredAgain)
    {
        network_stack::configuration configuration;

        configuration.ip_address_ = HOST;
        configuration.prefix_length_ = 24;
        configuration.gateway_ip_address_ = PEER;

        LearnPeer();
        input(stack, nic, RedirectFrame({}), now);

        Bind(configuration);
        LearnPeer();

        const echo pinged = Started(at(now, stack.interfaces()).start_echo(REMOTE, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT));
        CHECK_TRUE(ethernet_header::parse(*nic.Take())->destination() == PEER_MAC);
    }

    TEST(NetworkStackMultihomedTests, ARedirectAppliesToTheInterfaceItCameIn)
    {
        const ipv4_address better_second(192, 168, 1, 3);

        BindBoth(SECOND_GATEWAY);

        const ethernet_frame learn_gateway = ArpFrame(arp_packet_test_access::REQUEST, {.sender_mac_address_ = SECOND_GATEWAY_MAC,
                                                                            .sender_ip_address_ = SECOND_GATEWAY,
                                                                            .target_mac_address_ = mac_address(),
                                                                            .target_ip_address_ = SECOND_ADDRESS});

        input(stack, second, learn_gateway, now);
        second.taken = second.count;
        input(stack, first, ArpFrame(arp_packet_test_access::REQUEST, PEER_ASKS_FOR_HOST), now);
        first.taken = first.count;

        input(stack, second, RedirectFrame({.from_ = SECOND_GATEWAY, .to_ = SECOND_ADDRESS, .gateway_ip_address_ = better_second, .about_ = FAR_HOST, .quoted_source_ = SECOND_ADDRESS}, SECOND_MAC), now);
        CHECK_EQUAL(1, stack.count(Counter::ICMP_REDIRECTS_ACCEPTED));

        //  What the first interface sends to that host still takes its own gateway.

        const echo pinged = Started(at(now, stack.interfaces()).start_echo(FAR_HOST, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT));
        CHECK_EQUAL(0, second.Pending());
        CHECK_TRUE(ethernet_header::parse(*first.Take())->destination() == PEER_MAC);

        //  An answer leaving the second interface takes the redirect.

        input(stack, second, PingFrom(FAR_HOST, 1), now);

        const arp_packet::parse_result asked = arp_packet::parse(*second.Take());

        CHECK_TRUE(asked.has_value());
        CHECK_EQUAL(arp_packet_test_access::REQUEST, asked->operation());
        CHECK_TRUE(asked->target_address() == better_second);
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(RouteCacheTests)
    {
        route_cache cache;
    };
#pragma GCC diagnostic pop

    TEST(RouteCacheTests, EntriesAreKeptPerLinkAndDestination)
    {
        CHECK_FALSE(cache.gateway_for(0, REMOTE).has_value());
        CHECK_EQUAL(NO_DEADLINE, cache.next_deadline());

        cache.learn(0, REMOTE, PEER, At(10));
        cache.learn(1, REMOTE, BETTER_GATEWAY, At(20));

        CHECK_TRUE(*cache.gateway_for(0, REMOTE) == PEER);
        CHECK_TRUE(*cache.gateway_for(1, REMOTE) == BETTER_GATEWAY);
        CHECK_FALSE(cache.gateway_for(0, REMOTE_NEIGHBOUR).has_value());
        CHECK_FALSE(cache.gateway_for(2, REMOTE).has_value());
        CHECK_EQUAL(At(10) + route_cache::LIFETIME, cache.next_deadline());
    }

    TEST(RouteCacheTests, LearningAgainReplacesTheGatewayAndRestartsTheLifetime)
    {
        cache.learn(0, REMOTE, PEER, At(10));
        cache.learn(0, REMOTE, BETTER_GATEWAY, At(500));

        CHECK_TRUE(*cache.gateway_for(0, REMOTE) == BETTER_GATEWAY);
        CHECK_EQUAL(At(500) + route_cache::LIFETIME, cache.next_deadline());

        cache.poll(At(10) + route_cache::LIFETIME);
        CHECK_TRUE(cache.gateway_for(0, REMOTE).has_value());

        cache.poll(At(500) + route_cache::LIFETIME);
        CHECK_FALSE(cache.gateway_for(0, REMOTE).has_value());
    }

    TEST(RouteCacheTests, AFullCacheGivesUpTheEntryThatExpiresFirst)
    {
        for (uint32_t i = 0; i < route_cache::ENTRIES; i++)
        {
            cache.learn(0, ipv4_address(198, 51, 100, static_cast<uint8_t>(i + 1)), PEER, At(100 - i));
        }

        const ipv4_address oldest(198, 51, 100, route_cache::ENTRIES);

        cache.learn(0, ipv4_address(203, 0, 113, 1), PEER, At(200));

        CHECK_FALSE(cache.gateway_for(0, oldest).has_value());
        CHECK_TRUE(cache.gateway_for(0, ipv4_address(203, 0, 113, 1)).has_value());

        for (uint32_t i = 0; i + 1 < route_cache::ENTRIES; i++)
        {
            CHECK_TRUE(cache.gateway_for(0, ipv4_address(198, 51, 100, static_cast<uint8_t>(i + 1))).has_value());
        }
    }

    TEST(RouteCacheTests, ForgettingTakesOnlyWhatItNames)
    {
        cache.learn(0, REMOTE, PEER, At(0));
        cache.learn(0, REMOTE_NEIGHBOUR, BETTER_GATEWAY, At(0));
        cache.learn(1, REMOTE, PEER, At(0));

        cache.forget_gateway(0, PEER);
        CHECK_FALSE(cache.gateway_for(0, REMOTE).has_value());
        CHECK_TRUE(cache.gateway_for(0, REMOTE_NEIGHBOUR).has_value());
        CHECK_TRUE(cache.gateway_for(1, REMOTE).has_value());

        cache.forget(0, ip_family::IPV4);
        CHECK_FALSE(cache.gateway_for(0, REMOTE_NEIGHBOUR).has_value());
        CHECK_TRUE(cache.gateway_for(1, REMOTE).has_value());
    }
} // namespace
