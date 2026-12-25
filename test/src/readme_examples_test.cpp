// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include <optional>

#include "__memory_resource/malloc_free_wrapper_memory_resource.h"

#include "dns.h"
#include "fed_interface.h"
#include "frame_editor.h"
#include "minimaltcpip.h"
#include "stack_test_support.h"
#include "test_platform.h"

namespace
{
    using namespace minimaltcpip;

    using lookup_state = network_stack::lookup_state;
    using lookup_status = network_stack::lookup_status;
    using echo_status = network_stack::echo_status;

    const ipv4_address ETH0_ADDRESS(192, 168, 1, 50);
    const ipv4_address GATEWAY(192, 168, 1, 1);
    const ipv6_address ETH0_IPV6_ADDRESS = *ipv6_address::from_string("2001:db8:1::50");
    const ipv6_address GATEWAY_IPV6 = *ipv6_address::from_string("2001:db8:1::1");
    const ipv4_address EXAMPLE_COM(93, 184, 216, 34);
    const mac_address ETH0_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x01);
    const mac_address WLAN0_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x02);
    const mac_address GATEWAY_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x03);

    constexpr udp_port DNS_PORT(53);
    constexpr udp_port ECHO_PORT(7);
    constexpr milliseconds LONGEST_RUN{30000};

    //  The answer to a query for example.com.

    byte_editor<512> DnsAnswer(uint16_t id)
    {
        const dns_query::bytes_type query = dns_query{id, dns_name::parse("example.com").value(), ip_family::IPV4}.to_bytes();
        byte_editor<512> message(query.view());
        const size_t question = message.length();

        message.set_be16(2, 0x8180);
        message.set_be16(6, 1);
        message.set_be16(question, 0xC00C);
        message.set_be16(question + 2, 1);
        message.set_be16(question + 4, 1);
        message.set_be32(question + 6, 3600);
        message.set_be16(question + 10, 4);
        message.set_be32(question + 12, EXAMPLE_COM.value());
        message.set_length(question + 16);

        return message;
    }

    //  The README's host, eth0 and wlan0, and the gateway eth0 reaches: a second stack at 192.168.1.1 that serves DNS and
    //      UDP echo.  Both run in the test's thread, on the test clock.

    struct readme_network
    {
        fed_interface eth0_device_{ETH0_MAC};
        fed_interface wlan0_device_{WLAN0_MAC};
        fed_interface gateway_device_{GATEWAY_MAC};
        test_platform platform_;
        test_platform gateway_platform_;
        network_stack::create_result owner_ = create_test_stack(test_key(1), platform_);
        network_stack::create_result gateway_owner_ = create_test_stack(test_key(101), gateway_platform_);
        network_stack &stack_ = **owner_;
        network_stack &gateway_ = **gateway_owner_;
        minstd::optional<attached_interface> gateway_interface_;
        minstd::optional<udp_socket> dns_server_;
        minstd::optional<udp_socket> echo_server_;
        minstd::optional<udp_socket> client_;

        readme_network()
        {
            eth0_device_.link(gateway_device_);
            gateway_interface_.emplace(attach_static(gateway_, gateway_device_, {.ip_address_ = GATEWAY, .prefix_length_ = 24}));
            dns_server_.emplace(minstd::move(*gateway_.interfaces().open_udp(DNS_PORT)));
            echo_server_.emplace(minstd::move(*gateway_.interfaces().open_udp(ECHO_PORT)));
            client_.emplace(minstd::move(*gateway_.interfaces().open_udp(udp_port())));
        }

        //  Runs both stacks, and the gateway's servers, until 'done' holds, asking it once a round, so it may take
        //      events; fails the test if it doesn't within LONGEST_RUN.  Whenever no frame is on its way, the clock moves
        //      on to the next timer.

        template <typename DONE>
        void run_until(DONE &&done)
        {
            const stack_time give_up = test_clock() + LONGEST_RUN;
            bool finished = done();

            while (!finished && (test_clock() < give_up))
            {
                stack_.run_once();
                gateway_.run_once();
                serve();
                finished = done();

                if (!finished && (eth0_device_.waiting() == 0) && (gateway_device_.waiting() == 0))
                {
                    const stack_time next = minstd::min(next_deadline(stack_), next_deadline(gateway_));

                    test_clock() = minstd::max(test_clock() + milliseconds(1), minstd::min(next, give_up));
                }
            }

            CHECK_TRUE(finished);
        }

        void run_until_configured(attached_interface &interface)
        {
            run_until([&]() { return interface.configuration().has_value() && gateway_interface_->configuration().has_value(); });
        }

        void serve()
        {
            for (udp_socket::receive_result query = dns_server_->receive(); query; query = dns_server_->receive())
            {
                CHECK_TRUE(dns_server_->reply(*query, DnsAnswer(query->payload_.view().be16(0)).bytes()).has_value());
            }

            if (echo_server_)
            {
                for (udp_socket::receive_result request = echo_server_->receive(); request; request = echo_server_->receive())
                {
                    CHECK_TRUE(echo_server_->reply(*request, request->payload_.view()).has_value());
                }
            }
        }
    };

    //  What the README leaves to its caller records here.

    struct caller_record
    {
        minstd::optional<lookup_status> lookup_;
        minstd::optional<echo_status> echo_;
        minstd::optional<ip_address> used_;
        minstd::optional<udp_endpoint> source_;
        byte_buffer<udp_datagram::MAX_PAYLOAD> handled_;
        uint32_t warnings_ = 0;
        minstd::optional<ip_address> reporter_;
        uint8_t type_ = 0;
        uint8_t code_ = 0;
        uint32_t shown_ = 0;
        minstd::optional<ipv6_prefix> shown_static_;
    };

    caller_record called;

    void report(const lookup_status &status)
    {
        called.lookup_ = status;
    }

    void report(const echo_status &status)
    {
        called.echo_ = status;
    }

    void use(const ip_address &address)
    {
        called.used_ = address;
    }

    void handle(const udp_endpoint &source, byte_view payload)
    {
        called.source_ = source;
        called.handled_.append(payload);
    }

    void show(const ipv6_prefix &prefix, ipv6_addresses::address_source source, ipv6_addresses::address_state state)
    {
        called.shown_++;

        if ((source == ipv6_addresses::address_source::STATIC) && (state == ipv6_addresses::address_state::PREFERRED))
        {
            called.shown_static_ = prefix;
        }
    }

    void warn(const ip_address &reporter, uint8_t type, uint8_t code)
    {
        called.warnings_++;
        called.reporter_ = reporter;
        called.type_ = type;
        called.code_ = code;
    }

    //  The README's examples, each between its markers exactly as the README shows it: tools/check_readme.py checks that
    //      they agree.  The test's own code runs between a pause and a resume, where the README says "...".

    //  Whether the stack it made reads the platform's clock.

    void ReadmeStart(const byte_buffer<32> &random, minstd::pmr::memory_resource &resource, stack_platform &platform, bool &started)
    {
        started = false;

        //  README: begin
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
        //  README: end

        started = (stack.now() == test_clock());
    }

    struct attach_results
    {
        network_stack::attach_result eth0_;
        network_stack::attach_result wlan0_;
    };

    attach_results ReadmeAttach(network_stack &stack, fed_interface &eth0_device, fed_interface &wlan0_device)
    {
        //  README: begin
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
        //  README: end

        return {.eth0_ = minstd::move(eth0), .wlan0_ = minstd::move(wlan0)};
    }

    void ReadmeStartIpv6(network_stack::attach_result &eth0, network_stack::attach_result &wlan0)
    {
        //  README: begin
        (void)wlan0->start_ipv6({});                                                     //  link-local, then what routers say

        (void)eth0->start_ipv6({.address_ = *ipv6_address::from_prefix_string("2001:db8:1::50/64"),
                                .gateway_ = *ipv6_address::from_string("fe80::1"),
                                .dns_server_ = *ipv6_address::from_string("2001:db8:1::53")});
        //  README: end
    }

    void ReadmeIpv6Status(network_stack::attach_result &eth0)
    {
        //  README: begin
        const attached_interface::ipv6_status_result status = eth0->ipv6();

        if (status && (status->state_ == ipv6_state::GLOBAL))
        {
            for (const ipv6_addresses::entry &address : status->addresses_)
            {
                show(address.prefix_, address.source_, address.state_);
            }
        }
        //  README: end
    }

    void ReadmeWait(network_stack &stack, lookup &name)
    {
        //  README: begin
        const completion_events events = name.wait(stack.now() + milliseconds(5000));   //  empty at the deadline

        if (events.contains(completion_event::SETTLED))
        {
            report(name.status());
        }
        //  README: end
    }

    bool ReadmeWaitUntil(lookup &name, stack_time deadline)
    {
        //  README: begin
        const bool settled = name.wait_until(deadline, [&]() { return name.state() != lookup_state::WAITING; });
        //  README: end

        return settled;
    }

    void ReadmeGroups(network_stack &stack, network_stack::attach_result &eth0, network_stack::attach_result &wlan0, bool &opened_socket)
    {
        opened_socket = false;

        //  README: begin
        network_stack::group_result wired = stack.group({*eth0});
        network_stack::group_result wired_first = stack.group({*eth0, *wlan0});
        network_stack::group_result from_50 = stack.group({{*eth0, ipv4_address(192, 168, 1, 50)}});

        if (!wired)
        {
            return;                                                                      //  DETACHED
        }

        network_stack::open_udp_result opened = wired->open_udp(udp_port(5000));
        //  README: end

        CHECK_TRUE(wired_first.has_value());
        CHECK_TRUE(from_50.has_value());

        opened_socket = opened.has_value();
    }

    void ReadmeLookup(network_stack &stack, readme_network &network)
    {
        //  README: begin
        network_stack::start_lookup_result started = stack.interfaces().start_lookup("example.com");

        if (started)
        {
            lookup &name = *started;

            //  ... after its SETTLED completion:
            //  README: pause
            network.run_until([&]() { return name.state() != lookup_state::WAITING; });
            //  README: resume

            const lookup_status status = name.status();

            if (status.state_ == lookup_state::RESOLVED)
            {
                use(status.addresses_.front());
            }

            name.close();
        }
        //  README: end
    }

    void ReadmeUdpClient(network_stack &stack, ipv4_address server, byte_view request_bytes, readme_network &network)
    {
        const byte_buffer<64> request(request_bytes);

        //  README: begin
        network_stack::open_udp_result opened = stack.interfaces().open_udp(udp_port());              //  an ephemeral port

        if (opened)
        {
            udp_socket &socket = *opened;

            const udp_endpoint echo_server = {.ip_address_ = server, .port_ = udp_port(7)};
            const udp_socket::send_result sent = socket.send(echo_server, request.view());

            //  ... after its RECEIVED completion, read until it is empty:
            //  README: pause
            CHECK_TRUE(sent.has_value());
            network.run_until([&]() { return socket.take_events().contains(completion_event::RECEIVED); });
            //  README: resume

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
            //  README: pause
            network.echo_server_.reset();
            CHECK_TRUE(socket.send(echo_server, request.view()).has_value());
            network.run_until([&]() { return socket.take_events().contains(completion_event::ERROR_REPORTED); });
            //  README: resume

            const udp_socket::error_result error = socket.take_error();

            if (error)
            {
                warn(error->reporter_, error->type_, error->code_);
            }
        }
        //  README: end
    }

    void ReadmeUdpServer(network_stack &stack, readme_network &network)
    {
        //  README: begin
        network_stack::open_udp_result opened = stack.interfaces().open_udp(udp_port(5000));

        //  ... for each datagram received:
        //  README: pause
        const minstd::array<uint8_t, 3> question = {1, 2, 3};
        const minstd::array<uint8_t, 2> reply = {4, 5};
        const byte_buffer<2> answer{byte_view(reply)};

        CHECK_TRUE(opened.has_value());
        CHECK_TRUE(network.client_->send({.ip_address_ = ETH0_ADDRESS, .port_ = udp_port(5000)}, byte_view(question)).has_value());
        network.run_until([&]() { return opened->take_events().contains(completion_event::RECEIVED); });

        const udp_socket::receive_result received = opened->receive();

        CHECK_TRUE(received.has_value());
        //  README: resume

        (void)opened->reply(*received, answer.view());
        //  README: end

        network.run_until([&]() { return network.client_->take_events().contains(completion_event::RECEIVED); });

        const udp_socket::receive_result answered = network.client_->receive();

        CHECK_TRUE(answered.has_value());
        CHECK_TRUE(answered->source_.ip_address_ == ETH0_ADDRESS);
        CHECK_EQUAL(5000, answered->source_.port_.value());
        CHECK_TRUE(equal_bytes(answered->payload_.view(), byte_view(reply)));
    }

    void ReadmeEcho(network_stack &stack, const ip_address &host, readme_network &network)
    {
        //  README: begin
        const network_stack::echo_request request = {.sequence_ = 1, .payload_length_ = 56};

        network_stack::start_echo_result pinged = stack.interfaces().start_echo(host, request, milliseconds(1000));

        if (pinged)
        {
            echo &ping = *pinged;

            //  ... after its SETTLED completion:
            //  README: pause
            network.run_until([&]() { return ping.state() != echo_state::WAITING; });
            //  README: resume

            report(ping.status());                          //  REPLIED, UNREACHABLE, TIMED_OUT, ...: and when it was answered

            ping.close();
        }
        //  README: end
    }

    //  A lookup of example.com, started.

    lookup Lookup(network_stack &stack)
    {
        network_stack::start_lookup_result started = stack.interfaces().start_lookup("example.com");

        CHECK_TRUE(started.has_value());

        return minstd::move(*started);
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(ReadmeExampleTests)
    {
        readme_network network;
        attach_results attached = ReadmeAttach(network.stack_, network.eth0_device_, network.wlan0_device_);

        void setup() override
        {
            called = caller_record();
            CHECK_TRUE(attached.eth0_.has_value());
            CHECK_TRUE(attached.wlan0_.has_value());
            network.run_until_configured(*attached.eth0_);
        }
    };
#pragma GCC diagnostic pop

    TEST(ReadmeExampleTests, StartingAStackTakesOnlyAKeyThatIsNotAllZeros)
    {
        minstd::pmr::malloc_free_wrapper_memory_resource resource;
        test_platform platform;
        byte_buffer<32> random;

        bool started = true;

        random.append_zeros(32);
        ReadmeStart(random, resource, platform, started);
        CHECK_FALSE(started);

        random.put_be16(0, 0x5A5A);
        ReadmeStart(random, resource, platform, started);
        CHECK_TRUE(started);
    }

    TEST(ReadmeExampleTests, AttachingGivesEth0ItsStaticAddressAndStartsDhcpOnWlan0)
    {
        const attached_interface::configuration_result eth0 = attached.eth0_->configuration();

        CHECK_TRUE(eth0->ip_address_ == ETH0_ADDRESS);
        CHECK_EQUAL(24, eth0->prefix_length_);
        CHECK_TRUE(eth0->gateway_ip_address_ == GATEWAY);
        CHECK_TRUE(eth0->dns_server_ip_address_ == GATEWAY);
        CHECK_FALSE(attached.wlan0_->configuration().has_value());
        CHECK_TRUE(attached.wlan0_->dhcp().has_value());
    }

    TEST(ReadmeExampleTests, StartingIpv6GivesEth0ItsStaticAddressOnceCheckedAndWlan0ALinkLocalOne)
    {
        ReadmeStartIpv6(attached.eth0_, attached.wlan0_);
        ReadmeIpv6Status(attached.eth0_);
        CHECK_EQUAL(0, called.shown_);

        network.run_until([&]() { return (attached.eth0_->progress().ipv6_ == ipv6_state::GLOBAL) &&
                                         (attached.wlan0_->progress().ipv6_ == ipv6_state::LINK_LOCAL); });

        ReadmeIpv6Status(attached.eth0_);
        CHECK_EQUAL(2, called.shown_);
        CHECK_TRUE(called.shown_static_.has_value());
        CHECK_TRUE(called.shown_static_->ip_address_ == ETH0_IPV6_ADDRESS);
        CHECK_EQUAL(64, called.shown_static_->length_);

        const attached_interface::ipv6_status_result eth0 = attached.eth0_->ipv6();

        CHECK_TRUE(*eth0->dns_server_ == *ipv6_address::from_string("2001:db8:1::53"));
        CHECK_TRUE(eth0->routers_.front().ip_address_ == *ipv6_address::from_string("fe80::1"));
        CHECK_TRUE(attached.eth0_->configuration().has_value());
    }

    TEST(ReadmeExampleTests, WaitingOnALookupTakesItsSettledEventOrEndsEmptyAtTheDeadline)
    {
        lookup unanswered = Lookup(network.stack_);
        const stack_time asked = test_clock();

        ReadmeWait(network.stack_, unanswered);
        CHECK_FALSE(called.lookup_.has_value());
        CHECK_TRUE(test_clock() == asked + milliseconds(5000));
        unanswered.close();

        lookup answered = Lookup(network.stack_);

        network.run_until([&]() { return answered.state() != lookup_state::WAITING; });
        ReadmeWait(network.stack_, answered);
        CHECK_TRUE(called.lookup_.has_value());
        CHECK_EQUAL(static_cast<int>(lookup_state::RESOLVED), static_cast<int>(called.lookup_->state_));
        CHECK_TRUE(answered.take_events().empty());
    }

    TEST(ReadmeExampleTests, WaitingUntilALookupSettlesIsFalseAtTheDeadline)
    {
        lookup name = Lookup(network.stack_);

        CHECK_FALSE(ReadmeWaitUntil(name, test_clock() + milliseconds(100)));

        network.run_until([&]() { return name.state() != lookup_state::WAITING; });
        CHECK_TRUE(ReadmeWaitUntil(name, test_clock() + milliseconds(100)));
    }

    TEST(ReadmeExampleTests, GroupsAreMadeWhileEth0IsAttachedAndOpenASocket)
    {
        bool opened = false;

        ReadmeGroups(network.stack_, attached.eth0_, attached.wlan0_, opened);
        CHECK_TRUE(opened);

        attached.eth0_->close();
        ReadmeGroups(network.stack_, attached.eth0_, attached.wlan0_, opened);
        CHECK_FALSE(opened);
    }

    TEST(ReadmeExampleTests, ALookupOfExampleComIsAnsweredByTheGatewaysServer)
    {
        ReadmeLookup(network.stack_, network);

        CHECK_TRUE(called.used_.has_value());
        CHECK_TRUE(*called.used_ == EXAMPLE_COM);
    }

    TEST(ReadmeExampleTests, AUdpClientHearsItsEchoThenThePortUnreachableError)
    {
        const minstd::array<uint8_t, 4> request = {'p', 'i', 'n', 'g'};

        ReadmeUdpClient(network.stack_, GATEWAY, byte_view(request), network);

        CHECK_TRUE(called.source_.has_value());
        CHECK_TRUE(called.source_->ip_address_ == GATEWAY);
        CHECK_EQUAL(ECHO_PORT.value(), called.source_->port_.value());
        CHECK_TRUE(equal_bytes(called.handled_.view(), byte_view(request)));
        CHECK_EQUAL(1, called.warnings_);
        CHECK_TRUE(*called.reporter_ == GATEWAY);
        CHECK_EQUAL(icmp_message::DESTINATION_UNREACHABLE, called.type_);
        CHECK_EQUAL(3, called.code_);                   //  port unreachable
    }

    TEST(ReadmeExampleTests, AUdpServerRepliesFromThePortAndAddressItWasAsked)
    {
        ReadmeUdpServer(network.stack_, network);
    }

    TEST(ReadmeExampleTests, AnEchoToTheGatewayIsReplied)
    {
        ReadmeEcho(network.stack_, GATEWAY, network);

        CHECK_TRUE(called.echo_.has_value());
        CHECK_EQUAL(static_cast<int>(echo_state::REPLIED), static_cast<int>(called.echo_->state_));
        CHECK_TRUE(called.echo_->responder_ == GATEWAY);
    }

    TEST(ReadmeExampleTests, AnEchoToTheGatewaysIpv6AddressIsReplied)
    {
        CHECK_TRUE(network.gateway_interface_->start_ipv6({.autoconfigure_ = false, .address_ = ipv6_prefix{GATEWAY_IPV6, 64}}).has_value());
        ReadmeStartIpv6(attached.eth0_, attached.wlan0_);
        network.run_until([&]() { return (attached.eth0_->progress().ipv6_ == ipv6_state::GLOBAL) &&
                                         (network.gateway_interface_->progress().ipv6_ == ipv6_state::GLOBAL); });

        ReadmeEcho(network.stack_, GATEWAY_IPV6, network);

        CHECK_TRUE(called.echo_.has_value());
        CHECK_EQUAL(static_cast<int>(echo_state::REPLIED), static_cast<int>(called.echo_->state_));
        CHECK_TRUE(called.echo_->responder_ == GATEWAY_IPV6);
    }
} // namespace
