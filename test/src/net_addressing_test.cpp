// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "address_claim_test_access.h"
#include "arp_test_access.h"
#include "dhcp_test_access.h"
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

    using dhcp_option = dhcp_client::dhcp_option;
    using Counter = network_stack::counter;
    using LookupState = network_stack::lookup_state;
    using SendCode = network_stack::send_udp_result_code;
    using OpenCode = network_stack::open_udp_result_code;

    //  The handle a start or an open issued; fails the test if it issued none.

    template <typename RESULT>
    auto Started(const RESULT &result)
    {
        CHECK_TRUE(result.has_value());
        return *result;
    }
    using State = dhcp_client::client_state;
    using Event = dhcp_client::event;

    const mac_address HOST_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x01);
    const mac_address SERVER_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x02);
    const ipv4_address HOST(10, 0, 2, 15);
    const ipv4_address SERVER(10, 0, 2, 2);
    const ipv4_address OTHER(10, 0, 2, 7);
    const ipv4_address MASK_24(255, 255, 255, 0);
    const mac_address INTRUDER_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x09);

    //  The longest an address check can take, from the ACK to the address in use.


    arp_packet ArpFrom(const mac_address &hardware, ipv4_address sender, ipv4_address target, uint16_t operation = arp_packet_test_access::REQUEST)
    {
        return arp_packet{operation, {.sender_mac_address_ = hardware, .sender_ip_address_ = sender, .target_mac_address_ = mac_address(), .target_ip_address_ = target}};
    }

    uint64_t random_state = 0x0123456789ABCDEFULL;

    uint32_t NextRandom()
    {
        random_state ^= random_state << 13;
        random_state ^= random_state >> 7;
        random_state ^= random_state << 17;

        return static_cast<uint32_t>(random_state);
    }

    using option_result = minstd::value_result<minstd::simple_success_or_failure, byte_view>;

    //  The value of option 'code' in a DHCP message.

    option_result FindOption(byte_view message, dhcp_option option)
    {
        for (size_t at = dhcp_message_test_access::MIN_SIZE; at + 1 < message.length();)
        {
            const dhcp_option found = static_cast<dhcp_option>(message[at]);

            if (found == dhcp_option::OPTION_PAD)
            {
                at++;
                continue;
            }

            if (found == dhcp_option::OPTION_END)
            {
                break;
            }

            if (found == option)
            {
                return message.subview(at + 2, message[at + 1]);
            }

            at += 2 + message[at + 1];
        }

        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
    }

    dns_name Name(minstd::string_view text)
    {
        return dns_name::parse(text).value();
    }

    using dns_message = byte_editor<512>;

    //  A server's reply to the client at HOST_MAC.

    dhcp_message Reply(dhcp_message::message_type type, uint32_t xid, ipv4_address your_address = HOST, uint32_t lease_seconds = 3600)
    {
        dhcp_message reply;

        reply.op_ = dhcp_message_test_access::BOOTREPLY;
        reply.xid_ = xid;
        reply.your_address_ = your_address;
        reply.client_hardware_ = HOST_MAC;
        reply.type_ = type;
        reply.server_identifier_ = SERVER;

        if (type != dhcp_message::message_type::NAK)
        {
            reply.subnet_mask_ = MASK_24;
            reply.router_ip_address_ = SERVER;
            reply.dns_server_ip_address_ = SERVER;
            reply.lease_seconds_ = lease_seconds;
        }
        else
        {
            reply.your_address_ = ipv4_address();
        }

        return reply;
    }

    //  Records what a dhcp_client sends.

    class RecordingSender : public dhcp_sender
    {
    public:
        static constexpr uint32_t CAPACITY = 16;

        void send_dhcp(byte_view message, const ipv4_endpoints &endpoints) override
        {
            if (const dhcp_message::parse_result parsed = dhcp_message::parse(message))
            {
                last = *parsed;
            }

            if (count < CAPACITY)
            {
                const dhcp_message::parse_result parsed = dhcp_message::parse(message);

                CHECK(parsed.has_value());

                if (parsed)
                {
                    messages[count] = *parsed;
                }

                sources[count] = endpoints.source_;
                destinations[count] = endpoints.destination_;
            }

            count++;
        }

        minstd::simple_result send_arp_probe(ipv4_address address) override
        {
            if (refuse_probes)
            {
                return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
            }

            probes_sent++;
            probed = address;

            return {};
        }

        void send_arp_announcement(ipv4_address address) override
        {
            announcements_sent++;
            announced = address;
        }

        const dhcp_message &Last() const
        {
            return last;
        }

        bool refuse_probes = false;            //  as an interface with its link down
        uint32_t probes_sent = 0;
        uint32_t announcements_sent = 0;
        ipv4_address probed;
        ipv4_address announced;
        uint32_t count = 0;
        dhcp_message last;
        minstd::array<dhcp_message, CAPACITY> messages;
        minstd::array<ipv4_address, CAPACITY> sources;
        minstd::array<ipv4_address, CAPACITY> destinations;
    };

    //  Records what the stack transmits, as network_stack_test.cpp's does.

    class FakeInterface : public network_interface
    {
    public:
        static constexpr uint32_t CAPACITY = 32;

        const minstd::string &name() const override
        {
            return name_;
        }

        mac_address address() const override
        {
            return HOST_MAC;
        }

        uint32_t mtu() const override
        {
            return 1500;
        }

        bool link_up() const override
        {
            return link_is_up;
        }

        uint32_t link_ups() const override
        {
            return link_up_count;
        }

        uint32_t link_up_count = 1;
        bool link_is_up = true;

        transmit_result transmit(const ethernet_frame &frame) override
        {
            if (count >= CAPACITY)
            {
                return minstd::unexpected(transmit_result_code::FULL);
            }

            frames[count++] = frame;

            return {};
        }

        receive_result receive() override
        {
            return minstd::unexpected(receive_result_code::EMPTY);
        }

        bool wait_for_activity(minstd::chrono::microseconds) override
        {
            return false;
        }

        void set_activity_listener(network_activity_listener &) override
        {
        }

        void clear_activity_listener() override
        {
        }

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

        minstd::array<ethernet_frame, CAPACITY> frames;
        uint32_t count = 0;
        uint32_t taken = 0;
        minstd::fixed_string<8> name_{"fake0"};
    };

    struct SentDatagram
    {
        mac_address destination_mac_;
        ipv4_address source_;
        ipv4_address destination_;
        minstd::optional<udp_datagram> udp_;
    };

    //  The UDP datagram in a frame the stack sent, its checksums checked, if it is one.

    minstd::optional<SentDatagram> ParseSentUdp(const ethernet_frame &frame)
    {
        const ethernet_header::parse_result ethernet = ethernet_header::parse(frame);

        if (!ethernet || (ethernet->ethertype() != ethernet_header::ETHERTYPE_IPV4) || (ethernet->source() != HOST_MAC))
        {
            return minstd::nullopt;
        }

        const ipv4_header::parse_result ip = ipv4_header::parse(frame);

        if (!ip)
        {
            return minstd::nullopt;
        }

        const udp_datagram::parse_result udp = udp_datagram::parse(*ip);

        if (!udp)
        {
            return minstd::nullopt;
        }

        return SentDatagram{ethernet->destination(), ip->source(), ip->destination(), *udp};
    }

    //  Where a UDP datagram's payload starts in a frame.

    constexpr size_t UDP_DATA_OFFSET = ethernet_header::SIZE + ipv4_header::SIZE + udp_datagram::HEADER_SIZE;

    const ipv4_endpoints SERVER_TO_HOST = {.source_ = SERVER, .destination_ = HOST};

    //  A UDP frame from the server's MAC.

    ethernet_frame UdpFrame(const mac_address &destination_mac, const ipv4_endpoints &endpoints, const udp_ports &ports, byte_view payload)
    {
        return udp_datagram_for(endpoints, 99, ports, payload).to_frame({.source_ = SERVER_MAC, .destination_ = destination_mac});
    }

    //  A frame of the server's asking for the host's MAC from 'sender'.

    ethernet_frame ArpRequestFrame(ipv4_address sender)
    {
        return arp_packet{arp_packet_test_access::REQUEST, {.sender_mac_address_ = SERVER_MAC, .sender_ip_address_ = sender, .target_mac_address_ = mac_address(), .target_ip_address_ = HOST}}.to_frame();
    }

    ethernet_frame DhcpFrame(const dhcp_message &reply, ipv4_address destination)
    {
        const mac_address mac = destination.is_broadcast() ? ETHERNET_BROADCAST : HOST_MAC;
        const dhcp_message::message_buffer bytes = reply.to_bytes();

        return UdpFrame(mac, {.source_ = SERVER, .destination_ = destination}, {.source_ = DHCP_SERVER_PORT, .destination_ = DHCP_CLIENT_PORT},
                        bytes.view());
    }

    //  An answer to a query for 'name' with id 'id': an A record, or a name error.

    dns_message DnsResponse(uint16_t id, minstd::string_view name, bool found, ipv4_address address, uint32_t ttl)
    {
        const dns_query::bytes_type query = dns_query{id, Name(name)}.to_bytes();
        dns_message message(query.view());
        const size_t question = message.length();

        message.set_be16(2, found ? 0x8180 : 0x8183);
        message.set_be16(6, found ? 1 : 0);

        if (!found)
        {
            return message;
        }

        message.set_be16(question, 0xC00C);
        message.set_be16(question + 2, 1);
        message.set_be16(question + 4, 1);
        message.set_be32(question + 6, ttl);
        message.set_be16(question + 10, 4);
        message.set_be32(question + 12, address.value());
        message.set_length(question + 16);

        return message;
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(UdpDatagramTests)
    {};
#pragma GCC diagnostic pop

    //  The UDP header and payload of a datagram.

    byte_view UdpBytes(const ipv4_datagram &datagram)
    {
        return datagram.bytes().subview(ipv4_header::SIZE);
    }

    //  'udp' parsed as an IPv4 packet from 'endpoints' would carry it.  The packet is built in 'frame', which the
    //      result points into.

    udp_datagram::parse_result ParseUdp(ethernet_frame &frame, byte_view udp, const ipv4_endpoints &endpoints,
                                        uint8_t protocol = ipv4_header::PROTOCOL_UDP)
    {
        frame = ipv4_datagram(protocol, endpoints, 1, {.data_ = udp}).to_frame({.source_ = HOST_MAC, .destination_ = SERVER_MAC});

        return udp_datagram::parse(ipv4_header::parse(frame).value());
    }

    const ipv4_endpoints HOST_TO_SERVER = {.source_ = HOST, .destination_ = SERVER};

    TEST(UdpDatagramTests, BuiltDatagramsParseBackWithTheirPorts)
    {
        minstd::array<uint8_t, 64> data{};

        for (size_t i = 0; i < sizeof(data); i++)
        {
            data[i] = static_cast<uint8_t>(i * 13);
        }

        for (size_t length = 0; length <= sizeof(data); length += 7)
        {
            const ipv4_datagram built = udp_datagram_for(HOST_TO_SERVER, 1, {.source_ = 49152, .destination_ = 7}, byte_view(data).first(length));

            CHECK_EQUAL(ipv4_header::SIZE + udp_datagram::HEADER_SIZE + length, built.length());

            const ethernet_frame frame = built.to_frame({.source_ = HOST_MAC, .destination_ = SERVER_MAC});
            const udp_datagram::parse_result datagram = udp_datagram::parse(ipv4_header::parse(frame).value());

            CHECK_TRUE(datagram.has_value());
            CHECK_EQUAL(49152, datagram->source_port());
            CHECK_EQUAL(7, datagram->destination_port());
            CHECK_EQUAL(length, datagram->payload().length());
            CHECK_TRUE(datagram->payload() == byte_view(data).first(length));
            CHECK_TRUE(datagram->payload() == frame.bytes().subview(UDP_DATA_OFFSET, length));
        }
    }

    TEST(UdpDatagramTests, AnEmptyPayloadIsJustTheHeader)
    {
        ethernet_frame frame;
        const ipv4_datagram built = udp_datagram_for(HOST_TO_SERVER, 1, {.source_ = 1000, .destination_ = 2000}, {});

        CHECK_EQUAL(ipv4_header::SIZE + udp_datagram::HEADER_SIZE, built.length());
        CHECK_TRUE(ParseUdp(frame, UdpBytes(built), HOST_TO_SERVER).has_value());
    }

    TEST(UdpDatagramTests, ChecksumCoversThePseudoHeader)
    {
        ethernet_frame frame;
        const minstd::array<uint8_t, 4> data = {1, 2, 3, 4};
        const ipv4_datagram built = udp_datagram_for(HOST_TO_SERVER, 1, {.source_ = 1000, .destination_ = 2000}, byte_view(data));
        byte_editor<udp_datagram::HEADER_SIZE + sizeof(data)> udp(UdpBytes(built));

        CHECK_TRUE(ParseUdp(frame, udp.bytes(), HOST_TO_SERVER).has_value());
        CHECK_PARSE_ERROR(udp_datagram::parse_result_code::BAD_CHECKSUM, ParseUdp(frame, udp.bytes(), {.source_ = OTHER, .destination_ = SERVER}));
        CHECK_PARSE_ERROR(udp_datagram::parse_result_code::BAD_CHECKSUM, ParseUdp(frame, udp.bytes(), {.source_ = HOST, .destination_ = OTHER}));

        udp.flip(udp_datagram::HEADER_SIZE, 0x01);
        CHECK_PARSE_ERROR(udp_datagram::parse_result_code::BAD_CHECKSUM, ParseUdp(frame, udp.bytes(), HOST_TO_SERVER));
    }

    TEST(UdpDatagramTests, AbsentChecksumIsAcceptedAndComputedZeroIsSentAsOnes)
    {
        ethernet_frame frame;
        const minstd::array<uint8_t, 2> zeros = {};
        byte_editor<udp_datagram::HEADER_SIZE + sizeof(zeros)> udp(UdpBytes(udp_datagram_for(HOST_TO_SERVER, 1, {.source_ = 1000, .destination_ = 2000}, byte_view(zeros))));

        udp.set_be16(6, 0);
        CHECK_TRUE(ParseUdp(frame, udp.bytes(), {.source_ = OTHER, .destination_ = OTHER}).has_value());

        bool found = false;

        for (uint32_t value = 0; (value <= 0xFFFF) && !found; value++)
        {
            byte_buffer<2> data;

            data.append_be16(static_cast<uint16_t>(value));

            const ipv4_datagram built = udp_datagram_for(HOST_TO_SERVER, 1, {.source_ = 1000, .destination_ = 2000}, data.view());

            found = (UdpBytes(built).be16(6) == 0xFFFF);

            if (found)
            {
                CHECK_TRUE(ParseUdp(frame, UdpBytes(built), HOST_TO_SERVER).has_value());
            }
        }

        CHECK_TRUE(found);
    }

    TEST(UdpDatagramTests, LengthFieldMustFitThePacket)
    {
        ethernet_frame frame;
        const minstd::array<uint8_t, 8> data = {};
        byte_editor<udp_datagram::HEADER_SIZE + sizeof(data)> udp(UdpBytes(udp_datagram_for(HOST_TO_SERVER, 1, {.source_ = 1, .destination_ = 2}, byte_view(data))));

        CHECK_PARSE_ERROR(udp_datagram::parse_result_code::TOO_SHORT, ParseUdp(frame, udp.bytes().first(udp_datagram::HEADER_SIZE - 1), HOST_TO_SERVER));
        CHECK_PARSE_ERROR(udp_datagram::parse_result_code::BAD_LENGTH, ParseUdp(frame, udp.bytes().first(udp.length() - 1), HOST_TO_SERVER));

        udp.set_be16(4, 7);
        udp.set_be16(6, 0);
        CHECK_PARSE_ERROR(udp_datagram::parse_result_code::BAD_LENGTH, ParseUdp(frame, udp.bytes(), HOST_TO_SERVER));

        //  Bytes past the length field are ignored.

        udp.set_bytes(0, UdpBytes(udp_datagram_for(HOST_TO_SERVER, 1, {.source_ = 1, .destination_ = 2}, byte_view(data).first(4))));

        const udp_datagram::parse_result datagram = ParseUdp(frame, udp.bytes(), HOST_TO_SERVER);

        CHECK_TRUE(datagram.has_value());
        CHECK_EQUAL(4, datagram->payload().length());
    }

    TEST(UdpDatagramTests, OnlyUdpPacketsAreParsed)
    {
        ethernet_frame frame;
        const ipv4_datagram built = udp_datagram_for(HOST_TO_SERVER, 1, {.source_ = 1, .destination_ = 2}, {});

        CHECK_PARSE_ERROR(udp_datagram::parse_result_code::NOT_UDP, ParseUdp(frame, UdpBytes(built), HOST_TO_SERVER, ipv4_header::PROTOCOL_ICMP));
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(DhcpMessageTests)
    {
        byte_editor<dhcp_message_test_access::MAX_SIZE> data;
    };
#pragma GCC diagnostic pop

    TEST(DhcpMessageTests, EveryOptionWrittenParsesBack)
    {
        dhcp_message reply = Reply(dhcp_message::message_type::ACK, 0x12345678);

        reply.flags_ = dhcp_message_test_access::FLAG_BROADCAST;
        reply.client_ip_address_ = OTHER;
        reply.requested_ip_address_ = HOST;
        reply.renewal_seconds_ = 1000;
        reply.rebinding_seconds_ = 2000;

        const dhcp_message::message_buffer bytes = reply.to_bytes();

        CHECK_TRUE(bytes.length() <= dhcp_message_test_access::MAX_SIZE);

        const dhcp_message::parse_result parsed = dhcp_message::parse(bytes.view());

        CHECK_TRUE(parsed.has_value());
        CHECK_EQUAL(dhcp_message_test_access::BOOTREPLY, parsed->op_);
        CHECK_EQUAL(0x12345678, parsed->xid_);
        CHECK_EQUAL(dhcp_message_test_access::FLAG_BROADCAST, parsed->flags_);
        CHECK_TRUE(parsed->client_ip_address_ == OTHER);
        CHECK_TRUE(parsed->your_address_ == HOST);
        CHECK_TRUE(parsed->client_hardware_ == HOST_MAC);
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::ACK), static_cast<int>(parsed->type_));
        CHECK_TRUE(parsed->server_identifier_ == SERVER);
        CHECK_TRUE(parsed->requested_ip_address_ == HOST);
        CHECK_TRUE(parsed->subnet_mask_ == MASK_24);
        CHECK_TRUE(parsed->router_ip_address_ == SERVER);
        CHECK_TRUE(parsed->dns_server_ip_address_ == SERVER);
        CHECK_EQUAL(3600, parsed->lease_seconds_);
        CHECK_EQUAL(1000, parsed->renewal_seconds_);
        CHECK_EQUAL(2000, parsed->rebinding_seconds_);
    }

    TEST(DhcpMessageTests, ClientMessagesAskForTheirParametersAndMeetBootpsMinimum)
    {
        dhcp_message discover;

        discover.op_ = dhcp_message_test_access::BOOTREQUEST;
        discover.client_hardware_ = HOST_MAC;
        discover.type_ = dhcp_message::message_type::DISCOVER;

        const dhcp_message::message_buffer bytes = discover.to_bytes();

        CHECK_EQUAL(300, bytes.length());

        const option_result parameters = FindOption(bytes.view(), dhcp_option::OPTION_PARAMETER_LIST);

        CHECK_TRUE(parameters.has_value());
        CHECK_EQUAL(6, parameters->length());

        const option_result identifier = FindOption(bytes.view(), dhcp_option::OPTION_CLIENT_IDENTIFIER);

        CHECK_TRUE(identifier.has_value());
        CHECK_EQUAL(7, identifier->length());
        CHECK_EQUAL(1, (*identifier)[0]);
        CHECK_TRUE(identifier->subview(1) == HOST_MAC.bytes());

        discover.type_ = dhcp_message::message_type::RELEASE;
        const dhcp_message::message_buffer release = discover.to_bytes();

        CHECK_FALSE(FindOption(release.view(), dhcp_option::OPTION_PARAMETER_LIST).has_value());
    }

    TEST(DhcpMessageTests, MalformedMessagesAreRefused)
    {
        const dhcp_message::message_buffer offer = Reply(dhcp_message::message_type::OFFER, 1).to_bytes();

        data = byte_editor<dhcp_message_test_access::MAX_SIZE>(offer.view());

        const size_t length = data.length();

        auto parse = [&](size_t cut)
        { return dhcp_message::parse(data.bytes().first(cut)); };

        CHECK_PARSE_ERROR(dhcp_message::parse_result_code::TOO_SHORT, parse(dhcp_message_test_access::MIN_SIZE - 1));

        data.flip(dhcp_message_test_access::FIXED_SIZE, 0xFF);
        CHECK_PARSE_ERROR(dhcp_message::parse_result_code::NO_MAGIC_COOKIE, parse(length));
        data.flip(dhcp_message_test_access::FIXED_SIZE, 0xFF);

        data.set(1, 6);
        CHECK_PARSE_ERROR(dhcp_message::parse_result_code::NOT_ETHERNET, parse(length));
        data.set(1, 1);

        data.set(2, 8);
        CHECK_PARSE_ERROR(dhcp_message::parse_result_code::NOT_ETHERNET, parse(length));
        data.set(2, 6);

        CHECK_TRUE(parse(length).has_value());

        //  The message type is the first option: an option running past the end, and a missing or impossible type.

        CHECK_PARSE_ERROR(dhcp_message::parse_result_code::OPTION_OVERRUN, parse(dhcp_message_test_access::MIN_SIZE + 2));

        data.set(dhcp_message_test_access::MIN_SIZE + 2, 0);
        CHECK_PARSE_ERROR(dhcp_message::parse_result_code::NO_MESSAGE_TYPE, parse(length));
        data.set(dhcp_message_test_access::MIN_SIZE + 2, 9);
        CHECK_PARSE_ERROR(dhcp_message::parse_result_code::NO_MESSAGE_TYPE, parse(length));

        data.set(dhcp_message_test_access::MIN_SIZE, static_cast<uint8_t>(dhcp_option::OPTION_END));
        CHECK_PARSE_ERROR(dhcp_message::parse_result_code::NO_MESSAGE_TYPE, parse(length));
    }

    TEST(DhcpMessageTests, FirstInstanceOfAnOptionCounts)
    {
        const dhcp_message::message_buffer ack = Reply(dhcp_message::message_type::ACK, 1).to_bytes();

        data = byte_editor<dhcp_message_test_access::MAX_SIZE>(ack.view());

        CHECK_TRUE(FindOption(data.bytes(), dhcp_option::OPTION_ROUTER).has_value());

        //  A second router option, past the first, before the end.

        size_t end = data.length() - 1;

        while (data[end] != static_cast<uint8_t>(dhcp_option::OPTION_END))
        {
            end--;
        }

        data.set(end, static_cast<uint8_t>(dhcp_option::OPTION_ROUTER));
        data.set(end + 1, 4);
        data.set_be32(end + 2, OTHER.value());
        data.set(end + 6, static_cast<uint8_t>(dhcp_option::OPTION_END));

        const dhcp_message::parse_result parsed = dhcp_message::parse(data.bytes().first(end + 7));

        CHECK_TRUE(parsed.has_value());
        CHECK_TRUE(parsed->router_ip_address_ == SERVER);
    }

    TEST(DhcpMessageTests, AnOptionOfTheWrongLengthIsPassedOverForTheNextInstance)
    {
        const dhcp_message::message_buffer reply = Reply(dhcp_message::message_type::ACK, 1).to_bytes();
        byte_buffer<dhcp_message_test_access::MAX_SIZE> message(reply.view().first(dhcp_message_test_access::MIN_SIZE));

        const auto append = [&](dhcp_option option, uint8_t length, uint32_t value)
        {
            message.append(static_cast<uint8_t>(option));
            message.append(length);
            message.append_be32(value);
            message.append_zeros(length - 4);
        };

        message.append(static_cast<uint8_t>(dhcp_option::OPTION_MESSAGE_TYPE));
        message.append(1);
        message.append(static_cast<uint8_t>(dhcp_message::message_type::ACK));

        //  Each too long by one, then right, then right again.  A list's first address counts.

        for (const dhcp_option option : {dhcp_option::OPTION_SUBNET_MASK, dhcp_option::OPTION_ROUTER, dhcp_option::OPTION_DNS_SERVER,
                                         dhcp_option::OPTION_SERVER_IDENTIFIER, dhcp_option::OPTION_REQUESTED_ADDRESS, dhcp_option::OPTION_LEASE_TIME,
                                         dhcp_option::OPTION_RENEWAL_TIME, dhcp_option::OPTION_REBINDING_TIME})
        {
            const bool is_list = (option == dhcp_option::OPTION_ROUTER) || (option == dhcp_option::OPTION_DNS_SERVER);
            const uint32_t code = static_cast<uint32_t>(option);

            append(option, 5, 1000 + code);
            append(option, is_list ? 8 : 4, 2000 + code);
            append(option, 4, 3000 + code);
        }

        message.append(static_cast<uint8_t>(dhcp_option::OPTION_END));

        const dhcp_message::parse_result parsed = dhcp_message::parse(message.view());

        CHECK_TRUE(parsed.has_value());

        const auto right = [](dhcp_option option)
        { return 2000 + static_cast<uint32_t>(option); };

        CHECK_EQUAL(right(dhcp_option::OPTION_SUBNET_MASK), parsed->subnet_mask_.value());
        CHECK_EQUAL(right(dhcp_option::OPTION_ROUTER), parsed->router_ip_address_.value());
        CHECK_EQUAL(right(dhcp_option::OPTION_DNS_SERVER), parsed->dns_server_ip_address_.value());
        CHECK_EQUAL(right(dhcp_option::OPTION_SERVER_IDENTIFIER), parsed->server_identifier_.value());
        CHECK_EQUAL(right(dhcp_option::OPTION_REQUESTED_ADDRESS), parsed->requested_ip_address_.value());
        CHECK_EQUAL(right(dhcp_option::OPTION_LEASE_TIME), parsed->lease_seconds_);
        CHECK_EQUAL(right(dhcp_option::OPTION_RENEWAL_TIME), parsed->renewal_seconds_);
        CHECK_EQUAL(right(dhcp_option::OPTION_REBINDING_TIME), parsed->rebinding_seconds_);
    }

    TEST(DhcpMessageTests, PrefixLengthComesOnlyFromContiguousMasks)
    {
        CHECK_EQUAL(8, prefix_length_of(ipv4_address(255, 0, 0, 0)));
        CHECK_EQUAL(20, prefix_length_of(ipv4_address(255, 255, 240, 0)));
        CHECK_EQUAL(24, prefix_length_of(MASK_24));
        CHECK_EQUAL(30, prefix_length_of(ipv4_address(255, 255, 255, 252)));
        CHECK_EQUAL(31, prefix_length_of(ipv4_address(255, 255, 255, 254)));
        CHECK_EQUAL(32, prefix_length_of(ipv4_address::broadcast()));
        CHECK_EQUAL(0, prefix_length_of(ipv4_address()));
        CHECK_EQUAL(0, prefix_length_of(ipv4_address(255, 0, 255, 0)));
    }

    TEST(DhcpMessageTests, MutatedMessagesNeverReadPastTheirEnd)
    {
        const dhcp_message::message_buffer original = Reply(dhcp_message::message_type::ACK, 7).to_bytes();
        const size_t length = original.length();

        for (uint32_t round = 0; round < 5000; round++)
        {
            byte_editor<dhcp_message_test_access::MAX_SIZE> mutated(original.view());

            for (uint32_t flips = 1 + NextRandom() % 8; flips > 0; flips--)
            {
                const size_t at = dhcp_message_test_access::MIN_SIZE + NextRandom() % (length - dhcp_message_test_access::MIN_SIZE);

                mutated.set(at, static_cast<uint8_t>(NextRandom()));
            }

            const size_t cut = dhcp_message_test_access::MIN_SIZE + NextRandom() % (length - dhcp_message_test_access::MIN_SIZE + 1);

            (void)dhcp_message::parse(mutated.bytes().first(cut));
        }
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    //  The value of the first instance of option 'code' in a message's options; empty if it has none.

    byte_view OptionIn(byte_view message, dhcp_option option)
    {
        for (size_t offset = dhcp_message_test_access::MIN_SIZE; offset + 1 < message.length();)
        {
            const dhcp_option found = static_cast<dhcp_option>(message[offset]);

            if (found == dhcp_option::OPTION_END)
            {
                break;
            }

            if (found == dhcp_option::OPTION_PAD)
            {
                offset++;
                continue;
            }

            if (found == option)
            {
                return message.subview(offset + 2, message[offset + 1]);
            }

            offset += 2 + message[offset + 1];
        }

        return byte_view();
    }

    TEST(DhcpMessageTests, EveryMessageAClientSendsCarriesTheSameClientIdentifier)
    {
        const minstd::array<uint8_t, 6> expected_parameters = {
            static_cast<uint8_t>(dhcp_option::OPTION_SUBNET_MASK),
            static_cast<uint8_t>(dhcp_option::OPTION_ROUTER),
            static_cast<uint8_t>(dhcp_option::OPTION_DNS_SERVER),
            static_cast<uint8_t>(dhcp_option::OPTION_LEASE_TIME),
            static_cast<uint8_t>(dhcp_option::OPTION_RENEWAL_TIME),
            static_cast<uint8_t>(dhcp_option::OPTION_REBINDING_TIME),
        };
        const minstd::array<uint8_t, 7> expected = {1, 0x02, 0x54, 0x4E, 0x00, 0x00, 0x01};

        CHECK_TRUE(mac_address(byte_view(expected).subview(1)) == HOST_MAC);

        for (const dhcp_message::message_type type : {dhcp_message::message_type::DISCOVER, dhcp_message::message_type::REQUEST,
                                                      dhcp_message::message_type::DECLINE, dhcp_message::message_type::RELEASE})
        {
            const dhcp_message message = {.op_ = dhcp_message_test_access::BOOTREQUEST, .xid_ = 1, .client_hardware_ = HOST_MAC, .type_ = type};
            const dhcp_message::message_buffer bytes = message.to_bytes();
            const bool asks_for_parameters = (type == dhcp_message::message_type::DISCOVER) || (type == dhcp_message::message_type::REQUEST);

            CHECK_TRUE(OptionIn(bytes.view(), dhcp_option::OPTION_CLIENT_IDENTIFIER) == byte_view(expected));
            const byte_view parameters = OptionIn(bytes.view(), dhcp_option::OPTION_PARAMETER_LIST);
            CHECK_EQUAL(asks_for_parameters, !parameters.empty());
            CHECK_TRUE(!asks_for_parameters || (parameters == byte_view(expected_parameters)));
        }

        const dhcp_message::message_buffer reply = Reply(dhcp_message::message_type::ACK, 1).to_bytes();

        CHECK_TRUE(OptionIn(reply.view(), dhcp_option::OPTION_CLIENT_IDENTIFIER).empty());
    }

    TEST_GROUP(DhcpClientTests)
    {
        const secure_random random{test_key(), secure_random::purpose::LOCAL_NETWORK};
        dhcp_client client;
        RecordingSender sender;

        //  Polls through the address check begun at 'from', at each deadline, to LEASED; the time it came.

        uint64_t Checked(uint64_t from)
        {
            while (client.state() == State::CHECKING)
            {
                const uint64_t at = client.next_deadline();

                CHECK(at <= from + address_claim_test_access::MAX_CHECK_MS);

                if (client.poll(at, sender) == Event::LEASED)
                {
                    return at;
                }
            }

            FAIL("the check ended without a lease");
            return 0;
        }

        //  Through DISCOVER, OFFER and REQUEST to the ACK at 'now'.

        void Acknowledged(uint64_t now, uint32_t seconds = 3600)
        {
            client.start(HOST_MAC, random, now, sender);
            client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), now, sender);
            CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_, HOST, seconds), now, sender)));
            CHECK_EQUAL(static_cast<int>(State::CHECKING), static_cast<int>(client.state()));
        }

        //  Polls through a re-check begun at 'from', at each deadline, until it ends; what ended it.

        Event Resumed(uint64_t from)
        {
            Event event = Event::NONE;

            while ((event == Event::NONE) && (client.state() == State::CHECKING))
            {
                const uint64_t at = client.next_deadline();

                CHECK(at <= from + address_claim_test_access::MAX_CHECK_MS);
                event = client.poll(at, sender);
            }

            return event;
        }

        //  To BOUND with a lease of 'seconds' acknowledged at 'now', its announcements made; the time it bound.

        uint64_t Lease(uint64_t now, uint32_t seconds = 3600)
        {
            Acknowledged(now, seconds);

            const uint64_t bound = Checked(now);

            client.poll(bound + address_claim_test_access::ANNOUNCE_INTERVAL_MS, sender);

            return bound;
        }
    };
#pragma GCC diagnostic pop

    TEST(DhcpClientTests, DiscoverOfferRequestAckLeasesTheAddress)
    {
        client.start(HOST_MAC, random, 1000, sender);

        CHECK_EQUAL(1, sender.count);
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DISCOVER), static_cast<int>(sender.messages[0].type_));
        CHECK_EQUAL(dhcp_message_test_access::BOOTREQUEST, sender.messages[0].op_);
        CHECK_EQUAL(dhcp_message_test_access::FLAG_BROADCAST, sender.messages[0].flags_);
        CHECK_TRUE(sender.messages[0].client_hardware_ == HOST_MAC);
        CHECK_TRUE(sender.sources[0].is_unspecified());
        CHECK_TRUE(sender.destinations[0].is_broadcast());

        const uint32_t xid = sender.messages[0].xid_;

        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(Reply(dhcp_message::message_type::OFFER, xid), 1100, sender)));
        CHECK_EQUAL(static_cast<int>(State::REQUESTING), static_cast<int>(client.state()));
        CHECK_EQUAL(2, sender.count);
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::REQUEST), static_cast<int>(sender.messages[1].type_));
        CHECK_EQUAL(xid, sender.messages[1].xid_);
        CHECK_TRUE(sender.messages[1].requested_ip_address_ == HOST);
        CHECK_TRUE(sender.messages[1].server_identifier_ == SERVER);
        CHECK_TRUE(sender.messages[1].client_ip_address_.is_unspecified());
        CHECK_TRUE(sender.destinations[1].is_broadcast());

        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(Reply(dhcp_message::message_type::ACK, xid), 1200, sender)));
        CHECK_EQUAL(static_cast<int>(State::CHECKING), static_cast<int>(client.state()));

        const uint64_t bound = Checked(1200);

        CHECK_EQUAL(static_cast<int>(State::BOUND), static_cast<int>(client.state()));
        client.poll(bound + address_claim_test_access::ANNOUNCE_INTERVAL_MS, sender);

        const dhcp_client::lease &lease = client.current_lease();

        CHECK_TRUE(lease.ip_address_ == HOST);
        CHECK_EQUAL(24, lease.prefix_length_);
        CHECK_TRUE(lease.gateway_ip_address_ == SERVER);
        CHECK_TRUE(lease.dns_server_ip_address_ == SERVER);
        CHECK_TRUE(lease.server_ == SERVER);
        CHECK_EQUAL(1100 + 1800000, lease.renew_ms_);
        CHECK_EQUAL(1100 + 3150000, lease.rebind_ms_);
        CHECK_EQUAL(1100 + 3600000, lease.expires_ms_);
        CHECK_EQUAL(lease.renew_ms_, client.next_deadline());
        CHECK_EQUAL(1, client.counts().leases_);
    }

    TEST(DhcpClientTests, DiscoverRetriesBackOffToSixtyFourSecondsWithJitter)
    {
        client.start(HOST_MAC, random, 0, sender);

        uint64_t now = 0;
        const minstd::array<uint64_t, 7> base = {4000, 8000, 16000, 32000, 64000, 64000, 64000};

        for (uint64_t expected : base)
        {
            const uint64_t deadline = client.next_deadline();

            CHECK_TRUE(deadline >= now + expected - dhcp_client_test_access::RETRY_JITTER_MS);
            CHECK_TRUE(deadline <= now + expected + dhcp_client_test_access::RETRY_JITTER_MS);

            const uint32_t sent = sender.count;

            client.poll(deadline - 1, sender);
            CHECK_EQUAL(sent, sender.count);

            now = deadline;
            client.poll(now, sender);
            CHECK_EQUAL(sent + 1, sender.count);
            CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DISCOVER), static_cast<int>(sender.Last().type_));
        }

        CHECK_EQUAL(8, client.counts().discovers_);
    }

    TEST(DhcpClientTests, RepliesToAnotherClientOrTransactionAreIgnored)
    {
        client.start(HOST_MAC, random, 0, sender);

        const uint32_t xid = sender.Last().xid_;
        dhcp_message wrong_xid = Reply(dhcp_message::message_type::OFFER, xid + 1);
        dhcp_message wrong_client = Reply(dhcp_message::message_type::OFFER, xid);
        dhcp_message request = Reply(dhcp_message::message_type::OFFER, xid);
        dhcp_message no_server = Reply(dhcp_message::message_type::OFFER, xid);
        dhcp_message broadcast_offer = Reply(dhcp_message::message_type::OFFER, xid, ipv4_address::broadcast());

        wrong_client.client_hardware_ = SERVER_MAC;
        request.op_ = dhcp_message_test_access::BOOTREQUEST;
        no_server.server_identifier_ = ipv4_address();

        const dhcp_message *ignored[] = {&wrong_xid, &wrong_client, &request, &no_server, &broadcast_offer};

        for (const dhcp_message *message : ignored)
        {
            CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(*message, 10, sender)));
        }

        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
        CHECK_EQUAL(1, sender.count);
        CHECK_EQUAL(5, client.counts().ignored_);

        //  An ACK while selecting is ignored too.

        client.input(Reply(dhcp_message::message_type::ACK, xid), 10, sender);
        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
    }

    TEST(DhcpClientTests, RequestingStartsOverOnNakOrAfterFourRequests)
    {
        client.start(HOST_MAC, random, 0, sender);
        client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), 0, sender);

        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(Reply(dhcp_message::message_type::NAK, sender.Last().xid_), 5, sender)));
        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DISCOVER), static_cast<int>(sender.Last().type_));
        CHECK_EQUAL(1, client.counts().naks_);

        client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), 10, sender);

        uint32_t requests = 1;

        while (client.state() == State::REQUESTING)
        {
            client.poll(client.next_deadline(), sender);

            if (sender.Last().type_ == dhcp_message::message_type::REQUEST)
            {
                requests++;
            }
        }

        CHECK_EQUAL(dhcp_client_test_access::MAX_REQUESTS, requests);
        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DISCOVER), static_cast<int>(sender.Last().type_));
    }

    TEST(DhcpMessageTests, TheSecsFieldIsWrittenAndParsedBack)
    {
        const dhcp_message message = {.op_ = dhcp_message_test_access::BOOTREQUEST, .xid_ = 1, .seconds_ = 0x1234, .client_hardware_ = HOST_MAC,
                                      .type_ = dhcp_message::message_type::DISCOVER};
        const dhcp_message::message_buffer bytes = message.to_bytes();

        CHECK_EQUAL(0x1234, bytes.view().be16(8));
        CHECK_EQUAL(0x1234, dhcp_message::parse(bytes.view())->seconds_);
    }

    TEST(DhcpClientTests, SecsCountsFromTheStartOfEachProcessAndARequestRepeatsItsDiscovers)
    {
        client.start(HOST_MAC, random, 1000, sender);
        CHECK_EQUAL(0, sender.Last().seconds_);

        const uint64_t retried = client.next_deadline();

        client.poll(retried, sender);

        const uint16_t discover_seconds = static_cast<uint16_t>((retried - 1000) / 1000);

        CHECK(discover_seconds > 0);
        CHECK_EQUAL(discover_seconds, sender.Last().seconds_);

        //  Relays must see the DISCOVER's value again (RFC 2131 3.1), however late the OFFER and however many retries.

        client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), retried + 2500, sender);
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::REQUEST), static_cast<int>(sender.Last().type_));
        CHECK_EQUAL(discover_seconds, sender.Last().seconds_);

        const uint64_t resent = client.next_deadline();

        client.poll(resent, sender);
        CHECK_EQUAL(discover_seconds, sender.Last().seconds_);

        client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_), resent + 10, sender);

        const uint64_t bound = Checked(resent + 10);

        client.poll(bound + address_claim_test_access::ANNOUNCE_INTERVAL_MS, sender);

        //  A renewal is a new process, and rebinding carries it on.

        const dhcp_client::lease lease = client.current_lease();

        client.poll(lease.renew_ms_, sender);
        CHECK_EQUAL(0, sender.Last().seconds_);

        const uint64_t again = client.next_deadline();

        client.poll(again, sender);
        CHECK_EQUAL((again - lease.renew_ms_) / 1000, sender.Last().seconds_);

        client.poll(lease.rebind_ms_, sender);
        CHECK_EQUAL(static_cast<int>(State::REBINDING), static_cast<int>(client.state()));
        CHECK_EQUAL((lease.rebind_ms_ - lease.renew_ms_) / 1000, sender.Last().seconds_);

        client.release(sender);
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::RELEASE), static_cast<int>(sender.Last().type_));
        CHECK_EQUAL(0, sender.Last().seconds_);
    }

    TEST(DhcpClientTests, SecsStopsAtItsLargestValue)
    {
        Acknowledged(0, 1000000);

        const uint64_t bound = Checked(0);

        client.poll(bound + address_claim_test_access::ANNOUNCE_INTERVAL_MS, sender);

        const dhcp_client::lease lease = client.current_lease();

        client.poll(lease.renew_ms_, sender);
        client.poll(lease.rebind_ms_, sender);
        CHECK_EQUAL(0xFFFF, sender.Last().seconds_);
    }

    TEST(DhcpClientTests, ADeclineCarriesNoSecsAndTheProcessCountsAfreshFromItsWait)
    {
        Acknowledged(0);
        client.input(ArpFrom(INTRUDER_MAC, HOST, HOST), 5000, sender);
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DECLINE), static_cast<int>(sender.Last().type_));
        CHECK_EQUAL(0, sender.Last().seconds_);

        client.poll(client.next_deadline(), sender);
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DISCOVER), static_cast<int>(sender.Last().type_));
        CHECK_EQUAL(0, sender.Last().seconds_);
    }

    TEST(DhcpClientTests, ALeaseCountsFromTheFirstRequestOfItsTransaction)
    {
        client.start(HOST_MAC, random, 0, sender);
        client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), 1000, sender);

        const uint64_t resent = client.next_deadline();

        client.poll(resent, sender);
        client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_), resent + 50, sender);

        const uint64_t bound = Checked(resent + 50);

        client.poll(bound + address_claim_test_access::ANNOUNCE_INTERVAL_MS, sender);

        const dhcp_client::lease first = client.current_lease();

        CHECK_EQUAL(1000, first.acquired_ms_);
        CHECK_EQUAL(1000 + 1800000, first.renew_ms_);
        CHECK_EQUAL(1000 + 3150000, first.rebind_ms_);
        CHECK_EQUAL(1000 + 3600000, first.expires_ms_);

        //  So does a renewal answered only after it was sent again.

        client.poll(first.renew_ms_, sender);
        client.poll(client.next_deadline(), sender);
        CHECK_EQUAL(static_cast<int>(Event::RENEWED),
                    static_cast<int>(client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_), first.renew_ms_ + 700000, sender)));
        CHECK_EQUAL(first.renew_ms_ + 1800000, client.current_lease().renew_ms_);
        CHECK_EQUAL(first.renew_ms_ + 3600000, client.current_lease().expires_ms_);
    }

    TEST(DhcpClientTests, RenewsWithTheServerAtT1AndRebindsByBroadcastAtT2)
    {
        Lease(0);

        const dhcp_client::lease lease = client.current_lease();

        client.poll(lease.renew_ms_, sender);
        CHECK_EQUAL(static_cast<int>(State::RENEWING), static_cast<int>(client.state()));
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::REQUEST), static_cast<int>(sender.Last().type_));
        CHECK_TRUE(sender.Last().client_ip_address_ == HOST);
        CHECK_TRUE(sender.Last().requested_ip_address_.is_unspecified());
        CHECK_TRUE(sender.Last().server_identifier_.is_unspecified());
        CHECK_EQUAL(0, sender.Last().flags_);
        CHECK_TRUE(sender.sources[sender.count - 1] == HOST);
        CHECK_TRUE(sender.destinations[sender.count - 1] == SERVER);

        //  Half the 1,350 s left to T2.

        CHECK_EQUAL(lease.renew_ms_ + 675000, client.next_deadline());

        client.poll(lease.rebind_ms_, sender);
        CHECK_EQUAL(static_cast<int>(State::REBINDING), static_cast<int>(client.state()));
        CHECK_TRUE(sender.destinations[sender.count - 1].is_broadcast());
        CHECK_TRUE(sender.sources[sender.count - 1] == HOST);

        const uint32_t xid = sender.Last().xid_;

        CHECK_EQUAL(static_cast<int>(Event::RENEWED), static_cast<int>(client.input(Reply(dhcp_message::message_type::ACK, xid), lease.rebind_ms_ + 10, sender)));
        CHECK_EQUAL(static_cast<int>(State::BOUND), static_cast<int>(client.state()));
        CHECK_EQUAL(lease.rebind_ms_ + 1800000, client.current_lease().renew_ms_);
        CHECK_EQUAL(1, client.counts().renewals_);
    }

    TEST(DhcpClientTests, RenewalRetriesNoMoreThanOnceAMinute)
    {
        Lease(0, 100);

        //  T1 50 s, T2 87.5 s: half the 37.5 s left is under a minute, so the next try is at T2.

        client.poll(50000, sender);
        CHECK_EQUAL(87500, client.next_deadline());

        client.poll(87500, sender);
        CHECK_EQUAL(static_cast<int>(State::REBINDING), static_cast<int>(client.state()));
        CHECK_EQUAL(100000, client.next_deadline());
    }

    TEST(DhcpClientTests, ExpiryAndNakLoseTheLeaseAndStartOver)
    {
        Lease(0, 100);

        client.poll(50000, sender);
        client.poll(87500, sender);

        CHECK_EQUAL(static_cast<int>(Event::LOST), static_cast<int>(client.poll(100000, sender)));
        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
        CHECK_TRUE(client.current_lease().ip_address_.is_unspecified());
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DISCOVER), static_cast<int>(sender.Last().type_));

        Lease(200000, 100);
        client.poll(250000, sender);

        CHECK_EQUAL(static_cast<int>(Event::LOST), static_cast<int>(client.input(Reply(dhcp_message::message_type::NAK, sender.Last().xid_), 250010, sender)));
        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
        CHECK_EQUAL(1, client.counts().losses_);
    }

    TEST(DhcpClientTests, ARenewalToAnotherAddressChecksItWhileTheOldOneStaysInUse)
    {
        Lease(0);

        const uint64_t renew = client.current_lease().renew_ms_;
        const uint32_t probes = sender.probes_sent;

        client.poll(renew, sender);
        CHECK_EQUAL(static_cast<int>(Event::NONE),
                    static_cast<int>(client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_, OTHER), renew + 10, sender)));
        CHECK_EQUAL(static_cast<int>(State::CHECKING), static_cast<int>(client.state()));
        CHECK_TRUE(client.has_lease());
        CHECK_TRUE(client.current_lease().ip_address_ == HOST);

        //  The old address is still defended meanwhile.

        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(ArpFrom(INTRUDER_MAC, HOST, HOST), renew + 20, sender)));
        CHECK_EQUAL(1, client.counts().defenses_);
        CHECK_TRUE(sender.announced == HOST);

        const uint64_t moved = Checked(renew + 10);

        CHECK_EQUAL(probes + address_claim_test_access::PROBE_NUM, sender.probes_sent);
        CHECK_TRUE(sender.probed == OTHER);
        CHECK_TRUE(sender.announced == OTHER);
        CHECK_TRUE(client.current_lease().ip_address_ == OTHER);
        CHECK_EQUAL(renew + 1800000, client.current_lease().renew_ms_);
        CHECK_EQUAL(2, client.counts().leases_);
        CHECK_EQUAL(0, client.counts().renewals_);

        //  The defence of the old address doesn't count against the new one.

        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(ArpFrom(INTRUDER_MAC, OTHER, OTHER), moved + 1, sender)));
        CHECK_EQUAL(2, client.counts().defenses_);
        CHECK_EQUAL(static_cast<int>(State::BOUND), static_cast<int>(client.state()));
    }

    TEST(DhcpClientTests, ARenewalToATakenAddressDeclinesItAndLosesTheOldOne)
    {
        Lease(0);

        const uint64_t renew = client.current_lease().renew_ms_;

        client.poll(renew, sender);
        client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_, OTHER), renew, sender);
        client.poll(client.next_deadline(), sender);

        CHECK_EQUAL(static_cast<int>(Event::LOST),
                    static_cast<int>(client.input(ArpFrom(INTRUDER_MAC, OTHER, SERVER, arp_packet_test_access::REPLY), renew + 1500, sender)));
        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
        CHECK_FALSE(client.has_lease());
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DECLINE), static_cast<int>(sender.Last().type_));
        CHECK_TRUE(sender.Last().requested_ip_address_ == OTHER);
        CHECK_EQUAL(1, client.counts().declines_);
        CHECK_EQUAL(1, client.counts().losses_);
    }

    TEST(DhcpClientTests, AnOldAddressThatExpiresDuringTheCheckIsLostBeforeTheNewOneIsLeased)
    {
        Lease(0, 100);
        client.poll(50000, sender);
        client.poll(87500, sender);
        CHECK_EQUAL(static_cast<int>(State::REBINDING), static_cast<int>(client.state()));

        client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_, OTHER), 99000, sender);
        CHECK(client.next_deadline() <= 100000);

        while (client.next_deadline() < 100000)
        {
            client.poll(client.next_deadline(), sender);
        }

        CHECK_EQUAL(static_cast<int>(Event::LOST), static_cast<int>(client.poll(100000, sender)));
        CHECK_FALSE(client.has_lease());
        CHECK_EQUAL(static_cast<int>(State::CHECKING), static_cast<int>(client.state()));
        CHECK_EQUAL(1, client.counts().losses_);

        Checked(99000);
        CHECK_TRUE(client.current_lease().ip_address_ == OTHER);
    }

    TEST(DhcpClientTests, ServerTimesAreUsedOnlyWhenConsistent)
    {
        client.start(HOST_MAC, random, 0, sender);
        client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), 0, sender);

        dhcp_message ack = Reply(dhcp_message::message_type::ACK, sender.Last().xid_, HOST, 1000);

        ack.renewal_seconds_ = 100;
        ack.rebinding_seconds_ = 200;
        client.input(ack, 0, sender);
        Checked(0);
        CHECK_EQUAL(100000, client.current_lease().renew_ms_);
        CHECK_EQUAL(200000, client.current_lease().rebind_ms_);

        client.start(HOST_MAC, random, 0, sender);
        client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), 0, sender);

        ack = Reply(dhcp_message::message_type::ACK, sender.Last().xid_, HOST, 1000);
        ack.renewal_seconds_ = 300;
        ack.rebinding_seconds_ = 200;
        client.input(ack, 0, sender);
        Checked(0);
        CHECK_EQUAL(500000, client.current_lease().renew_ms_);
        CHECK_EQUAL(875000, client.current_lease().rebind_ms_);
    }

    TEST(DhcpClientTests, ASlash31Or32LeaseKeepsItsMaskAndGateway)
    {
        const struct
        {
            ipv4_address mask_;
            ipv4_address router_ip_address_;
            uint32_t prefix_;
        } leases[] = {{ipv4_address(255, 255, 255, 254), ipv4_address(10, 0, 2, 14), 31}, {ipv4_address::broadcast(), SERVER, 32}};

        for (const auto &leased : leases)
        {
            client.start(HOST_MAC, random, 0, sender);
            client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), 0, sender);

            dhcp_message ack = Reply(dhcp_message::message_type::ACK, sender.Last().xid_);

            ack.subnet_mask_ = leased.mask_;
            ack.router_ip_address_ = leased.router_ip_address_;
            client.input(ack, 0, sender);
            Checked(0);

            CHECK_EQUAL(leased.prefix_, client.current_lease().prefix_length_);
            CHECK_TRUE(client.current_lease().gateway_ip_address_ == leased.router_ip_address_);
        }

        //  A /31's gateway is the other end, nothing else.

        client.start(HOST_MAC, random, 0, sender);
        client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), 0, sender);

        dhcp_message ack = Reply(dhcp_message::message_type::ACK, sender.Last().xid_);

        ack.subnet_mask_ = ipv4_address(255, 255, 255, 254);
        client.input(ack, 0, sender);
        Checked(0);
        CHECK_TRUE(client.current_lease().gateway_ip_address_.is_unspecified());
    }

    TEST(DhcpClientTests, InfiniteLeaseHasNoDeadline)
    {
        Lease(0, dhcp_message_test_access::INFINITE_LEASE);

        CHECK_EQUAL(dhcp_client_test_access::NO_DEADLINE, client.next_deadline());
        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.poll(1000000000000ULL, sender)));
        CHECK_EQUAL(static_cast<int>(State::BOUND), static_cast<int>(client.state()));
    }

    TEST(DhcpClientTests, OffersOfAnAddressNoHostCanHaveAreIgnored)
    {
        client.start(HOST_MAC, random, 0, sender);

        for (const ipv4_address &address : {ipv4_address(0, 1, 2, 3), ipv4_address(127, 0, 0, 1), ipv4_address(240, 0, 0, 1)})
        {
            client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_, address), 0, sender);
            CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
        }
    }

    TEST(DhcpClientTests, UnusableAcksAreIgnoredAndBadOptionsDropped)
    {
        client.start(HOST_MAC, random, 0, sender);
        client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), 0, sender);

        const uint32_t xid = sender.Last().xid_;
        dhcp_message no_lease = Reply(dhcp_message::message_type::ACK, xid);

        no_lease.lease_seconds_ = 0;
        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(no_lease, 0, sender)));
        CHECK_EQUAL(static_cast<int>(State::REQUESTING), static_cast<int>(client.state()));

        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(Reply(dhcp_message::message_type::ACK, xid, OTHER), 0, sender)));

        //  A router off the subnet and a DNS server on its broadcast are dropped; no mask means the classful one.

        dhcp_message ack = Reply(dhcp_message::message_type::ACK, xid);

        ack.router_ip_address_ = ipv4_address(192, 168, 1, 1);
        ack.dns_server_ip_address_ = ipv4_address(10, 255, 255, 255);
        ack.subnet_mask_ = ipv4_address();
        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(ack, 0, sender)));
        CHECK_EQUAL(static_cast<int>(State::CHECKING), static_cast<int>(client.state()));
        Checked(0);
        CHECK_TRUE(client.current_lease().gateway_ip_address_.is_unspecified());
        CHECK_TRUE(client.current_lease().dns_server_ip_address_.is_unspecified());
        CHECK_EQUAL(8, client.current_lease().prefix_length_);
    }

    TEST(DhcpClientTests, AnAcknowledgedAddressIsProbedThenAnnounced)
    {
        Acknowledged(0);

        const uint32_t sent = sender.count;
        minstd::array<uint64_t, address_claim_test_access::PROBE_NUM> probe_times{};
        uint64_t at = 0;

        CHECK(client.next_deadline() <= address_claim_test_access::PROBE_WAIT_MS);

        for (uint32_t probe = 0; probe < address_claim_test_access::PROBE_NUM; probe++)
        {
            at = client.next_deadline();
            CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.poll(at, sender)));
            CHECK_EQUAL(probe + 1, sender.probes_sent);
            probe_times[probe] = at;
        }

        CHECK_TRUE(sender.probed == HOST);

        for (uint32_t probe = 1; probe < address_claim_test_access::PROBE_NUM; probe++)
        {
            CHECK(probe_times[probe] - probe_times[probe - 1] >= address_claim_test_access::PROBE_MIN_MS);
            CHECK(probe_times[probe] - probe_times[probe - 1] <= address_claim_test_access::PROBE_MAX_MS);
        }

        CHECK_EQUAL(at + address_claim_test_access::ANNOUNCE_WAIT_MS, client.next_deadline());
        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.poll(client.next_deadline() - 1, sender)));
        CHECK_EQUAL(0, sender.announcements_sent);

        const uint64_t bound = client.next_deadline();

        CHECK_EQUAL(static_cast<int>(Event::LEASED), static_cast<int>(client.poll(bound, sender)));
        CHECK_EQUAL(static_cast<int>(State::BOUND), static_cast<int>(client.state()));
        CHECK_EQUAL(1, sender.announcements_sent);
        CHECK_TRUE(sender.announced == HOST);
        CHECK_EQUAL(1, client.counts().leases_);

        CHECK_EQUAL(bound + address_claim_test_access::ANNOUNCE_INTERVAL_MS, client.next_deadline());
        client.poll(bound + address_claim_test_access::ANNOUNCE_INTERVAL_MS, sender);
        CHECK_EQUAL(address_claim_test_access::ANNOUNCE_NUM, sender.announcements_sent);
        CHECK_EQUAL(client.current_lease().renew_ms_, client.next_deadline());
        CHECK_EQUAL(sent, sender.count);
    }

    TEST(DhcpClientTests, AnotherHostOnTheCheckedAddressHasItDeclined)
    {
        Acknowledged(0);
        client.poll(client.next_deadline(), sender);

        const uint32_t xid = sender.Last().xid_;

        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(ArpFrom(INTRUDER_MAC, HOST, SERVER, arp_packet_test_access::REPLY), 500, sender)));
        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
        CHECK_EQUAL(1, client.counts().declines_);
        CHECK_EQUAL(0, client.counts().leases_);
        CHECK_TRUE(client.current_lease().ip_address_.is_unspecified());

        const dhcp_message &decline = sender.Last();

        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DECLINE), static_cast<int>(decline.type_));
        CHECK_EQUAL(xid, decline.xid_);
        CHECK_TRUE(decline.requested_ip_address_ == HOST);
        CHECK_TRUE(decline.server_identifier_ == SERVER);
        CHECK_TRUE(decline.client_ip_address_.is_unspecified());
        CHECK_TRUE(sender.sources[sender.count - 1].is_unspecified());
        CHECK_TRUE(sender.destinations[sender.count - 1].is_broadcast());

        //  RFC 2131's ten seconds pass before a new DISCOVER.

        const uint32_t sent = sender.count;

        CHECK_EQUAL(500 + dhcp_client_test_access::DECLINE_WAIT_MS, client.next_deadline());
        client.poll(500 + dhcp_client_test_access::DECLINE_WAIT_MS - 1, sender);
        CHECK_EQUAL(sent, sender.count);
        client.poll(500 + dhcp_client_test_access::DECLINE_WAIT_MS, sender);
        CHECK_EQUAL(sent + 1, sender.count);
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DISCOVER), static_cast<int>(sender.Last().type_));
        CHECK(sender.Last().xid_ != xid);
    }

    TEST(DhcpClientTests, OnlyAnotherHostsClaimOrProbeIsAConflict)
    {
        Acknowledged(0);

        client.input(ArpFrom(HOST_MAC, HOST, HOST), 1, sender);                       //  our own announcement
        client.input(ArpFrom(HOST_MAC, ipv4_address(), HOST), 1, sender);             //  our own probe
        client.input(ArpFrom(INTRUDER_MAC, OTHER, HOST, arp_packet_test_access::REPLY), 1, sender);   //  only a probe asks
        client.input(ArpFrom(INTRUDER_MAC, OTHER, SERVER), 1, sender);
        client.input(ArpFrom(INTRUDER_MAC, ipv4_address(), OTHER), 1, sender);
        CHECK_EQUAL(static_cast<int>(State::CHECKING), static_cast<int>(client.state()));

        client.input(ArpFrom(INTRUDER_MAC, ipv4_address(), HOST), 1, sender);         //  probing for it too
        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
        CHECK_EQUAL(1, client.counts().declines_);

        //  Neither ARP nor DHCP replies move a client that is only selecting, nor one that is bound to another.

        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(ArpFrom(INTRUDER_MAC, HOST, HOST), 2, sender)));
        CHECK_EQUAL(1, client.counts().declines_);
    }

    TEST(DhcpClientTests, RepeatedConflictsSlowToOneAttemptAMinute)
    {
        client.start(HOST_MAC, random, 0, sender);

        uint64_t now = 0;

        for (uint32_t conflict = 1; conflict <= dhcp_client_test_access::MAX_CONFLICTS + 1; conflict++)
        {
            client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), now, sender);
            client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_), now, sender);
            CHECK_EQUAL(static_cast<int>(State::CHECKING), static_cast<int>(client.state()));
            client.input(ArpFrom(INTRUDER_MAC, HOST, HOST), now, sender);
            CHECK_EQUAL(conflict, client.counts().declines_);

            const uint64_t wait = (conflict >= dhcp_client_test_access::MAX_CONFLICTS) ? dhcp_client_test_access::RATE_LIMIT_INTERVAL_MS : dhcp_client_test_access::DECLINE_WAIT_MS;

            CHECK_EQUAL(now + wait, client.next_deadline());

            now += wait;
            client.poll(now, sender);
            CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DISCOVER), static_cast<int>(sender.Last().type_));
        }
    }

    TEST(DhcpClientTests, AClaimOnTheLeasedAddressIsDefendedOnceAnIntervalThenGivenUp)
    {
        const uint64_t bound = Lease(0);
        const uint32_t announcements = sender.announcements_sent;
        const uint64_t first = bound + 100;

        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(ArpFrom(INTRUDER_MAC, HOST, HOST), first, sender)));
        CHECK_EQUAL(announcements + 1, sender.announcements_sent);
        CHECK_EQUAL(1, client.counts().defenses_);

        const uint64_t second = first + address_claim_test_access::DEFEND_INTERVAL_MS;

        CHECK_EQUAL(static_cast<int>(Event::NONE),
                    static_cast<int>(client.input(ArpFrom(INTRUDER_MAC, HOST, SERVER, arp_packet_test_access::REPLY), second, sender)));
        CHECK_EQUAL(2, client.counts().defenses_);
        CHECK_EQUAL(static_cast<int>(State::BOUND), static_cast<int>(client.state()));

        //  A probe for our address isn't a claim on it: the stack answers it.

        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(ArpFrom(INTRUDER_MAC, ipv4_address(), HOST), second + 1, sender)));
        CHECK_EQUAL(2, client.counts().defenses_);

        CHECK_EQUAL(static_cast<int>(Event::LOST), static_cast<int>(client.input(ArpFrom(INTRUDER_MAC, HOST, HOST), second + 1, sender)));
        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DECLINE), static_cast<int>(sender.Last().type_));
        CHECK_TRUE(sender.Last().requested_ip_address_ == HOST);
        CHECK_EQUAL(1, client.counts().declines_);
        CHECK_EQUAL(1, client.counts().losses_);
        CHECK_EQUAL(second + 1 + dhcp_client_test_access::DECLINE_WAIT_MS, client.next_deadline());
    }

    TEST(DhcpClientTests, ALeaseIsConfirmedThenCheckedWhenTheLinkComesUp)
    {
        const uint64_t bound = Lease(0);
        const uint32_t probes = sender.probes_sent;
        const uint32_t sent = sender.count;
        const uint64_t up = bound + 60000;

        CHECK_EQUAL(static_cast<int>(Event::SUSPENDED), static_cast<int>(client.link_up(up, sender)));
        CHECK_EQUAL(static_cast<int>(State::REBOOTING), static_cast<int>(client.state()));
        CHECK_FALSE(client.has_lease());

        //  INIT-REBOOT: a broadcast REQUEST for the address, from none, naming no server.

        const dhcp_message &request = sender.Last();

        CHECK_EQUAL(sent + 1, sender.count);
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::REQUEST), static_cast<int>(request.type_));
        CHECK_TRUE(request.requested_ip_address_ == HOST);
        CHECK_TRUE(request.client_ip_address_.is_unspecified());
        CHECK_TRUE(request.server_identifier_.is_unspecified());
        CHECK_EQUAL(dhcp_message_test_access::FLAG_BROADCAST, request.flags_);
        CHECK_TRUE(sender.sources[sender.count - 1].is_unspecified());
        CHECK_TRUE(sender.destinations[sender.count - 1].is_broadcast());

        //  The ACK starts the address check; the lease then resumes, its times counted from the REQUEST.

        dhcp_message ack = Reply(dhcp_message::message_type::ACK, request.xid_);

        ack.server_identifier_ = ipv4_address();
        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(ack, up + 5, sender)));
        CHECK_EQUAL(static_cast<int>(State::CHECKING), static_cast<int>(client.state()));
        CHECK_EQUAL(static_cast<int>(Event::RESUMED), static_cast<int>(Resumed(up + 5)));
        CHECK_EQUAL(probes + address_claim_test_access::PROBE_NUM, sender.probes_sent);
        CHECK_TRUE(sender.announced == HOST);
        CHECK_EQUAL(up + 1800000, client.current_lease().renew_ms_);
        CHECK_TRUE(client.current_lease().server_ == SERVER);
        CHECK_EQUAL(1, client.counts().leases_);
    }

    TEST(DhcpClientTests, ALinkUpWithoutALeaseDiscoversAfreshExceptDuringADeclinesWait)
    {
        //  A stopped client stays stopped: its interface's address is static.

        client.link_up(0, sender);
        CHECK_EQUAL(0, sender.count);
        CHECK_EQUAL(dhcp_client_test_access::NO_DEADLINE, client.next_deadline());

        const auto discovers_afresh = [&](uint64_t now)
        {
            const uint32_t abandoned = sender.Last().xid_;
            const uint32_t sent_before = sender.count;

            CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.link_up(now, sender)));
            CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
            CHECK_EQUAL(sent_before + 1, sender.count);
            CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DISCOVER), static_cast<int>(sender.Last().type_));
            CHECK(sender.Last().xid_ != abandoned);
            CHECK_EQUAL(0, sender.Last().seconds_);
            CHECK_TRUE(client.next_deadline() <= now + dhcp_client_test_access::FIRST_RETRY_MS + dhcp_client_test_access::RETRY_JITTER_MS);
        };

        //  However far the retries have backed off.

        client.start(HOST_MAC, random, 0, sender);

        while (client.next_deadline() < 100000)
        {
            client.poll(client.next_deadline(), sender);
        }

        discovers_afresh(100000);

        client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), 100001, sender);
        CHECK_EQUAL(static_cast<int>(State::REQUESTING), static_cast<int>(client.state()));
        discovers_afresh(100002);

        client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), 100003, sender);
        client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_), 100003, sender);
        CHECK_EQUAL(static_cast<int>(State::CHECKING), static_cast<int>(client.state()));
        discovers_afresh(100003);

        client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), 100003, sender);
        client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_), 100003, sender);
        client.input(ArpFrom(INTRUDER_MAC, HOST, HOST), 100004, sender);
        CHECK_EQUAL(1, client.counts().declines_);

        const uint32_t sent = sender.count;

        client.link_up(100005, sender);
        CHECK_EQUAL(sent, sender.count);
        CHECK_EQUAL(100004 + dhcp_client_test_access::DECLINE_WAIT_MS, client.next_deadline());
    }

    TEST(DhcpClientTests, ANakToTheRebootLosesTheLease)
    {
        const uint64_t bound = Lease(0);

        client.link_up(bound + 100, sender);

        CHECK_EQUAL(static_cast<int>(Event::LOST),
                    static_cast<int>(client.input(Reply(dhcp_message::message_type::NAK, sender.Last().xid_), bound + 200, sender)));
        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DISCOVER), static_cast<int>(sender.Last().type_));
        CHECK_EQUAL(1, client.counts().naks_);
        CHECK_EQUAL(1, client.counts().losses_);
    }

    TEST(DhcpClientTests, WithNoServerAnsweringTheLeaseHeldIsCheckedAndKeptUntilItExpires)
    {
        const uint64_t bound = Lease(0, 100);
        const dhcp_client::lease leased = client.current_lease();
        const uint32_t requests = client.counts().requests_;

        client.link_up(bound + 100, sender);

        //  Retried once, a few seconds on; then the address check.

        uint64_t at = bound + 100;

        while (client.state() == State::REBOOTING)
        {
            at = client.next_deadline();
            client.poll(at, sender);
        }

        CHECK_EQUAL(requests + dhcp_client_test_access::MAX_REBOOT_REQUESTS, client.counts().requests_);
        CHECK_EQUAL(static_cast<int>(Event::RESUMED), static_cast<int>(Resumed(at)));
        CHECK_EQUAL(leased.expires_ms_, client.current_lease().expires_ms_);

        //  Once it has expired there is nothing to keep.

        client.link_up(90000, sender);

        Event event = Event::NONE;

        while ((event == Event::NONE) && (client.state() == State::REBOOTING))
        {
            event = client.poll(client.next_deadline() > 100000 ? client.next_deadline() : 100000, sender);
        }

        CHECK_EQUAL(static_cast<int>(Event::LOST), static_cast<int>(event));
        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
    }

    TEST(DhcpClientTests, ALinkUpWhileConfirmingAsksAgainInANewTransaction)
    {
        const uint64_t bound = Lease(0);

        client.link_up(bound + 100, sender);

        const uint32_t first = sender.Last().xid_;

        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.link_up(bound + 200, sender)));
        CHECK(sender.Last().xid_ != first);
        CHECK_EQUAL(static_cast<int>(State::REBOOTING), static_cast<int>(client.state()));

        //  The ACK to the first is another transaction's.

        client.input(Reply(dhcp_message::message_type::ACK, first), bound + 300, sender);
        CHECK_EQUAL(static_cast<int>(State::REBOOTING), static_cast<int>(client.state()));

        //  And a link-up during the check that follows the ACK asks again too.

        client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_), bound + 400, sender);
        CHECK_EQUAL(static_cast<int>(State::CHECKING), static_cast<int>(client.state()));
        const uint32_t second = sender.Last().xid_;
        const uint32_t probes = sender.probes_sent;

        client.link_up(bound + 500, sender);
        CHECK_EQUAL(static_cast<int>(State::REBOOTING), static_cast<int>(client.state()));
        CHECK(sender.Last().xid_ != second);
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::REQUEST), static_cast<int>(sender.Last().type_));

        client.poll(bound + 500 + dhcp_client_test_access::FIRST_RETRY_MS - dhcp_client_test_access::RETRY_JITTER_MS - 1, sender);
        CHECK_EQUAL(probes, sender.probes_sent);
    }

    TEST(DhcpClientTests, ALeaseTakenWhileTheLinkWasDownIsDeclinedAndLost)
    {
        const uint64_t bound = Lease(0);

        client.link_up(bound + 100, sender);
        client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_), bound + 100, sender);
        client.poll(client.next_deadline(), sender);

        CHECK_EQUAL(static_cast<int>(Event::LOST),
                    static_cast<int>(client.input(ArpFrom(INTRUDER_MAC, HOST, SERVER, arp_packet_test_access::REPLY), bound + 1500, sender)));
        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DECLINE), static_cast<int>(sender.Last().type_));
        CHECK_TRUE(sender.Last().requested_ip_address_ == HOST);
        CHECK_EQUAL(1, client.counts().losses_);
        CHECK_EQUAL(1, client.counts().declines_);

        //  The next lease is a new one, not a resumed one: Checked() wants LEASED.

        const uint64_t again = client.next_deadline();

        client.poll(again, sender);
        client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), again, sender);
        client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_), again, sender);
        Checked(again);
        CHECK_EQUAL(2, client.counts().leases_);
    }

    TEST(DhcpClientTests, ALinkUpWhileAMovedRenewalIsCheckedLosesBothAddressesAndDiscoversAfresh)
    {
        Lease(0);

        const uint64_t renew = client.current_lease().renew_ms_;

        client.poll(renew, sender);
        client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_, OTHER), renew, sender);
        CHECK_TRUE(client.has_lease());

        const uint32_t probes = sender.probes_sent;

        CHECK_EQUAL(static_cast<int>(Event::LOST), static_cast<int>(client.link_up(renew + 10, sender)));
        CHECK_FALSE(client.has_lease());
        CHECK_EQUAL(1, client.counts().losses_);
        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DISCOVER), static_cast<int>(sender.Last().type_));

        client.poll(client.next_deadline(), sender);
        CHECK_EQUAL(probes, sender.probes_sent);
    }

    TEST(DhcpClientTests, ALeaseThatExpiresWhileItsAddressIsCheckedIsNeverUsed)
    {
        //  Its time counts from the REQUEST, so a late ACK leaves too little to check it.

        client.start(HOST_MAC, random, 0, sender);
        client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), 0, sender);
        client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_, HOST, 8), 5000, sender);
        CHECK_EQUAL(static_cast<int>(State::CHECKING), static_cast<int>(client.state()));

        const uint32_t discovers = client.counts().discovers_;

        while (client.next_deadline() < 8000)
        {
            CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.poll(client.next_deadline(), sender)));
        }

        CHECK_EQUAL(8000, client.next_deadline());
        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.poll(8000, sender)));
        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
        CHECK_EQUAL(discovers + 1, client.counts().discovers_);

        //  Only the DISCOVER's retry is left: the check is over.

        CHECK_TRUE(client.next_deadline() >= 8000 + dhcp_client_test_access::FIRST_RETRY_MS - dhcp_client_test_access::RETRY_JITTER_MS);

        //  One held when the link came up is lost, even if the next poll comes late, with the check over too.

        for (const bool late : {false, true})
        {
            Lease(0, 100);
            client.link_up(late ? 75000 : 85000, sender);

            while (client.state() == State::REBOOTING)
            {
                client.poll(client.next_deadline(), sender);
            }

            CHECK_EQUAL(static_cast<int>(State::CHECKING), static_cast<int>(client.state()));

            const uint32_t all_sent = sender.probes_sent + address_claim_test_access::PROBE_NUM;

            while (late ? (sender.probes_sent < all_sent) : (client.next_deadline() < 100000))
            {
                client.poll(client.next_deadline(), sender);
            }

            const uint64_t lost = late ? 110000 : 100000;

            CHECK_EQUAL(static_cast<int>(Event::LOST), static_cast<int>(client.poll(lost, sender)));
            CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
            CHECK_EQUAL(1, client.counts().losses_);

            //  The next lease is LEASED, not RESUMED, though its address is the same.

            client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), lost, sender);
            client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_), lost, sender);
            Checked(lost);
        }

        //  A moved renewal's expires too, soon after the old address, which is LOST once.

        Lease(0, 100);
        client.poll(50000, sender);
        client.poll(87500, sender);
        client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_, OTHER, 14), 99000, sender);

        while (client.state() == State::CHECKING)
        {
            CHECK_TRUE(client.next_deadline() <= 87500 + 14000);
            client.poll(client.next_deadline(), sender);
        }

        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
        CHECK_EQUAL(1, client.counts().losses_);
    }

    TEST(DhcpClientTests, NewLeasesTooShortToCheckAreIgnored)
    {
        constexpr uint32_t TOO_SHORT = address_claim::MAX_CHECK_MS / 1000;

        client.start(HOST_MAC, random, 0, sender);

        client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_, HOST, TOO_SHORT), 0, sender);
        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));

        //  An offer needn't say, as the ACK must.

        for (const uint32_t long_enough : {0U, TOO_SHORT + 1})
        {
            client.start(HOST_MAC, random, 0, sender);
            client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_, HOST, long_enough), 0, sender);
            CHECK_EQUAL(static_cast<int>(State::REQUESTING), static_cast<int>(client.state()));
        }

        client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_, HOST, TOO_SHORT), 0, sender);
        CHECK_EQUAL(static_cast<int>(State::REQUESTING), static_cast<int>(client.state()));

        //  A renewal of the address in use needs no check.

        Lease(0);
        client.poll(client.current_lease().renew_ms_, sender);

        const uint64_t renew = client.current_lease().renew_ms_;

        CHECK_EQUAL(static_cast<int>(Event::RENEWED),
                    static_cast<int>(client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_, HOST, TOO_SHORT), renew, sender)));
        CHECK_EQUAL(renew + TOO_SHORT * 1000, client.current_lease().expires_ms_);
    }

    TEST(DhcpClientTests, AConfirmedAddressKeepsWhatTheServerLeavesOut)
    {
        const auto bare = [&](ipv4_address address)
        {
            dhcp_message ack = Reply(dhcp_message::message_type::ACK, sender.Last().xid_, address);

            ack.subnet_mask_ = ipv4_address();
            ack.router_ip_address_ = ipv4_address();
            ack.dns_server_ip_address_ = ipv4_address();

            return ack;
        };

        const auto check_kept = [&]()
        {
            CHECK_EQUAL(24, client.current_lease().prefix_length_);
            CHECK_TRUE(client.current_lease().gateway_ip_address_ == SERVER);
            CHECK_TRUE(client.current_lease().dns_server_ip_address_ == SERVER);
        };

        //  Renewed, and confirmed when the link comes up.

        Lease(0);
        client.poll(client.current_lease().renew_ms_, sender);
        CHECK_EQUAL(static_cast<int>(Event::RENEWED), static_cast<int>(client.input(bare(HOST), client.current_lease().renew_ms_, sender)));
        check_kept();

        const uint64_t up = client.current_lease().acquired_ms_ + 1000;

        client.link_up(up, sender);
        client.input(bare(HOST), up, sender);
        CHECK_EQUAL(static_cast<int>(Event::RESUMED), static_cast<int>(Resumed(up)));
        check_kept();

        //  With a new mask, only what is still usable: a /31's gateway is the other end.

        client.poll(client.current_lease().renew_ms_, sender);

        dhcp_message narrower = bare(HOST);

        narrower.subnet_mask_ = ipv4_address(255, 255, 255, 254);
        client.input(narrower, client.current_lease().renew_ms_, sender);
        CHECK_EQUAL(31, client.current_lease().prefix_length_);
        CHECK_TRUE(client.current_lease().gateway_ip_address_.is_unspecified());
        CHECK_TRUE(client.current_lease().dns_server_ip_address_ == SERVER);

        //  Another address keeps nothing.

        const uint64_t moved = client.current_lease().renew_ms_;

        client.poll(moved, sender);
        client.input(bare(OTHER), moved, sender);
        Checked(moved);
        CHECK_EQUAL(8, client.current_lease().prefix_length_);
        CHECK_TRUE(client.current_lease().gateway_ip_address_.is_unspecified());
        CHECK_TRUE(client.current_lease().dns_server_ip_address_.is_unspecified());
    }

    TEST(DhcpClientTests, ReleaseGoesToTheServerOnlyWithALease)
    {
        client.start(HOST_MAC, random, 0, sender);
        client.release(sender);
        CHECK_EQUAL(1, sender.count);
        CHECK_EQUAL(static_cast<int>(State::STOPPED), static_cast<int>(client.state()));

        Lease(0);
        client.release(sender);

        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::RELEASE), static_cast<int>(sender.Last().type_));
        CHECK_TRUE(sender.Last().client_ip_address_ == HOST);
        CHECK_TRUE(sender.Last().server_identifier_ == SERVER);
        CHECK_TRUE(sender.destinations[sender.count - 1] == SERVER);
        CHECK_EQUAL(static_cast<int>(State::STOPPED), static_cast<int>(client.state()));
        CHECK_EQUAL(dhcp_client_test_access::NO_DEADLINE, client.next_deadline());

        //  A stopped client takes nothing.

        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_), 0, sender)));
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(AddressClaimTests)
    {
        address_claim claim;
        RecordingSender sender;
    };
#pragma GCC diagnostic pop

    TEST(AddressClaimTests, EverySeedClaimsWithinRfcTiming)
    {
        constexpr uint64_t MIN_CHECK_MS = (address_claim_test_access::PROBE_NUM - 1) * address_claim_test_access::PROBE_MIN_MS + address_claim_test_access::ANNOUNCE_WAIT_MS;

        for (uint64_t seed = 1; seed <= 200; seed++)
        {
            const uint64_t start = seed * 100000;
            uint64_t at = start;

            claim.start(HOST_MAC, HOST, seed, start);

            while (claim.poll(at, sender) != address_claim::event::CLAIMED)
            {
                at = claim.next_deadline();
            }

            CHECK(at - start >= MIN_CHECK_MS);
            CHECK(at - start <= address_claim_test_access::MAX_CHECK_MS);
            CHECK_EQUAL(static_cast<int>(address_claim::claim_state::CLAIMED), static_cast<int>(claim.state()));
        }

        CHECK_EQUAL(200 * address_claim_test_access::PROBE_NUM, sender.probes_sent);
    }

    TEST(AddressClaimTests, ARefusedProbeDoesNotCountAndIsSentAgain)
    {
        claim.start(HOST_MAC, HOST, 7, 0);

        uint64_t at = claim.next_deadline();

        claim.poll(at, sender);
        CHECK_EQUAL(1, sender.probes_sent);

        //  The link goes down for a minute: every retry is refused, a second or two apart, and nothing is claimed.

        sender.refuse_probes = true;

        const uint64_t link_up = at + 60000;

        for (uint64_t next = claim.next_deadline(); next < link_up; next = claim.next_deadline())
        {
            CHECK(next - at >= address_claim_test_access::PROBE_MIN_MS);
            CHECK(next - at <= address_claim_test_access::PROBE_MAX_MS);
            at = next;
            CHECK_EQUAL(static_cast<int>(address_claim::event::NONE), static_cast<int>(claim.poll(at, sender)));
        }

        CHECK_EQUAL(1, sender.probes_sent);
        CHECK_EQUAL(static_cast<int>(address_claim::claim_state::PROBING), static_cast<int>(claim.state()));

        //  Back up: two more probes go out before the claim.

        sender.refuse_probes = false;

        while (claim.poll(at, sender) != address_claim::event::CLAIMED)
        {
            at = claim.next_deadline();
        }

        CHECK_EQUAL(address_claim_test_access::PROBE_NUM, sender.probes_sent);
        CHECK_EQUAL(1, sender.announcements_sent);
    }

    TEST(AddressClaimTests, AStoppedClaimSendsAndHearsNothing)
    {
        claim.start(HOST_MAC, HOST, 7, 0);
        claim.poll(claim.next_deadline(), sender);
        claim.stop();

        CHECK_EQUAL(address_claim_test_access::NO_DEADLINE, claim.next_deadline());
        CHECK_EQUAL(static_cast<int>(address_claim::event::NONE), static_cast<int>(claim.poll(1000000, sender)));
        CHECK_EQUAL(static_cast<int>(address_claim::event::NONE), static_cast<int>(claim.input(ArpFrom(INTRUDER_MAC, HOST, HOST), 1000000, sender)));
        CHECK_EQUAL(1, sender.probes_sent);
        CHECK_EQUAL(0, sender.announcements_sent);
        CHECK_EQUAL(static_cast<int>(address_claim::claim_state::IDLE), static_cast<int>(claim.state()));
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(DnsNameTests)
    {};
#pragma GCC diagnostic pop

    using NameCode = dns_name::parse_result_code;

    TEST(DnsNameTests, NamesAreLowerCasedWithoutTheTrailingDot)
    {
        const dns_name dotted = Name("Peer.TNIC.");
        const dns_name hyphenated = Name("a-1.b2.example");

        STRCMP_EQUAL("peer.tnic", dotted.text().c_str());
        STRCMP_EQUAL("a-1.b2.example", hyphenated.text().c_str());
        CHECK_TRUE(dns_name::parse("localhost").has_value());
        CHECK_TRUE(dns_name::parse("1.2.3.x4").has_value());
        CHECK_TRUE(Name("PEER.tnic") == Name("peer.TNIC."));
        CHECK_TRUE(dns_name().empty());
    }

    TEST(DnsNameTests, MalformedNamesAndAddressesAreRefusedWithTheirReason)
    {
        const char *nothing = nullptr;

        CHECK_PARSE_ERROR(NameCode::EMPTY, dns_name::parse(minstd::string_view(nothing)));
        CHECK_PARSE_ERROR(NameCode::EMPTY, dns_name::parse(""));
        CHECK_PARSE_ERROR(NameCode::EMPTY, dns_name::parse("."));
        CHECK_PARSE_ERROR(NameCode::BAD_LABEL, dns_name::parse(".peer"));
        CHECK_PARSE_ERROR(NameCode::BAD_LABEL, dns_name::parse("bad..name"));
        CHECK_PARSE_ERROR(NameCode::BAD_LABEL, dns_name::parse("peer.."));
        CHECK_PARSE_ERROR(NameCode::BAD_CHARACTER, dns_name::parse("under_score.tnic"));
        CHECK_PARSE_ERROR(NameCode::BAD_CHARACTER, dns_name::parse("sp ace.tnic"));
        CHECK_PARSE_ERROR(NameCode::NUMERIC, dns_name::parse("10.0.2"));
        CHECK_PARSE_ERROR(NameCode::NUMERIC, dns_name::parse("10.0.2.2"));
        CHECK_PARSE_ERROR(NameCode::NUMERIC, dns_name::parse("host.123."));
    }

    TEST(DnsNameTests, LabelAndNameLengthsAreBounded)
    {
        minstd::fixed_string<300> name;

        for (uint32_t i = 0; i < dns_name::MAX_LABEL; i++)
        {
            name += 'a';
        }

        name += ".tnic";
        CHECK_TRUE(dns_name::parse(name).has_value());

        name.clear();

        for (uint32_t i = 0; i <= dns_name::MAX_LABEL; i++)
        {
            name += 'a';
        }

        name += ".tnic";
        CHECK_PARSE_ERROR(NameCode::BAD_LABEL, dns_name::parse(name));

        //  Four labels of 62 and one of 1: 4 * 63 + 1 = 253 characters with the dots.

        name.clear();

        for (uint32_t label = 0; label < 4; label++)
        {
            for (uint32_t i = 0; i < 62; i++)
            {
                name += 'b';
            }

            name += '.';
        }

        name += 'c';
        CHECK_EQUAL(dns_name::MAX_LENGTH, name.length());
        CHECK_TRUE(dns_name::parse(name).has_value());

        name += 'c';
        CHECK_PARSE_ERROR(NameCode::TOO_LONG, dns_name::parse(name));
    }

    TEST(DnsNameTests, AnUnterminatedArrayIsReadOnlyToItsEnd)
    {
        const minstd::array<char, 9> unterminated = {'p', 'e', 'e', 'r', '.', 't', 'n', 'i', 'c'};

        const dns_name name = Name(minstd::string_view(unterminated.data(), unterminated.size()));

        STRCMP_EQUAL("peer.tnic", name.text().c_str());
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(DnsMessageTests)
    {};
#pragma GCC diagnostic pop

    TEST(DnsMessageTests, QueryCarriesOneQuestionForAnARecord)
    {
        const minstd::array<uint8_t, 27> expected = {0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 4, 'p', 'e', 'e', 'r', 4, 't', 'n', 'i', 'c', 0, 0, 1, 0, 1};

        const dns_query::bytes_type query = dns_query(0x1234, Name("peer.tnic")).to_bytes();

        CHECK_TRUE(query.view() == byte_view(expected));
    }

    TEST(DnsMessageTests, TheLongestNameFillsTheQueryExactly)
    {
        minstd::fixed_string<dns_name::MAX_LENGTH> text;

        for (uint32_t label = 0; label < 4; label++)
        {
            for (uint32_t i = 0; i < 62; i++)
            {
                text += 'b';
            }

            text += '.';
        }

        text += 'c';

        const dns_query::bytes_type query = dns_query(1, Name(text)).to_bytes();

        CHECK_EQUAL(dns_query::MAX_SIZE, query.length());
        CHECK_EQUAL(62, query.view()[DNS_HEADER_SIZE]);
        CHECK_EQUAL(1, query.view().be16(dns_query::MAX_SIZE - 4)); //  type A, after the root label
    }

    TEST(DnsMessageTests, AnswerIsFoundThroughACompressedName)
    {
        const dns_message response = DnsResponse(7, "peer.tnic", true, SERVER, 60);

        const dns_response::parse_result answer = dns_response::parse(response.bytes(), 7, Name("peer.tnic"));

        CHECK_TRUE(answer.has_value());
        CHECK_TRUE(answer->address() == SERVER);
        CHECK_EQUAL(60, answer->ttl_seconds());
    }

    TEST(DnsMessageTests, CnameChainIsFollowedInAnyOrderWithTheSmallestTtl)
    {
        //  www.tnic CNAME host.tnic (TTL 30), then host.tnic A 10.0.2.7 (TTL 300) -- written A first.

        const minstd::array<uint8_t, 5> host_label = {4, 'h', 'o', 's', 't'};
        const dns_query::bytes_type query = dns_query{9, Name("www.tnic")}.to_bytes();
        dns_message data(query.view());
        size_t at = data.length();

        data.set_be16(2, 0x8180);
        data.set_be16(6, 2);

        const size_t a_record = at;

        data.set_bytes(at, byte_view(host_label));
        at += sizeof(host_label);
        data.set_be16(at, 0xC000 | 16); //  "tnic" in the question
        at += 2;
        data.set_be16(at, 1);
        data.set_be16(at + 2, 1);
        data.set_be32(at + 4, 300);
        data.set_be16(at + 8, 4);
        data.set_be32(at + 10, OTHER.value());
        at += 14;

        data.set_be16(at, 0xC00C); //  www.tnic
        data.set_be16(at + 2, 5);
        data.set_be16(at + 4, 1);
        data.set_be32(at + 6, 30);
        data.set_be16(at + 10, 2);
        data.set_be16(at + 12, static_cast<uint16_t>(0xC000 | a_record));
        at += 14;
        data.set_length(at);

        const dns_response::parse_result answer = dns_response::parse(data.bytes(), 9, Name("www.tnic"));

        CHECK_TRUE(answer.has_value());
        CHECK_TRUE(answer->address() == OTHER);
        CHECK_EQUAL(30, answer->ttl_seconds());
    }

    TEST(DnsMessageTests, AddressesNoHostCanHaveArePassedOver)
    {
        for (const ipv4_address &unusable : {ipv4_address(), ipv4_address(127, 0, 0, 1), ipv4_address(224, 0, 0, 1), ipv4_address::broadcast()})
        {
            dns_message data = DnsResponse(7, "peer.tnic", true, unusable, 5);

            CHECK_PARSE_ERROR(dns_response::parse_result_code::NO_ADDRESS, dns_response::parse(data.bytes(), 7, Name("peer.tnic")));

            //  A usable one after it, with a TTL of its own.

            const size_t second = data.length();

            data.set_be16(6, 2);
            data.set_be16(second, 0xC00C);
            data.set_be16(second + 2, 1);
            data.set_be16(second + 4, 1);
            data.set_be32(second + 6, 60);
            data.set_be16(second + 10, 4);
            data.set_be32(second + 12, OTHER.value());
            data.set_length(second + 16);

            const dns_response::parse_result answer = dns_response::parse(data.bytes(), 7, Name("peer.tnic"));

            CHECK_TRUE(answer.has_value());
            CHECK_TRUE(answer->address() == OTHER);
            CHECK_EQUAL(60, answer->ttl_seconds());
        }
    }

    TEST(DnsMessageTests, ErrorsAndEmptyAnswersAreReported)
    {
        const dns_name nowhere = Name("nowhere.tnic");
        dns_message data = DnsResponse(7, "nowhere.tnic", false, SERVER, 0);

        CHECK_PARSE_ERROR(dns_response::parse_result_code::NO_ADDRESS, dns_response::parse(data.bytes(), 7, nowhere));

        data.set_be16(2, 0x8182);
        CHECK_PARSE_ERROR(dns_response::parse_result_code::SERVER_FAILED, dns_response::parse(data.bytes(), 7, nowhere));

        data.set_be16(2, 0x8180);
        CHECK_PARSE_ERROR(dns_response::parse_result_code::NO_ADDRESS, dns_response::parse(data.bytes(), 7, nowhere));

        //  An A record for another name answers nothing.

        data = DnsResponse(7, "peer.tnic", true, SERVER, 60);
        data.set(13, 'b');
        CHECK_PARSE_ERROR(dns_response::parse_result_code::NOT_OURS, dns_response::parse(data.bytes(), 7, Name("peer.tnic")));
    }

    TEST(DnsMessageTests, ResponsesToOtherQueriesAreNotOurs)
    {
        const dns_name peer = Name("peer.tnic");
        dns_message data = DnsResponse(7, "peer.tnic", true, SERVER, 60);

        CHECK_PARSE_ERROR(dns_response::parse_result_code::NOT_OURS, dns_response::parse(data.bytes(), 8, peer));
        CHECK_PARSE_ERROR(dns_response::parse_result_code::NOT_OURS, dns_response::parse(data.bytes(), 7, Name("other.tnic")));

        data.set_be16(2, 0x0100);
        CHECK_PARSE_ERROR(dns_response::parse_result_code::NOT_OURS, dns_response::parse(data.bytes(), 7, peer));

        data.set_be16(2, 0x8180);
        data.set_be16(4, 2);
        CHECK_PARSE_ERROR(dns_response::parse_result_code::NOT_OURS, dns_response::parse(data.bytes(), 7, peer));
    }

    TEST(DnsMessageTests, LoopsAndTruncationsAreMalformed)
    {
        const dns_name peer = Name("peer.tnic");
        dns_message data = DnsResponse(7, "peer.tnic", true, SERVER, 60);
        const size_t length = data.length();

        for (size_t cut = 0; cut < length; cut++)
        {
            const dns_response::parse_result result = dns_response::parse(data.bytes().first(cut), 7, peer);

            CHECK_FALSE(result.has_value());

            if (!result)
            {
                CHECK_TRUE((result.error() == dns_response::parse_result_code::MALFORMED) || (result.error() == dns_response::parse_result_code::NOT_OURS));
            }
        }

        //  The answer's name points at itself.

        const size_t record = length - 16;

        data.set_be16(record, static_cast<uint16_t>(0xC000 | record));
        CHECK_PARSE_ERROR(dns_response::parse_result_code::MALFORMED, dns_response::parse(data.bytes(), 7, peer));

        //  A record whose data runs past the message.

        data = DnsResponse(7, "peer.tnic", true, SERVER, 60);
        data.set_be16(length - 6, 40);
        CHECK_PARSE_ERROR(dns_response::parse_result_code::MALFORMED, dns_response::parse(data.bytes(), 7, peer));
    }

    TEST(DnsMessageTests, MutatedResponsesNeverReadPastTheirEnd)
    {
        const dns_name peer = Name("peer.tnic");
        const dns_message data = DnsResponse(7, "peer.tnic", true, SERVER, 60);
        const size_t length = data.length();

        for (uint32_t round = 0; round < 20000; round++)
        {
            dns_message mutated = data;

            for (uint32_t flips = 1 + NextRandom() % 6; flips > 0; flips--)
            {
                const size_t at = NextRandom() % length;

                mutated.set(at, static_cast<uint8_t>(NextRandom()));
            }

            (void)dns_response::parse(mutated.bytes().first(1 + NextRandom() % length), 7, peer);
        }
    }

    TEST(DnsMessageTests, ATtlWithItsTopBitSetCountsAsZero)
    {
        const dns_name peer = Name("peer.tnic");

        for (const uint32_t ttl : {0x80000000U, 0xFFFFFFFFU})
        {
            const dns_message response = DnsResponse(7, "peer.tnic", true, SERVER, ttl);
            const dns_response::parse_result answer = dns_response::parse(response.bytes(), 7, peer);

            CHECK_TRUE(answer.has_value());
            CHECK_TRUE(answer->address() == SERVER);
            CHECK_EQUAL(0, answer->ttl_seconds());
        }

        const dns_message longest = DnsResponse(7, "peer.tnic", true, SERVER, 0x7FFFFFFFU);

        CHECK_EQUAL(0x7FFFFFFFU, dns_response::parse(longest.bytes(), 7, peer)->ttl_seconds());
    }

    TEST(DnsMessageTests, ATruncatedResponseIsNeverUsed)
    {
        const dns_name peer = Name("peer.tnic");
        dns_message data = DnsResponse(7, "peer.tnic", true, SERVER, 60);

        data.set_be16(2, 0x8380);
        CHECK_PARSE_ERROR(dns_response::parse_result_code::TRUNCATED, dns_response::parse(data.bytes(), 7, peer));
        CHECK_PARSE_ERROR(dns_response::parse_result_code::NOT_OURS, dns_response::parse(data.bytes(), 8, peer));

        data.set_be16(2, 0x8383);
        CHECK_PARSE_ERROR(dns_response::parse_result_code::TRUNCATED, dns_response::parse(data.bytes(), 7, peer));
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(DnsCacheTests)
    {
        dns_cache cache;

        const dns_source SOURCE{.server_ = SERVER, .our_address_ = HOST};

        void setup() override
        {
            cache.use_source(SOURCE);
        }
    };
#pragma GCC diagnostic pop

    TEST(DnsCacheTests, EntriesLastTheirTtlCappedAtADay)
    {
        cache.insert(SOURCE, Name("peer.tnic"), SERVER, 60, 1000);

        CHECK_TRUE(cache.lookup(Name("peer.tnic"), 60999).has_value());
        CHECK_TRUE(cache.lookup(Name("peer.tnic"), 60999).value() == SERVER);
        CHECK_FALSE(cache.lookup(Name("peer.tnic"), 61000).has_value());
        CHECK_FALSE(cache.lookup(Name("other.tnic"), 1000).has_value());

        cache.insert(SOURCE, Name("zero.tnic"), SERVER, 0, 1000);
        CHECK_FALSE(cache.lookup(Name("zero.tnic"), 1000).has_value());

        cache.insert(SOURCE, Name("long.tnic"), SERVER, 0xFFFFFFFF, 0);
        CHECK_TRUE(cache.lookup(Name("long.tnic"), 86399999).has_value());
        CHECK_FALSE(cache.lookup(Name("long.tnic"), 86400000).has_value());
    }

    TEST(DnsCacheTests, ReinsertingANameReplacesIt)
    {
        cache.insert(SOURCE, Name("peer.tnic"), SERVER, 60, 0);
        cache.insert(SOURCE, Name("peer.tnic"), OTHER, 60, 0);

        CHECK_TRUE(cache.lookup(Name("peer.tnic"), 0).has_value());
        CHECK_TRUE(cache.lookup(Name("peer.tnic"), 0).value() == OTHER);

        cache.clear();
        CHECK_FALSE(cache.lookup(Name("peer.tnic"), 0).has_value());
    }

    TEST(DnsCacheTests, AnythingThatMayMeanAnotherNetworkIsAnotherSource)
    {
        constexpr control_block_id BINDING = {.kind_ = control_block_kind::BINDING, .slot_ = 1, .generation_ = 2};

        for (const dns_source &other : {dns_source{.server_ = OTHER, .our_address_ = HOST}, dns_source{.server_ = SERVER, .our_address_ = OTHER},
                                        dns_source{.server_ = SERVER, .our_address_ = HOST, .binding_ = BINDING},
                                        dns_source{.server_ = SERVER, .our_address_ = HOST, .link_ups_ = 1}})
        {
            cache.use_source(SOURCE);
            cache.insert(SOURCE, Name("peer.tnic"), SERVER, 60, 0);

            //  Neither an answer from another source, nor using the same one again, changes anything.

            cache.insert(other, Name("peer.tnic"), OTHER, 60, 0);
            cache.use_source(SOURCE);
            CHECK_TRUE(cache.lookup(Name("peer.tnic"), 0).has_value());
            CHECK_TRUE(cache.lookup(Name("peer.tnic"), 0).value() == SERVER);

            cache.use_source(other);
            CHECK_FALSE(cache.lookup(Name("peer.tnic"), 0).has_value());
        }
    }

    TEST(DnsCacheTests, FullCacheEvictsTheEntryExpiringFirst)
    {
        minstd::array<char, 16> name = {'h','o','s','t','N','N','.','t','n','i','c','\0'};

        for (uint32_t i = 0; i < dns_cache::ENTRIES; i++)
        {
            name[4] = static_cast<char>('a' + i / 10);
            name[5] = static_cast<char>('0' + i % 10);
            cache.insert(SOURCE, Name(minstd::string_view(name.data(), 11)), ipv4_address(10, 0, 0, static_cast<uint8_t>(i)), (i == 5) ? 10 : 100 + i, 0);
        }

        cache.insert(SOURCE, Name("new.tnic"), SERVER, 100, 0);

        CHECK_TRUE(cache.lookup(Name("new.tnic"), 0).has_value());
        CHECK_FALSE(cache.lookup(Name("hosta5.tnic"), 0).has_value());
        CHECK_TRUE(cache.lookup(Name("hosta4.tnic"), 0).has_value());
        CHECK_TRUE(cache.lookup(Name("hostb5.tnic"), 0).has_value());
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(NetworkStackAddressingTests)
    {
        network_stack::create_result owner = create_test_stack();
        network_stack &stack = **owner;
        FakeInterface nic;
        ethernet_frame frame;
        SentDatagram sent;

        void teardown() override
        {
            CHECK_TRUE(network_stack_test_access::dispatcher_agrees(stack));
        }
        
        void Feed(const ethernet_frame &input, uint64_t now)
        {
            stack.input(nic, input, now);
        }

        //  The next frame sent, as a UDP datagram.

        bool NextDatagram()
        {
            const FakeInterface::take_result taken = nic.Take();
            const minstd::optional<SentDatagram> parsed = taken ? ParseSentUdp(*taken) : minstd::optional<SentDatagram>();

            if (!parsed)
            {
                return false;
            }

            sent = *parsed;

            return true;
        }

        //  A DHCP lease of HOST from SERVER, whose MAC the stack then learns from an ARP request.

        //  Polls the stack from 'now' until the interface has HOST: the end of the DHCP client's address check.

        uint64_t Checked(uint64_t now)
        {
            for (uint64_t at = now; at <= now + address_claim_test_access::MAX_CHECK_MS; at += 10)
            {
                stack.poll(at);

                if (stack.configured(nic)->ip_address_ == HOST)
                {
                    return at;
                }
            }

            FAIL("the address check never ended");
            return 0;
        }

        //  DISCOVER, OFFER and REQUEST, then the ACK at 'now'.

        void Acknowledged(uint64_t now, uint32_t seconds = 3600)
        {
            nic.taken = nic.count = 0;
            CHECK_TRUE(stack.start_dhcp(nic, now));
            CHECK_TRUE(NextDatagram());
            const dhcp_message::parse_result message = dhcp_message::parse(sent.udp_->payload());

            CHECK_TRUE(message.has_value());
            Feed(DhcpFrame(Reply(dhcp_message::message_type::OFFER, message->xid_), ipv4_address::broadcast()), now);
            CHECK_TRUE(NextDatagram());
            Feed(DhcpFrame(Reply(dhcp_message::message_type::ACK, message->xid_, HOST, seconds), ipv4_address::broadcast()), now);
        }

        //  A DHCP lease of HOST from SERVER acknowledged at 'now', checked and announced, whose server's MAC the stack
        //      then learns from an ARP request; the time it bound.

        uint64_t Lease(uint64_t now, uint32_t seconds = 3600)
        {
            Acknowledged(now, seconds);

            const uint64_t bound = Checked(now);

            stack.poll(bound + address_claim_test_access::ANNOUNCE_INTERVAL_MS);
            Feed(ArpRequestFrame(SERVER), bound + address_claim_test_access::ANNOUNCE_INTERVAL_MS);
            nic.taken = nic.count;

            return bound;
        }

        //  Whether a lookup of peer.tnic started now is answered from the cache.  Empties the interface.

        bool IsCached(uint64_t now)
        {
            const network_stack::lookup_handle lookup = Started(stack.start_lookup("peer.tnic", now));
            const bool was_cached = stack.lookup(lookup).cached_;

            stack.finish_lookup(lookup);
            nic.taken = nic.count = 0;

            return was_cached;
        }

        //  Looks peer.tnic up, has SERVER answer for a day, and checks that the answer is cached.

        void CacheAnAnswer(uint64_t now)
        {
            const network_stack::lookup_handle lookup = Started(stack.start_lookup("peer.tnic", now));

            CHECK_TRUE(NextDatagram());

            const dns_message response = DnsResponse(sent.udp_->payload().be16(0), "peer.tnic", true, OTHER, 86400);

            Feed(UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = DNS_SERVER_PORT, .destination_ = sent.udp_->source_port()}, response.bytes()), now);
            CHECK_EQUAL(static_cast<int>(network_stack::lookup_state::RESOLVED), static_cast<int>(stack.lookup(lookup).state_));
            stack.finish_lookup(lookup);
            CHECK_TRUE(IsCached(now));
        }

        void Configure()
        {
            network_stack::configuration configuration;

            configuration.ip_address_ = HOST;
            configuration.prefix_length_ = 24;
            configuration.gateway_ip_address_ = SERVER;
            configuration.dns_server_ip_address_ = SERVER;

            CHECK_TRUE(stack.bind(nic, configuration, 0));
            stack.poll(Checked(0) + address_claim_test_access::ANNOUNCE_INTERVAL_MS);
            nic.taken = nic.count = 0;
            Feed(ArpRequestFrame(SERVER), 0);
            nic.taken = nic.count;
        }
    };
#pragma GCC diagnostic pop

    TEST(NetworkStackAddressingTests, DhcpBroadcastsFromNoAddressThenConfiguresTheLease)
    {
        network_stack::configuration configuration;

        CHECK_TRUE(stack.start_dhcp(nic, 0));
        CHECK_TRUE(stack.configured(nic).has_value());
        configuration = stack.configured(nic).value();
        CHECK_TRUE(configuration.ip_address_.is_unspecified());

        CHECK_TRUE(NextDatagram());
        CHECK_TRUE(sent.destination_mac_ == ETHERNET_BROADCAST);
        CHECK_TRUE(sent.source_.is_unspecified());
        CHECK_TRUE(sent.destination_.is_broadcast());
        CHECK_EQUAL(DHCP_CLIENT_PORT, sent.udp_->source_port());
        CHECK_EQUAL(DHCP_SERVER_PORT, sent.udp_->destination_port());
        const dhcp_message::parse_result message = dhcp_message::parse(sent.udp_->payload());

        CHECK_TRUE(message.has_value());
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DISCOVER), static_cast<int>(message->type_));

        Feed(DhcpFrame(Reply(dhcp_message::message_type::OFFER, message->xid_), ipv4_address::broadcast()), 10);
        CHECK_TRUE(NextDatagram());

        take_completions(stack);

        Feed(DhcpFrame(Reply(dhcp_message::message_type::ACK, message->xid_), ipv4_address::broadcast()), 20);
        CHECK_TRUE(stack.configured(nic)->ip_address_.is_unspecified());
        check_no_completions(stack);

        const uint64_t bound = Checked(20);

        //  Three probes from no address, for the leased one, then an announcement of it.

        CHECK_EQUAL(address_claim_test_access::PROBE_NUM, stack.count(Counter::ARP_PROBES_SENT));
        CHECK_EQUAL(1, stack.count(Counter::ARP_ANNOUNCEMENTS_SENT));

        for (uint32_t i = 0; i <= address_claim_test_access::PROBE_NUM; i++)
        {
            const FakeInterface::take_result frame = nic.Take();

            CHECK_TRUE(frame.has_value());
            CHECK_TRUE(ethernet_header::parse(frame->bytes())->destination() == ETHERNET_BROADCAST);

            const arp_packet::parse_result arp = arp_packet::parse(*frame);

            CHECK_TRUE(arp.has_value());
            CHECK_EQUAL(arp_packet_test_access::REQUEST, arp->operation());
            CHECK_TRUE(arp->sender_hardware() == HOST_MAC);
            CHECK_TRUE(arp->target_address() == HOST);
            CHECK_TRUE(arp->sender_address() == ((i < address_claim_test_access::PROBE_NUM) ? ipv4_address() : HOST));
        }

        CHECK_TRUE(stack.configured(nic).has_value());
        configuration = stack.configured(nic).value();
        CHECK_TRUE(configuration.ip_address_ == HOST);
        CHECK_EQUAL(24, configuration.prefix_length_);
        CHECK_TRUE(configuration.gateway_ip_address_ == SERVER);
        CHECK_TRUE(configuration.dns_server_ip_address_ == SERVER);
        check_only_completion(stack, network_stack_test_access::binding_id(stack, 0), completion_event::ADDRESS_CHANGED);
        CHECK_EQUAL(1, stack.count(Counter::DHCP_LEASES));

        network_stack::dhcp_status status;

        CHECK_TRUE(stack.dhcp(nic).has_value());
        status = stack.dhcp(nic).value();
        CHECK_EQUAL(static_cast<int>(State::BOUND), static_cast<int>(status.state_));
        CHECK_EQUAL(bound + address_claim_test_access::ANNOUNCE_INTERVAL_MS, stack.next_deadline());
        stack.poll(bound + address_claim_test_access::ANNOUNCE_INTERVAL_MS);
        CHECK_EQUAL(address_claim_test_access::ANNOUNCE_NUM, stack.count(Counter::ARP_ANNOUNCEMENTS_SENT));
        CHECK_EQUAL(10 + 1800000, stack.next_deadline());
    }

    TEST(NetworkStackAddressingTests, AnAddressAnotherHostAnswersForIsDeclinedAndNeverConfigured)
    {
        Acknowledged(0);
        stack.poll(address_claim_test_access::PROBE_WAIT_MS);
        CHECK_EQUAL(1, stack.count(Counter::ARP_PROBES_SENT));

        take_completions(stack);

        Feed(arp_packet{arp_packet_test_access::REPLY, {.sender_mac_address_ = INTRUDER_MAC, .sender_ip_address_ = HOST, .target_mac_address_ = HOST_MAC, .target_ip_address_ = ipv4_address()}}
                 .to_frame(),
             1500);

        nic.taken = nic.count - 1;
        CHECK_TRUE(NextDatagram());

        const dhcp_message::parse_result decline = dhcp_message::parse(sent.udp_->payload());

        CHECK_TRUE(decline.has_value());
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DECLINE), static_cast<int>(decline->type_));
        CHECK_TRUE(sent.source_.is_unspecified());
        CHECK_TRUE(sent.destination_.is_broadcast());
        CHECK_TRUE(stack.configured(nic)->ip_address_.is_unspecified());
        check_no_completions(stack);
        CHECK_EQUAL(1, stack.dhcp(nic)->statistics_.declines_);

        for (uint64_t at = 1500; at < 1500 + address_claim_test_access::MAX_CHECK_MS; at += 100)
        {
            stack.poll(at);
        }

        CHECK_TRUE(stack.configured(nic)->ip_address_.is_unspecified());
        CHECK_EQUAL(0, stack.count(Counter::ARP_ANNOUNCEMENTS_SENT));
        CHECK_EQUAL(0, stack.count(Counter::DHCP_LEASES));
    }

    TEST(NetworkStackAddressingTests, ALeasedAddressIsDefendedThenGivenUp)
    {
        const uint64_t bound = Lease(0);
        const ethernet_frame claim =
            arp_packet{arp_packet_test_access::REQUEST, {.sender_mac_address_ = INTRUDER_MAC, .sender_ip_address_ = HOST, .target_mac_address_ = mac_address(), .target_ip_address_ = HOST}}
                .to_frame();
        const uint64_t announced = stack.count(Counter::ARP_ANNOUNCEMENTS_SENT);

        counter_values before = counter_snapshot(stack);

        Feed(claim, bound + 3000);
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::ARP_RECEIVED},
                              counter_change{Counter::ARP_ANNOUNCEMENTS_SENT}, counter_change{Counter::ARP_REPLIES_SENT});
        CHECK_EQUAL(announced + 1, stack.count(Counter::ARP_ANNOUNCEMENTS_SENT));
        CHECK_TRUE(stack.configured(nic)->ip_address_ == HOST);

        //  DHCP gives the address up before the stack decides whether to reply, so only the DECLINE is sent.

        nic.taken = nic.count;
        before = counter_snapshot(stack);
        Feed(claim, bound + 4000);
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::ARP_RECEIVED},
                              counter_change{Counter::UDP_SENT}, counter_change{Counter::IP_SENT},
                              counter_change{Counter::DHCP_LEASES_LOST});
        CHECK_TRUE(stack.configured(nic)->ip_address_.is_unspecified());
        CHECK_EQUAL(1, stack.count(Counter::DHCP_LEASES_LOST));
        CHECK_EQUAL(1, stack.dhcp(nic)->statistics_.declines_);

        CHECK_EQUAL(1, nic.Pending());
        CHECK_TRUE(NextDatagram());

        const dhcp_message::parse_result decline = dhcp_message::parse(sent.udp_->payload());

        CHECK_TRUE(decline.has_value());
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DECLINE), static_cast<int>(decline->type_));
    }

    TEST(NetworkStackAddressingTests, ALeasedAddressIsCheckedAgainWhenTheLinkComesUp)
    {
        const uint64_t bound = Lease(0);
        const uint64_t up = bound + 60000;

        nic.link_up_count++;
        stack.poll(up);

        CHECK_TRUE(stack.configured(nic)->ip_address_.is_unspecified());
        CHECK_EQUAL(static_cast<int>(network_stack::address_state::CHECKING), static_cast<int>(*stack.address_status(nic)));
        CHECK_EQUAL(1, stack.count(Counter::ADDRESS_RECHECKS));

        //  The lease is confirmed with a broadcast REQUEST from no address, then its address checked.

        CHECK_TRUE(NextDatagram());
        CHECK_TRUE(sent.source_.is_unspecified());
        CHECK_TRUE(sent.destination_.is_broadcast());

        const dhcp_message::parse_result request = dhcp_message::parse(sent.udp_->payload());

        CHECK_TRUE(request.has_value());
        CHECK_TRUE(request->requested_ip_address_ == HOST);
        CHECK_EQUAL(static_cast<int>(State::REBOOTING), static_cast<int>(stack.dhcp(nic)->state_));

        Feed(DhcpFrame(Reply(dhcp_message::message_type::ACK, request->xid_), ipv4_address::broadcast()), up);
        Checked(up);
        CHECK_EQUAL(static_cast<int>(network_stack::address_state::IN_USE), static_cast<int>(*stack.address_status(nic)));
        CHECK_EQUAL(1, stack.count(Counter::DHCP_LEASES));
        CHECK_EQUAL(0, stack.count(Counter::DHCP_LEASES_LOST));
        CHECK_EQUAL(2 * address_claim_test_access::PROBE_NUM, stack.count(Counter::ARP_PROBES_SENT));
    }

    TEST(NetworkStackAddressingTests, ALeaseIsNotReleasedFromItsAddressOnceTheLinkHasComeUpAgain)
    {
        const uint64_t bound = Lease(0);

        nic.link_up_count++;
        CHECK_TRUE(stack.prepare_release(nic, bound + 60000));
        CHECK_TRUE(stack.configured(nic)->ip_address_.is_unspecified());

        const uint64_t again = Lease(bound + 120000);

        nic.link_up_count++;
        CHECK_TRUE(stack.unbind(nic, again + 60000));

        //  Only the REQUEST that asks to keep the lease, from no address.

        CHECK_TRUE(NextDatagram());
        CHECK_TRUE(sent.source_.is_unspecified());
        CHECK_EQUAL(0, nic.Pending());
    }

    TEST(NetworkStackAddressingTests, EachChangeToALeaseChangesTheAddress)
    {
        auto check_address_changed = [&]()
        {
            check_only_completion(stack, network_stack_test_access::binding_id(stack, 0), completion_event::ADDRESS_CHANGED);
        };

        //  LEASED.

        const uint64_t bound = Lease(0);

        check_address_changed();

        //  SUSPENDED when the link comes up, then RESUMED once the lease is confirmed and its address checked.

        const uint64_t up = bound + 60000;

        nic.link_up_count++;
        stack.poll(up);
        check_address_changed();

        CHECK_TRUE(NextDatagram());

        const dhcp_message::parse_result request = dhcp_message::parse(sent.udp_->payload());

        CHECK_TRUE(request.has_value());
        Feed(DhcpFrame(Reply(dhcp_message::message_type::ACK, request->xid_), ipv4_address::broadcast()), up);
        check_no_completions(stack);

        const uint64_t resumed = Checked(up);

        check_address_changed();
        stack.poll(resumed + address_claim_test_access::ANNOUNCE_INTERVAL_MS);

        //  RENEWED at T1, with the server's MAC learned first so the request goes out.

        const uint64_t renewal = stack.dhcp(nic)->lease_.renew_ms_;

        Feed(ArpRequestFrame(SERVER), renewal - 1);
        nic.taken = nic.count;
        stack.poll(renewal);
        CHECK_TRUE(NextDatagram());

        const dhcp_message::parse_result renew = dhcp_message::parse(sent.udp_->payload());

        CHECK_TRUE(renew.has_value());
        check_no_completions(stack);
        Feed(DhcpFrame(Reply(dhcp_message::message_type::ACK, renew->xid_), HOST), renewal);
        CHECK_EQUAL(1, stack.count(Counter::DHCP_RENEWALS));
        check_address_changed();

        //  LOST to a second claim, having defended against the first.

        const ethernet_frame claim = ArpFrom(INTRUDER_MAC, HOST, HOST).to_frame();

        Feed(claim, renewal + 1);
        check_no_completions(stack);
        Feed(claim, renewal + 2);
        CHECK_EQUAL(1, stack.count(Counter::DHCP_LEASES_LOST));
        check_address_changed();
    }

    TEST(NetworkStackAddressingTests, WithoutAnAddressOnlyBroadcastsAreTaken)
    {
        CHECK_TRUE(stack.start_dhcp(nic, 0));
        nic.taken = nic.count;

        const minstd::array<uint8_t, 4> payload = {1, 2, 3, 4};

        Feed(UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = 7, .destination_ = 5000}, byte_view(payload)), 0);
        CHECK_EQUAL(1, stack.count(Counter::IP_NOT_FOR_US));

        Feed(ArpRequestFrame(ipv4_address()), 0);
        CHECK_EQUAL(0, nic.Pending());
        CHECK_EQUAL(0, stack.count(Counter::ARP_REPLIES_SENT));

        const network_stack::echo_handle echo = Started(stack.start_echo(SERVER, 1, 8, 0));

        CHECK_EQUAL(static_cast<int>(network_stack::echo_state::NO_ROUTE), static_cast<int>(stack.echo(echo).state_));
        CHECK_EQUAL(1, stack.count(Counter::IP_NO_ROUTE));

        //  A reply to a client that isn't asking is no one's.

        Feed(DhcpFrame(Reply(dhcp_message::message_type::ACK, 1), ipv4_address::broadcast()), 0);
        CHECK_EQUAL(0, stack.count(Counter::DHCP_LEASES));
    }

    TEST(NetworkStackAddressingTests, LostLeaseUnconfiguresAndUnbindReleases)
    {
        Lease(0, 100);

        stack.poll(50000);
        CHECK_TRUE(NextDatagram());
        CHECK_TRUE(sent.destination_ == SERVER);
        CHECK_TRUE(sent.destination_mac_ == SERVER_MAC);
        CHECK_TRUE(sent.source_ == HOST);

        const dhcp_message::parse_result request = dhcp_message::parse(sent.udp_->payload());

        CHECK_TRUE(request.has_value());
        Feed(DhcpFrame(Reply(dhcp_message::message_type::NAK, request->xid_), ipv4_address::broadcast()), 50010);

        network_stack::configuration configuration;

        CHECK_TRUE(stack.configured(nic).has_value());
        configuration = stack.configured(nic).value();
        CHECK_TRUE(configuration.ip_address_.is_unspecified());
        CHECK_EQUAL(1, stack.count(Counter::DHCP_LEASES_LOST));
        uint32_t neighbours = 0;

        stack.neighbours(nic)->for_each([&](const arp_cache::entry &) { neighbours++; });
        CHECK_EQUAL(0U, neighbours);

        const uint64_t leased = Lease(60000);

        CHECK_TRUE(stack.prepare_release(nic, leased + address_claim_test_access::ANNOUNCE_INTERVAL_MS));
        CHECK_EQUAL(0, nic.Pending());
        CHECK_TRUE(stack.unbind(nic, leased + address_claim_test_access::ANNOUNCE_INTERVAL_MS));
        CHECK_TRUE(NextDatagram());

        const dhcp_message::parse_result release = dhcp_message::parse(sent.udp_->payload());

        CHECK_TRUE(release.has_value());
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::RELEASE), static_cast<int>(release->type_));
        CHECK_TRUE(sent.destination_ == SERVER);
        CHECK_FALSE(stack.configured(nic).has_value());
    }

    TEST(NetworkStackAddressingTests, AClientsUnicastsLeaveByItsOwnInterfaceToAServerOffTheSubnet)
    {
        const ipv4_address far_server(203, 0, 113, 5);
        FakeInterface first_bound;
        network_stack::configuration configuration;

        configuration.ip_address_ = ipv4_address(192, 168, 1, 50);
        configuration.prefix_length_ = 24;
        configuration.gateway_ip_address_ = ipv4_address(192, 168, 1, 1);
        CHECK_TRUE(stack.bind(first_bound, configuration, 0));

        for (uint64_t at = 0; at <= address_claim_test_access::MAX_CHECK_MS + address_claim_test_access::ANNOUNCE_INTERVAL_MS; at += 10)
        {
            stack.poll(at);
        }

        CHECK_TRUE(stack.configured(first_bound)->ip_address_ == configuration.ip_address_);

        const uint64_t start = address_claim_test_access::MAX_CHECK_MS + address_claim_test_access::ANNOUNCE_INTERVAL_MS + 10;

        CHECK_TRUE(stack.start_dhcp(nic, start));
        CHECK_TRUE(NextDatagram());

        const dhcp_message::parse_result discover = dhcp_message::parse(sent.udp_->payload());
        dhcp_message offer = Reply(dhcp_message::message_type::OFFER, discover->xid_);
        dhcp_message ack = Reply(dhcp_message::message_type::ACK, discover->xid_);

        offer.server_identifier_ = far_server;
        ack.server_identifier_ = far_server;
        Feed(DhcpFrame(offer, ipv4_address::broadcast()), start);
        CHECK_TRUE(NextDatagram());
        Feed(DhcpFrame(ack, ipv4_address::broadcast()), start);

        const uint64_t bound = Checked(start);

        stack.poll(bound + address_claim_test_access::ANNOUNCE_INTERVAL_MS);
        nic.taken = nic.count;
        first_bound.taken = first_bound.count;

        //  T1, long after the router's ARP entry expired: the renewal asks for it here, and waits.

        const uint64_t renewal = start + 1800000;

        stack.poll(renewal);
        CHECK_EQUAL(0, first_bound.Pending());
        CHECK_EQUAL(1, nic.Pending());

        //  The reply to a ping waits too, and doesn't take its place.

        Feed(icmp_echo_datagram_for({.source_ = OTHER, .destination_ = HOST}, 1, {.type_ = icmp_message::ECHO_REQUEST, .identifier_ = 1, .sequence_ = 1}, byte_view())
                 .to_frame({.source_ = SERVER_MAC, .destination_ = HOST_MAC}),
             renewal);
        nic.taken = nic.count;

        const ethernet_frame router_answers = arp_packet{arp_packet_test_access::REPLY, {.sender_mac_address_ = SERVER_MAC,
                                                                             .sender_ip_address_ = SERVER,
                                                                             .target_mac_address_ = HOST_MAC,
                                                                             .target_ip_address_ = HOST}}
                                                  .to_frame();

        Feed(router_answers, renewal);
        CHECK_EQUAL(0, first_bound.Pending());
        CHECK_TRUE(NextDatagram());
        CHECK_TRUE(sent.source_ == HOST);
        CHECK_TRUE(sent.destination_ == far_server);
        CHECK_TRUE(sent.destination_mac_ == SERVER_MAC);

        CHECK_TRUE(stack.prepare_release(nic, renewal));
        CHECK_TRUE(stack.unbind(nic, renewal));
        CHECK_EQUAL(0, first_bound.Pending());
        CHECK_TRUE(NextDatagram());

        const dhcp_message::parse_result release = dhcp_message::parse(sent.udp_->payload());

        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::RELEASE), static_cast<int>(release->type_));
        CHECK_TRUE(sent.destination_ == far_server);
        CHECK_TRUE(sent.destination_mac_ == SERVER_MAC);
    }

    TEST(NetworkStackAddressingTests, ADhcpMessageWithNoRouteIsNotCountedAsSent)
    {
        CHECK_TRUE(stack.start_dhcp(nic, 0));
        CHECK_TRUE(NextDatagram());
        CHECK_EQUAL(1, stack.count(Counter::UDP_SENT));

        //  A server off the subnet, and no router to reach it by.

        const uint32_t xid = dhcp_message::parse(sent.udp_->payload())->xid_;

        for (const dhcp_message::message_type type : {dhcp_message::message_type::OFFER, dhcp_message::message_type::ACK})
        {
            dhcp_message reply = Reply(type, xid);

            reply.server_identifier_ = ipv4_address(203, 0, 113, 5);
            reply.router_ip_address_ = ipv4_address();
            Feed(DhcpFrame(reply, ipv4_address::broadcast()), 0);
        }

        stack.poll(Checked(0) + address_claim_test_access::ANNOUNCE_INTERVAL_MS);

        const counter_values before = counter_snapshot(stack);

        stack.poll(stack.dhcp(nic)->lease_.renew_ms_);
        check_counter_changes(before, stack, counter_change{Counter::IP_NO_ROUTE});
    }

    TEST(NetworkStackAddressingTests, AReleaseFindsTheServerWithArpBeforeGoingOut)
    {
        const uint64_t forgotten = Lease(0) + arp_cache_test_access::LIFETIME_MS + address_claim_test_access::ANNOUNCE_INTERVAL_MS + 1;

        stack.poll(forgotten);
        nic.taken = nic.count;

        const uint64_t requests = stack.count(Counter::ARP_REQUESTS_SENT);

        CHECK_FALSE(stack.prepare_release(nic, forgotten));
        CHECK_FALSE(stack.prepare_release(nic, forgotten + 10));
        CHECK_EQUAL(requests + 1, stack.count(Counter::ARP_REQUESTS_SENT));
        CHECK_EQUAL(1, nic.Pending());
        nic.taken = nic.count;

        Feed(arp_packet{arp_packet_test_access::REPLY, {.sender_mac_address_ = SERVER_MAC,
                                            .sender_ip_address_ = SERVER,
                                            .target_mac_address_ = HOST_MAC,
                                            .target_ip_address_ = HOST}}
                 .to_frame(),
             forgotten + 20);

        CHECK_TRUE(stack.prepare_release(nic, forgotten + 20));
        CHECK_TRUE(stack.unbind(nic, forgotten + 20));
        CHECK_TRUE(NextDatagram());

        const dhcp_message::parse_result release = dhcp_message::parse(sent.udp_->payload());

        CHECK_TRUE(release.has_value());
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::RELEASE), static_cast<int>(release->type_));
        CHECK_TRUE(sent.source_ == HOST);
        CHECK_TRUE(sent.destination_ == SERVER);
        CHECK_TRUE(sent.destination_mac_ == SERVER_MAC);
    }

    TEST(NetworkStackAddressingTests, AServerNobodyCanFindGetsNoReleaseAndTheInterfaceIsStillForgotten)
    {
        const uint64_t forgotten = Lease(0) + arp_cache_test_access::LIFETIME_MS + address_claim_test_access::ANNOUNCE_INTERVAL_MS + 1;

        stack.poll(forgotten);
        nic.taken = nic.count;

        const uint64_t requests = stack.count(Counter::ARP_REQUESTS_SENT);
        const uint64_t dropped = stack.count(Counter::HELD_FRAMES_DROPPED);

        CHECK_FALSE(stack.prepare_release(nic, forgotten));

        for (uint64_t at = forgotten; at < forgotten + network_stack::MAX_RELEASE_WAIT_MS; at += 10)
        {
            stack.poll(at);
        }

        CHECK_EQUAL(requests + arp_cache_test_access::MAX_REQUESTS, stack.count(Counter::ARP_REQUESTS_SENT));
        nic.taken = nic.count;

        CHECK_TRUE(stack.unbind(nic, forgotten + network_stack::MAX_RELEASE_WAIT_MS));
        CHECK_EQUAL(0, nic.Pending());
        CHECK_EQUAL(dropped, stack.count(Counter::HELD_FRAMES_DROPPED));
        CHECK_FALSE(stack.configured(nic).has_value());
    }

    TEST(NetworkStackAddressingTests, AReleaseWithNothingToWaitForIsReadyAtOnce)
    {
        CHECK_TRUE(stack.prepare_release(nic, 0));

        CHECK_TRUE(stack.start_dhcp(nic, 0));
        nic.taken = nic.count;
        CHECK_TRUE(stack.prepare_release(nic, 0));
        CHECK_EQUAL(0, nic.Pending());

        const uint64_t forgotten = Lease(0) + arp_cache_test_access::LIFETIME_MS + address_claim_test_access::ANNOUNCE_INTERVAL_MS + 1;

        stack.poll(forgotten);
        nic.taken = nic.count;
        nic.link_is_up = false;
        CHECK_TRUE(stack.prepare_release(nic, forgotten));
        CHECK_EQUAL(0, nic.Pending());
    }

    TEST(NetworkStackAddressingTests, StaticConfigurationStopsDhcp)
    {
        CHECK_TRUE(stack.start_dhcp(nic, 0));
        Configure();

        network_stack::dhcp_status status;

        CHECK_TRUE(stack.dhcp(nic).has_value());
        status = stack.dhcp(nic).value();
        CHECK_EQUAL(static_cast<int>(State::STOPPED), static_cast<int>(status.state_));
        CHECK_EQUAL(arp_cache_test_access::LIFETIME_MS, stack.next_deadline());       //  the server's ARP entry, and no DHCP timer

        network_stack::configuration bad;

        bad.ip_address_ = HOST;
        bad.prefix_length_ = 24;
        bad.dns_server_ip_address_ = ipv4_address::broadcast();
        CHECK_FALSE(stack.bind(nic, bad, 0));
    }

    TEST(NetworkStackAddressingTests, LookupQueriesTheServerThenAnswersFromTheCache)
    {
        Configure();

        const network_stack::lookup_handle slot = Started(stack.start_lookup("Peer.TNIC", 0));

        CHECK_EQUAL(static_cast<int>(LookupState::WAITING), static_cast<int>(stack.lookup(slot).state_));
        CHECK_TRUE(NextDatagram());
        CHECK_TRUE(sent.destination_ == SERVER);
        CHECK_EQUAL(DNS_SERVER_PORT, sent.udp_->destination_port());
        CHECK_TRUE(sent.udp_->source_port() >= network_stack_test_access::FIRST_EPHEMERAL_PORT);

        const uint16_t id = sent.udp_->payload().be16(0);
        const uint16_t port = sent.udp_->source_port();
        const dns_message response = DnsResponse(id, "peer.tnic", true, OTHER, 60);

        Feed(UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = DNS_SERVER_PORT, .destination_ = port}, response.bytes()), 100);

        CHECK_EQUAL(static_cast<int>(LookupState::RESOLVED), static_cast<int>(stack.lookup(slot).state_));
        CHECK_TRUE(stack.lookup(slot).ip_address_ == OTHER);
        CHECK_FALSE(stack.lookup(slot).cached_);
        stack.finish_lookup(slot);

        const network_stack::lookup_handle again = Started(stack.start_lookup("peer.tnic.", 200));

        CHECK_EQUAL(static_cast<int>(LookupState::RESOLVED), static_cast<int>(stack.lookup(again).state_));
        CHECK_TRUE(stack.lookup(again).cached_);
        CHECK_EQUAL(0, nic.Pending());
        CHECK_EQUAL(1, stack.count(Counter::DNS_CACHE_HITS));
        stack.finish_lookup(again);

        CHECK_TRUE(stack.lookup(Started(stack.start_lookup("peer.tnic", 60100))).state_ == LookupState::WAITING);
    }

    TEST(NetworkStackAddressingTests, AnAnswerIsCachedOnlyForTheServerAndLinkItCameFrom)
    {
        //  Bound again, though with the same server.

        Configure();
        CacheAnAnswer(0);
        Configure();
        CHECK_FALSE(IsCached(0));

        //  The link comes up again.

        CacheAnAnswer(0);
        nic.link_up_count++;

        const uint64_t up = Checked(10000);

        Feed(ArpRequestFrame(SERVER), up);
        nic.taken = nic.count = 0;
        CHECK_FALSE(IsCached(up));

        //  Another link's server takes over, and then an answer comes to a lookup from before that.

        FakeInterface second;
        network_stack::configuration configuration;

        configuration.ip_address_ = ipv4_address(192, 168, 1, 50);
        configuration.prefix_length_ = 24;
        configuration.dns_server_ip_address_ = ipv4_address(192, 168, 1, 1);
        CHECK_TRUE(stack.bind(second, configuration, up));

        uint64_t now = up;

        while (stack.configured(second)->ip_address_.is_unspecified())
        {
            now = stack.next_deadline();
            stack.poll(now);
        }

        Feed(ArpRequestFrame(SERVER), now);
        nic.taken = nic.count = 0;
        CacheAnAnswer(now);

        const network_stack::lookup_handle before = Started(stack.start_lookup("other.tnic", now));

        CHECK_TRUE(NextDatagram());

        const uint16_t id = sent.udp_->payload().be16(0);
        const uint16_t port = sent.udp_->source_port();

        nic.link_is_up = false;
        CHECK_FALSE(IsCached(now));

        const dns_message late = DnsResponse(id, "other.tnic", true, OTHER, 86400);

        Feed(UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = DNS_SERVER_PORT, .destination_ = port}, late.bytes()), now);
        CHECK_EQUAL(static_cast<int>(LookupState::RESOLVED), static_cast<int>(stack.lookup(before).state_));
        CHECK_FALSE(stack.lookup(Started(stack.start_lookup("other.tnic", now))).cached_);

        CHECK_TRUE(stack.unbind(second, now));
    }

    TEST(NetworkStackAddressingTests, ARenewalThatMovesUsForgetsCachedAnswers)
    {
        Lease(0);

        const uint64_t renewal = stack.dhcp(nic)->lease_.renew_ms_;

        Feed(ArpRequestFrame(SERVER), renewal - 1);
        nic.taken = nic.count = 0;
        CacheAnAnswer(renewal - 1);

        //  The same link, binding and server, but another address.

        stack.poll(renewal);
        CHECK_TRUE(NextDatagram());
        Feed(DhcpFrame(Reply(dhcp_message::message_type::ACK, dhcp_message::parse(sent.udp_->payload())->xid_, OTHER), HOST), renewal);

        uint64_t now = renewal;

        while (stack.configured(nic)->ip_address_ == HOST)
        {
            CHECK_TRUE(now <= renewal + address_claim_test_access::MAX_CHECK_MS);
            now = stack.next_deadline();
            stack.poll(now);
        }

        CHECK_TRUE(stack.configured(nic)->ip_address_ == OTHER);
        CHECK_TRUE(stack.configured(nic)->dns_server_ip_address_ == SERVER);
        CHECK_FALSE(IsCached(now));
    }

    TEST(NetworkStackAddressingTests, LookupRetriesThenTimesOut)
    {
        Configure();

        const network_stack::lookup_handle slot = Started(stack.start_lookup("lost.tnic", 0));

        CHECK_EQUAL(network_stack_test_access::DNS_RETRY_MS, stack.next_deadline());

        for (uint32_t query = 2; query <= network_stack_test_access::DNS_ATTEMPTS; query++)
        {
            stack.poll(network_stack_test_access::DNS_RETRY_MS * (query - 1));
            CHECK_EQUAL(query, stack.lookup(slot).queries_);
        }

        stack.poll(network_stack_test_access::DNS_RETRY_MS * network_stack_test_access::DNS_ATTEMPTS);
        CHECK_EQUAL(static_cast<int>(LookupState::TIMED_OUT), static_cast<int>(stack.lookup(slot).state_));
        CHECK_EQUAL(network_stack_test_access::DNS_ATTEMPTS, nic.Pending());
        CHECK_EQUAL(network_stack_test_access::DNS_ATTEMPTS, stack.count(Counter::DNS_QUERIES_SENT));
    }

    //  In the first DISCOVER a stack with 'key' sends.

    uint32_t FirstTransactionId(const stack_key &key)
    {
        network_stack::create_result owner = create_test_stack(key);
        FakeInterface nic;

        CHECK_TRUE((*owner)->start_dhcp(nic, 0));

        return dhcp_message::parse(ParseSentUdp(*nic.Take())->udp_->payload())->xid_;
    }

    //  The query a stack with 'key' sends first, after 'restarts' of DHCP on another interface.

    struct FirstQuery
    {
        uint16_t id_ = 0;
        uint16_t port_ = 0;

        bool operator==(const FirstQuery &) const = default;
    };

    FirstQuery QueryAfter(const stack_key &key, uint32_t restarts)
    {
        network_stack::create_result owner = create_test_stack(key);
        network_stack &stack = **owner;
        FakeInterface nic;
        FakeInterface other;
        network_stack::configuration configuration;

        configuration.ip_address_ = HOST;
        configuration.prefix_length_ = 24;
        configuration.dns_server_ip_address_ = SERVER;
        CHECK_TRUE(stack.bind(nic, configuration, 0));

        uint64_t now = 0;

        while (stack.configured(nic)->ip_address_.is_unspecified())
        {
            now = stack.next_deadline();
            stack.poll(now);
        }

        for (uint32_t i = 0; i < restarts; i++)
        {
            CHECK_TRUE(stack.start_dhcp(other, now));
        }

        stack.input(nic, ArpRequestFrame(SERVER), now);
        nic.taken = nic.count;
        Started(stack.start_lookup("peer.tnic", now));

        const minstd::optional<SentDatagram> query = ParseSentUdp(*nic.Take());

        CHECK_TRUE(query.has_value());

        return {.id_ = query->udp_->payload().be16(0), .port_ = query->udp_->source_port()};
    }

    TEST(NetworkStackAddressingTests, TheKeyDecidesTransactionIdsQueryIdsAndPorts)
    {
        CHECK_EQUAL(FirstTransactionId(test_key()), FirstTransactionId(test_key()));
        CHECK_TRUE(FirstTransactionId(test_key()) != FirstTransactionId(test_key(2)));

        const FirstQuery query = QueryAfter(test_key(), 0);
        const FirstQuery with_another_key = QueryAfter(test_key(2), 0);

        CHECK_TRUE(query == QueryAfter(test_key(), 0));
        CHECK_TRUE((query.id_ != with_another_key.id_) && (query.port_ != with_another_key.port_));
    }

    //  A DISCOVER's id is the first number of a fork of its own.

    TEST(NetworkStackAddressingTests, EachNumberComesFromTheGeneratorForItsPurpose)
    {
        secure_random local_network(test_key(), secure_random::purpose::LOCAL_NETWORK);
        secure_random dns(test_key(), secure_random::purpose::DNS);
        const mac_address hardware = FakeInterface().address();

        CHECK_EQUAL(static_cast<uint32_t>(local_network.fork(hardware)()), FirstTransactionId(test_key()));

        const FirstQuery query = QueryAfter(test_key(), 0);

        CHECK_EQUAL(static_cast<uint16_t>(dns()), query.id_);
        CHECK_EQUAL(network_stack_test_access::FIRST_EPHEMERAL_PORT + dns() % (65536 - network_stack_test_access::FIRST_EPHEMERAL_PORT), query.port_);
    }

    TEST(NetworkStackAddressingTests, DhcpDrawsNothingThatDnsUses)
    {
        CHECK_TRUE(QueryAfter(test_key(), 0) == QueryAfter(test_key(), 5));
    }

    TEST(NetworkStackAddressingTests, EachStartOfDhcpHasNewTransactionIds)
    {
        CHECK_TRUE(stack.start_dhcp(nic, 0));
        CHECK_TRUE(NextDatagram());

        const uint32_t first = dhcp_message::parse(sent.udp_->payload())->xid_;

        CHECK_TRUE(stack.start_dhcp(nic, 0));
        CHECK_TRUE(NextDatagram());
        CHECK_TRUE(dhcp_message::parse(sent.udp_->payload())->xid_ != first);
    }

    TEST(NetworkStackAddressingTests, ATruncatedAnswerEndsTheLookupAndIsNotCached)
    {
        Configure();

        const network_stack::lookup_handle slot = Started(stack.start_lookup("peer.tnic", 0));

        CHECK_TRUE(NextDatagram());

        const uint16_t port = sent.udp_->source_port();
        dns_message response = DnsResponse(sent.udp_->payload().be16(0), "peer.tnic", true, OTHER, 60);

        response.set_be16(2, 0x8380);
        Feed(UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = DNS_SERVER_PORT, .destination_ = port}, response.bytes()), 1);

        CHECK_EQUAL(static_cast<int>(LookupState::TRUNCATED), static_cast<int>(stack.lookup(slot).state_));
        CHECK_TRUE(stack.lookup(slot).ip_address_.is_unspecified());
        stack.finish_lookup(slot);

        const network_stack::lookup_handle again = Started(stack.start_lookup("peer.tnic", 2));

        CHECK_EQUAL(static_cast<int>(LookupState::WAITING), static_cast<int>(stack.lookup(again).state_));
    }

    TEST(NetworkStackAddressingTests, ARenewalThatChangesTheRouterForgetsItsRedirects)
    {
        const ipv4_address far_host(203, 0, 113, 9);
        const ipv4_address redirected(10, 0, 2, 3);
        const ipv4_address new_router(10, 0, 2, 4);
        const uint64_t bound = Lease(0);
        const uint64_t announced = bound + address_claim_test_access::ANNOUNCE_INTERVAL_MS;

        const ipv4_datagram quoted = udp_datagram_for({.source_ = HOST, .destination_ = far_host}, 1, {.source_ = 9000, .destination_ = 7}, byte_view());
        byte_buffer<icmp_message::HEADER_SIZE> header;

        header.append(icmp_message::REDIRECT);
        header.append(1);
        header.append_be16(0);
        header.append_be32(redirected.value());
        header.put_be16(2, checksum_finish(checksum_add(checksum_add(0, header.view()), quoted.bytes())));

        //  Just before T1, so the redirect is still within its lifetime at the renewal.

        const uint64_t renewal = stack.dhcp(nic)->lease_.renew_ms_;

        CHECK(announced < renewal);
        Feed(ipv4_datagram(ipv4_header::PROTOCOL_ICMP, SERVER_TO_HOST, 3, {.header_ = header.view(), .data_ = quoted.bytes()})
                 .to_frame({.source_ = SERVER_MAC, .destination_ = HOST_MAC}),
             renewal - 1);
        CHECK_EQUAL(1, stack.count(Counter::ICMP_REDIRECTS_ACCEPTED));

        stack.poll(renewal);
        nic.taken = nic.count - 1;
        Feed(ArpRequestFrame(SERVER), renewal);
        nic.taken = nic.count - 2;
        CHECK_TRUE(NextDatagram());

        dhcp_message ack = Reply(dhcp_message::message_type::ACK, dhcp_message::parse(sent.udp_->payload())->xid_);

        ack.router_ip_address_ = new_router;
        Feed(DhcpFrame(ack, HOST), renewal);
        CHECK_TRUE(stack.configured(nic)->gateway_ip_address_ == new_router);
        nic.taken = nic.count;

        Started(stack.start_echo(far_host, 1, 0, renewal));
        CHECK_EQUAL(1, nic.Pending());

        const arp_packet::parse_result asked = arp_packet::parse(*nic.Take());

        CHECK_TRUE(asked.has_value());
        CHECK_TRUE(asked->target_address() == new_router);
    }

    TEST(NetworkStackAddressingTests, TheDhcpPortIsRefusedOnlyWithNoClientOnIt)
    {
        const minstd::array<uint8_t, 8> payload = {};
        const ethernet_frame stray = UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = 1000, .destination_ = DHCP_CLIENT_PORT}, byte_view(payload));
        const uint64_t bound = Lease(0);

        counter_values before = counter_snapshot(stack);

        Feed(stray, bound + address_claim_test_access::ANNOUNCE_INTERVAL_MS);
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                              counter_change{Counter::UDP_RECEIVED}, counter_change{Counter::UDP_NO_PORT});
        CHECK_EQUAL(1, stack.count(Counter::UDP_NO_PORT));
        CHECK_EQUAL(0, stack.count(Counter::ICMP_ERRORS_SENT));
        CHECK_EQUAL(0, nic.Pending());

        CHECK_TRUE(stack.unbind(nic, bound + address_claim_test_access::ANNOUNCE_INTERVAL_MS));
        Configure();

        before = counter_snapshot(stack);
        Feed(stray, 1);
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                              counter_change{Counter::UDP_RECEIVED}, counter_change{Counter::UDP_NO_PORT},
                              counter_change{Counter::ICMP_ERRORS_SENT}, counter_change{Counter::IP_SENT});
        CHECK_EQUAL(2, stack.count(Counter::UDP_NO_PORT));
        CHECK_EQUAL(1, stack.count(Counter::ICMP_ERRORS_SENT));
        CHECK_EQUAL(1, nic.Pending());
    }

    TEST(NetworkStackAddressingTests, AMalformedDhcpMessageIsCountedAndChangesNothing)
    {
        const uint64_t announced = Lease(0) + address_claim_test_access::ANNOUNCE_INTERVAL_MS;
        const minstd::array<uint8_t, 8> payload = {};

        take_completions(stack);

        const counter_values before = counter_snapshot(stack);

        Feed(UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = DHCP_SERVER_PORT, .destination_ = DHCP_CLIENT_PORT}, byte_view(payload)), announced);
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                              counter_change{Counter::UDP_RECEIVED}, counter_change{Counter::DHCP_MALFORMED});
        CHECK_EQUAL(static_cast<int>(State::BOUND), static_cast<int>(stack.dhcp(nic)->state_));
        CHECK_TRUE(stack.configured(nic)->ip_address_ == HOST);
        CHECK_EQUAL(0, nic.Pending());
        check_no_completions(stack);
    }
    
    TEST(NetworkStackAddressingTests, OnlyTheServerRefusingThePortEndsALookup)
    {
        Configure();

        const network_stack::lookup_handle slot = Started(stack.start_lookup("peer.tnic", 0));

        CHECK_TRUE(NextDatagram());

        const uint16_t port = sent.udp_->source_port();

        auto error = [&](ipv4_address reporter, uint16_t source_port, uint16_t destination_port, const icmp_error_fields &fields)
        {
            const ipv4_datagram query = udp_datagram_for({.source_ = HOST, .destination_ = SERVER}, 1, {.source_ = source_port, .destination_ = destination_port}, byte_view());

            return icmp_error_datagram_for({.source_ = reporter, .destination_ = HOST}, 2, fields, query.bytes())
                .to_frame({.source_ = SERVER_MAC, .destination_ = HOST_MAC});
        };

        const icmp_error_fields refused = {.type_ = icmp_message::DESTINATION_UNREACHABLE, .code_ = icmp_message::CODE_PORT_UNREACHABLE};

        auto feed_error = [&](const ethernet_frame &input_frame, uint64_t at)
        {
            const counter_values before = counter_snapshot(stack);

            Feed(input_frame, at);
            check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                                  counter_change{Counter::ICMP_RECEIVED}, counter_change{Counter::ICMP_ERRORS_RECEIVED});
        };

        //  Another port, another service, another reporter, or an error a retry may outlast.

        feed_error(error(SERVER, static_cast<uint16_t>(port + 1), DNS_SERVER_PORT, refused), 1);
        feed_error(error(SERVER, port, 5353, refused), 1);
        feed_error(error(OTHER, port, DNS_SERVER_PORT, refused), 1);
        feed_error(error(SERVER, port, DNS_SERVER_PORT, {.type_ = icmp_message::DESTINATION_UNREACHABLE, .code_ = 1}), 1);
        feed_error(error(SERVER, port, DNS_SERVER_PORT, {.type_ = icmp_message::TIME_EXCEEDED, .code_ = 0}), 1);
        CHECK_EQUAL(static_cast<int>(LookupState::WAITING), static_cast<int>(stack.lookup(slot).state_));

        feed_error(error(SERVER, port, DNS_SERVER_PORT, refused), 2);
        CHECK_EQUAL(static_cast<int>(LookupState::SERVER_UNREACHABLE), static_cast<int>(stack.lookup(slot).state_));
        CHECK_EQUAL(1, stack.lookup(slot).queries_);
    }

    TEST(NetworkStackAddressingTests, ForgedResponsesLeaveTheLookupWaiting)
    {
        Configure();

        const network_stack::lookup_handle slot = Started(stack.start_lookup("peer.tnic", 0));

        CHECK_TRUE(NextDatagram());

        const uint16_t id = sent.udp_->payload().be16(0);
        const uint16_t port = sent.udp_->source_port();
        const dns_message forged = DnsResponse(static_cast<uint16_t>(id + 1), "peer.tnic", true, OTHER, 60);
        const dns_message response = DnsResponse(id, "peer.tnic", true, OTHER, 60);

        auto feed_ignored = [&](const ethernet_frame &input_frame)
        {
            const counter_values before = counter_snapshot(stack);

            Feed(input_frame, 1);
            check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                                  counter_change{Counter::UDP_RECEIVED}, counter_change{Counter::DNS_RESPONSES_IGNORED});
        };

        feed_ignored(UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = DNS_SERVER_PORT, .destination_ = port}, forged.bytes()));
        feed_ignored(UdpFrame(HOST_MAC, {.source_ = OTHER, .destination_ = HOST}, {.source_ = DNS_SERVER_PORT, .destination_ = port}, response.bytes()));
        feed_ignored(UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = 5353, .destination_ = port}, response.bytes()));
        feed_ignored(UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = DNS_SERVER_PORT, .destination_ = port}, response.bytes().first(5)));

        CHECK_EQUAL(static_cast<int>(LookupState::WAITING), static_cast<int>(stack.lookup(slot).state_));
        CHECK_EQUAL(4, stack.count(Counter::DNS_RESPONSES_IGNORED));
        CHECK_EQUAL(0, nic.Pending());
    }

    TEST(NetworkStackAddressingTests, ASettledLookupsPortIsUnreachableUntilFinished)
    {
        Configure();

        const network_stack::lookup_handle slot = Started(stack.start_lookup("peer.tnic", 0));

        CHECK_TRUE(NextDatagram());

        const uint16_t port = sent.udp_->source_port();
        const dns_message response = DnsResponse(sent.udp_->payload().be16(0), "peer.tnic", true, OTHER, 60);
        const ethernet_frame answer = UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = DNS_SERVER_PORT, .destination_ = port}, response.bytes());

        counter_values before = counter_snapshot(stack);

        Feed(answer, 1);
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                              counter_change{Counter::UDP_RECEIVED}, counter_change{Counter::DNS_RESPONSES});
        CHECK_EQUAL(static_cast<int>(LookupState::RESOLVED), static_cast<int>(stack.lookup(slot).state_));
        CHECK_EQUAL(0, nic.Pending());

        auto feed_refused = [&](uint64_t at)
        {
            const counter_values before = counter_snapshot(stack);

            Feed(answer, at);
            check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                                  counter_change{Counter::UDP_RECEIVED}, counter_change{Counter::UDP_NO_PORT},
                                  counter_change{Counter::ICMP_ERRORS_SENT}, counter_change{Counter::IP_SENT});
            CHECK_EQUAL(1, nic.Pending());

            const ipv4_header::parse_result error = ipv4_header::parse(*nic.Take());

            CHECK_TRUE(error.has_value());

            const icmp_message::parse_result message = icmp_message::parse(*error);

            CHECK_TRUE(message.has_value());
            CHECK_EQUAL(icmp_message::DESTINATION_UNREACHABLE, message->type());
            CHECK_EQUAL(icmp_message::CODE_PORT_UNREACHABLE, message->code());
        };

        //  Far enough apart for the limit on ICMP errors to let both out.

        feed_refused(1000);
        CHECK_EQUAL(static_cast<int>(LookupState::RESOLVED), static_cast<int>(stack.lookup(slot).state_));

        stack.finish_lookup(slot);
        feed_refused(2000);
    }

    TEST(NetworkStackAddressingTests, AnErrorQuotingASettledLookupChangesNothing)
    {
        Configure();

        const network_stack::lookup_handle slot = Started(stack.start_lookup("peer.tnic", 0));

        CHECK_TRUE(NextDatagram());

        const uint16_t port = sent.udp_->source_port();
        const dns_message response = DnsResponse(sent.udp_->payload().be16(0), "peer.tnic", true, OTHER, 60);

        Feed(UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = DNS_SERVER_PORT, .destination_ = port}, response.bytes()), 1);

        const network_stack::lookup_status settled = stack.lookup(slot);

        CHECK_EQUAL(static_cast<int>(LookupState::RESOLVED), static_cast<int>(settled.state_));

        const ipv4_datagram query = udp_datagram_for({.source_ = HOST, .destination_ = SERVER}, 1, {.source_ = port, .destination_ = DNS_SERVER_PORT}, byte_view());
        const icmp_error_fields refused = {.type_ = icmp_message::DESTINATION_UNREACHABLE, .code_ = icmp_message::CODE_PORT_UNREACHABLE};
        const counter_values before = counter_snapshot(stack);

        take_completions(stack);

        Feed(icmp_error_datagram_for({.source_ = SERVER, .destination_ = HOST}, 2, refused, query.bytes())
                 .to_frame({.source_ = SERVER_MAC, .destination_ = HOST_MAC}),
             2);
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                              counter_change{Counter::ICMP_RECEIVED}, counter_change{Counter::ICMP_ERRORS_RECEIVED});

        const network_stack::lookup_status after = stack.lookup(slot);

        CHECK_EQUAL(static_cast<int>(LookupState::RESOLVED), static_cast<int>(after.state_));
        CHECK_TRUE(after.ip_address_ == OTHER);
        CHECK_EQUAL(settled.queries_, after.queries_);
        check_no_completions(stack);
        CHECK_EQUAL(0, nic.Pending());
    }

    TEST(NetworkStackAddressingTests, AnErrorQuotingDhcpChangesNothing)
    {
        const ipv4_datagram request = udp_datagram_for({.source_ = HOST, .destination_ = SERVER}, 1, {.source_ = DHCP_CLIENT_PORT, .destination_ = DHCP_SERVER_PORT}, byte_view());
        const icmp_error_fields refused = {.type_ = icmp_message::DESTINATION_UNREACHABLE, .code_ = icmp_message::CODE_PORT_UNREACHABLE};
        const ethernet_frame error = icmp_error_datagram_for({.source_ = SERVER, .destination_ = HOST}, 2, refused, request.bytes())
                                         .to_frame({.source_ = SERVER_MAC, .destination_ = HOST_MAC});

        auto feed_error = [&](State state, uint64_t at)
        {
            const network_stack::configuration configured = *stack.configured(nic);
            const counter_values before = counter_snapshot(stack);

            take_completions(stack);

            CHECK_EQUAL(static_cast<int>(state), static_cast<int>(stack.dhcp(nic)->state_));

            Feed(error, at);
            check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                                  counter_change{Counter::ICMP_RECEIVED}, counter_change{Counter::ICMP_ERRORS_RECEIVED});

            const network_stack::configuration after = *stack.configured(nic);

            CHECK_EQUAL(static_cast<int>(state), static_cast<int>(stack.dhcp(nic)->state_));
            CHECK_TRUE(after.ip_address_ == HOST);
            CHECK_TRUE(after.ip_address_ == configured.ip_address_);
            CHECK_EQUAL(configured.prefix_length_, after.prefix_length_);
            CHECK_TRUE(after.gateway_ip_address_ == configured.gateway_ip_address_);
            CHECK_TRUE(after.dns_server_ip_address_ == configured.dns_server_ip_address_);
            check_no_completions(stack);
            CHECK_EQUAL(0, nic.Pending());
        };

        const uint64_t announced = Lease(0) + address_claim_test_access::ANNOUNCE_INTERVAL_MS;

        feed_error(State::BOUND, announced);

        CHECK_TRUE(stack.unbind(nic, announced));
        Configure();
        feed_error(State::STOPPED, announced);
    }

    TEST(NetworkStackAddressingTests, AHeldQueryThatIsDroppedLeavesItsLookupWaiting)
    {
        //  A server that never answers ARP.

        network_stack::configuration configuration;

        configuration.ip_address_ = HOST;
        configuration.prefix_length_ = 24;
        configuration.dns_server_ip_address_ = OTHER;

        CHECK_TRUE(stack.bind(nic, configuration, 0));

        const uint64_t start = Checked(0) + address_claim_test_access::ANNOUNCE_INTERVAL_MS;
        const uint64_t arp_gives_up = start + arp_cache_test_access::MAX_REQUESTS * arp_cache_test_access::RETRY_MS;

        stack.poll(start);
        take_completions(stack);

        const network_stack::lookup_handle lookup = Started(stack.start_lookup("peer.tnic", start));

        for (uint64_t at = start; at < arp_gives_up; at += 100)
        {
            stack.poll(at);
        }

        CHECK_EQUAL(0, stack.count(Counter::HELD_FRAMES_DROPPED));

        //  The first query and its retry were both held.

        stack.poll(arp_gives_up);
        CHECK_EQUAL(1, stack.count(Counter::ARP_FAILURES));
        CHECK_EQUAL(2, stack.count(Counter::HELD_FRAMES_DROPPED));
        CHECK_EQUAL(static_cast<int>(LookupState::WAITING), static_cast<int>(stack.lookup(lookup).state_));
        CHECK_EQUAL(2, stack.lookup(lookup).queries_);
        check_no_completions(stack);

        //  Its next retry is still due.

        CHECK_EQUAL(start + 2 * network_stack_test_access::DNS_RETRY_MS, stack.next_deadline());
    }

    TEST(NetworkStackAddressingTests, LookupsWithoutAServerOrWithABadNameEndAtOnce)
    {
        const network_stack::lookup_handle no_server = Started(stack.start_lookup("peer.tnic", 0));
        const network_stack::lookup_handle bad_name = Started(stack.start_lookup("a..b", 0));

        CHECK_EQUAL(static_cast<int>(LookupState::NO_SERVER), static_cast<int>(stack.lookup(no_server).state_));
        CHECK_EQUAL(static_cast<int>(LookupState::BAD_NAME), static_cast<int>(stack.lookup(bad_name).state_));

        stack.finish_lookup(no_server);
        stack.finish_lookup(bad_name);

        for (uint32_t i = 0; i < network_stack_test_access::MAX_LOOKUPS; i++)
        {
            CHECK_TRUE(stack.start_lookup("x.tnic", 0).has_value());
        }

        CHECK_FALSE(stack.start_lookup("x.tnic", 0).has_value());
    }

    TEST(NetworkStackAddressingTests, LocalhostIsLoopbackAndNeverAskedFor)
    {
        const auto check_local = [&]()
        {
            for (const minstd::string_view &name : {minstd::string_view("localhost"), minstd::string_view("App.LOCALHOST.")})
            {
                const network_stack::lookup_handle lookup = Started(stack.start_lookup(name, 0));

                CHECK_EQUAL(static_cast<int>(LookupState::RESOLVED), static_cast<int>(stack.lookup(lookup).state_));
                CHECK_TRUE(stack.lookup(lookup).ip_address_ == ipv4_address(127, 0, 0, 1));
                CHECK_FALSE(stack.lookup(lookup).cached_);
                CHECK_EQUAL(0, stack.lookup(lookup).queries_);
                stack.finish_lookup(lookup);
            }

            CHECK_EQUAL(0, nic.Pending());
        };

        //  Even with no server to ask.

        check_local();
        Configure();
        check_local();

        //  Names that only look like it are asked for.

        for (const minstd::string_view &name : {minstd::string_view("localhost.tnic"), minstd::string_view("notlocalhost")})
        {
            const network_stack::lookup_handle lookup = Started(stack.start_lookup(name, 0));

            CHECK_EQUAL(static_cast<int>(LookupState::WAITING), static_cast<int>(stack.lookup(lookup).state_));
            CHECK_TRUE(NextDatagram());
            stack.finish_lookup(lookup);
        }
    }

    TEST(NetworkStackAddressingTests, SocketsQueueTheirDatagramsAndDropTheRest)
    {
        Configure();

        const network_stack::udp_socket_handle socket = Started(stack.open_udp(5000));

        CHECK_EQUAL(static_cast<int>(OpenCode::PORT_IN_USE), static_cast<int>(stack.open_udp(5000).result_code()));
        CHECK_EQUAL(static_cast<int>(OpenCode::PORT_IN_USE), static_cast<int>(stack.open_udp(DHCP_CLIENT_PORT).result_code()));

        for (uint8_t i = 0; i < network_stack_test_access::UDP_QUEUE_DEPTH + 1; i++)
        {
            const minstd::array<uint8_t, 3> payload = {i, i, i};
            const uint64_t dropped = (i < network_stack_test_access::UDP_QUEUE_DEPTH) ? 0 : 1;
            const counter_values before = counter_snapshot(stack);

            Feed(UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = static_cast<uint16_t>(100 + i), .destination_ = 5000}, byte_view(payload)), 0);
            check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                                  counter_change{Counter::UDP_RECEIVED}, counter_change{Counter::UDP_QUEUE_DROPS, dropped});
        }

        CHECK_EQUAL(1, stack.count(Counter::UDP_QUEUE_DROPS));

        for (uint8_t i = 0; i < network_stack_test_access::UDP_QUEUE_DEPTH; i++)
        {
            const network_stack::receive_udp_result received = stack.receive_udp(socket);
            const minstd::array<uint8_t, 3> expected = {i, i, i};

            CHECK_TRUE(received.has_value());
            CHECK_TRUE(received->payload_.view() == byte_view(expected));
            CHECK_EQUAL(100 + i, received->source_.port_);
            CHECK_TRUE(received->source_.ip_address_ == SERVER);
        }

        CHECK_EQUAL(static_cast<int>(network_stack::receive_udp_result_code::EMPTY),
                    static_cast<int>(stack.receive_udp(socket).result_code()));
        CHECK_EQUAL(static_cast<int>(network_stack::receive_udp_result_code::NO_SOCKET),
                    static_cast<int>(stack.receive_udp(network_stack::udp_socket_handle()).result_code()));

        const minstd::array<uint8_t, 1> one = {1};
        const counter_values before = counter_snapshot(stack);

        Feed(UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = 1, .destination_ = 5001}, byte_view(one)), 0);
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                              counter_change{Counter::UDP_RECEIVED}, counter_change{Counter::UDP_NO_PORT},
                              counter_change{Counter::ICMP_ERRORS_SENT}, counter_change{Counter::IP_SENT});
        CHECK_EQUAL(1, stack.count(Counter::UDP_NO_PORT));

        stack.close_udp(socket);
        CHECK_TRUE(stack.open_udp(5000).has_value());
    }

    TEST(NetworkStackAddressingTests, AClosedSocketsHandleCannotReachTheSocketReusingItsSlot)
    {
        Configure();

        const network_stack::udp_socket_handle closed = Started(stack.open_udp(5000));

        stack.close_udp(closed);

        const network_stack::udp_socket_handle successor = Started(stack.open_udp(5001));
        const minstd::array<uint8_t, 1> one = {1};

        Feed(UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = 1, .destination_ = 5001}, byte_view(one)), 0);

        CHECK_EQUAL(0, stack.udp_port(closed));
        CHECK_EQUAL(static_cast<int>(network_stack::receive_udp_result_code::NO_SOCKET), static_cast<int>(stack.receive_udp(closed).result_code()));
        CHECK_EQUAL(static_cast<int>(SendCode::NO_SOCKET),
                    static_cast<int>(stack.send_udp(closed, {.ip_address_ = SERVER, .port_ = 7}, byte_view(one), 0).result_code()));

        stack.close_udp(closed);
        CHECK_EQUAL(5001, stack.udp_port(successor));
        CHECK_TRUE(stack.receive_udp(successor).has_value());
    }

    TEST(NetworkStackAddressingTests, AReopenedSocketStartsWithAnEmptyQueue)
    {
        Configure();

        const minstd::array<uint8_t, 1> one = {1};

        auto feed_from = [&](uint16_t port)
        {
            Feed(UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = port, .destination_ = 5000}, byte_view(one)), 0);
        };

        //  Closed with its oldest datagram in the middle of the ring.

        const network_stack::udp_socket_handle closed = Started(stack.open_udp(5000));

        feed_from(1);
        feed_from(2);
        feed_from(3);
        CHECK_TRUE(stack.receive_udp(closed).has_value());
        stack.close_udp(closed);

        const network_stack::udp_socket_handle reopened = Started(stack.open_udp(5000));

        CHECK_EQUAL(static_cast<int>(network_stack::receive_udp_result_code::EMPTY),
                    static_cast<int>(stack.receive_udp(reopened).result_code()));

        for (uint16_t i = 0; i < network_stack_test_access::UDP_QUEUE_DEPTH; i++)
        {
            feed_from(100 + i);
        }

        CHECK_EQUAL(0, stack.count(Counter::UDP_QUEUE_DROPS));

        for (uint16_t i = 0; i < network_stack_test_access::UDP_QUEUE_DEPTH; i++)
        {
            const network_stack::receive_udp_result received = stack.receive_udp(reopened);

            CHECK_TRUE(received.has_value());
            CHECK_EQUAL(100 + i, received->source_.port_);
            CHECK_TRUE(received->payload_.view() == byte_view(one));
        }

        CHECK_FALSE(stack.receive_udp(reopened).has_value());
    }

    TEST(NetworkStackAddressingTests, AFinishedLookupsHandleNamesNothingOnceItsSlotIsReused)
    {
        Configure();

        const network_stack::lookup_handle finished = Started(stack.start_lookup("peer.tnic", 0));

        stack.finish_lookup(finished);

        const network_stack::lookup_handle successor = Started(stack.start_lookup("other.tnic", 0));

        CHECK_EQUAL(static_cast<int>(LookupState::FREE), static_cast<int>(stack.lookup(finished).state_));
        stack.finish_lookup(finished);
        CHECK_EQUAL(static_cast<int>(LookupState::WAITING), static_cast<int>(stack.lookup(successor).state_));
    }

    TEST(NetworkStackAddressingTests, EphemeralPortsAreDistinctAndInRange)
    {
        minstd::array<network_stack::udp_socket_handle, network_stack_test_access::MAX_UDP_SOCKETS> sockets;

        for (uint32_t i = 0; i < network_stack_test_access::MAX_UDP_SOCKETS; i++)
        {
            sockets[i] = Started(stack.open_udp(0));
            CHECK_TRUE(stack.udp_port(sockets[i]) >= network_stack_test_access::FIRST_EPHEMERAL_PORT);

            for (uint32_t j = 0; j < i; j++)
            {
                CHECK_TRUE(stack.udp_port(sockets[i]) != stack.udp_port(sockets[j]));
            }
        }

        CHECK_EQUAL(static_cast<int>(OpenCode::NO_FREE_SOCKET), static_cast<int>(stack.open_udp(0).result_code()));
    }

    TEST(NetworkStackAddressingTests, SentDatagramsCarryAValidChecksum)
    {
        Configure();

        const network_stack::udp_socket_handle socket = Started(stack.open_udp(0));
        const minstd::array<uint8_t, 5> payload = {9, 8, 7, 6, 5};

        CHECK_TRUE(stack.send_udp(socket, {.ip_address_ = SERVER, .port_ = 7}, byte_view(payload), 0).has_value());
        CHECK_TRUE(NextDatagram());
        CHECK_TRUE(sent.source_ == HOST);
        CHECK_EQUAL(stack.udp_port(socket), sent.udp_->source_port());
        CHECK_EQUAL(7, sent.udp_->destination_port());
        CHECK_TRUE(sent.udp_->payload() == byte_view(payload));

        auto refused = [&](network_stack::udp_socket_handle from, const udp_endpoint &destination, byte_view data)
        { return static_cast<int>(stack.send_udp(from, destination, data, 0).result_code()); };

        CHECK_EQUAL(static_cast<int>(SendCode::BAD_PORT), refused(socket, {.ip_address_ = SERVER, .port_ = 0}, byte_view(payload)));
        static const minstd::array<uint8_t, network_stack::MAX_UDP_PAYLOAD + 1> too_long = {};

        CHECK_EQUAL(static_cast<int>(SendCode::TOO_LONG), refused(socket, {.ip_address_ = SERVER, .port_ = 7}, byte_view(too_long)));
        CHECK_EQUAL(static_cast<int>(SendCode::NO_SOCKET),
                    refused(network_stack::udp_socket_handle(), {.ip_address_ = SERVER, .port_ = 7}, byte_view(payload).first(1)));
    }

    TEST(NetworkStackAddressingTests, MutatedDhcpAndDnsFramesAreSurvived)
    {
        Configure();

        const network_stack::lookup_handle slot = Started(stack.start_lookup("peer.tnic", 0));

        CHECK_TRUE(NextDatagram());

        const uint16_t id = sent.udp_->payload().be16(0);
        const uint16_t port = sent.udp_->source_port();
        const dns_message response = DnsResponse(static_cast<uint16_t>(id + 1), "peer.tnic", true, OTHER, 60);
        const size_t dns_length = response.length();
        const ethernet_frame original = UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = DNS_SERVER_PORT, .destination_ = port}, response.bytes());

        for (uint32_t round = 0; round < 10000; round++)
        {
            frame_editor mutated(original);
            const size_t at = UDP_DATA_OFFSET + NextRandom() % dns_length;

            mutated.set(at, static_cast<uint8_t>(NextRandom()));
            mutated.set_be16(UDP_DATA_OFFSET - udp_datagram::HEADER_SIZE + 6, 0); //  no UDP checksum
            mutated.set_length(UDP_DATA_OFFSET + 1 + NextRandom() % dns_length);
            Feed(mutated.frame(), 0);
        }

        CHECK_TRUE(stack.lookup(slot).state_ != LookupState::FREE);

        stack.unbind(nic, 0);
        CHECK_TRUE(stack.start_dhcp(nic, 0));

        nic.taken = nic.count - 1;
        CHECK_TRUE(NextDatagram());
        const dhcp_message::parse_result discover = dhcp_message::parse(sent.udp_->payload());

        CHECK_TRUE(discover.has_value());

        const ethernet_frame offer = DhcpFrame(Reply(dhcp_message::message_type::OFFER, discover->xid_), ipv4_address::broadcast());

        for (uint32_t round = 0; round < 10000; round++)
        {
            frame_editor mutated(offer);
            const size_t at = UDP_DATA_OFFSET + dhcp_message_test_access::MIN_SIZE + NextRandom() % 60;

            mutated.set(at, static_cast<uint8_t>(NextRandom()));
            mutated.set_be16(UDP_DATA_OFFSET - udp_datagram::HEADER_SIZE + 6, 0); //  no UDP checksum
            Feed(mutated.frame(), 0);
            nic.taken = nic.count = 0;
        }
    }
} // namespace
