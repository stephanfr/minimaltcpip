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

    class FakeInterface : public link_device
    {
    public:
        static constexpr uint32_t CAPACITY = 32;

        mac_address address() const override
        {
            return HOST_MAC;
        }

        minstd::optional<uint32_t> mtu() const override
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
        const dns_query::bytes_type query = dns_query{id, Name(name), ip_family::IPV4}.to_bytes();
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

    //  An SOA for the root added to the authority section, its names one compressed and one not.

    void AddSoa(dns_message &message, uint32_t ttl, uint32_t minimum)
    {
        const size_t at = message.length();

        message.set_be16(8, message.bytes().be16(8) + 1);
        message.set(at, 0);
        message.set_be16(at + 1, 6);
        message.set_be16(at + 3, 1);
        message.set_be32(at + 5, ttl);
        message.set_be16(at + 9, 23);
        message.set_be16(at + 11, 0xC00C);
        message.set(at + 13, 0);
        message.set_be32(at + 14, 2026);
        message.set_be32(at + 18, 3600);
        message.set_be32(at + 22, 600);
        message.set_be32(at + 26, 86400);
        message.set_be32(at + 30, minimum);
        message.set_length(at + 34);
    }

    void CheckNoAddress(const dns_response::parse_result &answer, uint32_t ttl)
    {
        CHECK_TRUE(answer.has_value());

        if (answer)
        {
            CHECK_FALSE(answer->address().has_value());
            CHECK_EQUAL(ttl, answer->ttl_seconds());
        }
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(UdpDatagramTests)
    {};
#pragma GCC diagnostic pop

    //  The UDP header and payload of a datagram.

    byte_view UdpBytes(const ip_datagram &datagram)
    {
        return datagram.bytes().subview(ipv4_header::SIZE);
    }

    //  'udp' parsed as an IPv4 packet from 'endpoints' would carry it.  The packet is built in 'frame', which the
    //      result points into.

    udp_datagram::parse_result ParseUdp(ethernet_frame &frame, byte_view udp, const ipv4_endpoints &endpoints,
                                        uint8_t protocol = ipv4_header::PROTOCOL_UDP)
    {
        frame = ip_datagram(protocol, endpoints, 1, {.data_ = udp}).to_frame({.source_ = HOST_MAC, .destination_ = SERVER_MAC});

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
            const ip_datagram built = udp_datagram_for(HOST_TO_SERVER, 1, {.source_ = udp_port(49152), .destination_ = udp_port(7)}, byte_view(data).first(length));

            CHECK_EQUAL(ipv4_header::SIZE + udp_datagram::HEADER_SIZE + length, built.length());

            const ethernet_frame frame = built.to_frame({.source_ = HOST_MAC, .destination_ = SERVER_MAC});
            const udp_datagram::parse_result datagram = udp_datagram::parse(ipv4_header::parse(frame).value());

            CHECK_TRUE(datagram.has_value());
            CHECK_EQUAL(udp_port(49152), datagram->source_port());
            CHECK_EQUAL(udp_port(7), datagram->destination_port());
            CHECK_EQUAL(length, datagram->payload().length());
            CHECK_TRUE(equal_bytes(datagram->payload(), byte_view(data).first(length)));
            CHECK_TRUE(equal_bytes(datagram->payload(), frame.bytes().subview(UDP_DATA_OFFSET, length)));
        }
    }

    TEST(UdpDatagramTests, AnEmptyPayloadIsJustTheHeader)
    {
        ethernet_frame frame;
        const ip_datagram built = udp_datagram_for(HOST_TO_SERVER, 1, {.source_ = udp_port(1000), .destination_ = udp_port(2000)}, {});

        CHECK_EQUAL(ipv4_header::SIZE + udp_datagram::HEADER_SIZE, built.length());
        CHECK_TRUE(ParseUdp(frame, UdpBytes(built), HOST_TO_SERVER).has_value());
    }

    TEST(UdpDatagramTests, ChecksumCoversThePseudoHeader)
    {
        ethernet_frame frame;
        const minstd::array<uint8_t, 4> data = {1, 2, 3, 4};
        const ip_datagram built = udp_datagram_for(HOST_TO_SERVER, 1, {.source_ = udp_port(1000), .destination_ = udp_port(2000)}, byte_view(data));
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
        byte_editor<udp_datagram::HEADER_SIZE + sizeof(zeros)> udp(UdpBytes(udp_datagram_for(HOST_TO_SERVER, 1, {.source_ = udp_port(1000), .destination_ = udp_port(2000)}, byte_view(zeros))));

        udp.set_be16(6, 0);
        CHECK_TRUE(ParseUdp(frame, udp.bytes(), {.source_ = OTHER, .destination_ = OTHER}).has_value());

        bool found = false;

        for (uint32_t value = 0; (value <= 0xFFFF) && !found; value++)
        {
            byte_buffer<2> data;

            data.append_be16(static_cast<uint16_t>(value));

            const ip_datagram built = udp_datagram_for(HOST_TO_SERVER, 1, {.source_ = udp_port(1000), .destination_ = udp_port(2000)}, data.view());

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
        byte_editor<udp_datagram::HEADER_SIZE + sizeof(data)> udp(UdpBytes(udp_datagram_for(HOST_TO_SERVER, 1, {.source_ = udp_port(1), .destination_ = udp_port(2)}, byte_view(data))));

        CHECK_PARSE_ERROR(udp_datagram::parse_result_code::TOO_SHORT, ParseUdp(frame, udp.bytes().first(udp_datagram::HEADER_SIZE - 1), HOST_TO_SERVER));
        CHECK_PARSE_ERROR(udp_datagram::parse_result_code::BAD_LENGTH, ParseUdp(frame, udp.bytes().first(udp.length() - 1), HOST_TO_SERVER));

        udp.set_be16(4, 7);
        udp.set_be16(6, 0);
        CHECK_PARSE_ERROR(udp_datagram::parse_result_code::BAD_LENGTH, ParseUdp(frame, udp.bytes(), HOST_TO_SERVER));

        //  Bytes past the length field are ignored.

        udp.set_bytes(0, UdpBytes(udp_datagram_for(HOST_TO_SERVER, 1, {.source_ = udp_port(1), .destination_ = udp_port(2)}, byte_view(data).first(4))));

        const udp_datagram::parse_result datagram = ParseUdp(frame, udp.bytes(), HOST_TO_SERVER);

        CHECK_TRUE(datagram.has_value());
        CHECK_EQUAL(4, datagram->payload().length());
    }

    TEST(UdpDatagramTests, OnlyUdpPacketsAreParsed)
    {
        ethernet_frame frame;
        const ip_datagram built = udp_datagram_for(HOST_TO_SERVER, 1, {.source_ = udp_port(1), .destination_ = udp_port(2)}, {});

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
        CHECK_TRUE(equal_bytes(identifier->subview(1), HOST_MAC.bytes()));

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

            CHECK_TRUE(equal_bytes(OptionIn(bytes.view(), dhcp_option::OPTION_CLIENT_IDENTIFIER), byte_view(expected)));
            const byte_view parameters = OptionIn(bytes.view(), dhcp_option::OPTION_PARAMETER_LIST);
            CHECK_EQUAL(asks_for_parameters, !parameters.empty());
            CHECK_TRUE(!asks_for_parameters || equal_bytes(parameters, byte_view(expected_parameters)));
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

        stack_time Checked(stack_time from)
        {
            while (client.state() == State::CHECKING)
            {
                const stack_time at = client.next_deadline();

                CHECK(at <= from + address_claim_test_access::MAX_CHECK_TIME);

                if (client.poll(at, sender) == Event::LEASED)
                {
                    return at;
                }
            }

            FAIL("the check ended without a lease");
            return At(0);
        }

        //  Through DISCOVER, OFFER and REQUEST to the ACK at 'now'.

        void Acknowledged(stack_time now, uint32_t seconds = 3600)
        {
            client.start(HOST_MAC, random, now, sender);
            client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), now, sender);
            CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_, HOST, seconds), now, sender)));
            CHECK_EQUAL(static_cast<int>(State::CHECKING), static_cast<int>(client.state()));
        }

        //  Polls through a re-check begun at 'from', at each deadline, until it ends; what ended it.

        Event Resumed(stack_time from)
        {
            Event event = Event::NONE;

            while ((event == Event::NONE) && (client.state() == State::CHECKING))
            {
                const stack_time at = client.next_deadline();

                CHECK(at <= from + address_claim_test_access::MAX_CHECK_TIME);
                event = client.poll(at, sender);
            }

            return event;
        }

        //  To BOUND with a lease of 'seconds' acknowledged at 'now', its announcements made; the time it bound.

        stack_time Lease(stack_time now, uint32_t seconds = 3600)
        {
            Acknowledged(now, seconds);

            const stack_time bound = Checked(now);

            client.poll(bound + address_claim_test_access::ANNOUNCE_INTERVAL, sender);

            return bound;
        }
    };
#pragma GCC diagnostic pop

    TEST(DhcpClientTests, DiscoverOfferRequestAckLeasesTheAddress)
    {
        client.start(HOST_MAC, random, At(1000), sender);

        CHECK_EQUAL(1, sender.count);
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DISCOVER), static_cast<int>(sender.messages[0].type_));
        CHECK_EQUAL(dhcp_message_test_access::BOOTREQUEST, sender.messages[0].op_);
        CHECK_EQUAL(dhcp_message_test_access::FLAG_BROADCAST, sender.messages[0].flags_);
        CHECK_TRUE(sender.messages[0].client_hardware_ == HOST_MAC);
        CHECK_TRUE(sender.sources[0].is_unspecified());
        CHECK_TRUE(sender.destinations[0].is_broadcast());

        const uint32_t xid = sender.messages[0].xid_;

        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(Reply(dhcp_message::message_type::OFFER, xid), At(1100), sender)));
        CHECK_EQUAL(static_cast<int>(State::REQUESTING), static_cast<int>(client.state()));
        CHECK_EQUAL(2, sender.count);
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::REQUEST), static_cast<int>(sender.messages[1].type_));
        CHECK_EQUAL(xid, sender.messages[1].xid_);
        CHECK_TRUE(sender.messages[1].requested_ip_address_ == HOST);
        CHECK_TRUE(sender.messages[1].server_identifier_ == SERVER);
        CHECK_TRUE(sender.messages[1].client_ip_address_.is_unspecified());
        CHECK_TRUE(sender.destinations[1].is_broadcast());

        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(Reply(dhcp_message::message_type::ACK, xid), At(1200), sender)));
        CHECK_EQUAL(static_cast<int>(State::CHECKING), static_cast<int>(client.state()));

        const stack_time bound = Checked(At(1200));

        CHECK_EQUAL(static_cast<int>(State::BOUND), static_cast<int>(client.state()));
        client.poll(bound + address_claim_test_access::ANNOUNCE_INTERVAL, sender);

        const dhcp_client::lease &lease = client.current_lease();

        CHECK_TRUE(lease.ip_address_ == HOST);
        CHECK_EQUAL(24, lease.prefix_length_);
        CHECK_TRUE(lease.gateway_ip_address_ == SERVER);
        CHECK_TRUE(lease.dns_server_ip_address_ == SERVER);
        CHECK_TRUE(lease.server_ == SERVER);
        CHECK_EQUAL(At(1100) + 1800000ms, lease.renew_);
        CHECK_EQUAL(At(1100) + 3150000ms, lease.rebind_);
        CHECK_EQUAL(At(1100) + 3600000ms, lease.expires_);
        CHECK_EQUAL(lease.renew_, client.next_deadline());
        CHECK_EQUAL(1, client.counts().leases_);
    }

    TEST(DhcpClientTests, DiscoverRetriesBackOffToSixtyFourSecondsWithJitter)
    {
        client.start(HOST_MAC, random, At(0), sender);

        stack_time now = At(0);
        const minstd::array<milliseconds, 7> base = {4000ms, 8000ms, 16000ms, 32000ms, 64000ms, 64000ms, 64000ms};

        for (const milliseconds expected : base)
        {
            const stack_time deadline = client.next_deadline();

            CHECK_TRUE(deadline >= now + expected - dhcp_client_test_access::RETRY_JITTER);
            CHECK_TRUE(deadline <= now + expected + dhcp_client_test_access::RETRY_JITTER);

            const uint32_t sent = sender.count;

            client.poll(deadline - 1ms, sender);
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
        client.start(HOST_MAC, random, At(0), sender);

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
            CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(*message, At(10), sender)));
        }

        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
        CHECK_EQUAL(1, sender.count);
        CHECK_EQUAL(5, client.counts().ignored_);

        //  An ACK while selecting is ignored too.

        client.input(Reply(dhcp_message::message_type::ACK, xid), At(10), sender);
        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
    }

    TEST(DhcpClientTests, RequestingStartsOverOnNakOrAfterFourRequests)
    {
        client.start(HOST_MAC, random, At(0), sender);
        client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), At(0), sender);

        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(Reply(dhcp_message::message_type::NAK, sender.Last().xid_), At(5), sender)));
        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DISCOVER), static_cast<int>(sender.Last().type_));
        CHECK_EQUAL(1, client.counts().naks_);

        client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), At(10), sender);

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
        client.start(HOST_MAC, random, At(1000), sender);
        CHECK_EQUAL(0, sender.Last().seconds_);

        const stack_time retried = client.next_deadline();

        client.poll(retried, sender);

        const uint16_t discover_seconds = static_cast<uint16_t>((retried - At(1000)) / 1000ms);

        CHECK(discover_seconds > 0);
        CHECK_EQUAL(discover_seconds, sender.Last().seconds_);

        //  Relays must see the DISCOVER's value again (RFC 2131 3.1), however late the OFFER and however many retries.

        client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), retried + 2500ms, sender);
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::REQUEST), static_cast<int>(sender.Last().type_));
        CHECK_EQUAL(discover_seconds, sender.Last().seconds_);

        const stack_time resent = client.next_deadline();

        client.poll(resent, sender);
        CHECK_EQUAL(discover_seconds, sender.Last().seconds_);

        client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_), resent + 10ms, sender);

        const stack_time bound = Checked(resent + 10ms);

        client.poll(bound + address_claim_test_access::ANNOUNCE_INTERVAL, sender);

        //  A renewal is a new process, and rebinding carries it on.

        const dhcp_client::lease lease = client.current_lease();

        client.poll(lease.renew_, sender);
        CHECK_EQUAL(0, sender.Last().seconds_);

        const stack_time again = client.next_deadline();

        client.poll(again, sender);
        CHECK_EQUAL((again - lease.renew_) / 1000ms, sender.Last().seconds_);

        client.poll(lease.rebind_, sender);
        CHECK_EQUAL(static_cast<int>(State::REBINDING), static_cast<int>(client.state()));
        CHECK_EQUAL((lease.rebind_ - lease.renew_) / 1000ms, sender.Last().seconds_);

        client.release(sender);
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::RELEASE), static_cast<int>(sender.Last().type_));
        CHECK_EQUAL(0, sender.Last().seconds_);
    }

    TEST(DhcpClientTests, SecsStopsAtItsLargestValue)
    {
        Acknowledged(At(0), 1000000);

        const stack_time bound = Checked(At(0));

        client.poll(bound + address_claim_test_access::ANNOUNCE_INTERVAL, sender);

        const dhcp_client::lease lease = client.current_lease();

        client.poll(lease.renew_, sender);
        client.poll(lease.rebind_, sender);
        CHECK_EQUAL(0xFFFF, sender.Last().seconds_);
    }

    TEST(DhcpClientTests, ADeclineCarriesNoSecsAndTheProcessCountsAfreshFromItsWait)
    {
        Acknowledged(At(0));
        client.input(ArpFrom(INTRUDER_MAC, HOST, HOST), At(5000), sender);
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DECLINE), static_cast<int>(sender.Last().type_));
        CHECK_EQUAL(0, sender.Last().seconds_);

        client.poll(client.next_deadline(), sender);
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DISCOVER), static_cast<int>(sender.Last().type_));
        CHECK_EQUAL(0, sender.Last().seconds_);
    }

    TEST(DhcpClientTests, ALeaseCountsFromTheFirstRequestOfItsTransaction)
    {
        client.start(HOST_MAC, random, At(0), sender);
        client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), At(1000), sender);

        const stack_time resent = client.next_deadline();

        client.poll(resent, sender);
        client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_), resent + 50ms, sender);

        const stack_time bound = Checked(resent + 50ms);

        client.poll(bound + address_claim_test_access::ANNOUNCE_INTERVAL, sender);

        const dhcp_client::lease first = client.current_lease();

        CHECK_EQUAL(At(1000), first.acquired_);
        CHECK_EQUAL(At(1000) + 1800000ms, first.renew_);
        CHECK_EQUAL(At(1000) + 3150000ms, first.rebind_);
        CHECK_EQUAL(At(1000) + 3600000ms, first.expires_);

        //  So does a renewal answered only after it was sent again.

        client.poll(first.renew_, sender);
        client.poll(client.next_deadline(), sender);
        CHECK_EQUAL(static_cast<int>(Event::RENEWED),
                    static_cast<int>(client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_), first.renew_ + 700000ms, sender)));
        CHECK_EQUAL(first.renew_ + 1800000ms, client.current_lease().renew_);
        CHECK_EQUAL(first.renew_ + 3600000ms, client.current_lease().expires_);
    }

    TEST(DhcpClientTests, RenewsWithTheServerAtT1AndRebindsByBroadcastAtT2)
    {
        Lease(At(0));

        const dhcp_client::lease lease = client.current_lease();

        client.poll(lease.renew_, sender);
        CHECK_EQUAL(static_cast<int>(State::RENEWING), static_cast<int>(client.state()));
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::REQUEST), static_cast<int>(sender.Last().type_));
        CHECK_TRUE(sender.Last().client_ip_address_ == HOST);
        CHECK_TRUE(sender.Last().requested_ip_address_.is_unspecified());
        CHECK_TRUE(sender.Last().server_identifier_.is_unspecified());
        CHECK_EQUAL(0, sender.Last().flags_);
        CHECK_TRUE(sender.sources[sender.count - 1] == HOST);
        CHECK_TRUE(sender.destinations[sender.count - 1] == SERVER);

        //  Half the 1,350 s left to T2.

        CHECK_EQUAL(lease.renew_ + 675000ms, client.next_deadline());

        client.poll(lease.rebind_, sender);
        CHECK_EQUAL(static_cast<int>(State::REBINDING), static_cast<int>(client.state()));
        CHECK_TRUE(sender.destinations[sender.count - 1].is_broadcast());
        CHECK_TRUE(sender.sources[sender.count - 1] == HOST);

        const uint32_t xid = sender.Last().xid_;

        CHECK_EQUAL(static_cast<int>(Event::RENEWED), static_cast<int>(client.input(Reply(dhcp_message::message_type::ACK, xid), lease.rebind_ + 10ms, sender)));
        CHECK_EQUAL(static_cast<int>(State::BOUND), static_cast<int>(client.state()));
        CHECK_EQUAL(lease.rebind_ + 1800000ms, client.current_lease().renew_);
        CHECK_EQUAL(1, client.counts().renewals_);
    }

    TEST(DhcpClientTests, RenewalRetriesNoMoreThanOnceAMinute)
    {
        Lease(At(0), 100);

        //  T1 50 s, T2 87.5 s: half the 37.5 s left is under a minute, so the next try is at T2.

        client.poll(At(50000), sender);
        CHECK_EQUAL(At(87500), client.next_deadline());

        client.poll(At(87500), sender);
        CHECK_EQUAL(static_cast<int>(State::REBINDING), static_cast<int>(client.state()));
        CHECK_EQUAL(At(100000), client.next_deadline());
    }

    TEST(DhcpClientTests, ExpiryAndNakLoseTheLeaseAndStartOver)
    {
        Lease(At(0), 100);

        client.poll(At(50000), sender);
        client.poll(At(87500), sender);

        CHECK_EQUAL(static_cast<int>(Event::LOST), static_cast<int>(client.poll(At(100000), sender)));
        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
        CHECK_TRUE(client.current_lease().ip_address_.is_unspecified());
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DISCOVER), static_cast<int>(sender.Last().type_));

        Lease(At(200000), 100);
        client.poll(At(250000), sender);

        CHECK_EQUAL(static_cast<int>(Event::LOST), static_cast<int>(client.input(Reply(dhcp_message::message_type::NAK, sender.Last().xid_), At(250010), sender)));
        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
        CHECK_EQUAL(1, client.counts().losses_);
    }

    TEST(DhcpClientTests, ARenewalToAnotherAddressChecksItWhileTheOldOneStaysInUse)
    {
        Lease(At(0));

        const stack_time renew = client.current_lease().renew_;
        const uint32_t probes = sender.probes_sent;

        client.poll(renew, sender);
        CHECK_EQUAL(static_cast<int>(Event::NONE),
                    static_cast<int>(client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_, OTHER), renew + 10ms, sender)));
        CHECK_EQUAL(static_cast<int>(State::CHECKING), static_cast<int>(client.state()));
        CHECK_TRUE(client.has_lease());
        CHECK_TRUE(client.current_lease().ip_address_ == HOST);

        //  The old address is still defended meanwhile.

        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(ArpFrom(INTRUDER_MAC, HOST, HOST), renew + 20ms, sender)));
        CHECK_EQUAL(1, client.counts().defenses_);
        CHECK_TRUE(sender.announced == HOST);

        const stack_time moved = Checked(renew + 10ms);

        CHECK_EQUAL(probes + address_claim_test_access::PROBE_NUM, sender.probes_sent);
        CHECK_TRUE(sender.probed == OTHER);
        CHECK_TRUE(sender.announced == OTHER);
        CHECK_TRUE(client.current_lease().ip_address_ == OTHER);
        CHECK_EQUAL(renew + 1800000ms, client.current_lease().renew_);
        CHECK_EQUAL(2, client.counts().leases_);
        CHECK_EQUAL(0, client.counts().renewals_);

        //  The defence of the old address doesn't count against the new one.

        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(ArpFrom(INTRUDER_MAC, OTHER, OTHER), moved + 1ms, sender)));
        CHECK_EQUAL(2, client.counts().defenses_);
        CHECK_EQUAL(static_cast<int>(State::BOUND), static_cast<int>(client.state()));
    }

    TEST(DhcpClientTests, ARenewalToATakenAddressDeclinesItAndLosesTheOldOne)
    {
        Lease(At(0));

        const stack_time renew = client.current_lease().renew_;

        client.poll(renew, sender);
        client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_, OTHER), renew, sender);
        client.poll(client.next_deadline(), sender);

        CHECK_EQUAL(static_cast<int>(Event::LOST),
                    static_cast<int>(client.input(ArpFrom(INTRUDER_MAC, OTHER, SERVER, arp_packet_test_access::REPLY), renew + 1500ms, sender)));
        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
        CHECK_FALSE(client.has_lease());
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DECLINE), static_cast<int>(sender.Last().type_));
        CHECK_TRUE(sender.Last().requested_ip_address_ == OTHER);
        CHECK_EQUAL(1, client.counts().declines_);
        CHECK_EQUAL(1, client.counts().losses_);
    }

    TEST(DhcpClientTests, AnOldAddressThatExpiresDuringTheCheckIsLostBeforeTheNewOneIsLeased)
    {
        Lease(At(0), 100);
        client.poll(At(50000), sender);
        client.poll(At(87500), sender);
        CHECK_EQUAL(static_cast<int>(State::REBINDING), static_cast<int>(client.state()));

        client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_, OTHER), At(99000), sender);
        CHECK(client.next_deadline() <= At(100000));

        while (client.next_deadline() < At(100000))
        {
            client.poll(client.next_deadline(), sender);
        }

        CHECK_EQUAL(static_cast<int>(Event::LOST), static_cast<int>(client.poll(At(100000), sender)));
        CHECK_FALSE(client.has_lease());
        CHECK_EQUAL(static_cast<int>(State::CHECKING), static_cast<int>(client.state()));
        CHECK_EQUAL(1, client.counts().losses_);

        Checked(At(99000));
        CHECK_TRUE(client.current_lease().ip_address_ == OTHER);
    }

    TEST(DhcpClientTests, ServerTimesAreUsedOnlyWhenConsistent)
    {
        client.start(HOST_MAC, random, At(0), sender);
        client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), At(0), sender);

        dhcp_message ack = Reply(dhcp_message::message_type::ACK, sender.Last().xid_, HOST, 1000);

        ack.renewal_seconds_ = 100;
        ack.rebinding_seconds_ = 200;
        client.input(ack, At(0), sender);
        Checked(At(0));
        CHECK_EQUAL(At(100000), client.current_lease().renew_);
        CHECK_EQUAL(At(200000), client.current_lease().rebind_);

        client.start(HOST_MAC, random, At(0), sender);
        client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), At(0), sender);

        ack = Reply(dhcp_message::message_type::ACK, sender.Last().xid_, HOST, 1000);
        ack.renewal_seconds_ = 300;
        ack.rebinding_seconds_ = 200;
        client.input(ack, At(0), sender);
        Checked(At(0));
        CHECK_EQUAL(At(500000), client.current_lease().renew_);
        CHECK_EQUAL(At(875000), client.current_lease().rebind_);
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
            client.start(HOST_MAC, random, At(0), sender);
            client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), At(0), sender);

            dhcp_message ack = Reply(dhcp_message::message_type::ACK, sender.Last().xid_);

            ack.subnet_mask_ = leased.mask_;
            ack.router_ip_address_ = leased.router_ip_address_;
            client.input(ack, At(0), sender);
            Checked(At(0));

            CHECK_EQUAL(leased.prefix_, client.current_lease().prefix_length_);
            CHECK_TRUE(client.current_lease().gateway_ip_address_ == leased.router_ip_address_);
        }

        //  A /31's gateway is the other end, nothing else.

        client.start(HOST_MAC, random, At(0), sender);
        client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), At(0), sender);

        dhcp_message ack = Reply(dhcp_message::message_type::ACK, sender.Last().xid_);

        ack.subnet_mask_ = ipv4_address(255, 255, 255, 254);
        client.input(ack, At(0), sender);
        Checked(At(0));
        CHECK_TRUE(client.current_lease().gateway_ip_address_.is_unspecified());
    }

    TEST(DhcpClientTests, InfiniteLeaseHasNoDeadline)
    {
        Lease(At(0), dhcp_message_test_access::INFINITE_LEASE);

        CHECK_EQUAL(NO_DEADLINE, client.next_deadline());
        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.poll(At(1000000000000), sender)));
        CHECK_EQUAL(static_cast<int>(State::BOUND), static_cast<int>(client.state()));
    }

    TEST(DhcpClientTests, OffersOfAnAddressNoHostCanHaveAreIgnored)
    {
        client.start(HOST_MAC, random, At(0), sender);

        for (const ipv4_address &address : {ipv4_address(0, 1, 2, 3), ipv4_address(127, 0, 0, 1), ipv4_address(240, 0, 0, 1)})
        {
            client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_, address), At(0), sender);
            CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
        }
    }

    TEST(DhcpClientTests, UnusableAcksAreIgnoredAndBadOptionsDropped)
    {
        client.start(HOST_MAC, random, At(0), sender);
        client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), At(0), sender);

        const uint32_t xid = sender.Last().xid_;
        dhcp_message no_lease = Reply(dhcp_message::message_type::ACK, xid);

        no_lease.lease_seconds_ = 0;
        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(no_lease, At(0), sender)));
        CHECK_EQUAL(static_cast<int>(State::REQUESTING), static_cast<int>(client.state()));

        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(Reply(dhcp_message::message_type::ACK, xid, OTHER), At(0), sender)));

        //  A router off the subnet and a DNS server on its broadcast are dropped; no mask means the classful one.

        dhcp_message ack = Reply(dhcp_message::message_type::ACK, xid);

        ack.router_ip_address_ = ipv4_address(192, 168, 1, 1);
        ack.dns_server_ip_address_ = ipv4_address(10, 255, 255, 255);
        ack.subnet_mask_ = ipv4_address();
        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(ack, At(0), sender)));
        CHECK_EQUAL(static_cast<int>(State::CHECKING), static_cast<int>(client.state()));
        Checked(At(0));
        CHECK_TRUE(client.current_lease().gateway_ip_address_.is_unspecified());
        CHECK_TRUE(client.current_lease().dns_server_ip_address_.is_unspecified());
        CHECK_EQUAL(8, client.current_lease().prefix_length_);
    }

    TEST(DhcpClientTests, AnAcknowledgedAddressIsProbedThenAnnounced)
    {
        Acknowledged(At(0));

        const uint32_t sent = sender.count;
        minstd::array<stack_time, address_claim_test_access::PROBE_NUM> probe_times{};
        stack_time at = At(0);

        CHECK(client.next_deadline() <= At(0) + address_claim_test_access::PROBE_WAIT);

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
            CHECK(probe_times[probe] - probe_times[probe - 1] >= address_claim_test_access::PROBE_MIN);
            CHECK(probe_times[probe] - probe_times[probe - 1] <= address_claim_test_access::PROBE_MAX);
        }

        CHECK_EQUAL(at + address_claim_test_access::ANNOUNCE_WAIT, client.next_deadline());
        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.poll(client.next_deadline() - 1ms, sender)));
        CHECK_EQUAL(0, sender.announcements_sent);

        const stack_time bound = client.next_deadline();

        CHECK_EQUAL(static_cast<int>(Event::LEASED), static_cast<int>(client.poll(bound, sender)));
        CHECK_EQUAL(static_cast<int>(State::BOUND), static_cast<int>(client.state()));
        CHECK_EQUAL(1, sender.announcements_sent);
        CHECK_TRUE(sender.announced == HOST);
        CHECK_EQUAL(1, client.counts().leases_);

        CHECK_EQUAL(bound + address_claim_test_access::ANNOUNCE_INTERVAL, client.next_deadline());
        client.poll(bound + address_claim_test_access::ANNOUNCE_INTERVAL, sender);
        CHECK_EQUAL(address_claim_test_access::ANNOUNCE_NUM, sender.announcements_sent);
        CHECK_EQUAL(client.current_lease().renew_, client.next_deadline());
        CHECK_EQUAL(sent, sender.count);
    }

    TEST(DhcpClientTests, AnotherHostOnTheCheckedAddressHasItDeclined)
    {
        Acknowledged(At(0));
        client.poll(client.next_deadline(), sender);

        const uint32_t xid = sender.Last().xid_;

        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(ArpFrom(INTRUDER_MAC, HOST, SERVER, arp_packet_test_access::REPLY), At(500), sender)));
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

        CHECK_EQUAL(At(500) + dhcp_client_test_access::DECLINE_WAIT, client.next_deadline());
        client.poll(At(500) + dhcp_client_test_access::DECLINE_WAIT - 1ms, sender);
        CHECK_EQUAL(sent, sender.count);
        client.poll(At(500) + dhcp_client_test_access::DECLINE_WAIT, sender);
        CHECK_EQUAL(sent + 1, sender.count);
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DISCOVER), static_cast<int>(sender.Last().type_));
        CHECK(sender.Last().xid_ != xid);
    }

    TEST(DhcpClientTests, OnlyAnotherHostsClaimOrProbeIsAConflict)
    {
        Acknowledged(At(0));

        client.input(ArpFrom(HOST_MAC, HOST, HOST), At(1), sender);                       //  our own announcement
        client.input(ArpFrom(HOST_MAC, ipv4_address(), HOST), At(1), sender);             //  our own probe
        client.input(ArpFrom(INTRUDER_MAC, OTHER, HOST, arp_packet_test_access::REPLY), At(1), sender);   //  only a probe asks
        client.input(ArpFrom(INTRUDER_MAC, OTHER, SERVER), At(1), sender);
        client.input(ArpFrom(INTRUDER_MAC, ipv4_address(), OTHER), At(1), sender);
        CHECK_EQUAL(static_cast<int>(State::CHECKING), static_cast<int>(client.state()));

        client.input(ArpFrom(INTRUDER_MAC, ipv4_address(), HOST), At(1), sender);         //  probing for it too
        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
        CHECK_EQUAL(1, client.counts().declines_);

        //  Neither ARP nor DHCP replies move a client that is only selecting, nor one that is bound to another.

        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(ArpFrom(INTRUDER_MAC, HOST, HOST), At(2), sender)));
        CHECK_EQUAL(1, client.counts().declines_);
    }

    TEST(DhcpClientTests, RepeatedConflictsSlowToOneAttemptAMinute)
    {
        client.start(HOST_MAC, random, At(0), sender);

        stack_time now = At(0);

        for (uint32_t conflict = 1; conflict <= dhcp_client_test_access::MAX_CONFLICTS + 1; conflict++)
        {
            client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), now, sender);
            client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_), now, sender);
            CHECK_EQUAL(static_cast<int>(State::CHECKING), static_cast<int>(client.state()));
            client.input(ArpFrom(INTRUDER_MAC, HOST, HOST), now, sender);
            CHECK_EQUAL(conflict, client.counts().declines_);

            const milliseconds wait = (conflict >= dhcp_client_test_access::MAX_CONFLICTS) ? dhcp_client_test_access::RATE_LIMIT_INTERVAL : dhcp_client_test_access::DECLINE_WAIT;

            CHECK_EQUAL(now + wait, client.next_deadline());

            now += wait;
            client.poll(now, sender);
            CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DISCOVER), static_cast<int>(sender.Last().type_));
        }
    }

    TEST(DhcpClientTests, AClaimOnTheLeasedAddressIsDefendedOnceAnIntervalThenGivenUp)
    {
        const stack_time bound = Lease(At(0));
        const uint32_t announcements = sender.announcements_sent;
        const stack_time first = bound + 100ms;

        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(ArpFrom(INTRUDER_MAC, HOST, HOST), first, sender)));
        CHECK_EQUAL(announcements + 1, sender.announcements_sent);
        CHECK_EQUAL(1, client.counts().defenses_);

        const stack_time second = first + address_claim_test_access::DEFEND_INTERVAL;

        CHECK_EQUAL(static_cast<int>(Event::NONE),
                    static_cast<int>(client.input(ArpFrom(INTRUDER_MAC, HOST, SERVER, arp_packet_test_access::REPLY), second, sender)));
        CHECK_EQUAL(2, client.counts().defenses_);
        CHECK_EQUAL(static_cast<int>(State::BOUND), static_cast<int>(client.state()));

        //  A probe for our address isn't a claim on it: the stack answers it.

        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(ArpFrom(INTRUDER_MAC, ipv4_address(), HOST), second + 1ms, sender)));
        CHECK_EQUAL(2, client.counts().defenses_);

        CHECK_EQUAL(static_cast<int>(Event::LOST), static_cast<int>(client.input(ArpFrom(INTRUDER_MAC, HOST, HOST), second + 1ms, sender)));
        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DECLINE), static_cast<int>(sender.Last().type_));
        CHECK_TRUE(sender.Last().requested_ip_address_ == HOST);
        CHECK_EQUAL(1, client.counts().declines_);
        CHECK_EQUAL(1, client.counts().losses_);
        CHECK_EQUAL(second + 1ms + dhcp_client_test_access::DECLINE_WAIT, client.next_deadline());
    }

    TEST(DhcpClientTests, ALeaseIsConfirmedThenCheckedWhenTheLinkComesUp)
    {
        const stack_time bound = Lease(At(0));
        const uint32_t probes = sender.probes_sent;
        const uint32_t sent = sender.count;
        const stack_time up = bound + 60000ms;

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
        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(ack, up + 5ms, sender)));
        CHECK_EQUAL(static_cast<int>(State::CHECKING), static_cast<int>(client.state()));
        CHECK_EQUAL(static_cast<int>(Event::RESUMED), static_cast<int>(Resumed(up + 5ms)));
        CHECK_EQUAL(probes + address_claim_test_access::PROBE_NUM, sender.probes_sent);
        CHECK_TRUE(sender.announced == HOST);
        CHECK_EQUAL(up + 1800000ms, client.current_lease().renew_);
        CHECK_TRUE(client.current_lease().server_ == SERVER);
        CHECK_EQUAL(1, client.counts().leases_);
    }

    TEST(DhcpClientTests, ALinkUpWithoutALeaseDiscoversAfreshExceptDuringADeclinesWait)
    {
        //  A stopped client stays stopped: its interface's address is static.

        client.link_up(At(0), sender);
        CHECK_EQUAL(0, sender.count);
        CHECK_EQUAL(NO_DEADLINE, client.next_deadline());

        const auto discovers_afresh = [&](stack_time now)
        {
            const uint32_t abandoned = sender.Last().xid_;
            const uint32_t sent_before = sender.count;

            CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.link_up(now, sender)));
            CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
            CHECK_EQUAL(sent_before + 1, sender.count);
            CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DISCOVER), static_cast<int>(sender.Last().type_));
            CHECK(sender.Last().xid_ != abandoned);
            CHECK_EQUAL(0, sender.Last().seconds_);
            CHECK_TRUE(client.next_deadline() <= now + dhcp_client_test_access::FIRST_RETRY + dhcp_client_test_access::RETRY_JITTER);
        };

        //  However far the retries have backed off.

        client.start(HOST_MAC, random, At(0), sender);

        while (client.next_deadline() < At(100000))
        {
            client.poll(client.next_deadline(), sender);
        }

        discovers_afresh(At(100000));

        client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), At(100001), sender);
        CHECK_EQUAL(static_cast<int>(State::REQUESTING), static_cast<int>(client.state()));
        discovers_afresh(At(100002));

        client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), At(100003), sender);
        client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_), At(100003), sender);
        CHECK_EQUAL(static_cast<int>(State::CHECKING), static_cast<int>(client.state()));
        discovers_afresh(At(100003));

        client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), At(100003), sender);
        client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_), At(100003), sender);
        client.input(ArpFrom(INTRUDER_MAC, HOST, HOST), At(100004), sender);
        CHECK_EQUAL(1, client.counts().declines_);

        const uint32_t sent = sender.count;

        client.link_up(At(100005), sender);
        CHECK_EQUAL(sent, sender.count);
        CHECK_EQUAL(At(100004) + dhcp_client_test_access::DECLINE_WAIT, client.next_deadline());
    }

    TEST(DhcpClientTests, ANakToTheRebootLosesTheLease)
    {
        const stack_time bound = Lease(At(0));

        client.link_up(bound + 100ms, sender);

        CHECK_EQUAL(static_cast<int>(Event::LOST),
                    static_cast<int>(client.input(Reply(dhcp_message::message_type::NAK, sender.Last().xid_), bound + 200ms, sender)));
        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DISCOVER), static_cast<int>(sender.Last().type_));
        CHECK_EQUAL(1, client.counts().naks_);
        CHECK_EQUAL(1, client.counts().losses_);
    }

    TEST(DhcpClientTests, WithNoServerAnsweringTheLeaseHeldIsCheckedAndKeptUntilItExpires)
    {
        const stack_time bound = Lease(At(0), 100);
        const dhcp_client::lease leased = client.current_lease();
        const uint32_t requests = client.counts().requests_;

        client.link_up(bound + 100ms, sender);

        //  Retried once, a few seconds on; then the address check.

        stack_time at = bound + 100ms;

        while (client.state() == State::REBOOTING)
        {
            at = client.next_deadline();
            client.poll(at, sender);
        }

        CHECK_EQUAL(requests + dhcp_client_test_access::MAX_REBOOT_REQUESTS, client.counts().requests_);
        CHECK_EQUAL(static_cast<int>(Event::RESUMED), static_cast<int>(Resumed(at)));
        CHECK_EQUAL(leased.expires_, client.current_lease().expires_);

        //  Once it has expired there is nothing to keep.

        client.link_up(At(90000), sender);

        Event event = Event::NONE;

        while ((event == Event::NONE) && (client.state() == State::REBOOTING))
        {
            event = client.poll(client.next_deadline() > At(100000) ? client.next_deadline() : At(100000), sender);
        }

        CHECK_EQUAL(static_cast<int>(Event::LOST), static_cast<int>(event));
        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
    }

    TEST(DhcpClientTests, ALinkUpWhileConfirmingAsksAgainInANewTransaction)
    {
        const stack_time bound = Lease(At(0));

        client.link_up(bound + 100ms, sender);

        const uint32_t first = sender.Last().xid_;

        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.link_up(bound + 200ms, sender)));
        CHECK(sender.Last().xid_ != first);
        CHECK_EQUAL(static_cast<int>(State::REBOOTING), static_cast<int>(client.state()));

        //  The ACK to the first is another transaction's.

        client.input(Reply(dhcp_message::message_type::ACK, first), bound + 300ms, sender);
        CHECK_EQUAL(static_cast<int>(State::REBOOTING), static_cast<int>(client.state()));

        //  And a link-up during the check that follows the ACK asks again too.

        client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_), bound + 400ms, sender);
        CHECK_EQUAL(static_cast<int>(State::CHECKING), static_cast<int>(client.state()));
        const uint32_t second = sender.Last().xid_;
        const uint32_t probes = sender.probes_sent;

        client.link_up(bound + 500ms, sender);
        CHECK_EQUAL(static_cast<int>(State::REBOOTING), static_cast<int>(client.state()));
        CHECK(sender.Last().xid_ != second);
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::REQUEST), static_cast<int>(sender.Last().type_));

        client.poll(bound + 500ms + dhcp_client_test_access::FIRST_RETRY - dhcp_client_test_access::RETRY_JITTER - 1ms, sender);
        CHECK_EQUAL(probes, sender.probes_sent);
    }

    TEST(DhcpClientTests, ALeaseTakenWhileTheLinkWasDownIsDeclinedAndLost)
    {
        const stack_time bound = Lease(At(0));

        client.link_up(bound + 100ms, sender);
        client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_), bound + 100ms, sender);
        client.poll(client.next_deadline(), sender);

        CHECK_EQUAL(static_cast<int>(Event::LOST),
                    static_cast<int>(client.input(ArpFrom(INTRUDER_MAC, HOST, SERVER, arp_packet_test_access::REPLY), bound + 1500ms, sender)));
        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DECLINE), static_cast<int>(sender.Last().type_));
        CHECK_TRUE(sender.Last().requested_ip_address_ == HOST);
        CHECK_EQUAL(1, client.counts().losses_);
        CHECK_EQUAL(1, client.counts().declines_);

        //  The next lease is a new one, not a resumed one: Checked() wants LEASED.

        const stack_time again = client.next_deadline();

        client.poll(again, sender);
        client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), again, sender);
        client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_), again, sender);
        Checked(again);
        CHECK_EQUAL(2, client.counts().leases_);
    }

    TEST(DhcpClientTests, ALinkUpWhileAMovedRenewalIsCheckedLosesBothAddressesAndDiscoversAfresh)
    {
        Lease(At(0));

        const stack_time renew = client.current_lease().renew_;

        client.poll(renew, sender);
        client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_, OTHER), renew, sender);
        CHECK_TRUE(client.has_lease());

        const uint32_t probes = sender.probes_sent;

        CHECK_EQUAL(static_cast<int>(Event::LOST), static_cast<int>(client.link_up(renew + 10ms, sender)));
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

        client.start(HOST_MAC, random, At(0), sender);
        client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), At(0), sender);
        client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_, HOST, 8), At(5000), sender);
        CHECK_EQUAL(static_cast<int>(State::CHECKING), static_cast<int>(client.state()));

        const uint32_t discovers = client.counts().discovers_;

        while (client.next_deadline() < At(8000))
        {
            CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.poll(client.next_deadline(), sender)));
        }

        CHECK_EQUAL(At(8000), client.next_deadline());
        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.poll(At(8000), sender)));
        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
        CHECK_EQUAL(discovers + 1, client.counts().discovers_);

        //  Only the DISCOVER's retry is left: the check is over.

        CHECK_TRUE(client.next_deadline() >= At(8000) + dhcp_client_test_access::FIRST_RETRY - dhcp_client_test_access::RETRY_JITTER);

        //  One held when the link came up is lost, even if the next poll comes late, with the check over too.

        for (const bool late : {false, true})
        {
            Lease(At(0), 100);
            client.link_up(late ? At(75000) : At(85000), sender);

            while (client.state() == State::REBOOTING)
            {
                client.poll(client.next_deadline(), sender);
            }

            CHECK_EQUAL(static_cast<int>(State::CHECKING), static_cast<int>(client.state()));

            const uint32_t all_sent = sender.probes_sent + address_claim_test_access::PROBE_NUM;

            while (late ? (sender.probes_sent < all_sent) : (client.next_deadline() < At(100000)))
            {
                client.poll(client.next_deadline(), sender);
            }

            const stack_time lost = late ? At(110000) : At(100000);

            CHECK_EQUAL(static_cast<int>(Event::LOST), static_cast<int>(client.poll(lost, sender)));
            CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
            CHECK_EQUAL(1, client.counts().losses_);

            //  The next lease is LEASED, not RESUMED, though its address is the same.

            client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_), lost, sender);
            client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_), lost, sender);
            Checked(lost);
        }

        //  A moved renewal's expires too, soon after the old address, which is LOST once.

        Lease(At(0), 100);
        client.poll(At(50000), sender);
        client.poll(At(87500), sender);
        client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_, OTHER, 14), At(99000), sender);

        while (client.state() == State::CHECKING)
        {
            CHECK_TRUE(client.next_deadline() <= At(87500 + 14000));
            client.poll(client.next_deadline(), sender);
        }

        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));
        CHECK_EQUAL(1, client.counts().losses_);
    }

    TEST(DhcpClientTests, NewLeasesTooShortToCheckAreIgnored)
    {
        constexpr uint32_t TOO_SHORT = static_cast<uint32_t>(minstd::chrono::duration_cast<seconds>(address_claim::MAX_CHECK_TIME).count());

        client.start(HOST_MAC, random, At(0), sender);

        client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_, HOST, TOO_SHORT), At(0), sender);
        CHECK_EQUAL(static_cast<int>(State::SELECTING), static_cast<int>(client.state()));

        //  An offer needn't say, as the ACK must.

        for (const uint32_t long_enough : {0U, TOO_SHORT + 1})
        {
            client.start(HOST_MAC, random, At(0), sender);
            client.input(Reply(dhcp_message::message_type::OFFER, sender.Last().xid_, HOST, long_enough), At(0), sender);
            CHECK_EQUAL(static_cast<int>(State::REQUESTING), static_cast<int>(client.state()));
        }

        client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_, HOST, TOO_SHORT), At(0), sender);
        CHECK_EQUAL(static_cast<int>(State::REQUESTING), static_cast<int>(client.state()));

        //  A renewal of the address in use needs no check.

        Lease(At(0));
        client.poll(client.current_lease().renew_, sender);

        const stack_time renew = client.current_lease().renew_;

        CHECK_EQUAL(static_cast<int>(Event::RENEWED),
                    static_cast<int>(client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_, HOST, TOO_SHORT), renew, sender)));
        CHECK_EQUAL(renew + seconds(TOO_SHORT), client.current_lease().expires_);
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

        Lease(At(0));
        client.poll(client.current_lease().renew_, sender);
        CHECK_EQUAL(static_cast<int>(Event::RENEWED), static_cast<int>(client.input(bare(HOST), client.current_lease().renew_, sender)));
        check_kept();

        const stack_time up = client.current_lease().acquired_ + 1000ms;

        client.link_up(up, sender);
        client.input(bare(HOST), up, sender);
        CHECK_EQUAL(static_cast<int>(Event::RESUMED), static_cast<int>(Resumed(up)));
        check_kept();

        //  With a new mask, only what is still usable: a /31's gateway is the other end.

        client.poll(client.current_lease().renew_, sender);

        dhcp_message narrower = bare(HOST);

        narrower.subnet_mask_ = ipv4_address(255, 255, 255, 254);
        client.input(narrower, client.current_lease().renew_, sender);
        CHECK_EQUAL(31, client.current_lease().prefix_length_);
        CHECK_TRUE(client.current_lease().gateway_ip_address_.is_unspecified());
        CHECK_TRUE(client.current_lease().dns_server_ip_address_ == SERVER);

        //  Another address keeps nothing.

        const stack_time moved = client.current_lease().renew_;

        client.poll(moved, sender);
        client.input(bare(OTHER), moved, sender);
        Checked(moved);
        CHECK_EQUAL(8, client.current_lease().prefix_length_);
        CHECK_TRUE(client.current_lease().gateway_ip_address_.is_unspecified());
        CHECK_TRUE(client.current_lease().dns_server_ip_address_.is_unspecified());
    }

    TEST(DhcpClientTests, ReleaseGoesToTheServerOnlyWithALease)
    {
        client.start(HOST_MAC, random, At(0), sender);
        client.release(sender);
        CHECK_EQUAL(1, sender.count);
        CHECK_EQUAL(static_cast<int>(State::STOPPED), static_cast<int>(client.state()));

        Lease(At(0));
        client.release(sender);

        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::RELEASE), static_cast<int>(sender.Last().type_));
        CHECK_TRUE(sender.Last().client_ip_address_ == HOST);
        CHECK_TRUE(sender.Last().server_identifier_ == SERVER);
        CHECK_TRUE(sender.destinations[sender.count - 1] == SERVER);
        CHECK_EQUAL(static_cast<int>(State::STOPPED), static_cast<int>(client.state()));
        CHECK_EQUAL(NO_DEADLINE, client.next_deadline());

        //  A stopped client takes nothing.

        CHECK_EQUAL(static_cast<int>(Event::NONE), static_cast<int>(client.input(Reply(dhcp_message::message_type::ACK, sender.Last().xid_), At(0), sender)));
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
        constexpr milliseconds MIN_CHECK_TIME = (address_claim_test_access::PROBE_NUM - 1) * address_claim_test_access::PROBE_MIN + address_claim_test_access::ANNOUNCE_WAIT;

        for (uint64_t seed = 1; seed <= 200; seed++)
        {
            const stack_time start = At(seed * 100000);
            stack_time at = start;

            claim.start(HOST_MAC, HOST, seed, start);

            while (claim.poll(at, sender) != address_claim::event::CLAIMED)
            {
                at = claim.next_deadline();
            }

            CHECK(at - start >= MIN_CHECK_TIME);
            CHECK(at - start <= address_claim_test_access::MAX_CHECK_TIME);
            CHECK_EQUAL(static_cast<int>(address_claim::claim_state::CLAIMED), static_cast<int>(claim.state()));
        }

        CHECK_EQUAL(200 * address_claim_test_access::PROBE_NUM, sender.probes_sent);
    }

    TEST(AddressClaimTests, TheFirstProbeWaitsFromNoneUpToProbeWaitInclusive)
    {
        bool none = false;
        bool longest = false;

        for (uint64_t seed = 1; (seed <= 100000) && !(none && longest); seed++)
        {
            claim.start(HOST_MAC, HOST, seed, At(0));

            const milliseconds wait = claim.next_deadline() - At(0);

            CHECK_TRUE(wait <= address_claim_test_access::PROBE_WAIT);
            none = none || (wait == 0ms);
            longest = longest || (wait == address_claim_test_access::PROBE_WAIT);
        }

        CHECK_TRUE(none);
        CHECK_TRUE(longest);
    }

    TEST(AddressClaimTests, ARefusedProbeDoesNotCountAndIsSentAgain)
    {
        claim.start(HOST_MAC, HOST, 7, At(0));

        stack_time at = claim.next_deadline();

        claim.poll(at, sender);
        CHECK_EQUAL(1, sender.probes_sent);

        //  The link goes down for a minute: every retry is refused, a second or two apart, and nothing is claimed.

        sender.refuse_probes = true;

        const stack_time link_up = at + 60000ms;

        for (stack_time next = claim.next_deadline(); next < link_up; next = claim.next_deadline())
        {
            CHECK(next - at >= address_claim_test_access::PROBE_MIN);
            CHECK(next - at <= address_claim_test_access::PROBE_MAX);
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
        claim.start(HOST_MAC, HOST, 7, At(0));
        claim.poll(claim.next_deadline(), sender);
        claim.stop();

        CHECK_EQUAL(NO_DEADLINE, claim.next_deadline());
        CHECK_EQUAL(static_cast<int>(address_claim::event::NONE), static_cast<int>(claim.poll(At(1000000), sender)));
        CHECK_EQUAL(static_cast<int>(address_claim::event::NONE), static_cast<int>(claim.input(ArpFrom(INTRUDER_MAC, HOST, HOST), At(1000000), sender)));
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

        const dns_query::bytes_type query = dns_query(0x1234, Name("peer.tnic"), ip_family::IPV4).to_bytes();

        CHECK_TRUE(equal_bytes(query.view(), byte_view(expected)));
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

        const dns_query::bytes_type query = dns_query(1, Name(text), ip_family::IPV4).to_bytes();

        CHECK_EQUAL(dns_query::MAX_SIZE, query.length());
        CHECK_EQUAL(62, query.view()[DNS_HEADER_SIZE]);
        CHECK_EQUAL(1, query.view().be16(dns_query::MAX_SIZE - 4)); //  type A, after the root label
    }

    TEST(DnsMessageTests, AnswerIsFoundThroughACompressedName)
    {
        const dns_message response = DnsResponse(7, "peer.tnic", true, SERVER, 60);

        const dns_response::parse_result answer = dns_response::parse(response.bytes(), 7, Name("peer.tnic"), ip_family::IPV4);

        CHECK_TRUE(answer.has_value());
        CHECK_TRUE(answer->address() == ip_address(SERVER));
        CHECK_EQUAL(60, answer->ttl_seconds());
    }

    TEST(DnsMessageTests, CnameChainIsFollowedInAnyOrderWithTheSmallestTtl)
    {
        //  www.tnic CNAME host.tnic (TTL 30), then host.tnic A 10.0.2.7 (TTL 300) -- written A first.

        const minstd::array<uint8_t, 5> host_label = {4, 'h', 'o', 's', 't'};
        const dns_query::bytes_type query = dns_query{9, Name("www.tnic"), ip_family::IPV4}.to_bytes();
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

        const dns_response::parse_result answer = dns_response::parse(data.bytes(), 9, Name("www.tnic"), ip_family::IPV4);

        CHECK_TRUE(answer.has_value());
        CHECK_TRUE(answer->address() == ip_address(OTHER));
        CHECK_EQUAL(30, answer->ttl_seconds());
    }

    TEST(DnsMessageTests, AddressesNoHostCanHaveArePassedOver)
    {
        for (const ipv4_address &unusable : {ipv4_address(), ipv4_address(127, 0, 0, 1), ipv4_address(224, 0, 0, 1), ipv4_address::broadcast()})
        {
            dns_message data = DnsResponse(7, "peer.tnic", true, unusable, 5);

            CheckNoAddress(dns_response::parse(data.bytes(), 7, Name("peer.tnic"), ip_family::IPV4), 0);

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

            const dns_response::parse_result answer = dns_response::parse(data.bytes(), 7, Name("peer.tnic"), ip_family::IPV4);

            CHECK_TRUE(answer.has_value());
            CHECK_TRUE(answer->address() == ip_address(OTHER));
            CHECK_EQUAL(60, answer->ttl_seconds());
        }
    }

    TEST(DnsMessageTests, ErrorsAndEmptyAnswersAreReported)
    {
        const dns_name nowhere = Name("nowhere.tnic");
        dns_message data = DnsResponse(7, "nowhere.tnic", false, SERVER, 0);

        CheckNoAddress(dns_response::parse(data.bytes(), 7, nowhere, ip_family::IPV4), 0);

        data.set_be16(2, 0x8182);
        CHECK_PARSE_ERROR(dns_response::parse_result_code::SERVER_FAILED, dns_response::parse(data.bytes(), 7, nowhere, ip_family::IPV4));

        data.set_be16(2, 0x8180);
        CheckNoAddress(dns_response::parse(data.bytes(), 7, nowhere, ip_family::IPV4), 0);

        //  A name error has no address, whatever it carries.

        data = DnsResponse(7, "nowhere.tnic", true, SERVER, 60);
        data.set_be16(2, 0x8183);
        CheckNoAddress(dns_response::parse(data.bytes(), 7, nowhere, ip_family::IPV4), 0);

        //  An A record for another name answers nothing.

        data = DnsResponse(7, "peer.tnic", true, SERVER, 60);
        data.set(13, 'b');
        CHECK_PARSE_ERROR(dns_response::parse_result_code::NOT_OURS, dns_response::parse(data.bytes(), 7, Name("peer.tnic"), ip_family::IPV4));
    }

    TEST(DnsMessageTests, OnlyARecordOfTheFamilysTypeAndLengthIsAnAddress)
    {
        const dns_name peer = Name("peer.tnic");
        const dns_query::bytes_type query = dns_query{7, peer, ip_family::IPV4}.to_bytes();
        const size_t record = query.length();
        dns_message data = DnsResponse(7, "peer.tnic", true, OTHER, 60);

        data.set_be16(record + 2, 16);                      //  TXT
        CheckNoAddress(dns_response::parse(data.bytes(), 7, peer, ip_family::IPV4), 0);

        data.set_be16(record + 2, 1);
        data.set_be16(record + 10, 6);
        data.set_be16(record + 16, 0);
        data.set_length(record + 18);
        CheckNoAddress(dns_response::parse(data.bytes(), 7, peer, ip_family::IPV4), 0);
    }

    TEST(DnsMessageTests, ResponsesToOtherQueriesAreNotOurs)
    {
        const dns_name peer = Name("peer.tnic");
        dns_message data = DnsResponse(7, "peer.tnic", true, SERVER, 60);

        CHECK_PARSE_ERROR(dns_response::parse_result_code::NOT_OURS, dns_response::parse(data.bytes(), 8, peer, ip_family::IPV4));
        CHECK_PARSE_ERROR(dns_response::parse_result_code::NOT_OURS, dns_response::parse(data.bytes(), 7, Name("other.tnic"), ip_family::IPV4));

        data.set_be16(2, 0x0100);
        CHECK_PARSE_ERROR(dns_response::parse_result_code::NOT_OURS, dns_response::parse(data.bytes(), 7, peer, ip_family::IPV4));

        data.set_be16(2, 0x8180);
        data.set_be16(4, 2);
        CHECK_PARSE_ERROR(dns_response::parse_result_code::NOT_OURS, dns_response::parse(data.bytes(), 7, peer, ip_family::IPV4));
    }

    TEST(DnsMessageTests, LoopsAndTruncationsAreMalformed)
    {
        const dns_name peer = Name("peer.tnic");
        dns_message data = DnsResponse(7, "peer.tnic", true, SERVER, 60);
        const size_t length = data.length();

        for (size_t cut = 0; cut < length; cut++)
        {
            const dns_response::parse_result result = dns_response::parse(data.bytes().first(cut), 7, peer, ip_family::IPV4);

            CHECK_FALSE(result.has_value());

            if (!result)
            {
                CHECK_TRUE((result.error() == dns_response::parse_result_code::MALFORMED) || (result.error() == dns_response::parse_result_code::NOT_OURS));
            }
        }

        //  The answer's name points at itself.

        const size_t record = length - 16;

        data.set_be16(record, static_cast<uint16_t>(0xC000 | record));
        CHECK_PARSE_ERROR(dns_response::parse_result_code::MALFORMED, dns_response::parse(data.bytes(), 7, peer, ip_family::IPV4));

        //  A record whose data runs past the message.

        data = DnsResponse(7, "peer.tnic", true, SERVER, 60);
        data.set_be16(length - 6, 40);
        CHECK_PARSE_ERROR(dns_response::parse_result_code::MALFORMED, dns_response::parse(data.bytes(), 7, peer, ip_family::IPV4));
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

            (void)dns_response::parse(mutated.bytes().first(1 + NextRandom() % length), 7, peer, (round % 2 == 0) ? ip_family::IPV4 : ip_family::IPV6);
        }
    }

    TEST(DnsMessageTests, ATtlWithItsTopBitSetCountsAsZero)
    {
        const dns_name peer = Name("peer.tnic");

        for (const uint32_t ttl : {0x80000000U, 0xFFFFFFFFU})
        {
            const dns_message response = DnsResponse(7, "peer.tnic", true, SERVER, ttl);
            const dns_response::parse_result answer = dns_response::parse(response.bytes(), 7, peer, ip_family::IPV4);

            CHECK_TRUE(answer.has_value());
            CHECK_TRUE(answer->address() == ip_address(SERVER));
            CHECK_EQUAL(0, answer->ttl_seconds());
        }

        const dns_message longest = DnsResponse(7, "peer.tnic", true, SERVER, 0x7FFFFFFFU);

        CHECK_EQUAL(0x7FFFFFFFU, dns_response::parse(longest.bytes(), 7, peer, ip_family::IPV4)->ttl_seconds());
    }

    TEST(DnsMessageTests, ATruncatedResponseIsNeverUsed)
    {
        const dns_name peer = Name("peer.tnic");
        dns_message data = DnsResponse(7, "peer.tnic", true, SERVER, 60);

        data.set_be16(2, 0x8380);
        CHECK_PARSE_ERROR(dns_response::parse_result_code::TRUNCATED, dns_response::parse(data.bytes(), 7, peer, ip_family::IPV4));
        CHECK_PARSE_ERROR(dns_response::parse_result_code::NOT_OURS, dns_response::parse(data.bytes(), 8, peer, ip_family::IPV4));

        data.set_be16(2, 0x8383);
        CHECK_PARSE_ERROR(dns_response::parse_result_code::TRUNCATED, dns_response::parse(data.bytes(), 7, peer, ip_family::IPV4));
    }

    TEST(DnsMessageTests, NoAddressIsRememberedAsLongAsTheSoaSays)
    {
        const dns_name nowhere = Name("nowhere.tnic");

        //  A response with no answer, to the query for the family's addresses.

        const auto empty = [&](uint16_t flags, ip_family family)
        {
            const dns_query::bytes_type query = dns_query(7, nowhere, family).to_bytes();
            dns_message message(query.view());

            message.set_be16(2, flags);

            return message;
        };

        for (const uint16_t flags : {0x8183, 0x8180})
        {
            dns_message data = empty(flags, ip_family::IPV4);

            AddSoa(data, 900, 300);
            CheckNoAddress(dns_response::parse(data.bytes(), 7, nowhere, ip_family::IPV4), 300);

            data = empty(flags, ip_family::IPV6);
            AddSoa(data, 120, 300);
            CheckNoAddress(dns_response::parse(data.bytes(), 7, nowhere, ip_family::IPV6), 120);

            //  Cut short, or with a length that leaves out part of its minimum, it says nothing; with the top bit of its
            //      minimum set, the minimum is 0.

            data.set_be16(data.length() - 25, 21);
            CheckNoAddress(dns_response::parse(data.bytes(), 7, nowhere, ip_family::IPV6), 0);

            data.set_be16(data.length() - 25, 23);
            data.set_length(data.length() - 1);
            CheckNoAddress(dns_response::parse(data.bytes(), 7, nowhere, ip_family::IPV6), 0);

            data.set_length(data.length() + 1);
            data.set_be32(data.length() - 4, 0x80000000U);
            CheckNoAddress(dns_response::parse(data.bytes(), 7, nowhere, ip_family::IPV6), 0);
        }

        //  The SOA is found after another record.

        dns_message after_ns = empty(0x8183, ip_family::IPV4);
        const size_t ns = after_ns.length();

        after_ns.set_be16(8, 1);
        after_ns.set_be16(ns, 0xC00C);
        after_ns.set_be16(ns + 2, 2);
        after_ns.set_be16(ns + 4, 1);
        after_ns.set_be32(ns + 6, 30);
        after_ns.set_be16(ns + 10, 2);
        after_ns.set_be16(ns + 12, 0xC00C);
        after_ns.set_length(ns + 14);
        AddSoa(after_ns, 900, 300);
        CheckNoAddress(dns_response::parse(after_ns.bytes(), 7, nowhere, ip_family::IPV4), 300);

        //  An address found is kept by its own TTL, whatever the SOA says.

        dns_message found = DnsResponse(7, "peer.tnic", true, OTHER, 60);

        AddSoa(found, 900, 300);
        CHECK_EQUAL(60, dns_response::parse(found.bytes(), 7, Name("peer.tnic"), ip_family::IPV4)->ttl_seconds());
    }

    TEST(DnsMessageTests, AnAaaaQueryIsAnsweredByAnAaaaRecordAlone)
    {
        const dns_name peer = Name("peer.tnic");
        const ipv6_address address(0x2001, 0xDB8, 0, 0, 0, 0, 0, 7);
        const dns_query::bytes_type query = dns_query(0x1234, peer, ip_family::IPV6).to_bytes();

        CHECK_EQUAL(28, query.view().be16(query.length() - 4));
        CHECK_EQUAL(1, query.view().be16(query.length() - 2));

        //  An A record in a response to the AAAA query, then an AAAA record.

        dns_message data(query.view());

        data.set_be16(2, 0x8180);
        data.set_be16(6, 1);
        data.set_be16(query.length(), 0xC00C);
        data.set_be16(query.length() + 2, 1);
        data.set_be16(query.length() + 4, 1);
        data.set_be32(query.length() + 6, 60);
        data.set_be16(query.length() + 10, 4);
        data.set_be32(query.length() + 12, OTHER.value());
        data.set_length(query.length() + 16);

        CheckNoAddress(dns_response::parse(data.bytes(), 0x1234, peer, ip_family::IPV6), 0);
        CHECK_PARSE_ERROR(dns_response::parse_result_code::NOT_OURS, dns_response::parse(data.bytes(), 0x1234, peer, ip_family::IPV4));

        const size_t second = data.length();

        data.set_be16(6, 2);
        data.set_be16(second, 0xC00C);
        data.set_be16(second + 2, 28);
        data.set_be16(second + 4, 1);
        data.set_be32(second + 6, 30);
        data.set_be16(second + 10, 16);
        data.set_bytes(second + 12, address.bytes());
        data.set_length(second + 28);

        const dns_response::parse_result answer = dns_response::parse(data.bytes(), 0x1234, peer, ip_family::IPV6);

        CHECK_TRUE(answer.has_value());
        CHECK_TRUE(answer->address() == ip_address(address));
        CHECK_EQUAL(30, answer->ttl_seconds());

        //  The same record, as an address no host can have.

        for (const ipv6_address &unusable : {ipv6_address::loopback(), ipv6_address::all_nodes(), ipv6_address(0, 0, 0, 0, 0, 0xFFFF, 0x0A00, 0x0207)})
        {
            data.set_bytes(second + 12, unusable.bytes());
            CheckNoAddress(dns_response::parse(data.bytes(), 0x1234, peer, ip_family::IPV6), 0);
        }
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

        static dns_answer Answer(ipv4_address address, uint32_t ttl, stack_time received)
        {
            return {.family_ = ip_family::IPV4, .ip_address_ = ip_address(address), .ttl_seconds_ = ttl, .received_ = received};
        }

        //  The IPv4 address cached for the name, if one is.

        minstd::optional<ip_address> Cached(minstd::string_view name, stack_time now) const
        {
            const dns_cache::lookup_result cached = cache.lookup(Name(name), ip_family::IPV4, now);

            return cached ? *cached : minstd::nullopt;
        }
    };
#pragma GCC diagnostic pop

    TEST(DnsCacheTests, EntriesLastTheirTtlCappedAtADay)
    {
        cache.insert(SOURCE, Name("peer.tnic"), Answer(SERVER, 60, At(1000)));

        CHECK_TRUE(Cached("peer.tnic", At(60999)) == ip_address(SERVER));
        CHECK_FALSE(cache.lookup(Name("peer.tnic"), ip_family::IPV4, At(61000)).has_value());
        CHECK_FALSE(cache.lookup(Name("other.tnic"), ip_family::IPV4, At(1000)).has_value());

        cache.insert(SOURCE, Name("zero.tnic"), Answer(SERVER, 0, At(1000)));
        CHECK_FALSE(cache.lookup(Name("zero.tnic"), ip_family::IPV4, At(1000)).has_value());

        cache.insert(SOURCE, Name("long.tnic"), Answer(SERVER, 0xFFFFFFFF, At(0)));
        CHECK_TRUE(cache.lookup(Name("long.tnic"), ip_family::IPV4, At(86399999)).has_value());
        CHECK_FALSE(cache.lookup(Name("long.tnic"), ip_family::IPV4, At(86400000)).has_value());
    }

    TEST(DnsCacheTests, ReinsertingANameReplacesIt)
    {
        cache.insert(SOURCE, Name("peer.tnic"), Answer(SERVER, 60, At(0)));
        cache.insert(SOURCE, Name("peer.tnic"), Answer(OTHER, 60, At(0)));

        CHECK_TRUE(Cached("peer.tnic", At(0)) == ip_address(OTHER));

        cache.clear();
        CHECK_FALSE(cache.lookup(Name("peer.tnic"), ip_family::IPV4, At(0)).has_value());
    }

    TEST(DnsCacheTests, HavingNoAddressIsKeptForFiveMinutesAtMost)
    {
        cache.insert(SOURCE, Name("none.tnic"), {.family_ = ip_family::IPV4, .ttl_seconds_ = 0xFFFFFFFF, .received_ = At(0)});
        cache.insert(SOURCE, Name("brief.tnic"), {.family_ = ip_family::IPV4, .ttl_seconds_ = 30, .received_ = At(0)});

        const dns_cache::lookup_result none = cache.lookup(Name("none.tnic"), ip_family::IPV4, At(299999));

        CHECK_TRUE(none.has_value());
        CHECK_FALSE(none->has_value());
        CHECK_FALSE(cache.lookup(Name("none.tnic"), ip_family::IPV4, At(300000)).has_value());
        CHECK_TRUE(cache.lookup(Name("brief.tnic"), ip_family::IPV4, At(29999)).has_value());
        CHECK_FALSE(cache.lookup(Name("brief.tnic"), ip_family::IPV4, At(30000)).has_value());
    }

    TEST(DnsCacheTests, EachFamilyIsKeptAndExpiresByItself)
    {
        const ipv6_address address(0x2001, 0xDB8, 0, 0, 0, 0, 0, 7);

        cache.insert(SOURCE, Name("peer.tnic"), Answer(SERVER, 60, At(0)));
        CHECK_FALSE(cache.lookup(Name("peer.tnic"), ip_family::IPV6, At(0)).has_value());

        cache.insert(SOURCE, Name("peer.tnic"), {.family_ = ip_family::IPV6, .ip_address_ = ip_address(address), .ttl_seconds_ = 120, .received_ = At(0)});
        CHECK_TRUE(Cached("peer.tnic", At(59999)) == ip_address(SERVER));
        CHECK_TRUE(*cache.lookup(Name("peer.tnic"), ip_family::IPV6, At(59999)) == ip_address(address));

        CHECK_FALSE(cache.lookup(Name("peer.tnic"), ip_family::IPV4, At(60000)).has_value());
        CHECK_TRUE(cache.lookup(Name("peer.tnic"), ip_family::IPV6, At(119999)).has_value());

        //  A new answer for one family leaves the other's.

        cache.insert(SOURCE, Name("peer.tnic"), {.family_ = ip_family::IPV4, .ttl_seconds_ = 60, .received_ = At(60000)});
        CHECK_TRUE(cache.lookup(Name("peer.tnic"), ip_family::IPV6, At(119999)).has_value());
        CHECK_FALSE(cache.lookup(Name("peer.tnic"), ip_family::IPV4, At(60000))->has_value());
    }

    TEST(DnsCacheTests, AnythingThatMayMeanAnotherNetworkIsAnotherSource)
    {
        constexpr control_block_id BINDING = {.kind_ = control_block_kind::BINDING, .slot_ = 1, .generation_ = 2};

        for (const dns_source &other : {dns_source{.server_ = OTHER, .our_address_ = HOST}, dns_source{.server_ = SERVER, .our_address_ = OTHER},
                                        dns_source{.server_ = SERVER, .our_address_ = HOST, .binding_ = BINDING},
                                        dns_source{.server_ = SERVER, .our_address_ = HOST, .link_ups_ = 1}})
        {
            cache.use_source(SOURCE);
            cache.insert(SOURCE, Name("peer.tnic"), Answer(SERVER, 60, At(0)));

            //  Neither an answer from another source, nor using the same one again, changes anything.

            cache.insert(other, Name("peer.tnic"), Answer(OTHER, 60, At(0)));
            cache.use_source(SOURCE);
            CHECK_TRUE(Cached("peer.tnic", At(0)) == ip_address(SERVER));

            cache.use_source(other);
            CHECK_FALSE(cache.lookup(Name("peer.tnic"), ip_family::IPV4, At(0)).has_value());
        }
    }

    TEST(DnsCacheTests, FullCacheEvictsTheEntryExpiringFirst)
    {
        minstd::array<char, 16> name = {'h','o','s','t','N','N','.','t','n','i','c','\0'};

        for (uint32_t i = 0; i < dns_cache::ENTRIES; i++)
        {
            name[4] = static_cast<char>('a' + i / 10);
            name[5] = static_cast<char>('0' + i % 10);
            cache.insert(SOURCE, Name(minstd::string_view(name.data(), 11)), Answer(ipv4_address(10, 0, 0, static_cast<uint8_t>(i)), (i == 5) ? 10 : 100 + i, At(0)));
        }

        //  hosta5's IPv4 answer expires first, but its IPv6 one lasts longest, so hosta0 makes way.  A new IPv4 answer as
        //      short doesn't change that.

        cache.insert(SOURCE, Name("hosta5.tnic"), {.family_ = ip_family::IPV6, .ttl_seconds_ = 200, .received_ = At(0)});
        cache.insert(SOURCE, Name("hosta5.tnic"), Answer(ipv4_address(10, 0, 0, 5), 10, At(0)));
        cache.insert(SOURCE, Name("new.tnic"), Answer(SERVER, 100, At(0)));

        CHECK_TRUE(cache.lookup(Name("new.tnic"), ip_family::IPV4, At(0)).has_value());
        CHECK_TRUE(cache.lookup(Name("hosta5.tnic"), ip_family::IPV4, At(0)).has_value());
        CHECK_FALSE(cache.lookup(Name("hosta0.tnic"), ip_family::IPV4, At(0)).has_value());
        CHECK_TRUE(cache.lookup(Name("hosta1.tnic"), ip_family::IPV4, At(0)).has_value());
        CHECK_TRUE(cache.lookup(Name("hostb5.tnic"), ip_family::IPV4, At(0)).has_value());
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
        minstd::optional<attached_interface> nic_interface;

        void teardown() override
        {
            CHECK_TRUE(network_stack_test_access::dispatcher_agrees(stack));
        }
        
        void Feed(const ethernet_frame &frame, stack_time now)
        {
            input(stack, nic, frame, now);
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

        stack_time Checked(stack_time now)
        {
            for (stack_time at = now; at <= now + address_claim_test_access::MAX_CHECK_TIME; at += 10ms)
            {
                poll(stack, at);

                if (HasAddress() && (Configured().ip_address_ == HOST))
                {
                    return at;
                }
            }

            FAIL("the address check never ended");
            return At(0);
        }

        void StartDhcp(stack_time now)
        {
            nic_interface.reset();
            nic_interface.emplace(attach_dhcp(stack, nic, now));
        }

        void Bind(const network_stack::configuration &configuration, stack_time now)
        {
            nic_interface.reset();
            nic_interface.emplace(attach_static(stack, nic, configuration, now));
        }

        bool HasAddress()
        {
            const attached_interface::configuration_result in_use = nic_interface->configuration();

            CHECK_TRUE(in_use || (in_use.result_code() == InterfaceCode::NO_ADDRESS));

            return in_use.has_value();
        }

        network_stack::configuration Configured()
        {
            const attached_interface::configuration_result in_use = nic_interface->configuration();

            CHECK_TRUE(in_use.has_value());

            return in_use ? *in_use : network_stack::configuration();
        }

        network_stack::dhcp_status Dhcp()
        {
            const attached_interface::dhcp_status_result status = nic_interface->dhcp();

            CHECK_TRUE(status.has_value());

            return status ? *status : network_stack::dhcp_status();
        }

        //  DISCOVER, OFFER and REQUEST, then the ACK at 'now'.

        void Acknowledged(stack_time now, uint32_t seconds = 3600)
        {
            nic.taken = nic.count = 0;
            StartDhcp(now);
            CHECK_TRUE(NextDatagram());
            const dhcp_message::parse_result message = dhcp_message::parse(sent.udp_->payload());

            CHECK_TRUE(message.has_value());
            Feed(DhcpFrame(Reply(dhcp_message::message_type::OFFER, message->xid_), ipv4_address::broadcast()), now);
            CHECK_TRUE(NextDatagram());
            Feed(DhcpFrame(Reply(dhcp_message::message_type::ACK, message->xid_, HOST, seconds), ipv4_address::broadcast()), now);
        }

        //  A DHCP lease of HOST from SERVER acknowledged at 'now', checked and announced, whose server's MAC the stack
        //      then learns from an ARP request; the time it bound.

        stack_time Lease(stack_time now, uint32_t seconds = 3600)
        {
            Acknowledged(now, seconds);

            const stack_time bound = Checked(now);

            poll(stack, bound + address_claim_test_access::ANNOUNCE_INTERVAL);
            Feed(ArpRequestFrame(SERVER), bound + address_claim_test_access::ANNOUNCE_INTERVAL);
            nic.taken = nic.count;

            return bound;
        }

        //  A lease whose server's ARP entry has then expired, with the interface and the completions emptied; the time it
        //      expired.

        stack_time LeaseThenForgetTheServer()
        {
            const stack_time forgotten = Lease(At(0)) + arp_cache_test_access::LIFETIME + address_claim_test_access::ANNOUNCE_INTERVAL + 1ms;

            poll(stack, forgotten);
            nic.taken = nic.count;
            take_completions(stack);

            return forgotten;
        }

        ethernet_frame ServerAnswersArp()
        {
            return arp_packet{arp_packet_test_access::REPLY, {.sender_mac_address_ = SERVER_MAC,
                                                              .sender_ip_address_ = SERVER,
                                                              .target_mac_address_ = HOST_MAC,
                                                              .target_ip_address_ = HOST}}
                .to_frame();
        }

        void CheckReleased(control_block_id id)
        {
            check_only_completion(stack, id, completion_event::RELEASED);
            CHECK_EQUAL(static_cast<int>(InterfaceCode::NO_ADDRESS), static_cast<int>(nic_interface->configuration().result_code()));
            CHECK_TRUE(nic_interface->progress().attached_);
        }

        //  Whether a lookup of peer.tnic started now is answered from the cache.  Empties the interface.

        bool IsCached(stack_time now)
        {
            lookup resolving = Started(at(now, stack.interfaces()).start_lookup("peer.tnic"));
            const bool was_cached = resolving.status().cached_;

            resolving.close();
            nic.taken = nic.count = 0;

            return was_cached;
        }

        //  Looks peer.tnic up, has SERVER answer for a day, and checks that the answer is cached.

        void CacheAnAnswer(stack_time now)
        {
            lookup resolving = Started(at(now, stack.interfaces()).start_lookup("peer.tnic"));

            CHECK_TRUE(NextDatagram());

            const dns_message response = DnsResponse(sent.udp_->payload().be16(0), "peer.tnic", true, OTHER, 86400);

            Feed(UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = DNS_SERVER_PORT, .destination_ = sent.udp_->source_port()}, response.bytes()), now);
            CHECK_EQUAL(static_cast<int>(network_stack::lookup_state::RESOLVED), static_cast<int>(resolving.status().state_));
            resolving.close();
            CHECK_TRUE(IsCached(now));
        }

        void Configure()
        {
            network_stack::configuration configuration;

            configuration.ip_address_ = HOST;
            configuration.prefix_length_ = 24;
            configuration.gateway_ip_address_ = SERVER;
            configuration.dns_server_ip_address_ = SERVER;

            Bind(configuration, At(0));
            poll(stack, Checked(At(0)) + address_claim_test_access::ANNOUNCE_INTERVAL);
            nic.taken = nic.count = 0;
            Feed(ArpRequestFrame(SERVER), At(0));
            nic.taken = nic.count;
        }
    };
#pragma GCC diagnostic pop

    TEST(NetworkStackAddressingTests, DhcpBroadcastsFromNoAddressThenConfiguresTheLease)
    {
        StartDhcp(At(0));
        CHECK_FALSE(HasAddress());

        CHECK_TRUE(NextDatagram());
        CHECK_TRUE(sent.destination_mac_ == ETHERNET_BROADCAST);
        CHECK_TRUE(sent.source_.is_unspecified());
        CHECK_TRUE(sent.destination_.is_broadcast());
        CHECK_EQUAL(DHCP_CLIENT_PORT, sent.udp_->source_port());
        CHECK_EQUAL(DHCP_SERVER_PORT, sent.udp_->destination_port());
        const dhcp_message::parse_result message = dhcp_message::parse(sent.udp_->payload());

        CHECK_TRUE(message.has_value());
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DISCOVER), static_cast<int>(message->type_));

        Feed(DhcpFrame(Reply(dhcp_message::message_type::OFFER, message->xid_), ipv4_address::broadcast()), At(10));
        CHECK_TRUE(NextDatagram());

        take_completions(stack);

        Feed(DhcpFrame(Reply(dhcp_message::message_type::ACK, message->xid_), ipv4_address::broadcast()), At(20));
        CHECK_FALSE(HasAddress());
        check_no_completions(stack);

        const stack_time bound = Checked(At(20));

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

        const network_stack::configuration configuration = Configured();

        CHECK_TRUE(configuration.ip_address_ == HOST);
        CHECK_EQUAL(24, configuration.prefix_length_);
        CHECK_TRUE(configuration.gateway_ip_address_ == SERVER);
        CHECK_TRUE(configuration.dns_server_ip_address_ == SERVER);
        check_only_completion(stack, nic_interface->id(), completion_event::ADDRESS_CHANGED);
        CHECK_EQUAL(1, stack.count(Counter::DHCP_LEASES));
        CHECK_EQUAL(static_cast<int>(State::BOUND), static_cast<int>(Dhcp().state_));
        CHECK_EQUAL(bound + address_claim_test_access::ANNOUNCE_INTERVAL, next_deadline(stack));
        poll(stack, bound + address_claim_test_access::ANNOUNCE_INTERVAL);
        CHECK_EQUAL(address_claim_test_access::ANNOUNCE_NUM, stack.count(Counter::ARP_ANNOUNCEMENTS_SENT));
        CHECK_EQUAL(At(10) + 1800000ms, next_deadline(stack));
    }

    TEST(NetworkStackAddressingTests, AnAddressAnotherHostAnswersForIsDeclinedAndNeverConfigured)
    {
        Acknowledged(At(0));
        poll(stack, At(0) + address_claim_test_access::PROBE_WAIT);
        CHECK_EQUAL(1, stack.count(Counter::ARP_PROBES_SENT));

        take_completions(stack);

        Feed(arp_packet{arp_packet_test_access::REPLY, {.sender_mac_address_ = INTRUDER_MAC, .sender_ip_address_ = HOST, .target_mac_address_ = HOST_MAC, .target_ip_address_ = ipv4_address()}}
                 .to_frame(),
             At(1500));

        nic.taken = nic.count - 1;
        CHECK_TRUE(NextDatagram());

        const dhcp_message::parse_result decline = dhcp_message::parse(sent.udp_->payload());

        CHECK_TRUE(decline.has_value());
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DECLINE), static_cast<int>(decline->type_));
        CHECK_TRUE(sent.source_.is_unspecified());
        CHECK_TRUE(sent.destination_.is_broadcast());
        CHECK_FALSE(HasAddress());
        check_no_completions(stack);
        CHECK_EQUAL(1, Dhcp().statistics_.declines_);

        for (stack_time at = At(1500); at < At(1500) + address_claim_test_access::MAX_CHECK_TIME; at += 100ms)
        {
            poll(stack, at);
        }

        CHECK_FALSE(HasAddress());
        CHECK_EQUAL(0, stack.count(Counter::ARP_ANNOUNCEMENTS_SENT));
        CHECK_EQUAL(0, stack.count(Counter::DHCP_LEASES));
    }

    TEST(NetworkStackAddressingTests, ALeasedAddressIsDefendedThenGivenUp)
    {
        const stack_time bound = Lease(At(0));
        const ethernet_frame claim =
            arp_packet{arp_packet_test_access::REQUEST, {.sender_mac_address_ = INTRUDER_MAC, .sender_ip_address_ = HOST, .target_mac_address_ = mac_address(), .target_ip_address_ = HOST}}
                .to_frame();
        const uint64_t announced = stack.count(Counter::ARP_ANNOUNCEMENTS_SENT);

        counter_values before = counter_snapshot(stack);

        Feed(claim, bound + 3000ms);
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::ARP_RECEIVED},
                              counter_change{Counter::ARP_ANNOUNCEMENTS_SENT}, counter_change{Counter::ARP_REPLIES_SENT});
        CHECK_EQUAL(announced + 1, stack.count(Counter::ARP_ANNOUNCEMENTS_SENT));
        CHECK_TRUE(Configured().ip_address_ == HOST);

        //  DHCP gives the address up before the stack decides whether to reply, so only the DECLINE is sent.

        nic.taken = nic.count;
        before = counter_snapshot(stack);
        Feed(claim, bound + 4000ms);
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::ARP_RECEIVED},
                              counter_change{Counter::UDP_SENT}, counter_change{Counter::IP_SENT},
                              counter_change{Counter::DHCP_LEASES_LOST});
        CHECK_FALSE(HasAddress());
        CHECK_EQUAL(1, stack.count(Counter::DHCP_LEASES_LOST));
        CHECK_EQUAL(1, Dhcp().statistics_.declines_);

        CHECK_EQUAL(1, nic.Pending());
        CHECK_TRUE(NextDatagram());

        const dhcp_message::parse_result decline = dhcp_message::parse(sent.udp_->payload());

        CHECK_TRUE(decline.has_value());
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::DECLINE), static_cast<int>(decline->type_));
    }

    TEST(NetworkStackAddressingTests, ALeasedAddressIsCheckedAgainWhenTheLinkComesUp)
    {
        const stack_time bound = Lease(At(0));
        const stack_time up = bound + 60000ms;

        nic.link_up_count++;
        poll(stack, up);

        CHECK_FALSE(HasAddress());
        CHECK_EQUAL(static_cast<int>(network_stack::address_state::CHECKING), static_cast<int>(*nic_interface->address_status()));
        CHECK_EQUAL(1, stack.count(Counter::ADDRESS_RECHECKS));

        //  The lease is confirmed with a broadcast REQUEST from no address, then its address checked.

        CHECK_TRUE(NextDatagram());
        CHECK_TRUE(sent.source_.is_unspecified());
        CHECK_TRUE(sent.destination_.is_broadcast());

        const dhcp_message::parse_result request = dhcp_message::parse(sent.udp_->payload());

        CHECK_TRUE(request.has_value());
        CHECK_TRUE(request->requested_ip_address_ == HOST);
        CHECK_EQUAL(static_cast<int>(State::REBOOTING), static_cast<int>(Dhcp().state_));

        Feed(DhcpFrame(Reply(dhcp_message::message_type::ACK, request->xid_), ipv4_address::broadcast()), up);
        Checked(up);
        CHECK_EQUAL(static_cast<int>(network_stack::address_state::IN_USE), static_cast<int>(*nic_interface->address_status()));
        CHECK_EQUAL(1, stack.count(Counter::DHCP_LEASES));
        CHECK_EQUAL(0, stack.count(Counter::DHCP_LEASES_LOST));
        CHECK_EQUAL(2 * address_claim_test_access::PROBE_NUM, stack.count(Counter::ARP_PROBES_SENT));
    }

    TEST(NetworkStackAddressingTests, ALeaseIsNotReleasedFromItsAddressOnceTheLinkHasComeUpAgain)
    {
        const stack_time bound = Lease(At(0));

        nic.link_up_count++;
        poll(stack, bound + 60000ms);
        CHECK_FALSE(HasAddress());

        const stack_time again = Lease(bound + 120000ms);

        nic.link_up_count++;
        poll(stack, again + 60000ms);
        take_completions(stack);
        CHECK_TRUE(at(again + 60000ms, *nic_interface).begin_release().has_value());
        CheckReleased(nic_interface->id());

        //  Only the REQUEST that asks to keep the lease, from no address.

        CHECK_TRUE(NextDatagram());
        CHECK_TRUE(sent.source_.is_unspecified());
        CHECK_EQUAL(0, nic.Pending());
    }

    TEST(NetworkStackAddressingTests, EachChangeToALeaseChangesTheAddress)
    {
        auto check_address_changed = [&]()
        {
            check_only_completion(stack, nic_interface->id(), completion_event::ADDRESS_CHANGED);
        };

        //  LEASED.

        const stack_time bound = Lease(At(0));

        check_address_changed();

        //  SUSPENDED when the link comes up, then RESUMED once the lease is confirmed and its address checked.

        const stack_time up = bound + 60000ms;

        nic.link_up_count++;
        poll(stack, up);
        check_address_changed();

        CHECK_TRUE(NextDatagram());

        const dhcp_message::parse_result request = dhcp_message::parse(sent.udp_->payload());

        CHECK_TRUE(request.has_value());
        Feed(DhcpFrame(Reply(dhcp_message::message_type::ACK, request->xid_), ipv4_address::broadcast()), up);
        check_no_completions(stack);

        const stack_time resumed = Checked(up);

        check_address_changed();
        poll(stack, resumed + address_claim_test_access::ANNOUNCE_INTERVAL);

        //  RENEWED at T1, with the server's MAC learned first so the request goes out.

        const stack_time renewal = Dhcp().lease_.renew_;

        Feed(ArpRequestFrame(SERVER), renewal - 1ms);
        nic.taken = nic.count;
        poll(stack, renewal);
        CHECK_TRUE(NextDatagram());

        const dhcp_message::parse_result renew = dhcp_message::parse(sent.udp_->payload());

        CHECK_TRUE(renew.has_value());
        check_no_completions(stack);
        Feed(DhcpFrame(Reply(dhcp_message::message_type::ACK, renew->xid_), HOST), renewal);
        CHECK_EQUAL(1, stack.count(Counter::DHCP_RENEWALS));
        check_address_changed();

        //  LOST to a second claim, having defended against the first.

        const ethernet_frame claim = ArpFrom(INTRUDER_MAC, HOST, HOST).to_frame();

        Feed(claim, renewal + 1ms);
        check_no_completions(stack);
        Feed(claim, renewal + 2ms);
        CHECK_EQUAL(1, stack.count(Counter::DHCP_LEASES_LOST));
        check_address_changed();
    }

    TEST(NetworkStackAddressingTests, WithoutAnAddressOnlyBroadcastsAreTaken)
    {
        StartDhcp(At(0));
        nic.taken = nic.count;

        const minstd::array<uint8_t, 4> payload = {1, 2, 3, 4};

        Feed(UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = udp_port(7), .destination_ = udp_port(5000)}, byte_view(payload)), At(0));
        CHECK_EQUAL(1, stack.count(Counter::IP_NOT_FOR_US));

        Feed(ArpRequestFrame(ipv4_address()), At(0));
        CHECK_EQUAL(0, nic.Pending());
        CHECK_EQUAL(0, stack.count(Counter::ARP_REPLIES_SENT));

        CHECK_EQUAL(static_cast<int>(network_stack::start_echo_result_code::NO_ROUTE),
                    static_cast<int>(at(At(0), stack.interfaces()).start_echo(SERVER, {.sequence_ = 1, .payload_length_ = 8}, ECHO_TIMEOUT).result_code()));
        CHECK_EQUAL(1, stack.count(Counter::IP_NO_ROUTE));

        //  A reply to a client that isn't asking is no one's.

        Feed(DhcpFrame(Reply(dhcp_message::message_type::ACK, 1), ipv4_address::broadcast()), At(0));
        CHECK_EQUAL(0, stack.count(Counter::DHCP_LEASES));
    }

    TEST(NetworkStackAddressingTests, LostLeaseUnconfiguresAndReleasingSendsARelease)
    {
        Lease(At(0), 100);

        poll(stack, At(50000));
        CHECK_TRUE(NextDatagram());
        CHECK_TRUE(sent.destination_ == SERVER);
        CHECK_TRUE(sent.destination_mac_ == SERVER_MAC);
        CHECK_TRUE(sent.source_ == HOST);

        const dhcp_message::parse_result request = dhcp_message::parse(sent.udp_->payload());

        CHECK_TRUE(request.has_value());
        Feed(DhcpFrame(Reply(dhcp_message::message_type::NAK, request->xid_), ipv4_address::broadcast()), At(50010));

        CHECK_FALSE(HasAddress());
        CHECK_EQUAL(1, stack.count(Counter::DHCP_LEASES_LOST));
        uint32_t neighbours = 0;

        nic_interface->neighbours()->for_each([&](const arp_cache::entry &) { neighbours++; });
        CHECK_EQUAL(0U, neighbours);

        const stack_time leased = Lease(At(60000));

        take_completions(stack);
        CHECK_TRUE(at(leased + address_claim_test_access::ANNOUNCE_INTERVAL, *nic_interface).begin_release().has_value());
        CHECK_TRUE(NextDatagram());

        const dhcp_message::parse_result release = dhcp_message::parse(sent.udp_->payload());

        CHECK_TRUE(release.has_value());
        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::RELEASE), static_cast<int>(release->type_));
        CHECK_TRUE(sent.destination_ == SERVER);
        CheckReleased(nic_interface->id());
    }

    TEST(NetworkStackAddressingTests, AClientsUnicastsLeaveByItsOwnInterfaceToAServerOffTheSubnet)
    {
        const ipv4_address far_server(203, 0, 113, 5);
        FakeInterface first_bound;
        network_stack::configuration configuration;

        configuration.ip_address_ = ipv4_address(192, 168, 1, 50);
        configuration.prefix_length_ = 24;
        configuration.gateway_ip_address_ = ipv4_address(192, 168, 1, 1);
        const attached_interface first_binding = attach_static(stack, first_bound, configuration, At(0));

        for (stack_time at = At(0); at <= At(0) + address_claim_test_access::MAX_CHECK_TIME + address_claim_test_access::ANNOUNCE_INTERVAL; at += 10ms)
        {
            poll(stack, at);
        }

        CHECK_TRUE(first_binding.configuration()->ip_address_ == configuration.ip_address_);

        const stack_time start = At(10) + address_claim_test_access::MAX_CHECK_TIME + address_claim_test_access::ANNOUNCE_INTERVAL;

        StartDhcp(start);
        CHECK_TRUE(NextDatagram());

        const dhcp_message::parse_result discover = dhcp_message::parse(sent.udp_->payload());
        dhcp_message offer = Reply(dhcp_message::message_type::OFFER, discover->xid_);
        dhcp_message ack = Reply(dhcp_message::message_type::ACK, discover->xid_);

        offer.server_identifier_ = far_server;
        ack.server_identifier_ = far_server;
        Feed(DhcpFrame(offer, ipv4_address::broadcast()), start);
        CHECK_TRUE(NextDatagram());
        Feed(DhcpFrame(ack, ipv4_address::broadcast()), start);

        const stack_time bound = Checked(start);

        poll(stack, bound + address_claim_test_access::ANNOUNCE_INTERVAL);
        nic.taken = nic.count;
        first_bound.taken = first_bound.count;

        //  T1, long after the router's ARP entry expired: the renewal asks for it here, and waits.

        const stack_time renewal = start + 1800000ms;

        poll(stack, renewal);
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

        CHECK_TRUE(at(renewal, *nic_interface).begin_release().has_value());
        CHECK_EQUAL(0, first_bound.Pending());
        CHECK_TRUE(NextDatagram());

        const dhcp_message::parse_result release = dhcp_message::parse(sent.udp_->payload());

        CHECK_EQUAL(static_cast<int>(dhcp_message::message_type::RELEASE), static_cast<int>(release->type_));
        CHECK_TRUE(sent.destination_ == far_server);
        CHECK_TRUE(sent.destination_mac_ == SERVER_MAC);
    }

    TEST(NetworkStackAddressingTests, ADhcpMessageWithNoRouteIsNotCountedAsSent)
    {
        StartDhcp(At(0));
        CHECK_TRUE(NextDatagram());
        CHECK_EQUAL(1, stack.count(Counter::UDP_SENT));

        //  A server off the subnet, and no router to reach it by.

        const uint32_t xid = dhcp_message::parse(sent.udp_->payload())->xid_;

        for (const dhcp_message::message_type type : {dhcp_message::message_type::OFFER, dhcp_message::message_type::ACK})
        {
            dhcp_message reply = Reply(type, xid);

            reply.server_identifier_ = ipv4_address(203, 0, 113, 5);
            reply.router_ip_address_ = ipv4_address();
            Feed(DhcpFrame(reply, ipv4_address::broadcast()), At(0));
        }

        poll(stack, Checked(At(0)) + address_claim_test_access::ANNOUNCE_INTERVAL);

        const counter_values before = counter_snapshot(stack);

        poll(stack, Dhcp().lease_.renew_);
        check_counter_changes(before, stack, counter_change{Counter::IP_NO_ROUTE});
    }

    TEST(NetworkStackAddressingTests, AReleaseFindsTheServerWithArpBeforeGoingOut)
    {
        const stack_time forgotten = LeaseThenForgetTheServer();
        const uint64_t requests = stack.count(Counter::ARP_REQUESTS_SENT);

        CHECK_TRUE(at(forgotten, *nic_interface).begin_release().has_value());
        poll(stack, forgotten + 10ms);
        CHECK_EQUAL(requests + 1, stack.count(Counter::ARP_REQUESTS_SENT));
        CHECK_EQUAL(1, nic.Pending());
        CHECK_TRUE(Configured().ip_address_ == HOST);
        check_no_completions(stack);
        nic.taken = nic.count;

        Feed(ServerAnswersArp(), forgotten + 20ms);
        CheckReleased(nic_interface->id());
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
        const stack_time forgotten = LeaseThenForgetTheServer();
        const uint64_t requests = stack.count(Counter::ARP_REQUESTS_SENT);
        const uint64_t dropped = stack.count(Counter::HELD_FRAMES_DROPPED);

        CHECK_TRUE(at(forgotten, *nic_interface).begin_release().has_value());

        for (stack_time at = forgotten; at < forgotten + network_stack::MAX_RELEASE_WAIT; at += 10ms)
        {
            poll(stack, at);
        }

        CHECK_EQUAL(requests + arp_cache_test_access::MAX_REQUESTS, stack.count(Counter::ARP_REQUESTS_SENT));
        check_no_completions(stack);
        nic.taken = nic.count;

        poll(stack, forgotten + network_stack::MAX_RELEASE_WAIT);
        CheckReleased(nic_interface->id());
        CHECK_EQUAL(0, nic.Pending());
        CHECK_EQUAL(dropped, stack.count(Counter::HELD_FRAMES_DROPPED));
    }

    //  ARP was already looking for the server, so it gives up first.

    TEST(NetworkStackAddressingTests, AReleaseWaitsItsWholeTimeEvenOnceArpGivesUp)
    {
        const stack_time forgotten = LeaseThenForgetTheServer();
        const stack_time released = forgotten + 500ms;

        {
            const echo unanswered = Started(at(forgotten, stack.interfaces()).start_echo(SERVER, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT));
        }

        CHECK_TRUE(at(released, *nic_interface).begin_release().has_value());

        for (stack_time at = released; at <= forgotten + network_stack::MAX_RELEASE_WAIT; at += 10ms)
        {
            poll(stack, at);
        }

        CHECK_EQUAL(1, stack.count(Counter::ARP_FAILURES));
        check_no_completions(stack);
        CHECK_EQUAL(released + network_stack::MAX_RELEASE_WAIT, next_deadline(stack));

        poll(stack, released + network_stack::MAX_RELEASE_WAIT);
        CheckReleased(nic_interface->id());
    }

    TEST(NetworkStackAddressingTests, AReleaseWithNothingToWaitForEndsAtOnce)
    {
        //  A static binding, and one still asking for a lease.

        Configure();
        take_completions(stack);
        CHECK_TRUE(at(At(0), *nic_interface).begin_release().has_value());
        CheckReleased(nic_interface->id());

        StartDhcp(At(0));
        nic.taken = nic.count;
        CHECK_TRUE(at(At(0), *nic_interface).begin_release().has_value());
        CheckReleased(nic_interface->id());
        CHECK_EQUAL(0, nic.Pending());

        //  A lease on a link that went down.

        const stack_time forgotten = LeaseThenForgetTheServer();

        nic.link_is_up = false;
        CHECK_TRUE(at(forgotten, *nic_interface).begin_release().has_value());
        CheckReleased(nic_interface->id());
        CHECK_EQUAL(0, nic.Pending());
    }

    TEST(NetworkStackAddressingTests, NothingElseStartsWhileAReleaseRuns)
    {
        const stack_time forgotten = LeaseThenForgetTheServer();
        const uint64_t requests = stack.count(Counter::ARP_REQUESTS_SENT);
        network_stack::configuration fixed;

        fixed.ip_address_ = HOST;
        fixed.prefix_length_ = 24;

        CHECK_TRUE(at(forgotten, *nic_interface).begin_release().has_value());
        CHECK_EQUAL(static_cast<int>(InterfaceCode::RELEASING), static_cast<int>(at(forgotten + 10ms, *nic_interface).begin_release().result_code()));
        CHECK_EQUAL(static_cast<int>(InterfaceCode::RELEASING), static_cast<int>(at(forgotten + 10ms, *nic_interface).start_dhcp().result_code()));
        CHECK_EQUAL(static_cast<int>(ConfigureCode::RELEASING), static_cast<int>(at(forgotten + 10ms, *nic_interface).configure(fixed).result_code()));
        CHECK_EQUAL(requests + 1, stack.count(Counter::ARP_REQUESTS_SENT));
        CHECK_TRUE(HasAddress());
        check_no_completions(stack);
    }

    TEST(NetworkStackAddressingTests, ClosingAnInterfaceDuringItsReleaseSendsNothing)
    {
        const stack_time forgotten = LeaseThenForgetTheServer();

        CHECK_TRUE(at(forgotten, *nic_interface).begin_release().has_value());
        nic.taken = nic.count;

        const control_block_id closed = nic_interface->id();

        nic_interface->close();
        check_only_completion(stack, closed, completion_event::RELEASED);

        Feed(ServerAnswersArp(), forgotten + 20ms);
        poll(stack, forgotten + network_stack::MAX_RELEASE_WAIT);
        CHECK_EQUAL(0, nic.Pending());
        check_no_completions(stack);

        //  The interface bound again has no release.

        StartDhcp(forgotten + network_stack::MAX_RELEASE_WAIT);
        poll(stack, forgotten + network_stack::MAX_RELEASE_WAIT);
        CHECK_TRUE(nic_interface->dhcp().has_value());
    }

    TEST(NetworkStackAddressingTests, StaticConfigurationStopsDhcp)
    {
        StartDhcp(At(0));
        Configure();

        CHECK_EQUAL(static_cast<int>(InterfaceCode::NOT_DHCP), static_cast<int>(nic_interface->dhcp().result_code()));
        CHECK_EQUAL(At(0) + arp_cache_test_access::LIFETIME, next_deadline(stack));       //  the server's ARP entry, and no DHCP timer

        network_stack::configuration bad;

        bad.ip_address_ = HOST;
        bad.prefix_length_ = 24;
        bad.dns_server_ip_address_ = ipv4_address::broadcast();
        CHECK_EQUAL(static_cast<int>(ConfigureCode::BAD_DNS_SERVER), static_cast<int>(at(At(0), *nic_interface).configure(bad).result_code()));
    }

    TEST(NetworkStackAddressingTests, LookupQueriesTheServerThenAnswersFromTheCache)
    {
        Configure();

        lookup slot = Started(at(At(0), stack.interfaces()).start_lookup("Peer.TNIC"));

        CHECK_EQUAL(static_cast<int>(LookupState::WAITING), static_cast<int>(slot.status().state_));
        CHECK_FALSE(slot.status().ipv4().has_value());
        CHECK_TRUE(NextDatagram());
        CHECK_TRUE(sent.destination_ == SERVER);
        CHECK_EQUAL(DNS_SERVER_PORT, sent.udp_->destination_port());
        CHECK_TRUE(sent.udp_->source_port().value() >= network_stack_test_access::FIRST_EPHEMERAL_PORT);

        const uint16_t id = sent.udp_->payload().be16(0);
        const udp_port port = sent.udp_->source_port();
        const dns_message response = DnsResponse(id, "peer.tnic", true, OTHER, 60);

        Feed(UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = DNS_SERVER_PORT, .destination_ = port}, response.bytes()), At(100));

        CHECK_EQUAL(static_cast<int>(LookupState::RESOLVED), static_cast<int>(slot.status().state_));
        CHECK_TRUE(slot.status().ipv4() == OTHER);
        CHECK_FALSE(slot.status().cached_);
        slot.close();

        lookup again = Started(at(At(200), stack.interfaces()).start_lookup("peer.tnic."));

        CHECK_EQUAL(static_cast<int>(LookupState::RESOLVED), static_cast<int>(again.status().state_));
        CHECK_TRUE(again.status().cached_);
        CHECK_EQUAL(0, nic.Pending());
        CHECK_EQUAL(1, stack.count(Counter::DNS_CACHE_HITS));
        again.close();

        CHECK_TRUE(Started(at(At(60100), stack.interfaces()).start_lookup("peer.tnic")).status().state_ == LookupState::WAITING);
    }

    TEST(NetworkStackAddressingTests, AnAnswerIsCachedOnlyForTheServerAndLinkItCameFrom)
    {
        //  Bound again, though with the same server.

        Configure();
        CacheAnAnswer(At(0));
        Configure();
        CHECK_FALSE(IsCached(At(0)));

        //  The link comes up again.

        CacheAnAnswer(At(0));
        nic.link_up_count++;

        const stack_time up = Checked(At(10000));

        Feed(ArpRequestFrame(SERVER), up);
        nic.taken = nic.count = 0;
        CHECK_FALSE(IsCached(up));

        //  Another link's server takes over, and then an answer comes to a lookup from before that.

        FakeInterface second;
        network_stack::configuration configuration;

        configuration.ip_address_ = ipv4_address(192, 168, 1, 50);
        configuration.prefix_length_ = 24;
        configuration.dns_server_ip_address_ = ipv4_address(192, 168, 1, 1);
        attached_interface second_binding = attach_static(stack, second, configuration, up);

        stack_time now = up;

        while (!second_binding.configuration())
        {
            now = next_deadline(stack);
            poll(stack, now);
        }

        Feed(ArpRequestFrame(SERVER), now);
        nic.taken = nic.count = 0;
        CacheAnAnswer(now);

        lookup before = Started(at(now, stack.interfaces()).start_lookup("other.tnic"));

        CHECK_TRUE(NextDatagram());

        const uint16_t id = sent.udp_->payload().be16(0);
        const udp_port port = sent.udp_->source_port();

        nic.link_is_up = false;
        CHECK_FALSE(IsCached(now));

        const dns_message late = DnsResponse(id, "other.tnic", true, OTHER, 86400);

        Feed(UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = DNS_SERVER_PORT, .destination_ = port}, late.bytes()), now);
        CHECK_EQUAL(static_cast<int>(LookupState::RESOLVED), static_cast<int>(before.status().state_));
        CHECK_FALSE(Started(at(now, stack.interfaces()).start_lookup("other.tnic")).status().cached_);

        second_binding.close();
    }

    TEST(NetworkStackAddressingTests, ARenewalThatMovesUsForgetsCachedAnswers)
    {
        Lease(At(0));

        const stack_time renewal = Dhcp().lease_.renew_;

        Feed(ArpRequestFrame(SERVER), renewal - 1ms);
        nic.taken = nic.count = 0;
        CacheAnAnswer(renewal - 1ms);

        //  The same link, binding and server, but another address.

        poll(stack, renewal);
        CHECK_TRUE(NextDatagram());
        Feed(DhcpFrame(Reply(dhcp_message::message_type::ACK, dhcp_message::parse(sent.udp_->payload())->xid_, OTHER), HOST), renewal);

        stack_time now = renewal;

        while (!HasAddress() || (Configured().ip_address_ == HOST))
        {
            CHECK_TRUE(now <= renewal + address_claim_test_access::MAX_CHECK_TIME);
            now = next_deadline(stack);
            poll(stack, now);
        }

        CHECK_TRUE(Configured().ip_address_ == OTHER);
        CHECK_TRUE(Configured().dns_server_ip_address_ == SERVER);
        CHECK_FALSE(IsCached(now));
    }

    TEST(NetworkStackAddressingTests, ASendDuringPollThatMakesANeighboursRefreshDueIsRefreshedInThatPoll)
    {
        Lease(At(0));

        //  Heard from, and then not used, until the renewal: its refresh is past, though the entry still holds.

        const stack_time renewal = Dhcp().lease_.renew_;
        const stack_time heard = renewal - arp_cache_test_access::LIFETIME + arp_cache_test_access::RETRY_INTERVAL;

        Feed(ArpRequestFrame(SERVER), heard);
        nic.taken = nic.count;

        poll(stack, renewal);
        CHECK_TRUE(NextDatagram());
        CHECK_TRUE(sent.destination_ == SERVER);
        CHECK_TRUE(sent.destination_mac_ == SERVER_MAC);

        const FakeInterface::take_result refresh = nic.Take();
        const arp_packet::parse_result asked = refresh ? arp_packet::parse(*refresh) : arp_packet::parse_result(minstd::unexpected(arp_packet::parse_result_code::TOO_SHORT));

        CHECK_TRUE(asked.has_value());
        CHECK_EQUAL(arp_packet_test_access::REQUEST, asked->operation());
        CHECK_TRUE(asked->target_address() == SERVER);
        CHECK_TRUE(next_deadline(stack) > renewal);
    }

    TEST(NetworkStackAddressingTests, LookupRetriesThenTimesOut)
    {
        Configure();

        lookup slot = Started(at(At(0), stack.interfaces()).start_lookup("lost.tnic"));

        CHECK_EQUAL(At(0) + network_stack_test_access::DNS_RETRY_INTERVAL, next_deadline(stack));

        for (uint32_t query = 2; query <= network_stack_test_access::DNS_ATTEMPTS; query++)
        {
            poll(stack, At(0) + network_stack_test_access::DNS_RETRY_INTERVAL * (query - 1));
            CHECK_EQUAL(query, slot.status().queries_);
        }

        poll(stack, At(0) + network_stack_test_access::DNS_RETRY_INTERVAL * network_stack_test_access::DNS_ATTEMPTS);
        CHECK_EQUAL(static_cast<int>(LookupState::TIMED_OUT), static_cast<int>(slot.status().state_));
        CHECK_EQUAL(network_stack_test_access::DNS_ATTEMPTS, nic.Pending());
        CHECK_EQUAL(network_stack_test_access::DNS_ATTEMPTS, stack.count(Counter::DNS_QUERIES_SENT));
    }

    //  In the first DISCOVER a stack with 'key' sends.

    uint32_t FirstTransactionId(const stack_key &key)
    {
        network_stack::create_result owner = create_test_stack(key);
        FakeInterface nic;

        const attached_interface bound = attach_dhcp(**owner, nic, At(0));

        return dhcp_message::parse(ParseSentUdp(*nic.Take())->udp_->payload())->xid_;
    }

    //  The query a stack with 'key' sends first, after 'restarts' of DHCP on another interface.

    struct FirstQuery
    {
        uint16_t id_ = 0;
        udp_port port_;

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
        const attached_interface bound = attach_static(stack, nic, configuration, At(0));

        stack_time now = At(0);

        while (!bound.configuration())
        {
            now = next_deadline(stack);
            poll(stack, now);
        }

        for (uint32_t i = 0; i < restarts; i++)
        {
            const attached_interface restarted = attach_dhcp(stack, other, now);
        }

        input(stack, nic, ArpRequestFrame(SERVER), now);
        nic.taken = nic.count;

        const lookup resolving = Started(at(now, stack.interfaces()).start_lookup("peer.tnic"));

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
        CHECK_EQUAL(udp_port(static_cast<uint16_t>(network_stack_test_access::FIRST_EPHEMERAL_PORT + dns() % (65536 - network_stack_test_access::FIRST_EPHEMERAL_PORT))),
                    query.port_);
    }

    TEST(NetworkStackAddressingTests, DhcpDrawsNothingThatDnsUses)
    {
        CHECK_TRUE(QueryAfter(test_key(), 0) == QueryAfter(test_key(), 5));
    }

    TEST(NetworkStackAddressingTests, EachStartOfDhcpHasNewTransactionIds)
    {
        StartDhcp(At(0));
        CHECK_TRUE(NextDatagram());

        const uint32_t first = dhcp_message::parse(sent.udp_->payload())->xid_;

        StartDhcp(At(0));
        CHECK_TRUE(NextDatagram());
        CHECK_TRUE(dhcp_message::parse(sent.udp_->payload())->xid_ != first);
    }

    TEST(NetworkStackAddressingTests, ATruncatedAnswerEndsTheLookupAndIsNotCached)
    {
        Configure();

        lookup slot = Started(at(At(0), stack.interfaces()).start_lookup("peer.tnic"));

        CHECK_TRUE(NextDatagram());

        const udp_port port = sent.udp_->source_port();
        dns_message response = DnsResponse(sent.udp_->payload().be16(0), "peer.tnic", true, OTHER, 60);

        response.set_be16(2, 0x8380);
        Feed(UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = DNS_SERVER_PORT, .destination_ = port}, response.bytes()), At(1));

        CHECK_EQUAL(static_cast<int>(LookupState::TRUNCATED), static_cast<int>(slot.status().state_));
        CHECK_FALSE(slot.status().ipv4().has_value());
        slot.close();

        lookup again = Started(at(At(2), stack.interfaces()).start_lookup("peer.tnic"));

        CHECK_EQUAL(static_cast<int>(LookupState::WAITING), static_cast<int>(again.status().state_));
    }

    TEST(NetworkStackAddressingTests, ARenewalThatChangesTheRouterForgetsItsRedirects)
    {
        const ipv4_address far_host(203, 0, 113, 9);
        const ipv4_address redirected(10, 0, 2, 3);
        const ipv4_address new_router(10, 0, 2, 4);
        const stack_time bound = Lease(At(0));
        const stack_time announced = bound + address_claim_test_access::ANNOUNCE_INTERVAL;

        const ip_datagram quoted = udp_datagram_for({.source_ = HOST, .destination_ = far_host}, 1, {.source_ = udp_port(9000), .destination_ = udp_port(7)}, byte_view());
        byte_buffer<icmp_message::HEADER_SIZE> header;

        header.append(icmp_message::REDIRECT);
        header.append(1);
        header.append_be16(0);
        header.append_be32(redirected.value());
        header.put_be16(2, checksum_finish(checksum_add(checksum_add(0, header.view()), quoted.bytes())));

        //  Just before T1, so the redirect is still within its lifetime at the renewal.

        const stack_time renewal = Dhcp().lease_.renew_;

        CHECK(announced < renewal);
        Feed(ip_datagram(ipv4_header::PROTOCOL_ICMP, SERVER_TO_HOST, 3, {.header_ = header.view(), .data_ = quoted.bytes()})
                 .to_frame({.source_ = SERVER_MAC, .destination_ = HOST_MAC}),
             renewal - 1ms);
        CHECK_EQUAL(1, stack.count(Counter::ICMP_REDIRECTS_ACCEPTED));

        poll(stack, renewal);
        nic.taken = nic.count - 1;
        Feed(ArpRequestFrame(SERVER), renewal);
        nic.taken = nic.count - 2;
        CHECK_TRUE(NextDatagram());

        dhcp_message ack = Reply(dhcp_message::message_type::ACK, dhcp_message::parse(sent.udp_->payload())->xid_);

        ack.router_ip_address_ = new_router;
        Feed(DhcpFrame(ack, HOST), renewal);
        CHECK_TRUE(Configured().gateway_ip_address_ == new_router);
        nic.taken = nic.count;

        const echo pinged = Started(at(renewal, stack.interfaces()).start_echo(far_host, {.sequence_ = 1, .payload_length_ = 0}, ECHO_TIMEOUT));
        CHECK_EQUAL(1, nic.Pending());

        const arp_packet::parse_result asked = arp_packet::parse(*nic.Take());

        CHECK_TRUE(asked.has_value());
        CHECK_TRUE(asked->target_address() == new_router);
    }

    TEST(NetworkStackAddressingTests, TheDhcpPortIsRefusedOnlyWithNoClientOnIt)
    {
        const minstd::array<uint8_t, 8> payload = {};
        const ethernet_frame stray = UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = udp_port(1000), .destination_ = DHCP_CLIENT_PORT}, byte_view(payload));
        const stack_time bound = Lease(At(0));

        counter_values before = counter_snapshot(stack);

        Feed(stray, bound + address_claim_test_access::ANNOUNCE_INTERVAL);
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                              counter_change{Counter::UDP_RECEIVED}, counter_change{Counter::UDP_NO_PORT});
        CHECK_EQUAL(1, stack.count(Counter::UDP_NO_PORT));
        CHECK_EQUAL(0, stack.count(Counter::ICMP_ERRORS_SENT));
        CHECK_EQUAL(0, nic.Pending());

        Configure();

        before = counter_snapshot(stack);
        Feed(stray, At(1));
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                              counter_change{Counter::UDP_RECEIVED}, counter_change{Counter::UDP_NO_PORT},
                              counter_change{Counter::ICMP_ERRORS_SENT}, counter_change{Counter::IP_SENT});
        CHECK_EQUAL(2, stack.count(Counter::UDP_NO_PORT));
        CHECK_EQUAL(1, stack.count(Counter::ICMP_ERRORS_SENT));
        CHECK_EQUAL(1, nic.Pending());
    }

    TEST(NetworkStackAddressingTests, AMalformedDhcpMessageIsCountedAndChangesNothing)
    {
        const stack_time announced = Lease(At(0)) + address_claim_test_access::ANNOUNCE_INTERVAL;
        const minstd::array<uint8_t, 8> payload = {};

        take_completions(stack);

        const counter_values before = counter_snapshot(stack);

        Feed(UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = DHCP_SERVER_PORT, .destination_ = DHCP_CLIENT_PORT}, byte_view(payload)), announced);
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                              counter_change{Counter::UDP_RECEIVED}, counter_change{Counter::DHCP_MALFORMED});
        CHECK_EQUAL(static_cast<int>(State::BOUND), static_cast<int>(Dhcp().state_));
        CHECK_TRUE(Configured().ip_address_ == HOST);
        CHECK_EQUAL(0, nic.Pending());
        check_no_completions(stack);
    }
    
    TEST(NetworkStackAddressingTests, OnlyTheServerRefusingThePortEndsALookup)
    {
        Configure();

        lookup slot = Started(at(At(0), stack.interfaces()).start_lookup("peer.tnic"));

        CHECK_TRUE(NextDatagram());

        const udp_port port = sent.udp_->source_port();

        auto error = [&](ipv4_address reporter, udp_port source_port, udp_port destination_port, const icmp_error_fields &fields)
        {
            const ip_datagram query = udp_datagram_for({.source_ = HOST, .destination_ = SERVER}, 1, {.source_ = source_port, .destination_ = destination_port}, byte_view());

            return icmp_error_datagram_for({.source_ = reporter, .destination_ = HOST}, 2, fields, query.bytes())
                .to_frame({.source_ = SERVER_MAC, .destination_ = HOST_MAC});
        };

        const icmp_error_fields refused = {.type_ = icmp_message::DESTINATION_UNREACHABLE, .code_ = icmp_message::CODE_PORT_UNREACHABLE};

        auto feed_error = [&](const ethernet_frame &input_frame, stack_time at)
        {
            const counter_values before = counter_snapshot(stack);

            Feed(input_frame, at);
            check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                                  counter_change{Counter::ICMP_RECEIVED}, counter_change{Counter::ICMP_ERRORS_RECEIVED});
        };

        //  Another port, another service, another reporter, or an error a retry may outlast.

        feed_error(error(SERVER, udp_port(static_cast<uint16_t>(port.value() + 1)), DNS_SERVER_PORT, refused), At(1));
        feed_error(error(SERVER, port, udp_port(5353), refused), At(1));
        feed_error(error(OTHER, port, DNS_SERVER_PORT, refused), At(1));
        feed_error(error(SERVER, port, DNS_SERVER_PORT, {.type_ = icmp_message::DESTINATION_UNREACHABLE, .code_ = 1}), At(1));
        feed_error(error(SERVER, port, DNS_SERVER_PORT, {.type_ = icmp_message::TIME_EXCEEDED, .code_ = 0}), At(1));
        CHECK_EQUAL(static_cast<int>(LookupState::WAITING), static_cast<int>(slot.status().state_));

        feed_error(error(SERVER, port, DNS_SERVER_PORT, refused), At(2));
        CHECK_EQUAL(static_cast<int>(LookupState::SERVER_UNREACHABLE), static_cast<int>(slot.status().state_));
        CHECK_EQUAL(1, slot.status().queries_);
    }

    TEST(NetworkStackAddressingTests, ForgedResponsesLeaveTheLookupWaiting)
    {
        Configure();

        lookup slot = Started(at(At(0), stack.interfaces()).start_lookup("peer.tnic"));

        CHECK_TRUE(NextDatagram());

        const uint16_t id = sent.udp_->payload().be16(0);
        const udp_port port = sent.udp_->source_port();
        const dns_message forged = DnsResponse(static_cast<uint16_t>(id + 1), "peer.tnic", true, OTHER, 60);
        const dns_message response = DnsResponse(id, "peer.tnic", true, OTHER, 60);

        auto feed_ignored = [&](const ethernet_frame &input_frame)
        {
            const counter_values before = counter_snapshot(stack);

            Feed(input_frame, At(1));
            check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                                  counter_change{Counter::UDP_RECEIVED}, counter_change{Counter::DNS_RESPONSES_IGNORED});
        };

        feed_ignored(UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = DNS_SERVER_PORT, .destination_ = port}, forged.bytes()));
        feed_ignored(UdpFrame(HOST_MAC, {.source_ = OTHER, .destination_ = HOST}, {.source_ = DNS_SERVER_PORT, .destination_ = port}, response.bytes()));
        feed_ignored(UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = udp_port(5353), .destination_ = port}, response.bytes()));
        feed_ignored(UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = DNS_SERVER_PORT, .destination_ = port}, response.bytes().first(5)));

        CHECK_EQUAL(static_cast<int>(LookupState::WAITING), static_cast<int>(slot.status().state_));
        CHECK_EQUAL(4, stack.count(Counter::DNS_RESPONSES_IGNORED));
        CHECK_EQUAL(0, nic.Pending());
    }

    TEST(NetworkStackAddressingTests, ASettledLookupsPortIsUnreachableUntilFinished)
    {
        Configure();

        lookup slot = Started(at(At(0), stack.interfaces()).start_lookup("peer.tnic"));

        CHECK_TRUE(NextDatagram());

        const udp_port port = sent.udp_->source_port();
        const dns_message response = DnsResponse(sent.udp_->payload().be16(0), "peer.tnic", true, OTHER, 60);
        const ethernet_frame answer = UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = DNS_SERVER_PORT, .destination_ = port}, response.bytes());

        counter_values before = counter_snapshot(stack);

        Feed(answer, At(1));
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                              counter_change{Counter::UDP_RECEIVED}, counter_change{Counter::DNS_RESPONSES});
        CHECK_EQUAL(static_cast<int>(LookupState::RESOLVED), static_cast<int>(slot.status().state_));
        CHECK_EQUAL(0, nic.Pending());

        auto feed_refused = [&](stack_time at)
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

        feed_refused(At(1000));
        CHECK_EQUAL(static_cast<int>(LookupState::RESOLVED), static_cast<int>(slot.status().state_));

        slot.close();
        feed_refused(At(2000));
    }

    TEST(NetworkStackAddressingTests, AnErrorQuotingASettledLookupChangesNothing)
    {
        Configure();

        lookup slot = Started(at(At(0), stack.interfaces()).start_lookup("peer.tnic"));

        CHECK_TRUE(NextDatagram());

        const udp_port port = sent.udp_->source_port();
        const dns_message response = DnsResponse(sent.udp_->payload().be16(0), "peer.tnic", true, OTHER, 60);

        Feed(UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = DNS_SERVER_PORT, .destination_ = port}, response.bytes()), At(1));

        const network_stack::lookup_status settled = slot.status();

        CHECK_EQUAL(static_cast<int>(LookupState::RESOLVED), static_cast<int>(settled.state_));

        const ip_datagram query = udp_datagram_for({.source_ = HOST, .destination_ = SERVER}, 1, {.source_ = port, .destination_ = DNS_SERVER_PORT}, byte_view());
        const icmp_error_fields refused = {.type_ = icmp_message::DESTINATION_UNREACHABLE, .code_ = icmp_message::CODE_PORT_UNREACHABLE};
        const counter_values before = counter_snapshot(stack);

        take_completions(stack);

        Feed(icmp_error_datagram_for({.source_ = SERVER, .destination_ = HOST}, 2, refused, query.bytes())
                 .to_frame({.source_ = SERVER_MAC, .destination_ = HOST_MAC}),
             At(2));
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                              counter_change{Counter::ICMP_RECEIVED}, counter_change{Counter::ICMP_ERRORS_RECEIVED});

        const network_stack::lookup_status after = slot.status();

        CHECK_EQUAL(static_cast<int>(LookupState::RESOLVED), static_cast<int>(after.state_));
        CHECK_TRUE(after.ipv4() == OTHER);
        CHECK_EQUAL(settled.queries_, after.queries_);
        check_no_completions(stack);
        CHECK_EQUAL(0, nic.Pending());
    }

    TEST(NetworkStackAddressingTests, AnErrorQuotingDhcpChangesNothing)
    {
        const ip_datagram request = udp_datagram_for({.source_ = HOST, .destination_ = SERVER}, 1, {.source_ = DHCP_CLIENT_PORT, .destination_ = DHCP_SERVER_PORT}, byte_view());
        const icmp_error_fields refused = {.type_ = icmp_message::DESTINATION_UNREACHABLE, .code_ = icmp_message::CODE_PORT_UNREACHABLE};
        const ethernet_frame error = icmp_error_datagram_for({.source_ = SERVER, .destination_ = HOST}, 2, refused, request.bytes())
                                         .to_frame({.source_ = SERVER_MAC, .destination_ = HOST_MAC});

        auto feed_error = [&](stack_time at)
        {
            const network_stack::configuration configured = Configured();
            const attached_interface::dhcp_status_result client = nic_interface->dhcp();
            const counter_values before = counter_snapshot(stack);

            take_completions(stack);

            Feed(error, at);
            check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                                  counter_change{Counter::ICMP_RECEIVED}, counter_change{Counter::ICMP_ERRORS_RECEIVED});

            const network_stack::configuration after = Configured();
            const attached_interface::dhcp_status_result client_after = nic_interface->dhcp();

            CHECK_EQUAL(static_cast<int>(client.result_code()), static_cast<int>(client_after.result_code()));
            CHECK_TRUE(!client || (client->state_ == client_after->state_));
            CHECK_TRUE(after.ip_address_ == HOST);
            CHECK_TRUE(after.ip_address_ == configured.ip_address_);
            CHECK_EQUAL(configured.prefix_length_, after.prefix_length_);
            CHECK_TRUE(after.gateway_ip_address_ == configured.gateway_ip_address_);
            CHECK_TRUE(after.dns_server_ip_address_ == configured.dns_server_ip_address_);
            check_no_completions(stack);
            CHECK_EQUAL(0, nic.Pending());
        };

        const stack_time announced = Lease(At(0)) + address_claim_test_access::ANNOUNCE_INTERVAL;

        CHECK_EQUAL(static_cast<int>(State::BOUND), static_cast<int>(Dhcp().state_));
        feed_error(announced);

        Configure();
        CHECK_EQUAL(static_cast<int>(InterfaceCode::NOT_DHCP), static_cast<int>(nic_interface->dhcp().result_code()));
        feed_error(announced);
    }

    TEST(NetworkStackAddressingTests, AHeldQueryThatIsDroppedLeavesItsLookupWaiting)
    {
        //  A server that never answers ARP.

        network_stack::configuration configuration;

        configuration.ip_address_ = HOST;
        configuration.prefix_length_ = 24;
        configuration.dns_server_ip_address_ = OTHER;

        Bind(configuration, At(0));

        const stack_time start = Checked(At(0)) + address_claim_test_access::ANNOUNCE_INTERVAL;
        const stack_time arp_gives_up = start + arp_cache_test_access::MAX_REQUESTS * arp_cache_test_access::RETRY_INTERVAL;

        poll(stack, start);
        take_completions(stack);

        lookup resolving = Started(at(start, stack.interfaces()).start_lookup("peer.tnic"));

        for (stack_time at = start; at < arp_gives_up; at += 100ms)
        {
            poll(stack, at);
        }

        CHECK_EQUAL(0, stack.count(Counter::HELD_FRAMES_DROPPED));

        //  The first query and its retry were both held.

        poll(stack, arp_gives_up);
        CHECK_EQUAL(1, stack.count(Counter::ARP_FAILURES));
        CHECK_EQUAL(2, stack.count(Counter::HELD_FRAMES_DROPPED));
        CHECK_EQUAL(static_cast<int>(LookupState::WAITING), static_cast<int>(resolving.status().state_));
        CHECK_EQUAL(2, resolving.status().queries_);
        check_no_completions(stack);

        //  Its next retry is still due.

        CHECK_EQUAL(start + 2 * network_stack_test_access::DNS_RETRY_INTERVAL, next_deadline(stack));
    }

    TEST(NetworkStackAddressingTests, LookupsWithoutAServerOrWithABadNameEndAtOnce)
    {
        lookup no_server = Started(at(At(0), stack.interfaces()).start_lookup("peer.tnic"));
        lookup bad_name = Started(at(At(0), stack.interfaces()).start_lookup("a..b"));

        CHECK_EQUAL(static_cast<int>(LookupState::NO_SERVER), static_cast<int>(no_server.status().state_));
        CHECK_EQUAL(static_cast<int>(LookupState::BAD_NAME), static_cast<int>(bad_name.status().state_));

        no_server.close();
        bad_name.close();

        minstd::array<minstd::optional<lookup>, network_stack_test_access::MAX_LOOKUPS> lookups;

        for (minstd::optional<lookup> &each : lookups)
        {
            each.emplace(Started(at(At(0), stack.interfaces()).start_lookup("x.tnic")));
        }

        CHECK_EQUAL(static_cast<int>(network_stack::start_lookup_result_code::NO_FREE_SLOT),
                    static_cast<int>(at(At(0), stack.interfaces()).start_lookup("x.tnic").result_code()));
    }

    TEST(NetworkStackAddressingTests, LocalhostIsLoopbackAndNeverAskedFor)
    {
        const auto check_local = [&]()
        {
            for (const minstd::string_view &name : {minstd::string_view("localhost"), minstd::string_view("App.LOCALHOST.")})
            {
                lookup resolving = Started(at(At(0), stack.interfaces()).start_lookup(name));

                CHECK_EQUAL(static_cast<int>(LookupState::RESOLVED), static_cast<int>(resolving.status().state_));
                CHECK_TRUE(resolving.status().ipv4() == ipv4_address(127, 0, 0, 1));
                CHECK_FALSE(resolving.status().cached_);
                CHECK_EQUAL(0, resolving.status().queries_);
                resolving.close();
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
            lookup resolving = Started(at(At(0), stack.interfaces()).start_lookup(name));

            CHECK_EQUAL(static_cast<int>(LookupState::WAITING), static_cast<int>(resolving.status().state_));
            CHECK_TRUE(NextDatagram());
            resolving.close();
        }
    }

    TEST(NetworkStackAddressingTests, SocketsQueueTheirDatagramsAndDropTheRest)
    {
        Configure();

        udp_socket socket = Started(stack.interfaces().open_udp(udp_port(5000)));

        CHECK_EQUAL(static_cast<int>(OpenCode::PORT_IN_USE), static_cast<int>(stack.interfaces().open_udp(udp_port(5000)).result_code()));
        CHECK_EQUAL(static_cast<int>(OpenCode::PORT_IN_USE), static_cast<int>(stack.interfaces().open_udp(DHCP_CLIENT_PORT).result_code()));
        CHECK_EQUAL(static_cast<int>(OpenCode::PORT_IN_USE), static_cast<int>(stack.interfaces().open_udp(DHCPV6_CLIENT_PORT).result_code()));

        for (uint8_t i = 0; i < network_stack_test_access::UDP_QUEUE_DEPTH + 1; i++)
        {
            const minstd::array<uint8_t, 3> payload = {i, i, i};
            const uint64_t dropped = (i < network_stack_test_access::UDP_QUEUE_DEPTH) ? 0 : 1;
            const counter_values before = counter_snapshot(stack);

            Feed(UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = udp_port(static_cast<uint16_t>(100 + i)), .destination_ = udp_port(5000)}, byte_view(payload)), At(0));
            check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                                  counter_change{Counter::UDP_RECEIVED}, counter_change{Counter::UDP_QUEUE_DROPS, dropped});
        }

        CHECK_EQUAL(1, stack.count(Counter::UDP_QUEUE_DROPS));

        for (uint8_t i = 0; i < network_stack_test_access::UDP_QUEUE_DEPTH; i++)
        {
            const udp_socket::receive_result received = socket.receive();
            const minstd::array<uint8_t, 3> expected = {i, i, i};

            CHECK_TRUE(received.has_value());
            CHECK_TRUE(equal_bytes(received->payload_.view(), byte_view(expected)));
            CHECK_EQUAL(udp_port(static_cast<uint16_t>(100 + i)), received->source_.port_);
            CHECK_TRUE(received->source_.ip_address_ == SERVER);
        }

        CHECK_EQUAL(static_cast<int>(network_stack::receive_udp_result_code::EMPTY),
                    static_cast<int>(socket.receive().result_code()));

        const minstd::array<uint8_t, 1> one = {1};
        const counter_values before = counter_snapshot(stack);

        Feed(UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = udp_port(1), .destination_ = udp_port(5001)}, byte_view(one)), At(0));
        check_counter_changes(before, stack, counter_change{Counter::FRAMES_RECEIVED}, counter_change{Counter::IP_RECEIVED},
                              counter_change{Counter::UDP_RECEIVED}, counter_change{Counter::UDP_NO_PORT},
                              counter_change{Counter::ICMP_ERRORS_SENT}, counter_change{Counter::IP_SENT});
        CHECK_EQUAL(1, stack.count(Counter::UDP_NO_PORT));

        socket.close();
        CHECK_TRUE(stack.interfaces().open_udp(udp_port(5000)).has_value());
    }

    TEST(NetworkStackAddressingTests, AClosedSocketCannotReachTheSocketReusingItsSlot)
    {
        Configure();

        udp_socket closed = Started(stack.interfaces().open_udp(udp_port(5000)));

        closed.close();

        udp_socket successor = Started(stack.interfaces().open_udp(udp_port(5001)));
        const minstd::array<uint8_t, 1> one = {1};

        Feed(UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = udp_port(1), .destination_ = udp_port(5001)}, byte_view(one)), At(0));

        CHECK_EQUAL(udp_port(5000), closed.port());
        CHECK_EQUAL(static_cast<int>(network_stack::receive_udp_result_code::CLOSED), static_cast<int>(closed.receive().result_code()));
        CHECK_EQUAL(static_cast<int>(network_stack::receive_udp_result_code::CLOSED), static_cast<int>(closed.take_error().result_code()));
        CHECK_EQUAL(static_cast<int>(SendCode::CLOSED),
                    static_cast<int>(at(At(0), closed).send({.ip_address_ = SERVER, .port_ = udp_port(7)}, byte_view(one)).result_code()));

        closed.close();
        CHECK_EQUAL(udp_port(5001), successor.port());
        CHECK_TRUE(successor.receive().has_value());
    }

    TEST(NetworkStackAddressingTests, AReopenedSocketStartsWithAnEmptyQueue)
    {
        Configure();

        const minstd::array<uint8_t, 1> one = {1};

        auto feed_from = [&](udp_port port)
        {
            Feed(UdpFrame(HOST_MAC, SERVER_TO_HOST, {.source_ = port, .destination_ = udp_port(5000)}, byte_view(one)), At(0));
        };

        //  Closed with its oldest datagram in the middle of the ring.

        udp_socket closed = Started(stack.interfaces().open_udp(udp_port(5000)));

        feed_from(udp_port(1));
        feed_from(udp_port(2));
        feed_from(udp_port(3));
        CHECK_TRUE(closed.receive().has_value());
        closed.close();

        udp_socket reopened = Started(stack.interfaces().open_udp(udp_port(5000)));

        CHECK_EQUAL(static_cast<int>(network_stack::receive_udp_result_code::EMPTY),
                    static_cast<int>(reopened.receive().result_code()));

        for (uint16_t i = 0; i < network_stack_test_access::UDP_QUEUE_DEPTH; i++)
        {
            feed_from(udp_port(static_cast<uint16_t>(100 + i)));
        }

        CHECK_EQUAL(0, stack.count(Counter::UDP_QUEUE_DROPS));

        for (uint16_t i = 0; i < network_stack_test_access::UDP_QUEUE_DEPTH; i++)
        {
            const udp_socket::receive_result received = reopened.receive();

            CHECK_TRUE(received.has_value());
            CHECK_EQUAL(udp_port(static_cast<uint16_t>(100 + i)), received->source_.port_);
            CHECK_TRUE(equal_bytes(received->payload_.view(), byte_view(one)));
        }

        CHECK_FALSE(reopened.receive().has_value());
    }

    TEST(NetworkStackAddressingTests, AClosedLookupCannotReachTheLookupReusingItsSlot)
    {
        Configure();

        lookup finished = Started(at(At(0), stack.interfaces()).start_lookup("peer.tnic"));

        finished.close();

        lookup successor = Started(at(At(0), stack.interfaces()).start_lookup("other.tnic"));

        CHECK_EQUAL(static_cast<int>(LookupState::CLOSED), static_cast<int>(finished.status().state_));
        finished.close();
        CHECK_EQUAL(static_cast<int>(LookupState::WAITING), static_cast<int>(successor.status().state_));
    }

    TEST(NetworkStackAddressingTests, EphemeralPortsAreDistinctAndInRange)
    {
        minstd::array<minstd::optional<udp_socket>, network_stack_test_access::MAX_UDP_SOCKETS> sockets;

        for (uint32_t i = 0; i < network_stack_test_access::MAX_UDP_SOCKETS; i++)
        {
            sockets[i].emplace(Started(stack.interfaces().open_udp(udp_port(0))));
            CHECK_TRUE(sockets[i]->port().value() >= network_stack_test_access::FIRST_EPHEMERAL_PORT);

            for (uint32_t j = 0; j < i; j++)
            {
                CHECK_TRUE(sockets[i]->port() != sockets[j]->port());
            }
        }

        CHECK_EQUAL(static_cast<int>(OpenCode::NO_FREE_SOCKET), static_cast<int>(stack.interfaces().open_udp(udp_port(0)).result_code()));
    }

    TEST(NetworkStackAddressingTests, SentDatagramsCarryAValidChecksum)
    {
        Configure();

        udp_socket socket = Started(stack.interfaces().open_udp(udp_port(0)));
        const minstd::array<uint8_t, 5> payload = {9, 8, 7, 6, 5};

        CHECK_TRUE(at(At(0), socket).send({.ip_address_ = SERVER, .port_ = udp_port(7)}, byte_view(payload)).has_value());
        CHECK_TRUE(NextDatagram());
        CHECK_TRUE(sent.source_ == HOST);
        CHECK_EQUAL(socket.port(), sent.udp_->source_port());
        CHECK_EQUAL(udp_port(7), sent.udp_->destination_port());
        CHECK_TRUE(equal_bytes(sent.udp_->payload(), byte_view(payload)));

        auto refused = [&](udp_socket &from, const udp_endpoint &destination, byte_view data)
        { return static_cast<int>(at(At(0), from).send(destination, data).result_code()); };

        CHECK_EQUAL(static_cast<int>(SendCode::BAD_PORT), refused(socket, {.ip_address_ = SERVER, .port_ = udp_port(0)}, byte_view(payload)));
        static const minstd::array<uint8_t, network_stack::MAX_UDP_PAYLOAD + 1> too_long = {};

        CHECK_EQUAL(static_cast<int>(SendCode::TOO_LONG), refused(socket, {.ip_address_ = SERVER, .port_ = udp_port(7)}, byte_view(too_long)));

        udp_socket closed = Started(stack.interfaces().open_udp(udp_port(0)));

        closed.close();
        CHECK_EQUAL(static_cast<int>(SendCode::CLOSED), refused(closed, {.ip_address_ = SERVER, .port_ = udp_port(7)}, byte_view(payload).first(1)));
    }

    TEST(NetworkStackAddressingTests, MutatedDhcpAndDnsFramesAreSurvived)
    {
        Configure();

        lookup slot = Started(at(At(0), stack.interfaces()).start_lookup("peer.tnic"));

        CHECK_TRUE(NextDatagram());

        const uint16_t id = sent.udp_->payload().be16(0);
        const udp_port port = sent.udp_->source_port();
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
            Feed(mutated.frame(), At(0));
        }

        CHECK_TRUE(slot.status().state_ != LookupState::CLOSED);

        StartDhcp(At(0));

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
            Feed(mutated.frame(), At(0));
            nic.taken = nic.count = 0;
        }
    }
} // namespace
