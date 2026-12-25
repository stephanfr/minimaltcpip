// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "frame_editor.h"
#include "ipv4.h"
#include "net_bytes.h"
#include "tcp.h"

#include <array>

namespace
{
    using namespace minimaltcpip;

    using parse_code = tcp_segment::parse_result_code;

    const ipv4_address HOST(10, 0, 2, 15);
    const ipv4_address PEER(10, 0, 2, 2);
    const ipv4_endpoints PEER_TO_HOST = {.source_ = PEER, .destination_ = HOST};
    const tcp_ports PORTS = {.source_ = tcp_port(40000), .destination_ = tcp_port(80)};

    constexpr minstd::array<uint8_t, 5> DATA = {'h', 'e', 'l', 'l', 'o'};

    //  A segment's bytes, as a test writes them, with the checksum made right for PEER_TO_HOST.

    using segment_bytes = byte_editor<ip_datagram::MAX_CONTENTS>;

    ip_datagram Sealed(segment_bytes &segment)
    {
        segment.set_be16(16, 0);
        segment.set_be16(16, checksum_finish(checksum_add(ip_pseudo_header_sum(PEER_TO_HOST, ipv4_header::PROTOCOL_TCP, segment.length()),
                                                          segment.bytes())));

        return ip_datagram(ipv4_header::PROTOCOL_TCP, PEER_TO_HOST, 1, {.header_ = segment.bytes()});
    }

    //  The header of a SYN from PORTS, with 'options' after it, padded to whole words.

    segment_bytes WithOptions(byte_view options)
    {
        segment_bytes segment;
        const size_t header_length = tcp_segment::HEADER_SIZE + ((options.length() + 3) / 4) * 4;

        segment.set_be16(0, PORTS.source_.value());
        segment.set_be16(2, PORTS.destination_.value());
        segment.set_be32(4, 1000);
        segment.set(12, static_cast<uint8_t>((header_length / 4) << 4));
        segment.set(13, 0x02);
        segment.set_be16(14, 8192);
        segment.set_bytes(tcp_segment::HEADER_SIZE, options);
        segment.set_length(header_length);

        return segment;
    }

    tcp_segment::parse_result Parse(const ip_datagram &datagram)
    {
        return tcp_segment::parse(ipv4_header::parse(datagram.bytes()).value());
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(TcpSequenceTests)
    {};

    TEST_GROUP(TcpSegmentTests)
    {};
#pragma GCC diagnostic pop

    TEST(TcpSequenceTests, NumbersCompareByDistanceAcrossTheWrap)
    {
        const tcp_sequence before_wrap(0xFFFFFFF0);
        const tcp_sequence after_wrap = before_wrap + 0x20;

        CHECK_EQUAL(0x10U, after_wrap.value());
        CHECK_EQUAL(0x20U, after_wrap - before_wrap);
        CHECK_EQUAL(0xFFFFFFE0U, before_wrap - after_wrap);

        CHECK_TRUE(before_wrap < after_wrap);
        CHECK_TRUE(after_wrap > before_wrap);
        CHECK_TRUE(before_wrap <= after_wrap);
        CHECK_TRUE(after_wrap >= before_wrap);
        CHECK_FALSE(after_wrap < before_wrap);
        CHECK_FALSE(before_wrap > after_wrap);
    }

    TEST(TcpSequenceTests, ANumberIsNeitherBeforeNorAfterItself)
    {
        for (const uint32_t value : {0U, 1U, 0x7FFFFFFFU, 0x80000000U, 0xFFFFFFFFU})
        {
            const tcp_sequence number(value);

            CHECK_FALSE(number < number);
            CHECK_FALSE(number > number);
            CHECK_TRUE(number <= number);
            CHECK_TRUE(number >= number);
            CHECK_TRUE(number == tcp_sequence(value));
            CHECK_EQUAL(0U, number - number);
        }
    }

    TEST(TcpSequenceTests, UpToHalfTheSpaceAheadIsAfter)
    {
        const tcp_sequence start(123);

        CHECK_TRUE(start < start + 1);
        CHECK_TRUE(start < start + 0x7FFFFFFF);
        CHECK_FALSE(start < start + 0x80000001);
        CHECK_TRUE(start > start + 0x80000001);
    }

    TEST(TcpSegmentTests, ABuiltSegmentParsesBackToItsFields)
    {
        const tcp_segment_fields fields = {.ports_ = PORTS,
                                           .sequence_ = tcp_sequence(0xFFFFFFFE),
                                           .acknowledgment_ = tcp_sequence(77),
                                           .control_ = {.urg_ = true, .ack_ = true, .psh_ = true, .fin_ = true},
                                           .window_ = 65535,
                                           .urgent_pointer_ = 3};
        const ip_datagram datagram = tcp_segment_for(PEER_TO_HOST, 9, fields, byte_view(DATA));
        const tcp_segment::parse_result segment = Parse(datagram);

        CHECK_TRUE(segment.has_value());
        CHECK_EQUAL(ipv4_header::SIZE + tcp_segment::HEADER_SIZE + DATA.size(), datagram.length());
        CHECK_EQUAL(PORTS.source_, segment->source_port());
        CHECK_EQUAL(PORTS.destination_, segment->destination_port());
        CHECK_EQUAL(0xFFFFFFFEU, segment->sequence().value());
        CHECK_EQUAL(77U, segment->acknowledgment().value());
        CHECK_TRUE(segment->control() == fields.control_);
        CHECK_EQUAL(65535, segment->window());
        CHECK_EQUAL(3, segment->urgent_pointer());
        CHECK_FALSE(segment->mss().has_value());
        CHECK_TRUE(equal_bytes(segment->payload(), byte_view(DATA)));
    }

    TEST(TcpSegmentTests, TheHeaderIsLaidOutAsRfc9293Says)
    {
        const tcp_segment_fields fields = {.ports_ = PORTS,
                                           .sequence_ = tcp_sequence(0x01020304),
                                           .acknowledgment_ = tcp_sequence(0x05060708),
                                           .control_ = {.ack_ = true, .syn_ = true},
                                           .window_ = 0x090A,
                                           .urgent_pointer_ = 0x0B0C,
                                           .mss_ = 0x05B4};
        const ip_datagram datagram = tcp_segment_for(PEER_TO_HOST, 1, fields, {});
        const byte_view header = datagram.bytes().subview(ipv4_header::SIZE);
        const uint8_t expected[] = {0x9C, 0x40, 0x00, 0x50, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                                    0x60, 0x12, 0x09, 0x0A, 0x00, 0x00, 0x0B, 0x0C, 0x02, 0x04, 0x05, 0xB4};

        CHECK_EQUAL(sizeof(expected), header.length());

        for (size_t i = 0; i < sizeof(expected); i++)
        {
            if ((i != 16) && (i != 17))     //  the checksum
            {
                CHECK_EQUAL_TEXT(expected[i], header[i], StringFromFormat("byte %zu", i).asCharString());
            }
        }

        //  And each control bit where RFC 9293 3.1 puts it.

        const struct
        {
            tcp_control control_;
            uint8_t bits_;
        } bits[] = {{{.urg_ = true}, 0x20}, {{.ack_ = true}, 0x10}, {{.psh_ = true}, 0x08}, {{.rst_ = true}, 0x04}, {{.syn_ = true}, 0x02}, {{.fin_ = true}, 0x01}};

        for (const auto &bit : bits)
        {
            const ip_datagram segment = tcp_segment_for(PEER_TO_HOST, 1, {.ports_ = PORTS, .control_ = bit.control_}, {});

            CHECK_EQUAL(bit.bits_, segment.bytes()[ipv4_header::SIZE + 13]);
        }
    }

    TEST(TcpSegmentTests, EachControlBitRoundTripsAlone)
    {
        const tcp_control each[] = {{.urg_ = true}, {.ack_ = true}, {.psh_ = true}, {.rst_ = true}, {.syn_ = true}, {.fin_ = true}, {}};

        for (const tcp_control &control : each)
        {
            const tcp_segment::parse_result segment = Parse(tcp_segment_for(PEER_TO_HOST, 1, {.ports_ = PORTS, .control_ = control}, {}));

            CHECK_TRUE(segment.has_value());
            CHECK_TRUE(segment->control() == control);
        }
    }

    TEST(TcpSegmentTests, TheLengthCountsTheDataAndOneEachForSynAndFin)
    {
        CHECK_EQUAL(0U, Parse(tcp_segment_for(PEER_TO_HOST, 1, {.ports_ = PORTS, .control_ = {.ack_ = true}}, {}))->length());
        CHECK_EQUAL(1U, Parse(tcp_segment_for(PEER_TO_HOST, 1, {.ports_ = PORTS, .control_ = {.syn_ = true}}, {}))->length());
        CHECK_EQUAL(1U, Parse(tcp_segment_for(PEER_TO_HOST, 1, {.ports_ = PORTS, .control_ = {.fin_ = true}}, {}))->length());
        CHECK_EQUAL(7U, Parse(tcp_segment_for(PEER_TO_HOST, 1, {.ports_ = PORTS, .control_ = {.syn_ = true, .fin_ = true}}, byte_view(DATA)))->length());
    }

    TEST(TcpSegmentTests, TheMssOptionGoesOnlyOnASyn)
    {
        const ip_datagram syn = tcp_segment_for(PEER_TO_HOST, 1, {.ports_ = PORTS, .control_ = {.syn_ = true}, .mss_ = 1460}, byte_view(DATA));
        const ip_datagram ack = tcp_segment_for(PEER_TO_HOST, 1, {.ports_ = PORTS, .control_ = {.ack_ = true}, .mss_ = 1460}, byte_view(DATA));

        CHECK_EQUAL(ipv4_header::SIZE + tcp_segment::HEADER_SIZE + 4 + DATA.size(), syn.length());
        CHECK_EQUAL(1460, *Parse(syn)->mss());
        CHECK_TRUE(equal_bytes(Parse(syn)->payload(), byte_view(DATA)));

        CHECK_EQUAL(ipv4_header::SIZE + tcp_segment::HEADER_SIZE + DATA.size(), ack.length());
        CHECK_FALSE(Parse(ack)->mss().has_value());
    }

    TEST(TcpSegmentTests, ScalingAndSackAreOfferedOnlyOnASyn)
    {
        const tcp_segment_fields syn = {.ports_ = PORTS, .control_ = {.syn_ = true}, .mss_ = 1460, .window_shift_ = 3, .sack_permitted_ = true};
        const ip_datagram datagram = tcp_segment_for(PEER_TO_HOST, 1, syn, byte_view(DATA));
        const byte_view options = datagram.bytes().subview(ipv4_header::SIZE + tcp_segment::HEADER_SIZE, 12);
        const uint8_t expected[] = {2, 4, 0x05, 0xB4, 1, 1, 4, 2, 1, 3, 3, 3};
        const tcp_segment::parse_result parsed = Parse(datagram);

        CHECK_TRUE(equal_bytes(options, byte_view(expected)));
        CHECK_EQUAL(tcp_segment::HEADER_SIZE + sizeof(expected), syn.header_length());
        CHECK_EQUAL(3, *parsed->window_shift());
        CHECK_TRUE(parsed->sack_permitted());
        CHECK_TRUE(equal_bytes(parsed->payload(), byte_view(DATA)));

        tcp_segment_fields ack = syn;

        ack.control_ = {.ack_ = true};

        const ip_datagram plain = tcp_segment_for(PEER_TO_HOST, 1, ack, {});

        CHECK_EQUAL(tcp_segment::HEADER_SIZE, ack.header_length());
        CHECK_EQUAL(ipv4_header::SIZE + tcp_segment::HEADER_SIZE, plain.length());
        CHECK_FALSE(Parse(plain)->window_shift().has_value());
        CHECK_FALSE(Parse(plain)->sack_permitted());
    }

    TEST(TcpSegmentTests, SackBlocksRoundTripInOrderUpToFour)
    {
        tcp_segment_fields fields = {.ports_ = PORTS, .control_ = {.ack_ = true}};

        for (uint32_t blocks = 0; blocks <= 5; blocks++)
        {
            const size_t held = (blocks < tcp_sack_blocks::capacity()) ? blocks : tcp_sack_blocks::capacity();
            const ip_datagram datagram = tcp_segment_for(PEER_TO_HOST, 1, fields, byte_view(DATA));
            const tcp_sack_blocks sack = Parse(datagram)->sack();

            CHECK_EQUAL(held, sack.size());
            CHECK_EQUAL(ipv4_header::SIZE + fields.header_length() + DATA.size(), datagram.length());

            for (uint32_t i = 0; i < sack.size(); i++)
            {
                CHECK_EQUAL(0xFFFFFF00U + 100 * i, sack[i].begin_.value());
                CHECK_EQUAL(0xFFFFFF00U + 100 * i + 50, sack[i].end_.value());
            }

            CHECK_TRUE(equal_bytes(Parse(datagram)->payload(), byte_view(DATA)));
            if (fields.sack_.size() < tcp_sack_blocks::capacity())
            {
                fields.sack_.push_back({.begin_ = tcp_sequence(0xFFFFFF00U + 100 * blocks), .end_ = tcp_sequence(0xFFFFFF00U + 100 * blocks + 50)});
            }
        }
    }

    TEST(TcpSegmentTests, APayloadPastWhatFitsIsCutOff)
    {
        static minstd::array<uint8_t, ip_datagram::MAX_CONTENTS> data{};

        const ip_datagram plain = tcp_segment_for(PEER_TO_HOST, 1, {.ports_ = PORTS, .control_ = {.ack_ = true}}, byte_view(data));
        const ip_datagram syn = tcp_segment_for(PEER_TO_HOST, 1, {.ports_ = PORTS, .control_ = {.syn_ = true}, .mss_ = 1460}, byte_view(data));

        CHECK_EQUAL(ip_datagram::CAPACITY, plain.length());
        CHECK_EQUAL(tcp_segment::MAX_PAYLOAD, Parse(plain)->payload().length());
        CHECK_EQUAL(ip_datagram::CAPACITY, syn.length());
        CHECK_EQUAL(tcp_segment::MAX_PAYLOAD - 4, Parse(syn)->payload().length());
    }

    TEST(TcpSegmentTests, ThePayloadEndsWithThePacketNotTheFrame)
    {
        const ethernet_frame frame = tcp_segment_for(PEER_TO_HOST, 1, {.ports_ = PORTS, .control_ = {.ack_ = true}}, byte_view(DATA))
                                         .to_frame({.source_ = mac_address(), .destination_ = mac_address()});

        CHECK_EQUAL(ETHERNET_MIN_FRAME, frame.length());       //  padded

        const tcp_segment::parse_result segment = tcp_segment::parse(ipv4_header::parse(frame).value());

        CHECK_TRUE(segment.has_value());
        CHECK_TRUE(equal_bytes(segment->payload(), byte_view(DATA)));
    }

    TEST(TcpSegmentTests, OptionsAreReadAtAnyOffsetAndUnknownOnesSkipped)
    {
        //  A NOP puts the MSS at an odd offset; a timestamps option, which isn't supported, is skipped by its length.

        const uint8_t options[] = {1, 2, 4, 0x05, 0xB4, 8, 10, 1, 2, 3, 4, 5, 6, 7, 8, 1};
        segment_bytes bytes = WithOptions(byte_view(options));
        const tcp_segment::parse_result segment = Parse(Sealed(bytes));

        CHECK_TRUE(segment.has_value());
        CHECK_EQUAL(1460, *segment->mss());
        CHECK_TRUE(segment->payload().empty());
    }

    TEST(TcpSegmentTests, OptionsEndAtTheEndOfOptionList)
    {
        //  After EOL the rest is padding, which would be a bad option if it were read.

        const uint8_t options[] = {0, 0xFF, 0x00, 0x00};
        segment_bytes bytes = WithOptions(byte_view(options));

        CHECK_TRUE(Parse(Sealed(bytes)).has_value());
    }

    TEST(TcpSegmentTests, AnOptionWithABadLengthIsRefused)
    {
        const uint8_t zero_length[] = {8, 0, 0, 0};
        const uint8_t one_length[] = {8, 1, 0, 0};
        const uint8_t past_the_header[] = {1, 1, 8, 10};
        const uint8_t no_length_byte[] = {1, 1, 1, 8};
        const uint8_t short_mss[] = {2, 3, 0x05, 0};
        const uint8_t long_mss[] = {2, 6, 0x05, 0xB4, 0, 0, 0, 0};
        const uint8_t short_window_scale[] = {3, 2, 0, 0};
        const uint8_t long_window_scale[] = {3, 4, 7, 0};
        const uint8_t long_sack_permitted[] = {4, 3, 0, 0};
        const uint8_t half_a_sack_block[] = {5, 6, 0, 0, 0, 1, 0, 0};
        const uint8_t sack_past_the_header[] = {5, 10, 0, 0, 0, 1, 0, 0};

        for (const byte_view options : {byte_view(zero_length), byte_view(one_length), byte_view(past_the_header), byte_view(no_length_byte),
                                        byte_view(short_mss), byte_view(long_mss), byte_view(short_window_scale), byte_view(long_window_scale),
                                        byte_view(long_sack_permitted), byte_view(half_a_sack_block), byte_view(sack_past_the_header)})
        {
            segment_bytes bytes = WithOptions(options);

            CHECK_PARSE_ERROR(parse_code::BAD_OPTION, Parse(Sealed(bytes)));
        }
    }

    TEST(TcpSegmentTests, NamesWhyASegmentIsRefused)
    {
        const ip_datagram udp(ipv4_header::PROTOCOL_UDP, PEER_TO_HOST, 1, {.data_ = byte_view(DATA)});

        CHECK_PARSE_ERROR(parse_code::NOT_TCP, Parse(udp));

        segment_bytes short_segment = WithOptions({});

        short_segment.set_length(tcp_segment::HEADER_SIZE - 1);
        CHECK_PARSE_ERROR(parse_code::TOO_SHORT, Parse(Sealed(short_segment)));

        segment_bytes under_five_words = WithOptions({});

        under_five_words.set(12, 4 << 4);
        CHECK_PARSE_ERROR(parse_code::BAD_HEADER_LENGTH, Parse(Sealed(under_five_words)));

        segment_bytes past_the_packet = WithOptions({});

        past_the_packet.set(12, 6 << 4);
        CHECK_PARSE_ERROR(parse_code::BAD_HEADER_LENGTH, Parse(Sealed(past_the_packet)));

        //  A changed bit anywhere, the addresses the checksum covers included.

        const ip_datagram good = tcp_segment_for(PEER_TO_HOST, 1, {.ports_ = PORTS, .control_ = {.ack_ = true}}, byte_view(DATA));
        byte_editor<ip_datagram::CAPACITY> damaged(good.bytes());

        damaged.flip(damaged.length() - 1, 0x01);
        CHECK_PARSE_ERROR(parse_code::BAD_CHECKSUM, tcp_segment::parse(ipv4_header::parse(damaged.bytes()).value()));

        const ip_datagram elsewhere = tcp_segment_for({.source_ = PEER, .destination_ = ipv4_address(10, 0, 2, 16)}, 1,
                                                      {.ports_ = PORTS, .control_ = {.ack_ = true}}, byte_view(DATA));
        byte_editor<ip_datagram::CAPACITY> readdressed(elsewhere.bytes());

        readdressed.set_be32(16, HOST.value());
        readdressed.set_be16(10, 0);
        readdressed.set_be16(10, internet_checksum(readdressed.bytes().first(ipv4_header::SIZE)));
        CHECK_PARSE_ERROR(parse_code::BAD_CHECKSUM, tcp_segment::parse(ipv4_header::parse(readdressed.bytes()).value()));

        STRCMP_EQUAL("success", tcp_segment::to_string(parse_code::SUCCESS).data());
        STRCMP_EQUAL("not TCP", tcp_segment::to_string(parse_code::NOT_TCP).data());
        STRCMP_EQUAL("too short", tcp_segment::to_string(parse_code::TOO_SHORT).data());
        STRCMP_EQUAL("bad header length", tcp_segment::to_string(parse_code::BAD_HEADER_LENGTH).data());
        STRCMP_EQUAL("bad checksum", tcp_segment::to_string(parse_code::BAD_CHECKSUM).data());
        STRCMP_EQUAL("bad option", tcp_segment::to_string(parse_code::BAD_OPTION).data());
    }

    TEST(TcpSegmentTests, APayloadInTwoPiecesIsSentAsOne)
    {
        const tcp_segment_fields fields = {.ports_ = PORTS, .control_ = {.ack_ = true}};
        const byte_view data(DATA);
        const ip_datagram whole = tcp_segment_for(PEER_TO_HOST, 1, fields, data);

        for (size_t split = 0; split <= data.length(); split++)
        {
            const ip_datagram pieced = tcp_segment_for(PEER_TO_HOST, 1, fields, byte_pieces(data.first(split), data.subview(split)));

            CHECK_TRUE(equal_bytes(pieced.bytes(), whole.bytes()));
        }
    }
} // namespace
