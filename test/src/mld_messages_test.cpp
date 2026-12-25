// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "mld_messages.h"

#include <stddef.h>
#include <stdint.h>

#include <array>

#include "frame_editor.h"
#include "icmpv6.h"
#include "ip_datagram.h"
#include "ipv4.h"
#include "mld_query_builder.h"
#include "net_bytes.h"

namespace
{
    using namespace minimaltcpip;

    using Code = mld_query::parse_result_code;
    using Record = mld_record_type;

    const ipv6_address LINK_LOCAL(0xFE80, 0, 0, 0, 0, 0, 0, 1);
    const ipv6_address ROUTER(0xFE80, 0, 0, 0, 0, 0, 0, 2);
    const ipv6_address HOST(0x2001, 0xDB8, 0, 0, 0, 0, 0, 0x15);
    const ipv6_address EVERY_GROUP;
    const ipv6_address GROUP = HOST.solicited_node();
    const ipv6_address OTHER_GROUP(0xFF02, 0, 0, 0, 0, 1, 0xFFAB, 0xCDEF);
    const ipv6_address VERSION_2_ROUTERS(0xFF02, 0, 0, 0, 0, 0, 0, 0x16);

    //  Each of these four as another program builds it, checksum included.

    //  LINK_LOCAL is in GROUP now, and no longer in OTHER_GROUP.

    constexpr minstd::array<uint8_t, 96> REPORT = {
        0x60, 0x00, 0x00, 0x00, 0x00, 0x38, 0x00, 0x01, 0xFE, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xFF, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x16, 0x3A, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00,
        0x8F, 0x00, 0xA1, 0x3E, 0x00, 0x00, 0x00, 0x02, 0x04, 0x00, 0x00, 0x00, 0xFF, 0x02, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xFF, 0x00, 0x00, 0x15, 0x03, 0x00, 0x00, 0x00,
        0xFF, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xFF, 0xAB, 0xCD, 0xEF};

    //  Version 1's, of GROUP.

    constexpr minstd::array<uint8_t, 72> VERSION_1_REPORT = {
        0x60, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x01, 0xFE, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xFF, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01, 0xFF, 0x00, 0x00, 0x15, 0x3A, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00,
        0x83, 0x00, 0x81, 0xF7, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01, 0xFF, 0x00, 0x00, 0x15};

    constexpr minstd::array<uint8_t, 72> VERSION_1_DONE = {
        0x60, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x01, 0xFE, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xFF, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x3A, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00,
        0x84, 0x00, 0x80, 0x0C, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01, 0xFF, 0x00, 0x00, 0x15};

    //  ROUTER asks about every group, to be answered within 10 s.

    constexpr minstd::array<uint8_t, 76> QUERY = {
        0x60, 0x00, 0x00, 0x00, 0x00, 0x24, 0x00, 0x01, 0xFE, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xFF, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x3A, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00,
        0x82, 0x00, 0x56, 0x95, 0x27, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x7D, 0x00, 0x00};

    //  Where the ICMPv6 header starts, behind the Router Alert.

    constexpr size_t MESSAGE = ipv6_header::SIZE + 8;

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(MldReportTests)
    {};

    TEST_GROUP(MldQueryTests)
    {};
#pragma GCC diagnostic pop

    TEST(MldReportTests, IsBuiltAsAnotherHostBuildsIt)
    {
        mld_report report;

        CHECK_TRUE(report.is_empty());
        report.add(Record::CHANGE_TO_EXCLUDE, GROUP);
        report.add(Record::CHANGE_TO_INCLUDE, OTHER_GROUP);
        CHECK_FALSE(report.is_empty());

        const ip_datagram datagram = report.to_datagram(LINK_LOCAL);

        CHECK_TRUE(equal_bytes(datagram.bytes(), byte_view(REPORT)));
    }

    TEST(MldReportTests, HoldsItsMostRecordsOnAnyLinkAndNoMore)
    {
        mld_report report;

        for (uint32_t i = 0; i < mld_report::MAX_RECORDS + 3; i++)
        {
            report.add(Record::MODE_IS_EXCLUDE, GROUP);
        }

        const ip_datagram datagram = report.to_datagram(LINK_LOCAL);

        CHECK_EQUAL(MESSAGE + 8 + (20 * mld_report::MAX_RECORDS), datagram.length());
        CHECK_TRUE(datagram.length() <= ipv6_header::MINIMUM_MTU);
        CHECK_EQUAL(mld_report::MAX_RECORDS, datagram.bytes().be16(MESSAGE + 6));
        CHECK_EQUAL(2, datagram.bytes()[datagram.length() - 20]);
    }

    TEST(MldReportTests, MayComeFromNoAddress)
    {
        mld_report report;

        report.add(Record::CHANGE_TO_EXCLUDE, GROUP);

        const ip_datagram datagrams[] = {report.to_datagram(ipv6_address()),
                                         mld_version_1_datagram_for({.source_ = ipv6_address(), .group_ = GROUP, .listening_ = true})};

        for (const ip_datagram &datagram : datagrams)
        {
            const ip_packet packet = ipv6_packet::parse(ipv6_header::parse(datagram.bytes()).value()).value();

            CHECK_TRUE(packet.source() == ipv6_address());
            CHECK_TRUE(icmp_message::parse(packet).has_value());
        }
    }

    TEST(MldReportTests, Version1ReportsEachGroupByItself)
    {
        const ip_datagram listening = mld_version_1_datagram_for({.source_ = LINK_LOCAL, .group_ = GROUP, .listening_ = true});
        const ip_datagram done = mld_version_1_datagram_for({.source_ = LINK_LOCAL, .group_ = GROUP, .listening_ = false});

        CHECK_TRUE(equal_bytes(listening.bytes(), byte_view(VERSION_1_REPORT)));
        CHECK_TRUE(equal_bytes(done.bytes(), byte_view(VERSION_1_DONE)));
    }

    TEST(MldQueryTests, ReadsAsAnotherRouterBuildsIt)
    {
        const mld_query query = read_mld_query(byte_view(QUERY)).value();

        CHECK_TRUE(query.asks_about(GROUP) && query.asks_about(OTHER_GROUP));
        CHECK_EQUAL(milliseconds(10000), query.max_delay());
        CHECK_FALSE(query.is_version_1());
    }

    TEST(MldQueryTests, AsksAboutEveryGroupOrTheOneItNames)
    {
        for (const bool is_version_1 : {false, true})
        {
            const mld_query about_one = mld_query_for({.router_ = ROUTER, .group_ = GROUP, .is_version_1_ = is_version_1});
            const mld_query about_all = mld_query_for({.router_ = ROUTER, .group_ = EVERY_GROUP, .is_version_1_ = is_version_1});

            CHECK_TRUE(about_one.asks_about(GROUP));
            CHECK_FALSE(about_one.asks_about(OTHER_GROUP));
            CHECK_TRUE(about_all.asks_about(OTHER_GROUP));
            CHECK_EQUAL(is_version_1, about_one.is_version_1());
            CHECK_EQUAL(is_version_1, about_all.is_version_1());
        }
    }

    TEST(MldQueryTests, TheDelayIsReadAsItsVersionGivesIt)
    {
        struct Case
        {
            uint16_t code_;
            uint32_t version_2_;
        };

        for (const Case &given : {Case{0, 0}, Case{1, 1}, Case{0x7FFF, 32767}, Case{0x8000, 32768}, Case{0x9234, 74560}, Case{0xFFFF, 8387584}})
        {
            CHECK_EQUAL(milliseconds(given.version_2_), mld_query_for({.router_ = ROUTER, .group_ = EVERY_GROUP, .delay_code_ = given.code_}).max_delay());
            CHECK_EQUAL(milliseconds(given.code_), mld_query_for({.router_ = ROUTER, .group_ = EVERY_GROUP, .delay_code_ = given.code_, .is_version_1_ = true}).max_delay());
        }
    }

    TEST(MldQueryTests, TheLengthIsOneOfItsVersions)
    {
        for (size_t length = 0; length <= 40; length++)
        {
            byte_buffer<64> body;

            body.append_zeros(length);

            const ip_datagram datagram = icmpv6_datagram_for({.source_ = ROUTER, .destination_ = ipv6_address::all_nodes()},
                                                             {.type_ = icmpv6::LISTENER_QUERY, .hop_limit_ = 1}, body.view());
            const mld_query::parse_result query = read_mld_query(datagram.bytes());

            if ((length == 16) || (length >= 20))
            {
                CHECK_EQUAL(length == 16, query.value().is_version_1());
            }
            else
            {
                CHECK_PARSE_ERROR(Code::BAD_LENGTH, query);
            }
        }
    }

    TEST(MldQueryTests, OneNotFromARouterOfThisLinkIsRefused)
    {
        byte_editor<128> edited{byte_view(QUERY)};

        CHECK_TRUE(read_mld_query(edited.bytes()).has_value());

        for (const uint8_t hop_limit : {0, 2, 64, 255})
        {
            edited.set(7, hop_limit);
            CHECK_PARSE_ERROR(Code::BAD_HOP_LIMIT, read_mld_query(edited.bytes()));
        }

        const ip_datagram from_afar = mld_query_datagram_for({.router_ = HOST, .group_ = EVERY_GROUP});
        const ip_datagram not_a_group = mld_query_datagram_for({.router_ = ROUTER, .group_ = HOST});

        CHECK_PARSE_ERROR(Code::BAD_ADDRESS, read_mld_query(from_afar.bytes()));
        CHECK_PARSE_ERROR(Code::BAD_ADDRESS, read_mld_query(not_a_group.bytes()));
    }

    TEST(MldQueryTests, AnyOtherTypeIsSomeoneElses)
    {
        CHECK_PARSE_ERROR(Code::OTHER_TYPE, read_mld_query(byte_view(REPORT)));
        CHECK_PARSE_ERROR(Code::OTHER_TYPE, read_mld_query(byte_view(VERSION_1_REPORT)));

        //  IPv4 has other uses for the number.

        const ip_datagram ipv4 = icmp_echo_datagram_for({.source_ = ipv4_address(10, 0, 2, 2), .destination_ = ipv4_address(10, 0, 2, 15)}, 1,
                                                        {.type_ = icmpv6::LISTENER_QUERY, .identifier_ = 1, .sequence_ = 1}, GROUP.bytes());
        const ip_packet packet = ipv4_header::parse(ipv4.bytes()).value();

        CHECK_PARSE_ERROR(Code::OTHER_TYPE, mld_query::parse(packet, icmp_message::parse(packet).value()));
    }

    TEST(MldQueryTests, EveryResultHasAName)
    {
        for (const Code code : {Code::SUCCESS, Code::OTHER_TYPE, Code::BAD_HOP_LIMIT, Code::BAD_ADDRESS, Code::BAD_LENGTH})
        {
            CHECK_FALSE(mld_query::to_string(code) == mld_query::to_string(static_cast<Code>(99)));
        }
    }
} // namespace
