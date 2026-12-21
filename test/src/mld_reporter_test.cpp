// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "mld_reporter.h"

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <initializer_list>
#include <optional>

#include "icmpv6.h"
#include "ipv6_addresses.h"
#include "ipv6_configuration.h"
#include "mld_query_builder.h"
#include "net_bytes.h"

namespace
{
    using namespace minimaltcpip;

    using Record = mld_record_type;

    constexpr uint32_t ADDRESSES = network_stack_limits::IPV6_ADDRESSES;

    const ipv6_address LINK_LOCAL(0xFE80, 0, 0, 0, 0, 0, 0, 0x1111);
    const ipv6_address ROUTER(0xFE80, 0, 0, 0, 0, 0, 0, 2);
    const ipv6_address UNSPECIFIED;
    const ipv6_address VERSION_2_ROUTERS(0xFF02, 0, 0, 0, 0, 0, 0, 0x16);

    const minstd::optional<ipv6_address> NONE;

    ipv6_address Host(uint32_t number)
    {
        return ipv6_address(0x2001, 0xDB8, 0, 0, 0, 0, 1, static_cast<uint16_t>(number));
    }

    ipv6_address GroupOf(uint32_t number)
    {
        return Host(number).solicited_node();
    }

    ipv6_configuration With(std::initializer_list<ipv6_address> addresses)
    {
        ipv6_configuration configuration;
        size_t next = 0;

        for (const ipv6_address &address : addresses)
        {
            configuration.addresses_[next++] = {.ip_address_ = address, .usable_ = false};
        }

        return configuration;
    }

    mld_query AskedWithin(uint16_t delay, const ipv6_address &group = UNSPECIFIED, bool is_version_1 = false)
    {
        return mld_query_for({.router_ = ROUTER, .group_ = group, .delay_code_ = delay, .is_version_1_ = is_version_1});
    }

    //  What is sent, record by record.

    class RecordingSender : public mld_reporter_sender
    {
    public:
        struct record
        {
            uint8_t             type_;                      //  version 1's ICMPv6 type, or version 2's record type
            ipv6_address        group_;
        };

        bool refuses_ = false;
        uint32_t datagrams_ = 0;
        uint32_t refused_ = 0;
        uint32_t records_ = 0;
        minstd::array<record, 64> sent_{};
        ipv6_address source_;
        ipv6_address destination_;

        minstd::simple_result send_listener_report(const ip_datagram &report) override
        {
            constexpr size_t MESSAGE = ipv6_header::SIZE + 8;

            const ipv6_header header = ipv6_header::parse(report.bytes()).value();
            const byte_view message = report.bytes().subview(MESSAGE);

            if (refuses_)
            {
                refused_++;
                return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
            }

            datagrams_++;
            source_ = header.source();
            destination_ = header.destination();

            if (message[0] == icmpv6::LISTENER_REPORT_2)
            {
                for (size_t at = 8; at < message.length(); at += 20)
                {
                    add({.type_ = message[at], .group_ = ipv6_address(message.subview(at + 4))});
                }

                CHECK_EQUAL((message.length() - 8) / 20, message.be16(6));
            }
            else
            {
                add({.type_ = message[0], .group_ = ipv6_address(message.subview(8))});
            }

            return {};
        }

        uint32_t count(uint8_t type, const ipv6_address &group) const
        {
            uint32_t found = 0;

            for (uint32_t i = 0; i < records_; i++)
            {
                found += ((sent_[i].type_ == type) && (sent_[i].group_ == group)) ? 1 : 0;
            }

            return found;
        }

        uint32_t count(Record type, const ipv6_address &group) const
        {
            return count(static_cast<uint8_t>(type), group);
        }

    private:
        void add(const record &added)
        {
            CHECK_TRUE(records_ < sent_.size());
            sent_[records_++] = added;
        }
    };

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(MldReporterTests)
    {
        mld_reporter reporter;
        RecordingSender sender;

        TEST_SETUP()
        {
            reporter.start(1);
        }

        //  At each deadline up to and including 'end'.

        void PollUntil(stack_time end)
        {
            while (reporter.next_deadline() <= end)
            {
                reporter.poll(reporter.next_deadline(), sender);
            }
        }

        //  In the groups of these addresses, with nothing left to say, and what was sent forgotten.  Takes 2 s.

        void Settle(std::initializer_list<ipv6_address> addresses)
        {
            reporter.follow(With(addresses), LINK_LOCAL, At(0));
            PollUntil(At(2000));
            CHECK_EQUAL(NO_DEADLINE, reporter.next_deadline());
            sender = RecordingSender();
        }
    };
#pragma GCC diagnostic pop

    TEST(MldReporterTests, AGroupIsReportedAtOnceAndAgainWithinASecond)
    {
        stack_time least = NO_DEADLINE;
        stack_time most = At(0);

        for (uint64_t seed = 1; seed <= 5000; seed++)
        {
            sender = RecordingSender();
            reporter.start(seed);
            CHECK_EQUAL(NO_DEADLINE, reporter.next_deadline());

            reporter.follow(With({Host(1)}), LINK_LOCAL, At(500));
            CHECK_EQUAL(At(500), reporter.next_deadline());
            reporter.poll(At(499), sender);
            CHECK_EQUAL(0U, sender.datagrams_);
            reporter.poll(At(500), sender);
            CHECK_EQUAL(1U, sender.count(Record::CHANGE_TO_EXCLUDE, GroupOf(1)));
            CHECK_TRUE(sender.source_ == LINK_LOCAL);
            CHECK_TRUE(sender.destination_ == VERSION_2_ROUTERS);

            const stack_time again = reporter.next_deadline();

            least = minstd::min(least, again);
            most = minstd::max(most, again);

            reporter.poll(again - milliseconds(1), sender);
            CHECK_EQUAL(1U, sender.datagrams_);
            reporter.poll(again, sender);
            CHECK_EQUAL(2U, sender.count(Record::CHANGE_TO_EXCLUDE, GroupOf(1)));
            CHECK_EQUAL(2U, sender.records_);
            CHECK_EQUAL(NO_DEADLINE, reporter.next_deadline());

            //  The same groups again are no news.

            reporter.follow(With({Host(1)}), LINK_LOCAL, At(2000));
            CHECK_EQUAL(NO_DEADLINE, reporter.next_deadline());
        }

        CHECK_TRUE((least > At(500)) && (least < At(550)));
        CHECK_TRUE((most > At(1450)) && (most <= At(1500)));
    }

    TEST(MldReporterTests, GroupsJoinedTogetherShareAReportAndEachIsInItOnce)
    {
        const ipv6_address same_group(0x2001, 0xDB8, 9, 0, 0, 0, 1, 1);

        reporter.follow(With({Host(1), Host(2), same_group}), LINK_LOCAL, At(0));
        reporter.poll(At(0), sender);

        CHECK_EQUAL(1U, sender.datagrams_);
        CHECK_EQUAL(2U, sender.records_);
        CHECK_EQUAL(1U, sender.count(Record::CHANGE_TO_EXCLUDE, GroupOf(1)));
        CHECK_EQUAL(1U, sender.count(Record::CHANGE_TO_EXCLUDE, GroupOf(2)));

        //  It is left with the last of its addresses.

        PollUntil(At(2000));
        sender = RecordingSender();
        reporter.follow(With({Host(1), Host(2)}), LINK_LOCAL, At(2000));
        CHECK_EQUAL(NO_DEADLINE, reporter.next_deadline());
        reporter.follow(With({Host(2)}), LINK_LOCAL, At(2000));
        reporter.poll(At(2000), sender);
        CHECK_EQUAL(1U, sender.records_);
        CHECK_EQUAL(1U, sender.count(Record::CHANGE_TO_INCLUDE, GroupOf(1)));
    }

    TEST(MldReporterTests, AGroupWeLeaveIsReportedTwiceAndThenForgotten)
    {
        Settle({Host(1), Host(2)});
        reporter.follow(With({Host(2), Host(3)}), LINK_LOCAL, At(3000));
        CHECK_EQUAL(At(3000), reporter.next_deadline());
        PollUntil(At(5000));

        CHECK_EQUAL(2U, sender.datagrams_);
        CHECK_EQUAL(4U, sender.records_);
        CHECK_EQUAL(2U, sender.count(Record::CHANGE_TO_INCLUDE, GroupOf(1)));
        CHECK_EQUAL(2U, sender.count(Record::CHANGE_TO_EXCLUDE, GroupOf(3)));

        reporter.input(AskedWithin(0), At(6000));
        reporter.poll(At(6000), sender);
        CHECK_EQUAL(0U, sender.count(Record::MODE_IS_EXCLUDE, GroupOf(1)));
        CHECK_EQUAL(1U, sender.count(Record::MODE_IS_EXCLUDE, GroupOf(2)));
    }

    TEST(MldReporterTests, TheLatestChangeIsTheOneReported)
    {
        Settle({Host(1)});
        reporter.follow(With({}), LINK_LOCAL, At(3000));
        reporter.poll(At(3000), sender);
        reporter.follow(With({Host(1)}), LINK_LOCAL, At(3000));
        CHECK_EQUAL(At(3000), reporter.next_deadline());
        PollUntil(At(5000));

        CHECK_EQUAL(1U, sender.count(Record::CHANGE_TO_INCLUDE, GroupOf(1)));
        CHECK_EQUAL(2U, sender.count(Record::CHANGE_TO_EXCLUDE, GroupOf(1)));
        CHECK_EQUAL(3U, sender.records_);
    }

    TEST(MldReporterTests, EveryGroupIsReportedAgainFromANewAddress)
    {
        reporter.follow(With({LINK_LOCAL, Host(1)}), NONE, At(0));
        PollUntil(At(1000));
        CHECK_EQUAL(4U, sender.records_);
        CHECK_TRUE(sender.source_ == UNSPECIFIED);

        //  The link-local address can be used now, and then has to be checked again.

        for (const minstd::optional<ipv6_address> &source : {minstd::optional<ipv6_address>(LINK_LOCAL), NONE})
        {
            sender = RecordingSender();
            reporter.follow(With({LINK_LOCAL, Host(1)}), source, At(2000));
            CHECK_EQUAL(At(2000), reporter.next_deadline());
            PollUntil(At(3000));
            CHECK_EQUAL(2U, sender.count(Record::CHANGE_TO_EXCLUDE, LINK_LOCAL.solicited_node()));
            CHECK_EQUAL(2U, sender.count(Record::CHANGE_TO_EXCLUDE, GroupOf(1)));
            CHECK_TRUE(sender.source_ == (source ? LINK_LOCAL : UNSPECIFIED));
        }
    }

    TEST(MldReporterTests, AQueryIsAnsweredOnceAtARandomTimeItAllows)
    {
        stack_time least = NO_DEADLINE;
        stack_time most = At(0);

        for (uint64_t seed = 1; seed <= 200; seed++)
        {
            reporter.start(seed);
            Settle({Host(1), Host(2)});
            reporter.input(AskedWithin(10000), At(5000));

            const stack_time answers = reporter.next_deadline();

            least = minstd::min(least, answers);
            most = minstd::max(most, answers);

            PollUntil(At(20000));
            CHECK_EQUAL(1U, sender.datagrams_);
            CHECK_EQUAL(2U, sender.records_);
            CHECK_EQUAL(1U, sender.count(Record::MODE_IS_EXCLUDE, GroupOf(1)));
            CHECK_EQUAL(1U, sender.count(Record::MODE_IS_EXCLUDE, GroupOf(2)));
            CHECK_EQUAL(NO_DEADLINE, reporter.next_deadline());
        }

        CHECK_TRUE((least >= At(5000)) && (least < At(5500)));
        CHECK_TRUE((most > At(14500)) && (most <= At(15000)));
    }

    TEST(MldReporterTests, AQueryAboutOneGroupIsAnsweredForItAlone)
    {
        Settle({Host(1), Host(2)});
        reporter.input(AskedWithin(1000, GroupOf(3)), At(5000));
        CHECK_EQUAL(NO_DEADLINE, reporter.next_deadline());

        reporter.input(AskedWithin(1000, GroupOf(2)), At(5000));
        PollUntil(At(6000));
        CHECK_EQUAL(1U, sender.records_);
        CHECK_EQUAL(1U, sender.count(Record::MODE_IS_EXCLUDE, GroupOf(2)));
    }

    TEST(MldReporterTests, OnlyWhatIsDueIsSent)
    {
        Settle({Host(1), Host(2)});
        reporter.input(AskedWithin(0xFFFF, GroupOf(2)), At(5000));

        const stack_time later = reporter.next_deadline();

        reporter.input(AskedWithin(0, GroupOf(1)), At(5000));
        reporter.poll(At(5000), sender);
        CHECK_EQUAL(1U, sender.records_);
        CHECK_EQUAL(1U, sender.count(Record::MODE_IS_EXCLUDE, GroupOf(1)));
        CHECK_EQUAL(later, reporter.next_deadline());

        reporter.poll(later, sender);
        CHECK_EQUAL(2U, sender.records_);
        CHECK_EQUAL(1U, sender.count(Record::MODE_IS_EXCLUDE, GroupOf(2)));
    }

    TEST(MldReporterTests, AnAnswerAlreadyDueSoonerStays)
    {
        Settle({Host(1)});
        reporter.input(AskedWithin(0), At(5000));
        reporter.input(AskedWithin(10000), At(5000));
        CHECK_EQUAL(At(5000), reporter.next_deadline());

        reporter.input(AskedWithin(0xFFFF), At(5000));
        reporter.input(AskedWithin(0), At(5000));
        PollUntil(At(1LL << 40));
        CHECK_EQUAL(1U, sender.records_);

        //  Nor does one put off the second report of a change: it brings it forward, and that is the answer.

        reporter.follow(With({Host(1), Host(2)}), LINK_LOCAL, At(6000));
        reporter.poll(At(6000), sender);

        const stack_time again = reporter.next_deadline();

        reporter.input(AskedWithin(0xFFFF, GroupOf(2)), At(6000));
        CHECK_EQUAL(again, reporter.next_deadline());
        reporter.input(AskedWithin(0, GroupOf(2)), At(6000));
        reporter.poll(At(6000), sender);
        CHECK_EQUAL(2U, sender.count(Record::CHANGE_TO_EXCLUDE, GroupOf(2)));
        CHECK_EQUAL(0U, sender.count(Record::MODE_IS_EXCLUDE, GroupOf(2)));
        CHECK_EQUAL(NO_DEADLINE, reporter.next_deadline());
    }

    TEST(MldReporterTests, ARouterOfVersion1IsAnsweredInItUntilItIsGone)
    {
        Settle({Host(1), Host(2)});
        reporter.input(AskedWithin(0, UNSPECIFIED, true), At(5000));
        reporter.poll(At(5000), sender);

        CHECK_EQUAL(2U, sender.datagrams_);
        CHECK_EQUAL(1U, sender.count(icmpv6::LISTENER_REPORT, GroupOf(1)));
        CHECK_EQUAL(1U, sender.count(icmpv6::LISTENER_REPORT, GroupOf(2)));
        CHECK_TRUE(sender.destination_ == sender.sent_[1].group_);
        CHECK_TRUE(sender.source_ == LINK_LOCAL);
        CHECK_EQUAL(NO_DEADLINE, reporter.next_deadline());

        //  Changes too, even if another router speaks version 2.

        reporter.input(AskedWithin(0), At(264999));
        reporter.follow(With({Host(1), Host(3)}), LINK_LOCAL, At(264999));
        sender = RecordingSender();
        reporter.poll(At(264999), sender);
        CHECK_EQUAL(3U, sender.datagrams_);
        CHECK_EQUAL(1U, sender.count(icmpv6::LISTENER_REPORT, GroupOf(1)));
        CHECK_EQUAL(1U, sender.count(icmpv6::LISTENER_DONE, GroupOf(2)));
        CHECK_EQUAL(1U, sender.count(icmpv6::LISTENER_REPORT, GroupOf(3)));

        sender = RecordingSender();
        reporter.input(AskedWithin(0), At(265000));
        reporter.poll(At(265000), sender);
        CHECK_EQUAL(1U, sender.datagrams_);
        CHECK_TRUE(sender.destination_ == VERSION_2_ROUTERS);
    }

    TEST(MldReporterTests, AReportTheInterfaceRefusesIsSentAgain)
    {
        for (const bool is_version_1 : {false, true})
        {
            reporter.start(1);
            reporter.follow(With({Host(1)}), LINK_LOCAL, At(0));
            sender = RecordingSender();
            sender.refuses_ = true;

            if (is_version_1)
            {
                reporter.input(AskedWithin(0, UNSPECIFIED, true), At(0));
            }

            PollUntil(At(10000));
            CHECK_TRUE(sender.refused_ >= 10);
            CHECK_TRUE(reporter.next_deadline() <= At(11000));

            //  None of them counted.

            sender.refuses_ = false;
            PollUntil(At(13000));
            CHECK_EQUAL(2U, sender.records_);
            CHECK_EQUAL(NO_DEADLINE, reporter.next_deadline());

            //  Nor is a refused answer lost.

            sender.refuses_ = true;
            reporter.input(AskedWithin(0), At(13000));
            PollUntil(At(13000));
            sender.refuses_ = false;
            PollUntil(At(14000));
            CHECK_EQUAL(3U, sender.records_);
            CHECK_EQUAL(NO_DEADLINE, reporter.next_deadline());
        }
    }

    //  Addresses that come and go faster than it can say so.

    TEST(MldReporterTests, HoweverManyGroupsWereLeftTheOnesWeAreInAreReported)
    {
        for (uint32_t i = 0; i < 100; i++)
        {
            ipv6_configuration configuration;

            for (uint32_t j = 0; j < ADDRESSES; j++)
            {
                configuration.addresses_[j].ip_address_ = Host((i * ADDRESSES) + j);
            }

            reporter.follow(configuration, LINK_LOCAL, At(i));
            sender = RecordingSender();
            reporter.poll(At(i), sender);
            CHECK_EQUAL(1U, sender.datagrams_);

            for (uint32_t j = 0; j < ADDRESSES; j++)
            {
                CHECK_EQUAL(1U, sender.count(Record::CHANGE_TO_EXCLUDE, GroupOf((i * ADDRESSES) + j)));
                CHECK_EQUAL((i > 0) ? 1U : 0U, sender.count(Record::CHANGE_TO_INCLUDE, GroupOf(((i - 1) * ADDRESSES) + j)));
            }
        }
    }

    TEST(MldReporterTests, AGroupWeStayInKeepsItsPlaceWhileAnotherChanges)
    {
        constexpr uint32_t LAST = 100 + mld_report::MAX_RECORDS - 1;
        constexpr uint32_t CHANGES = 50;

        //  Each takes the next place, so the one that stays has the last.

        Settle({});

        for (uint32_t number = 100; number <= LAST; number++)
        {
            reporter.follow(With({Host(number)}), LINK_LOCAL, At(3000));
        }

        PollUntil(At(6000));
        sender = RecordingSender();

        for (uint32_t i = 0; i < CHANGES; i++)
        {
            reporter.follow(With({Host(LAST), Host(200 + i)}), LINK_LOCAL, At(6000));
        }

        reporter.poll(At(6000), sender);
        CHECK_EQUAL(mld_report::MAX_RECORDS - 1, sender.records_);
        CHECK_EQUAL(1U, sender.count(Record::CHANGE_TO_EXCLUDE, GroupOf(200 + CHANGES - 1)));

        reporter.input(AskedWithin(0, GroupOf(LAST)), At(6000));
        reporter.poll(At(6000), sender);
        CHECK_EQUAL(1U, sender.count(Record::MODE_IS_EXCLUDE, GroupOf(LAST)));
    }

    //  So one that was just left can still be reported, if there is another place.

    TEST(MldReporterTests, ANewGroupTakesThePlaceWithTheLeastLeftToSay)
    {
        const auto all = [](uint32_t first)
        {
            ipv6_configuration configuration;

            for (uint32_t j = 0; j < ADDRESSES; j++)
            {
                configuration.addresses_[j].ip_address_ = Host(first + j);
            }

            return configuration;
        };

        ipv6_configuration changing = all(100);

        Settle({});
        reporter.follow(all(0), LINK_LOCAL, At(3000));
        PollUntil(At(5000));

        //  The first group is left and said so once, then the rest are, and one is joined in place of each.

        ipv6_configuration fewer = all(0);

        fewer.addresses_[0] = {};
        reporter.follow(fewer, LINK_LOCAL, At(5000));
        reporter.poll(At(5000), sender);
        reporter.follow(changing, LINK_LOCAL, At(5000));
        changing.addresses_[0].ip_address_ = Host(200);
        reporter.follow(changing, LINK_LOCAL, At(5000));
        sender = RecordingSender();
        reporter.poll(At(5000), sender);

        CHECK_EQUAL(1U, sender.count(Record::CHANGE_TO_EXCLUDE, GroupOf(200)));
        CHECK_EQUAL(1U, sender.count(Record::CHANGE_TO_INCLUDE, GroupOf(100)));
        CHECK_EQUAL(0U, sender.count(Record::CHANGE_TO_INCLUDE, GroupOf(0)));

        for (uint32_t j = 1; j < ADDRESSES; j++)
        {
            CHECK_EQUAL(1U, sender.count(Record::CHANGE_TO_INCLUDE, GroupOf(j)));
        }
    }

    TEST(MldReporterTests, StartingForgetsEveryGroupAndVersion)
    {
        Settle({Host(1)});
        reporter.input(AskedWithin(1000, UNSPECIFIED, true), At(3000));
        reporter.start(1);
        CHECK_EQUAL(NO_DEADLINE, reporter.next_deadline());
        reporter.input(AskedWithin(0), At(3000));
        CHECK_EQUAL(NO_DEADLINE, reporter.next_deadline());

        reporter.follow(With({Host(1)}), LINK_LOCAL, At(3000));
        reporter.poll(At(3000), sender);
        CHECK_TRUE(sender.destination_ == VERSION_2_ROUTERS);
    }

    TEST(MldReporterTests, TheSameSeedGivesTheSameTimes)
    {
        stack_time again[3];

        for (uint32_t i = 0; i < 3; i++)
        {
            reporter.start((i < 2) ? 5 : 6);
            reporter.follow(With({Host(1)}), LINK_LOCAL, At(0));
            reporter.poll(At(0), sender);
            again[i] = reporter.next_deadline();
        }

        CHECK_EQUAL(again[0], again[1]);
        CHECK_FALSE(again[0] == again[2]);
    }

    //  With the addresses it follows, as an interface will have them.

    class OrderedSender : public RecordingSender, public ipv6_addresses_sender
    {
    public:
        uint32_t checks_ = 0;

        minstd::simple_result send_neighbour_solicitation(const neighbour_solicitation &, const ipv6_address &destination) override
        {
            checks_++;
            CHECK_TRUE(count(Record::CHANGE_TO_EXCLUDE, destination) > 0);

            return {};
        }

        void send_neighbour_advertisement(const neighbour_advertisement &, const ipv6_address &) override
        {
        }
    };

    TEST(MldReporterTests, AGroupIsReportedBeforeItsAddressIsChecked)
    {
        for (uint64_t seed = 1; seed <= 50; seed++)
        {
            OrderedSender both;
            ipv6_addresses addresses;

            reporter.start(seed);
            addresses.start({.hardware_ = mac_address(2, 0, 0, 0, 0, 1), .secret_ = {}, .seed_ = seed}, At(0));

            for (stack_time now = At(0); now <= At(3000); now += milliseconds(1))
            {
                reporter.follow(addresses.configuration(), addresses.link_local(), now);
                reporter.poll(now, both);
                addresses.poll(now, both, [](const ipv6_address &, ipv6_addresses::event) {});
            }

            CHECK_EQUAL(1U, both.checks_);
            CHECK_EQUAL(4U, both.records_);
            CHECK_TRUE(both.source_ == addresses.link_local().value());
        }
    }
} // namespace
