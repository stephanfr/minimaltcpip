// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "dhcpv6.h"

#include <stddef.h>
#include <stdint.h>

#include <array>

#include "dhcpv6_test_access.h"
#include "net_bytes.h"
#include "stack_test_support.h"

namespace
{
    using namespace minimaltcpip;

    using Code = dhcpv6_message::parse_result_code;
    using Type = dhcpv6_message::message_type;
    using Status = dhcpv6_message::status;

    const ipv6_address LEASED(0x2001, 0xDB8, 0, 0, 0, 0, 1, 0x15);
    const ipv6_address FIRST_DNS(0x2001, 0xDB8, 0, 0, 0, 0, 0, 0x53);
    const ipv6_address SECOND_DNS(0x2001, 0xDB8, 0, 0, 0, 0, 0, 0x54);

    //  These three as another program builds them.  The client's DUID-LL is of 02:00:00:00:00:01, the server's a
    //      DUID-LLT.

    //  It offers LEASED for 7200 and 10800 seconds, at preference 10, with two DNS servers, a SOL_MAX_RT of an hour
    //      and a domain list, which isn't read.

    constexpr minstd::array<uint8_t, 146> ADVERTISE = {
        0x02, 0x12, 0x34, 0x56, 0x00, 0x01, 0x00, 0x0A, 0x00, 0x03, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00,
        0x00, 0x01, 0x00, 0x02, 0x00, 0x0E, 0x00, 0x01, 0x00, 0x01, 0x2A, 0x3B, 0x4C, 0x5D, 0x52, 0x54,
        0x00, 0x12, 0x34, 0x56, 0x00, 0x03, 0x00, 0x28, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x0E, 0x10,
        0x00, 0x00, 0x16, 0x80, 0x00, 0x05, 0x00, 0x18, 0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x15, 0x00, 0x00, 0x1C, 0x20, 0x00, 0x00, 0x2A, 0x30,
        0x00, 0x07, 0x00, 0x01, 0x0A, 0x00, 0x17, 0x00, 0x20, 0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x53, 0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x54, 0x00, 0x52, 0x00, 0x04, 0x00, 0x00, 0x0E,
        0x10, 0x00, 0x18, 0x00, 0x0D, 0x07, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x03, 0x63, 0x6F,
        0x6D, 0x00};

    //  The answer to an INFORMATION_REQUEST: success with a message, one DNS server, a refresh time of six hours and
    //      an INF_MAX_RT of one.

    constexpr minstd::array<uint8_t, 80> INFORMATION_REPLY = {
        0x07, 0xAB, 0xCD, 0xEF, 0x00, 0x02, 0x00, 0x0E, 0x00, 0x01, 0x00, 0x01, 0x2A, 0x3B, 0x4C, 0x5D,
        0x52, 0x54, 0x00, 0x12, 0x34, 0x56, 0x00, 0x01, 0x00, 0x0A, 0x00, 0x03, 0x00, 0x01, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x0D, 0x00, 0x04, 0x00, 0x00, 0x6F, 0x6B, 0x00, 0x17, 0x00, 0x10,
        0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x53,
        0x00, 0x20, 0x00, 0x04, 0x00, 0x00, 0x54, 0x60, 0x00, 0x53, 0x00, 0x04, 0x00, 0x00, 0x0E, 0x10};

    //  For an address, at once, asking for the DNS servers and SOL_MAX_RT.

    constexpr minstd::array<uint8_t, 48> SOLICIT = {
        0x01, 0x12, 0x34, 0x56, 0x00, 0x01, 0x00, 0x0A, 0x00, 0x03, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00,
        0x00, 0x01, 0x00, 0x03, 0x00, 0x0C, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00, 0x06, 0x00, 0x04, 0x00, 0x17, 0x00, 0x52};

    constexpr uint16_t CLIENTID = 1;
    constexpr uint16_t IA_NA = 3;
    constexpr uint16_t IAADDR = 5;
    constexpr uint16_t ORO = 6;
    constexpr uint16_t PREFERENCE = 7;
    constexpr uint16_t ELAPSED_TIME = 8;
    constexpr uint16_t STATUS_CODE = 13;
    constexpr uint16_t DNS_SERVERS = 23;
    constexpr uint16_t INFORMATION_REFRESH_TIME = 32;
    constexpr uint16_t SOL_MAX_RT = 82;
    constexpr uint16_t INF_MAX_RT = 83;

    //  Options, or a message of them after its type and transaction id.

    class Options
    {
    public:
        Options() = default;

        explicit Options(Type type)
        {
            bytes_.append_be32((static_cast<uint32_t>(type) << 24) | 0x123456);
        }

        Options &option(uint16_t code, byte_view data)
        {
            bytes_.append_be16(code);
            bytes_.append_be16(static_cast<uint16_t>(data.length()));
            bytes_.append(data);
            return *this;
        }

        Options &option(uint16_t code, const Options &inner)
        {
            return option(code, inner.view());
        }

        Options &append(const Options &inner)
        {
            bytes_.append(inner.view());
            return *this;
        }

        Options &be16(uint16_t value)
        {
            bytes_.append_be16(value);
            return *this;
        }

        Options &be32(uint32_t value)
        {
            bytes_.append_be32(value);
            return *this;
        }

        Options &address(const ipv6_address &address)
        {
            bytes_.append(address.bytes());
            return *this;
        }

        byte_view view() const
        {
            return bytes_.view();
        }

    private:
        byte_buffer<512> bytes_;
    };

    Options Status16(Status status)
    {
        return Options().be16(static_cast<uint16_t>(status));
    }

    Options Address(const ipv6_address &address, const Options &options = Options())
    {
        return Options().address(address).be32(7200).be32(10800).append(options);
    }

    Options Ia(uint32_t iaid, const Options &options = Options())
    {
        return Options().be32(iaid).be32(3600).be32(5760).append(options);
    }

    int ParseFailure(byte_view bytes)
    {
        const dhcpv6_message::parse_result parsed = dhcpv6_message::parse(bytes);

        CHECK_FALSE(parsed.has_value());
        return static_cast<int>(parsed.result_code());
    }

    dhcpv6_message Parsed(byte_view bytes)
    {
        const dhcpv6_message::parse_result parsed = dhcpv6_message::parse(bytes);

        CHECK_TRUE(parsed.has_value());
        return parsed.has_value() ? *parsed : dhcpv6_message();
    }

    byte_view ClientDuid()
    {
        return byte_view(SOLICIT).subview(8, 10);
    }

    //  The options a message asks for, in the order asked.

    Options Requested(const dhcpv6_message &message)
    {
        const dhcpv6_message::message_buffer bytes = message.to_bytes();
        const byte_view sent = bytes.view();
        Options requested;

        for (size_t offset = 4; offset + 4 <= sent.length(); offset += 4 + sent.be16(offset + 2))
        {
            if (sent.be16(offset) == ORO)
            {
                requested.option(ORO, sent.subview(offset + 4, sent.be16(offset + 2)));
            }
        }

        return requested;
    }

    uint32_t failures_reported = 0;

    void CountFailure(const char *, const char *, const char *, int)
    {
        failures_reported++;
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(Dhcpv6MessageTests)
    {};
#pragma GCC diagnostic pop

    TEST(Dhcpv6MessageTests, ReadsAnAdvertiseAsAServerBuildsIt)
    {
        const dhcpv6_message message = Parsed(byte_view(ADVERTISE));

        CHECK_EQUAL(static_cast<int>(Type::ADVERTISE), static_cast<int>(message.type_));
        CHECK_EQUAL(0x123456U, message.transaction_id_);
        CHECK_TRUE(equal_bytes(message.client_id_.view(), ClientDuid()));
        CHECK_TRUE(equal_bytes(message.server_id_.view(), byte_view(ADVERTISE).subview(22, 14)));
        CHECK_EQUAL(10, message.preference_);
        CHECK_EQUAL(static_cast<int>(Status::SUCCESS), static_cast<int>(message.status_));

        CHECK_TRUE(message.ia_.has_value());
        CHECK_EQUAL(1U, message.ia_->iaid_);
        CHECK_EQUAL(3600U, message.ia_->t1_seconds_);
        CHECK_EQUAL(5760U, message.ia_->t2_seconds_);
        CHECK_EQUAL(static_cast<int>(Status::SUCCESS), static_cast<int>(message.ia_->status_));
        CHECK_TRUE(message.ia_->address_.has_value());
        CHECK_TRUE(message.ia_->address_->ip_address_ == LEASED);
        CHECK_EQUAL(7200U, message.ia_->address_->preferred_seconds_);
        CHECK_EQUAL(10800U, message.ia_->address_->valid_seconds_);

        CHECK_EQUAL(2U, message.dns_servers_.size());
        CHECK_TRUE(message.dns_servers_[0] == FIRST_DNS);
        CHECK_TRUE(message.dns_servers_[1] == SECOND_DNS);
        CHECK_TRUE(message.sol_max_rt_seconds_.has_value());
        CHECK_EQUAL(3600U, *message.sol_max_rt_seconds_);
        CHECK_FALSE(message.inf_max_rt_seconds_.has_value());
        CHECK_FALSE(message.refresh_seconds_.has_value());
    }

    TEST(Dhcpv6MessageTests, ReadsAnInformationReplyAsAServerBuildsIt)
    {
        const dhcpv6_message message = Parsed(byte_view(INFORMATION_REPLY));

        CHECK_EQUAL(static_cast<int>(Type::REPLY), static_cast<int>(message.type_));
        CHECK_EQUAL(0xABCDEFU, message.transaction_id_);
        CHECK_TRUE(equal_bytes(message.client_id_.view(), ClientDuid()));
        CHECK_EQUAL(static_cast<int>(Status::SUCCESS), static_cast<int>(message.status_));
        CHECK_FALSE(message.ia_.has_value());
        CHECK_EQUAL(1U, message.dns_servers_.size());
        CHECK_TRUE(message.dns_servers_[0] == FIRST_DNS);
        CHECK_EQUAL(21600U, *message.refresh_seconds_);
        CHECK_EQUAL(3600U, *message.inf_max_rt_seconds_);
        CHECK_FALSE(message.sol_max_rt_seconds_.has_value());
    }

    TEST(Dhcpv6MessageTests, AMessageOfNoOptionsHasNothingSet)
    {
        const dhcpv6_message message = Parsed(Options(Type::RECONFIGURE).view());

        CHECK_EQUAL(static_cast<int>(Type::RECONFIGURE), static_cast<int>(message.type_));
        CHECK_EQUAL(0U, message.client_id_.length());
        CHECK_EQUAL(0U, message.server_id_.length());
        CHECK_FALSE(message.ia_.has_value());
        CHECK_EQUAL(static_cast<int>(Status::SUCCESS), static_cast<int>(message.status_));
        CHECK_EQUAL(0, message.preference_);
        CHECK_EQUAL(0, message.elapsed_);
        CHECK_TRUE(message.dns_servers_.empty());
        CHECK_FALSE(message.refresh_seconds_.has_value());
    }

    TEST(Dhcpv6MessageTests, AStatusIsReadWhereverItStands)
    {
        const Options no_addresses = Status16(Status::NO_ADDRESSES_AVAILABLE);
        const dhcpv6_message in_message = Parsed(Options(Type::ADVERTISE).option(STATUS_CODE, no_addresses).view());
        const dhcpv6_message in_ia = Parsed(Options(Type::REPLY).option(IA_NA, Ia(1, Options().option(STATUS_CODE, Status16(Status::NO_BINDING)))).view());

        CHECK_EQUAL(static_cast<int>(Status::NO_ADDRESSES_AVAILABLE), static_cast<int>(in_message.status_));
        CHECK_EQUAL(static_cast<int>(Status::SUCCESS), static_cast<int>(in_ia.status_));
        CHECK_EQUAL(static_cast<int>(Status::NO_BINDING), static_cast<int>(in_ia.ia_->status_));
        CHECK_FALSE(in_ia.ia_->address_.has_value());
    }

    TEST(Dhcpv6MessageTests, AnAddressIsGivenUnlessItsOwnStatusIsAFailure)
    {
        const dhcpv6_message failed = Parsed(Options(Type::REPLY).option(IA_NA, Ia(1, Options().option(IAADDR, Address(LEASED, Options().option(STATUS_CODE, Status16(Status::NOT_ON_LINK)))))).view());
        const dhcpv6_message succeeded = Parsed(Options(Type::REPLY).option(IA_NA, Ia(1, Options().option(IAADDR, Address(LEASED, Options().option(STATUS_CODE, Status16(Status::SUCCESS)))))).view());

        CHECK_FALSE(failed.ia_->address_.has_value());
        CHECK_EQUAL(static_cast<int>(Status::SUCCESS), static_cast<int>(failed.ia_->status_));
        CHECK_TRUE(succeeded.ia_->address_.has_value());
        CHECK_TRUE(succeeded.ia_->address_->ip_address_ == LEASED);
    }

    TEST(Dhcpv6MessageTests, OnlyTheFirstIaAndItsFirstAddressAreRead)
    {
        const ipv6_address other(0x2001, 0xDB8, 0, 0, 0, 0, 1, 0x16);
        const dhcpv6_message message = Parsed(Options(Type::REPLY)
                                                  .option(IA_NA, Ia(7, Options().option(IAADDR, Address(LEASED)).option(IAADDR, Address(other))))
                                                  .option(IA_NA, Ia(8, Options().option(IAADDR, Address(other))))
                                                  .view());

        CHECK_EQUAL(7U, message.ia_->iaid_);
        CHECK_TRUE(message.ia_->address_->ip_address_ == LEASED);
    }

    TEST(Dhcpv6MessageTests, TheDnsServersBeyondThoseItKeepsAreLeftOut)
    {
        const minstd::failure_hook_type previous = minstd::set_failure_hook(CountFailure);
        const ipv6_address third(0x2001, 0xDB8, 0, 0, 0, 0, 0, 0x55);

        failures_reported = 0;

        const dhcpv6_message message = Parsed(Options(Type::REPLY).option(DNS_SERVERS, Options().address(FIRST_DNS).address(SECOND_DNS).address(third)).view());

        CHECK_EQUAL(dhcpv6_message::DNS_SERVERS, message.dns_servers_.size());
        CHECK_TRUE(message.dns_servers_[0] == FIRST_DNS);
        CHECK_TRUE(message.dns_servers_[dhcpv6_message::DNS_SERVERS - 1] != third);
        CHECK_EQUAL(0U, failures_reported);

        (void)minstd::set_failure_hook(previous);
    }

    TEST(Dhcpv6MessageTests, AMessageShorterThanItsHeaderIsTooShort)
    {
        CHECK_EQUAL(static_cast<int>(Code::TOO_SHORT), ParseFailure(byte_view()));
        CHECK_EQUAL(static_cast<int>(Code::TOO_SHORT), ParseFailure(byte_view(SOLICIT).first(3)));
        CHECK_TRUE(dhcpv6_message::parse(byte_view(SOLICIT).first(4)).has_value());
    }

    TEST(Dhcpv6MessageTests, AnOptionRunningPastWhatHoldsItIsAnOverrun)
    {
        const Options message = Options(Type::REPLY).option(DNS_SERVERS, Options().address(FIRST_DNS));
        const Options address_overrun = Options(Type::REPLY).option(IA_NA, Options().be32(1).be32(0).be32(0).be16(IAADDR).be16(25).address(LEASED).be32(1).be32(2));

        for (size_t cut = 5; cut < message.view().length(); cut++)
        {
            CHECK_EQUAL(static_cast<int>(Code::OPTION_OVERRUN), ParseFailure(message.view().first(cut)));
        }

        CHECK_EQUAL(static_cast<int>(Code::OPTION_OVERRUN), ParseFailure(address_overrun.view()));
        CHECK_EQUAL(static_cast<int>(Code::OPTION_OVERRUN), ParseFailure(Options(Type::REPLY).be16(DNS_SERVERS).be16(0xFFFF).view()));
    }

    TEST(Dhcpv6MessageTests, AnOptionShorterThanItsFixedFieldsIsBad)
    {
        const byte_view three = byte_view(SOLICIT).first(3);
        const byte_view one = three.first(1);

        CHECK_EQUAL(static_cast<int>(Code::BAD_OPTION), ParseFailure(Options(Type::REPLY).option(IA_NA, Options().be32(1).be32(0)).view()));
        CHECK_EQUAL(static_cast<int>(Code::BAD_OPTION), ParseFailure(Options(Type::REPLY).option(IA_NA, Ia(1, Options().option(IAADDR, Options().address(LEASED).be32(1)))).view()));
        CHECK_EQUAL(static_cast<int>(Code::BAD_OPTION), ParseFailure(Options(Type::REPLY).option(STATUS_CODE, one).view()));
        CHECK_EQUAL(static_cast<int>(Code::BAD_OPTION), ParseFailure(Options(Type::REPLY).option(IA_NA, Ia(1, Options().option(STATUS_CODE, one))).view()));
        CHECK_EQUAL(static_cast<int>(Code::BAD_OPTION), ParseFailure(Options(Type::REPLY).option(IA_NA, Ia(1, Options().option(IAADDR, Address(LEASED, Options().option(STATUS_CODE, one))))).view()));
        CHECK_EQUAL(static_cast<int>(Code::BAD_OPTION), ParseFailure(Options(Type::REPLY).option(PREFERENCE, byte_view()).view()));
        CHECK_EQUAL(static_cast<int>(Code::BAD_OPTION), ParseFailure(Options(Type::REPLY).option(ELAPSED_TIME, one).view()));
        CHECK_EQUAL(static_cast<int>(Code::BAD_OPTION), ParseFailure(Options(Type::REPLY).option(INFORMATION_REFRESH_TIME, three).view()));
        CHECK_EQUAL(static_cast<int>(Code::BAD_OPTION), ParseFailure(Options(Type::REPLY).option(SOL_MAX_RT, three).view()));
        CHECK_EQUAL(static_cast<int>(Code::BAD_OPTION), ParseFailure(Options(Type::REPLY).option(INF_MAX_RT, three).view()));
        CHECK_EQUAL(static_cast<int>(Code::BAD_OPTION), ParseFailure(Options(Type::REPLY).option(DNS_SERVERS, Options().address(FIRST_DNS).be16(0)).view()));
    }

    TEST(Dhcpv6MessageTests, ADuidLongerThanAnyMayBeIsBad)
    {
        const minstd::array<uint8_t, dhcpv6_message::MAX_DUID_SIZE + 1> long_duid{};
        const byte_view longest = byte_view(long_duid).first(dhcpv6_message::MAX_DUID_SIZE);

        CHECK_EQUAL(static_cast<int>(Code::BAD_OPTION), ParseFailure(Options(Type::REPLY).option(CLIENTID, byte_view(long_duid)).view()));
        CHECK_EQUAL(static_cast<int>(Code::BAD_OPTION), ParseFailure(Options(Type::REPLY).option(2, byte_view(long_duid)).view()));
        CHECK_EQUAL(dhcpv6_message::MAX_DUID_SIZE, Parsed(Options(Type::REPLY).option(CLIENTID, longest).view()).client_id_.length());
        CHECK_EQUAL(dhcpv6_message::MAX_DUID_SIZE, Parsed(Options(Type::REPLY).option(2, longest).view()).server_id_.length());
    }

    TEST(Dhcpv6MessageTests, ASolicitIsBuiltAsAnotherClientBuildsIt)
    {
        const dhcpv6_message solicit = {.type_ = Type::SOLICIT,
                                        .transaction_id_ = 0x123456,
                                        .client_id_ = dhcpv6_message::duid(ClientDuid()),
                                        .ia_ = dhcpv6_message::identity_association{.iaid_ = 1}};
        const dhcpv6_message::message_buffer bytes = solicit.to_bytes();

        CHECK_TRUE(equal_bytes(bytes.view(), byte_view(SOLICIT)));
    }

    TEST(Dhcpv6MessageTests, WhatAClientSendsReadsBackAsSent)
    {
        const dhcpv6_message request = {.type_ = Type::REQUEST,
                                        .transaction_id_ = 0xFEDCBA,
                                        .client_id_ = dhcpv6_message::duid(ClientDuid()),
                                        .server_id_ = dhcpv6_message::duid(byte_view(ADVERTISE).subview(22, 14)),
                                        .ia_ = dhcpv6_message::identity_association{.iaid_ = 1,
                                                                                    .t1_seconds_ = 3600,
                                                                                    .t2_seconds_ = 5760,
                                                                                    .address_ = dhcpv6_message::leased_address{.ip_address_ = LEASED,
                                                                                                                               .preferred_seconds_ = 7200,
                                                                                                                               .valid_seconds_ = 10800}},
                                        .elapsed_ = 0xFFFF};
        const dhcpv6_message::message_buffer bytes = request.to_bytes();
        const dhcpv6_message read = Parsed(bytes.view());

        CHECK_EQUAL(static_cast<int>(Type::REQUEST), static_cast<int>(read.type_));
        CHECK_EQUAL(0xFEDCBAU, read.transaction_id_);
        CHECK_TRUE(equal_bytes(read.client_id_.view(), request.client_id_.view()));
        CHECK_TRUE(equal_bytes(read.server_id_.view(), request.server_id_.view()));
        CHECK_EQUAL(1U, read.ia_->iaid_);
        CHECK_EQUAL(3600U, read.ia_->t1_seconds_);
        CHECK_EQUAL(5760U, read.ia_->t2_seconds_);
        CHECK_TRUE(read.ia_->address_->ip_address_ == LEASED);
        CHECK_EQUAL(7200U, read.ia_->address_->preferred_seconds_);
        CHECK_EQUAL(10800U, read.ia_->address_->valid_seconds_);
        CHECK_EQUAL(0xFFFF, read.elapsed_);
    }

    TEST(Dhcpv6MessageTests, TheTransactionIdIsTwentyFourBits)
    {
        const dhcpv6_message message = {.type_ = Type::RENEW, .transaction_id_ = 0xFF123456};
        const dhcpv6_message::message_buffer bytes = message.to_bytes();

        CHECK_EQUAL(static_cast<uint32_t>(Type::RENEW) << 24 | 0x123456U, bytes.view().be32(0));
        CHECK_EQUAL(0x123456U, Parsed(bytes.view()).transaction_id_);
    }

    TEST(Dhcpv6MessageTests, EachTypeAsksForTheOptionsItUses)
    {
        const Options for_information = Options().option(ORO, Options().be16(DNS_SERVERS).be16(INFORMATION_REFRESH_TIME).be16(INF_MAX_RT));
        const Options for_an_address = Options().option(ORO, Options().be16(DNS_SERVERS).be16(SOL_MAX_RT));

        CHECK_TRUE(equal_bytes(Requested({.type_ = Type::INFORMATION_REQUEST}).view(), for_information.view()));

        for (const Type type : {Type::SOLICIT, Type::REQUEST, Type::CONFIRM, Type::RENEW, Type::REBIND})
        {
            CHECK_TRUE(equal_bytes(Requested({.type_ = type}).view(), for_an_address.view()));
        }

        CHECK_TRUE(Requested({.type_ = Type::RELEASE}).view().empty());
        CHECK_TRUE(Requested({.type_ = Type::DECLINE}).view().empty());
    }

    TEST(Dhcpv6MessageTests, EveryResultHasAName)
    {
        for (const Code code : {Code::SUCCESS, Code::TOO_SHORT, Code::OPTION_OVERRUN, Code::BAD_OPTION})
        {
            CHECK_FALSE(dhcpv6_message::to_string(code) == dhcpv6_message::to_string(static_cast<Code>(99)));
        }
    }
    using State = dhcpv6_client::client_state;
    using Event = dhcpv6_client::event;
    using Mode = dhcpv6_client::mode;
    using Access = dhcpv6_client_test_access;

    const mac_address HOST_MAC(0x02, 0x00, 0x00, 0x00, 0x00, 0x01);
    const ipv6_address OTHER_LEASED(0x2001, 0xDB8, 0, 0, 0, 0, 1, 0x16);

    //  Parses what the client sends, as a server would.

    class RecordingSender : public dhcpv6_sender
    {
    public:
        minstd::simple_result send_dhcpv6(byte_view message) override
        {
            const dhcpv6_message::parse_result parsed = dhcpv6_message::parse(message);

            CHECK_TRUE(parsed.has_value());

            if (parsed)
            {
                last_ = *parsed;
            }

            count_++;

            if (refusing_)
            {
                return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
            }

            return {};
        }

        dhcpv6_message last_;
        uint32_t count_ = 0;
        bool refusing_ = false;
    };

    dhcpv6_message::duid Duid(uint8_t last)
    {
        dhcpv6_message::duid duid(byte_view(ADVERTISE).subview(22, 14));
        dhcpv6_message::duid changed;

        changed.append(duid.view().first(13));
        changed.append(last);
        return changed;
    }

    const dhcpv6_message::duid SERVER = Duid(0x56);
    const dhcpv6_message::duid OTHER_SERVER = Duid(0x57);

    int AsInt(State state)
    {
        return static_cast<int>(state);
    }

    int AsInt(Event event)
    {
        return static_cast<int>(event);
    }

    int AsInt(Type type)
    {
        return static_cast<int>(type);
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(Dhcpv6ClientTests)
    {
        const secure_random random{test_key(), secure_random::purpose::LOCAL_NETWORK};
        dhcpv6_client client;
        RecordingSender sender;

        //  An answer to the last message sent, from SERVER, giving 'address' for 7200 and 10800 seconds with a T1 of
        //      3600 and a T2 of 5760.

        dhcpv6_message Answer(Type type, const ipv6_address &address = LEASED)
        {
            return {.type_ = type,
                    .transaction_id_ = sender.last_.transaction_id_,
                    .client_id_ = sender.last_.client_id_,
                    .server_id_ = SERVER,
                    .ia_ = dhcpv6_message::identity_association{.iaid_ = dhcpv6_client::IAID,
                                                                .t1_seconds_ = 3600,
                                                                .t2_seconds_ = 5760,
                                                                .address_ = dhcpv6_message::leased_address{.ip_address_ = address,
                                                                                                           .preferred_seconds_ = 7200,
                                                                                                           .valid_seconds_ = 10800}}};
        }

        //  An answer that gives no address, with 'status'.

        dhcpv6_message Failed(Type type, Status status)
        {
            dhcpv6_message answer = Answer(type);

            answer.ia_.reset();
            answer.status_ = status;
            return answer;
        }

        //  Polls at each deadline until a message is sent; when it was.

        stack_time NextSent()
        {
            const uint32_t before = sender.count_;
            stack_time at = client.next_deadline();

            for (uint32_t polls = 0; (sender.count_ == before) && (polls < 100); polls++)
            {
                at = client.next_deadline();
                client.poll(at, sender);
            }

            CHECK(sender.count_ > before);
            return at;
        }

        //  Started at 0, following 'mode': when its first message went.

        stack_time Started(Mode mode)
        {
            client.start(HOST_MAC, random);
            client.follow(mode, At(0));

            const stack_time sent = NextSent();

            CHECK(sent <= At(0) + Access::MAX_FIRST_DELAY);
            return sent;
        }

        //  BOUND, LEASED by SERVER's reply as 'change' leaves it; when.

        template <typename Change>
        stack_time Leased(Change change)
        {
            const stack_time at = Started(Mode::MANAGED);
            dhcpv6_message advertise = Answer(Type::ADVERTISE);

            advertise.preference_ = UINT8_MAX;
            client.input(advertise, at, sender);
            CHECK_EQUAL(AsInt(Type::REQUEST), AsInt(sender.last_.type_));

            dhcpv6_message reply = Answer(Type::REPLY);

            change(reply);
            CHECK_EQUAL(AsInt(Event::LEASED), AsInt(client.input(reply, at, sender)));
            return at;
        }

        stack_time Leased()
        {
            return Leased([](dhcpv6_message &) {});
        }

        //  Polls at each deadline up to 'until' until something happens; what, and when.

        Event Polled(stack_time until, stack_time &when)
        {
            for (stack_time at = client.next_deadline(); at <= until; at = client.next_deadline())
            {
                const Event event = client.poll(at, sender);

                when = at;

                if (event != Event::NONE)
                {
                    return event;
                }
            }

            return Event::NONE;
        }
    };
#pragma GCC diagnostic pop


    TEST(Dhcpv6ClientTests, AStartedClientDoesNothingUntilARouterAsks)
    {
        client.start(HOST_MAC, random);
        client.follow(Mode::NONE, At(0));

        CHECK_EQUAL(AsInt(State::IDLE), AsInt(client.state()));
        CHECK_TRUE(client.next_deadline() == NO_DEADLINE);
        CHECK_EQUAL(AsInt(Event::NONE), AsInt(client.poll(At(100000), sender)));
        client.link_up(At(100000));
        CHECK_EQUAL(AsInt(State::IDLE), AsInt(client.state()));
        CHECK_EQUAL(0U, sender.count_);
    }

    TEST(Dhcpv6ClientTests, AStoppedClientFollowsNoRouter)
    {
        client.follow(Mode::MANAGED, At(0));
        client.link_up(At(0));

        CHECK_EQUAL(AsInt(State::STOPPED), AsInt(client.state()));
        CHECK_TRUE(client.next_deadline() == NO_DEADLINE);
    }

    TEST(Dhcpv6ClientTests, ManagedSolicitsWithinASecondAsItself)
    {
        const minstd::array<uint8_t, 10> duid_ll = {0x00, 0x03, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01};

        client.start(HOST_MAC, random);
        client.follow(Mode::MANAGED, At(0));

        const stack_time first = client.next_deadline();

        CHECK(first <= At(0) + Access::MAX_FIRST_DELAY);
        CHECK_EQUAL(AsInt(State::SOLICITING), AsInt(client.state()));

        if (first > At(0))
        {
            client.poll(first - milliseconds(1), sender);
            CHECK_EQUAL(0U, sender.count_);
        }

        client.poll(first, sender);

        CHECK_EQUAL(1U, sender.count_);
        CHECK_EQUAL(AsInt(Type::SOLICIT), AsInt(sender.last_.type_));
        CHECK_TRUE(equal_bytes(sender.last_.client_id_.view(), byte_view(duid_ll)));
        CHECK_EQUAL(0U, sender.last_.server_id_.length());
        CHECK_EQUAL(dhcpv6_client::IAID, sender.last_.ia_->iaid_);
        CHECK_FALSE(sender.last_.ia_->address_.has_value());
        CHECK_EQUAL(0, sender.last_.elapsed_);
    }

    TEST(Dhcpv6ClientTests, TheFirstSolicitWaitsARandomPartOfASecondAndItsFirstRetryOnlyLonger)
    {
        bool waited = false;

        for (uint8_t seed = 1; seed <= 16; seed++)
        {
            const secure_random seeded{test_key(seed), secure_random::purpose::LOCAL_NETWORK};
            dhcpv6_client fresh;

            fresh.start(HOST_MAC, seeded);
            fresh.follow(Mode::MANAGED, At(0));

            const stack_time first = fresh.next_deadline();

            CHECK(first <= At(0) + Access::MAX_FIRST_DELAY);
            waited = waited || (first > At(0));
            fresh.poll(first, sender);

            const milliseconds retry = fresh.next_deadline() - first;

            CHECK(retry > milliseconds(1000));
            CHECK(retry <= milliseconds(1100));
        }

        CHECK_TRUE(waited);
        CHECK_EQUAL(16U, sender.count_);
    }

    TEST(Dhcpv6ClientTests, OtherConfigurationAsksOnlyForInformation)
    {
        Started(Mode::OTHER_CONFIGURATION);

        CHECK_EQUAL(AsInt(State::INFORMING), AsInt(client.state()));
        CHECK_EQUAL(AsInt(Type::INFORMATION_REQUEST), AsInt(sender.last_.type_));
        CHECK_FALSE(sender.last_.ia_.has_value());
        CHECK_EQUAL(0U, sender.last_.server_id_.length());
    }

    TEST(Dhcpv6ClientTests, TheFirstSolicitsAnswersAreCollectedAndTheMostPreferredTaken)
    {
        const stack_time at = Started(Mode::MANAGED);
        dhcpv6_message low = Answer(Type::ADVERTISE);
        dhcpv6_message high = Answer(Type::ADVERTISE, OTHER_LEASED);
        dhcpv6_message equal = Answer(Type::ADVERTISE);

        low.preference_ = 5;
        high.preference_ = 7;
        high.server_id_ = OTHER_SERVER;
        equal.preference_ = 7;

        client.input(low, at, sender);
        client.input(high, at, sender);
        client.input(equal, at, sender);

        CHECK_EQUAL(1U, sender.count_);

        const stack_time requested = NextSent();

        CHECK(requested > at + milliseconds(1000));
        CHECK(requested <= at + milliseconds(1100));
        CHECK_EQUAL(AsInt(Type::REQUEST), AsInt(sender.last_.type_));
        CHECK_TRUE(equal_bytes(sender.last_.server_id_.view(), OTHER_SERVER.view()));
        CHECK_TRUE(sender.last_.ia_->address_->ip_address_ == OTHER_LEASED);
        CHECK_EQUAL(0, sender.last_.elapsed_);
        CHECK_EQUAL(AsInt(State::REQUESTING), AsInt(client.state()));
    }

    TEST(Dhcpv6ClientTests, AnAdvertiseOfTheHighestPreferenceIsTakenAtOnce)
    {
        const stack_time at = Started(Mode::MANAGED);
        dhcpv6_message highest = Answer(Type::ADVERTISE);

        highest.preference_ = UINT8_MAX;
        client.input(highest, at, sender);

        CHECK_EQUAL(2U, sender.count_);
        CHECK_EQUAL(AsInt(Type::REQUEST), AsInt(sender.last_.type_));
    }

    TEST(Dhcpv6ClientTests, AfterTheFirstWaitTheFirstAdvertiseIsTaken)
    {
        Started(Mode::MANAGED);

        const stack_time again = NextSent();

        CHECK_EQUAL(AsInt(Type::SOLICIT), AsInt(sender.last_.type_));
        client.input(Answer(Type::ADVERTISE), again, sender);
        CHECK_EQUAL(AsInt(Type::REQUEST), AsInt(sender.last_.type_));
    }

    TEST(Dhcpv6ClientTests, AnAdvertiseWithNoAddressToHaveIsPassedOver)
    {
        const stack_time at = Started(Mode::MANAGED);
        const auto with = [&](auto change)
        {
            dhcpv6_message advertise = Answer(Type::ADVERTISE);

            change(advertise);
            return advertise;
        };
        const dhcpv6_message passed_over[] = {
            Failed(Type::ADVERTISE, Status::NO_ADDRESSES_AVAILABLE),
            with([](dhcpv6_message &m) { m.status_ = Status::NO_ADDRESSES_AVAILABLE; }),
            with([](dhcpv6_message &m) { m.ia_->status_ = Status::NO_ADDRESSES_AVAILABLE; }),
            with([](dhcpv6_message &m) { m.ia_->address_.reset(); }),
            with([](dhcpv6_message &m) { m.ia_->iaid_ = dhcpv6_client::IAID + 1; }),
            with([](dhcpv6_message &m) { m.ia_->address_->ip_address_ = ipv6_address(0xFE80, 0, 0, 0, 0, 0, 0, 0x15); }),
            with([](dhcpv6_message &m) { m.ia_->address_->ip_address_ = DHCPV6_SERVERS; }),
            with([](dhcpv6_message &m) { m.ia_->address_->ip_address_ = ipv6_address(); }),
            with([](dhcpv6_message &m) { m.ia_->address_->valid_seconds_ = 0; }),
            with([](dhcpv6_message &m) { m.ia_->address_->preferred_seconds_ = 10801; }),
            with([](dhcpv6_message &m) { m.ia_->t1_seconds_ = 5761; }),
        };

        for (const dhcpv6_message &advertise : passed_over)
        {
            dhcpv6_message highest = advertise;

            highest.preference_ = UINT8_MAX;
            CHECK_EQUAL(AsInt(Event::NONE), AsInt(client.input(highest, at, sender)));
        }

        CHECK_EQUAL(sizeof(passed_over) / sizeof(passed_over[0]), client.counts().ignored_);
        NextSent();
        CHECK_EQUAL(AsInt(Type::SOLICIT), AsInt(sender.last_.type_));
    }

    TEST(Dhcpv6ClientTests, TheEdgesOfAUsableAddressAreTaken)
    {
        Leased([](dhcpv6_message &m)
               {
                   m.ia_->address_->preferred_seconds_ = 10800;
                   m.ia_->t1_seconds_ = 5760;
               });

        CHECK_TRUE(client.current_lease().ip_address_ == LEASED);
    }

    TEST(Dhcpv6ClientTests, AnswersForAnotherClientOrTransactionAreIgnored)
    {
        const stack_time at = Started(Mode::MANAGED);
        const auto with = [&](auto change)
        {
            dhcpv6_message advertise = Answer(Type::ADVERTISE);

            advertise.preference_ = UINT8_MAX;
            change(advertise);
            return advertise;
        };
        const dhcpv6_message ignored[] = {
            with([](dhcpv6_message &m) { m.transaction_id_ ^= 1; }),
            with([](dhcpv6_message &m) { m.client_id_ = SERVER; }),
            with([](dhcpv6_message &m) { m.client_id_ = dhcpv6_message::duid(); }),
            with([](dhcpv6_message &m) { m.server_id_ = dhcpv6_message::duid(); }),
            with([](dhcpv6_message &m) { m.type_ = Type::REPLY; }),
            with([](dhcpv6_message &m) { m.type_ = Type::RECONFIGURE; }),
        };

        for (const dhcpv6_message &answer : ignored)
        {
            CHECK_EQUAL(AsInt(Event::NONE), AsInt(client.input(answer, at, sender)));
            CHECK_EQUAL(AsInt(State::SOLICITING), AsInt(client.state()));
        }

        CHECK_EQUAL(sizeof(ignored) / sizeof(ignored[0]), client.counts().ignored_);
        CHECK_EQUAL(1U, sender.count_);
    }

    TEST(Dhcpv6ClientTests, AnAdvertiseIsHeardOnlyWhileSoliciting)
    {
        const stack_time at = Started(Mode::MANAGED);
        dhcpv6_message advertise = Answer(Type::ADVERTISE);

        advertise.preference_ = UINT8_MAX;
        client.input(advertise, at, sender);
        CHECK_EQUAL(AsInt(Type::REQUEST), AsInt(sender.last_.type_));

        dhcpv6_message late = Answer(Type::ADVERTISE);

        late.preference_ = UINT8_MAX;
        CHECK_EQUAL(AsInt(Event::NONE), AsInt(client.input(late, at, sender)));
        CHECK_EQUAL(AsInt(State::REQUESTING), AsInt(client.state()));
        CHECK_EQUAL(1U, client.counts().ignored_);
        CHECK_EQUAL(2U, sender.count_);
    }

    TEST(Dhcpv6ClientTests, NothingIsAnsweredBeforeTheFirstMessage)
    {
        client.start(HOST_MAC, random);
        client.follow(Mode::MANAGED, At(0));

        dhcpv6_message advertise = Answer(Type::ADVERTISE);

        advertise.client_id_ = dhcpv6_message::duid(byte_view(SOLICIT).subview(8, 10));
        advertise.preference_ = UINT8_MAX;
        client.input(advertise, At(0), sender);

        CHECK_EQUAL(0U, sender.count_);
        CHECK_EQUAL(1U, client.counts().ignored_);
    }

    TEST(Dhcpv6ClientTests, AReplyToTheRequestLeasesTheAddressForTheTimesItGives)
    {
        const stack_time at = Started(Mode::MANAGED);
        dhcpv6_message advertise = Answer(Type::ADVERTISE);

        advertise.preference_ = UINT8_MAX;
        client.input(advertise, at, sender);

        const stack_time replied = at + milliseconds(300);

        CHECK_EQUAL(AsInt(Event::LEASED), AsInt(client.input(Answer(Type::REPLY), replied, sender)));
        CHECK_EQUAL(AsInt(State::BOUND), AsInt(client.state()));
        CHECK_TRUE(client.has_lease());
        CHECK_TRUE(client.current_lease().ip_address_ == LEASED);
        CHECK_TRUE(equal_bytes(client.current_lease().server_.view(), SERVER.view()));
        CHECK_EQUAL(replied + seconds(3600), client.current_lease().renew_);
        CHECK_EQUAL(replied + seconds(5760), client.current_lease().rebind_);
        CHECK_EQUAL(replied + seconds(7200), client.current_lease().preferred_until_);
        CHECK_EQUAL(replied + seconds(10800), client.current_lease().valid_until_);
        CHECK_EQUAL(replied + seconds(3600), client.next_deadline());
        CHECK_EQUAL(1U, client.counts().leases_);
        CHECK_EQUAL(2U, client.counts().sent_);
    }

    TEST(Dhcpv6ClientTests, TimesLeftToTheClientArePartsOfThePreferredLifetime)
    {
        const stack_time at = Leased([](dhcpv6_message &m)
                                     {
                                         m.ia_->t1_seconds_ = 0;
                                         m.ia_->t2_seconds_ = 0;
                                     });

        CHECK_EQUAL(at + seconds(3600), client.current_lease().renew_);
        CHECK_EQUAL(at + seconds(5760), client.current_lease().rebind_);
    }

    TEST(Dhcpv6ClientTests, InfiniteTimesNeverCome)
    {
        Leased([](dhcpv6_message &m)
               {
                   m.ia_->t1_seconds_ = 0;
                   m.ia_->t2_seconds_ = 0;
                   m.ia_->address_->preferred_seconds_ = dhcpv6_message::INFINITY;
                   m.ia_->address_->valid_seconds_ = dhcpv6_message::INFINITY;
               });

        CHECK_TRUE(client.current_lease().renew_ == NO_DEADLINE);
        CHECK_TRUE(client.current_lease().rebind_ == NO_DEADLINE);
        CHECK_TRUE(client.current_lease().preferred_until_ == NO_DEADLINE);
        CHECK_TRUE(client.current_lease().valid_until_ == NO_DEADLINE);
        CHECK_TRUE(client.next_deadline() == NO_DEADLINE);
    }

    TEST(Dhcpv6ClientTests, ARequestUnansweredTenTimesSolicitsAgain)
    {
        const stack_time at = Started(Mode::MANAGED);
        dhcpv6_message advertise = Answer(Type::ADVERTISE);

        advertise.preference_ = UINT8_MAX;
        client.input(advertise, at, sender);

        uint32_t requests = 1;

        while (AsInt(Type::SOLICIT) != AsInt(sender.last_.type_))
        {
            NextSent();
            requests += (sender.last_.type_ == Type::REQUEST) ? 1 : 0;
            CHECK(requests <= 10);
        }

        CHECK_EQUAL(10U, requests);
        CHECK_EQUAL(AsInt(State::SOLICITING), AsInt(client.state()));
    }

    TEST(Dhcpv6ClientTests, ARequestAnsweredWithNoAddressesSolicitsAgain)
    {
        for (const bool in_ia : {false, true})
        {
            const stack_time at = Started(Mode::MANAGED);
            dhcpv6_message advertise = Answer(Type::ADVERTISE);

            advertise.preference_ = UINT8_MAX;
            client.input(advertise, at, sender);

            dhcpv6_message reply = Failed(Type::REPLY, Status::NO_ADDRESSES_AVAILABLE);

            if (in_ia)
            {
                reply = Answer(Type::REPLY);
                reply.ia_->address_.reset();
                reply.ia_->status_ = Status::NO_ADDRESSES_AVAILABLE;
            }

            CHECK_EQUAL(AsInt(Event::NONE), AsInt(client.input(reply, at, sender)));
            CHECK_EQUAL(AsInt(State::SOLICITING), AsInt(client.state()));
            CHECK_EQUAL(at, client.next_deadline());
        }
    }

    TEST(Dhcpv6ClientTests, AnotherFailureOfARequestIsIgnored)
    {
        const stack_time at = Started(Mode::MANAGED);
        dhcpv6_message advertise = Answer(Type::ADVERTISE);

        advertise.preference_ = UINT8_MAX;
        client.input(advertise, at, sender);

        CHECK_EQUAL(AsInt(Event::NONE), AsInt(client.input(Failed(Type::REPLY, Status::UNSPECIFIED_FAILURE), at, sender)));
        CHECK_EQUAL(AsInt(State::REQUESTING), AsInt(client.state()));
        CHECK_EQUAL(1U, client.counts().ignored_);
    }

    TEST(Dhcpv6ClientTests, ItRenewsAtT1WithItsServerAndRebindsAtT2WithAny)
    {
        const stack_time bound = Leased();

        client.poll(bound + seconds(3600) - milliseconds(1), sender);
        CHECK_EQUAL(AsInt(State::BOUND), AsInt(client.state()));

        const stack_time renewing = NextSent();

        CHECK_EQUAL(bound + seconds(3600), renewing);
        CHECK_EQUAL(AsInt(State::RENEWING), AsInt(client.state()));
        CHECK_EQUAL(AsInt(Type::RENEW), AsInt(sender.last_.type_));
        CHECK_TRUE(equal_bytes(sender.last_.server_id_.view(), SERVER.view()));
        CHECK_TRUE(sender.last_.ia_->address_->ip_address_ == LEASED);
        CHECK_EQUAL(0, sender.last_.elapsed_);

        stack_time when;

        CHECK_EQUAL(AsInt(Event::NONE), AsInt(Polled(bound + seconds(5760) - milliseconds(1), when)));
        CHECK_EQUAL(AsInt(Type::RENEW), AsInt(sender.last_.type_));

        const stack_time rebinding = NextSent();

        CHECK_EQUAL(bound + seconds(5760), rebinding);
        CHECK_EQUAL(AsInt(State::REBINDING), AsInt(client.state()));
        CHECK_EQUAL(AsInt(Type::REBIND), AsInt(sender.last_.type_));
        CHECK_EQUAL(0U, sender.last_.server_id_.length());
        CHECK_TRUE(sender.last_.ia_->address_->ip_address_ == LEASED);

        dhcpv6_message reply = Answer(Type::REPLY);

        reply.server_id_ = OTHER_SERVER;
        CHECK_EQUAL(AsInt(Event::RENEWED), AsInt(client.input(reply, rebinding, sender)));
        CHECK_EQUAL(AsInt(State::BOUND), AsInt(client.state()));
        CHECK_TRUE(equal_bytes(client.current_lease().server_.view(), OTHER_SERVER.view()));
        CHECK_EQUAL(rebinding + seconds(3600), client.current_lease().renew_);
        CHECK_EQUAL(rebinding + seconds(10800), client.current_lease().valid_until_);
        CHECK_EQUAL(1U, client.counts().renewals_);
    }

    TEST(Dhcpv6ClientTests, AReplyToARenewalRenewsTheLease)
    {
        const stack_time bound = Leased();
        const stack_time renewing = (client.poll(bound + seconds(3600), sender), bound + seconds(3600));

        CHECK_EQUAL(AsInt(Event::RENEWED), AsInt(client.input(Answer(Type::REPLY), renewing + seconds(1), sender)));
        CHECK_EQUAL(AsInt(State::BOUND), AsInt(client.state()));
        CHECK_EQUAL(renewing + seconds(1) + seconds(3600), client.current_lease().renew_);
    }

    TEST(Dhcpv6ClientTests, ALeaseRenewedAfterT2IsRebound)
    {
        const stack_time bound = Leased();

        client.poll(bound + seconds(5760), sender);

        CHECK_EQUAL(AsInt(State::REBINDING), AsInt(client.state()));
        CHECK_EQUAL(AsInt(Type::REBIND), AsInt(sender.last_.type_));
    }

    TEST(Dhcpv6ClientTests, RenewalsAreSentAfterTenSecondsThenEachTwiceTheLast)
    {
        const stack_time bound = Leased();
        stack_time previous = NextSent();
        int64_t wait = 0;

        for (int i = 0; i < 5; i++)
        {
            const stack_time next = NextSent();
            const int64_t waited = (next - previous).count();

            CHECK_EQUAL(AsInt(Type::RENEW), AsInt(sender.last_.type_));
            CHECK(waited >= ((i == 0) ? 9000 : 2 * wait - wait / 10));
            CHECK(waited <= ((i == 0) ? 11000 : 2 * wait + wait / 10));
            wait = waited;
            previous = next;
        }

        CHECK(previous < bound + seconds(5760));
    }

    TEST(Dhcpv6ClientTests, ALeaseNotRenewedIsLostWhenItsValidLifetimeEnds)
    {
        const stack_time bound = Leased();
        stack_time when;

        CHECK_EQUAL(AsInt(Event::NONE), AsInt(Polled(bound + seconds(10800) - milliseconds(1), when)));
        CHECK_TRUE(client.has_lease());
        CHECK_EQUAL(AsInt(Event::LOST), AsInt(Polled(bound + seconds(10800), when)));
        CHECK_EQUAL(bound + seconds(10800), when);
        CHECK_FALSE(client.has_lease());
        CHECK_EQUAL(AsInt(State::SOLICITING), AsInt(client.state()));
        CHECK_EQUAL(1U, client.counts().losses_);
        NextSent();
        CHECK_EQUAL(AsInt(Type::SOLICIT), AsInt(sender.last_.type_));
    }

    TEST(Dhcpv6ClientTests, ARenewalThatMovesTheAddressIsANewLease)
    {
        const stack_time bound = Leased();

        client.poll(bound + seconds(3600), sender);

        CHECK_EQUAL(AsInt(Event::LEASED), AsInt(client.input(Answer(Type::REPLY, OTHER_LEASED), bound + seconds(3600), sender)));
        CHECK_TRUE(client.current_lease().ip_address_ == OTHER_LEASED);
        CHECK_EQUAL(2U, client.counts().leases_);
    }

    TEST(Dhcpv6ClientTests, ARenewalThatGivesTheAddressNoTimeTakesItAway)
    {
        const stack_time bound = Leased();

        client.poll(bound + seconds(3600), sender);

        dhcpv6_message other = Answer(Type::REPLY, OTHER_LEASED);
        dhcpv6_message unusable = Answer(Type::REPLY);
        dhcpv6_message none = Answer(Type::REPLY);

        other.ia_->address_->valid_seconds_ = 0;
        unusable.ia_->address_->preferred_seconds_ = unusable.ia_->address_->valid_seconds_ + 1;
        none.ia_->address_->valid_seconds_ = 0;
        CHECK_EQUAL(AsInt(Event::NONE), AsInt(client.input(other, bound + seconds(3600), sender)));
        CHECK_EQUAL(AsInt(Event::NONE), AsInt(client.input(unusable, bound + seconds(3600), sender)));
        CHECK_TRUE(client.has_lease());
        CHECK_EQUAL(AsInt(Event::LOST), AsInt(client.input(none, bound + seconds(3600), sender)));
        CHECK_FALSE(client.has_lease());
        CHECK_EQUAL(AsInt(State::SOLICITING), AsInt(client.state()));
    }

    TEST(Dhcpv6ClientTests, AServerThatForgotTheLeaseIsAskedForItAgain)
    {
        const stack_time bound = Leased();
        const stack_time renewing = bound + seconds(3600);

        client.poll(renewing, sender);

        dhcpv6_message forgot = Answer(Type::REPLY);

        forgot.ia_->address_.reset();
        forgot.ia_->status_ = Status::NO_BINDING;
        CHECK_EQUAL(AsInt(Event::NONE), AsInt(client.input(forgot, renewing, sender)));
        CHECK_EQUAL(AsInt(State::REQUESTING), AsInt(client.state()));
        CHECK_TRUE(client.has_lease());

        NextSent();
        CHECK_EQUAL(AsInt(Type::REQUEST), AsInt(sender.last_.type_));
        CHECK_TRUE(equal_bytes(sender.last_.server_id_.view(), SERVER.view()));
        CHECK_TRUE(sender.last_.ia_->address_->ip_address_ == LEASED);
        CHECK_EQUAL(AsInt(Event::RENEWED), AsInt(client.input(Answer(Type::REPLY), renewing, sender)));
    }

    TEST(Dhcpv6ClientTests, AFailedRenewalIsTriedAgain)
    {
        const stack_time bound = Leased();

        client.poll(bound + seconds(3600), sender);

        CHECK_EQUAL(AsInt(Event::NONE), AsInt(client.input(Failed(Type::REPLY, Status::UNSPECIFIED_FAILURE), bound + seconds(3600), sender)));
        CHECK_EQUAL(AsInt(State::RENEWING), AsInt(client.state()));
        CHECK_TRUE(client.has_lease());
        NextSent();
        CHECK_EQUAL(AsInt(Type::RENEW), AsInt(sender.last_.type_));
    }

    TEST(Dhcpv6ClientTests, RetransmissionsDoubleWithinATenthUpToTheMaximum)
    {
        stack_time previous = Started(Mode::MANAGED);
        int64_t wait = 0;

        for (int i = 0; i < 20; i++)
        {
            const stack_time next = NextSent();
            const int64_t waited = (next - previous).count();

            if (i == 0)
            {
                CHECK(waited > 1000);
                CHECK(waited <= 1100);
            }
            else if (2 * wait * 9 / 10 < Access::DEFAULT_MAX_RETRY.count() * 9 / 10)
            {
                CHECK(waited >= 2 * wait - wait / 10 - 1);
                CHECK(waited <= 2 * wait + wait / 10 + 1);
            }

            CHECK(waited <= Access::DEFAULT_MAX_RETRY.count() * 11 / 10);
            wait = waited;
            previous = next;
        }

        CHECK(wait >= Access::DEFAULT_MAX_RETRY.count() * 9 / 10);
    }

    TEST(Dhcpv6ClientTests, TheElapsedTimeCountsFromTheFirstMessageInHundredths)
    {
        const stack_time first = Started(Mode::MANAGED);
        const stack_time second = NextSent();

        CHECK_EQUAL((second - first).count() / 10, sender.last_.elapsed_);

        for (int i = 0; i < 10; i++)
        {
            NextSent();
        }

        CHECK_EQUAL(0xFFFF, sender.last_.elapsed_);
    }

    TEST(Dhcpv6ClientTests, AServersMaximumWaitIsTakenWithinItsLimits)
    {
        for (const uint32_t given : {59U, 86401U, 60U})
        {
            const stack_time at = Started(Mode::MANAGED);
            dhcpv6_message advertise = Failed(Type::ADVERTISE, Status::NO_ADDRESSES_AVAILABLE);

            advertise.sol_max_rt_seconds_ = given;
            client.input(advertise, at, sender);

            stack_time previous = at;
            int64_t longest = 0;

            for (int i = 0; i < 12; i++)
            {
                const stack_time next = NextSent();

                longest = minstd::max(longest, (next - previous).count());
                previous = next;
            }

            if (given == 60)
            {
                CHECK(longest <= 66000);
                CHECK(longest >= 54000);
            }
            else
            {
                CHECK(longest > 66000);
            }
        }
    }

    TEST(Dhcpv6ClientTests, AnInformationServersMaximumWaitIsItsOwn)
    {
        const stack_time at = Started(Mode::OTHER_CONFIGURATION);
        dhcpv6_message reply = Failed(Type::REPLY, Status::UNSPECIFIED_FAILURE);

        reply.inf_max_rt_seconds_ = 60;
        reply.sol_max_rt_seconds_ = 86400;
        client.input(reply, at, sender);

        stack_time previous = at;
        int64_t longest = 0;

        for (int i = 0; i < 12; i++)
        {
            const stack_time next = NextSent();

            longest = minstd::max(longest, (next - previous).count());
            previous = next;
        }

        CHECK(longest <= 66000);
    }

    TEST(Dhcpv6ClientTests, ALeaseIsConfirmedWhenTheLinkComesUp)
    {
        const stack_time bound = Leased([](dhcpv6_message &m) { m.dns_servers_.push_back(FIRST_DNS); });
        const stack_time up = bound + seconds(100);

        client.link_up(up);

        CHECK_EQUAL(AsInt(State::CONFIRMING), AsInt(client.state()));
        CHECK_TRUE(client.has_lease());

        const stack_time confirming = NextSent();

        CHECK(confirming <= up + Access::MAX_FIRST_DELAY);
        CHECK_EQUAL(AsInt(Type::CONFIRM), AsInt(sender.last_.type_));
        CHECK_EQUAL(0U, sender.last_.server_id_.length());
        CHECK_TRUE(sender.last_.ia_->address_->ip_address_ == LEASED);

        dhcpv6_message confirmed = Failed(Type::REPLY, Status::SUCCESS);

        confirmed.dns_servers_.push_back(SECOND_DNS);
        CHECK_EQUAL(AsInt(Event::LEASED), AsInt(client.input(confirmed, confirming, sender)));
        CHECK_EQUAL(AsInt(State::BOUND), AsInt(client.state()));
        CHECK_EQUAL(bound + seconds(3600), client.current_lease().renew_);
        CHECK_TRUE(client.learned_dns_servers()[0] == SECOND_DNS);
    }

    TEST(Dhcpv6ClientTests, ALeaseNotForThisLinkIsLostAndAnotherSolicited)
    {
        const stack_time bound = Leased();

        client.link_up(bound);

        const stack_time confirming = NextSent();

        CHECK_EQUAL(AsInt(Event::NONE), AsInt(client.input(Failed(Type::REPLY, Status::UNSPECIFIED_FAILURE), confirming, sender)));
        CHECK_EQUAL(AsInt(State::CONFIRMING), AsInt(client.state()));
        CHECK_EQUAL(AsInt(Event::LOST), AsInt(client.input(Failed(Type::REPLY, Status::NOT_ON_LINK), confirming, sender)));
        CHECK_FALSE(client.has_lease());
        CHECK_EQUAL(AsInt(State::SOLICITING), AsInt(client.state()));
    }

    TEST(Dhcpv6ClientTests, AConfirmationNoServerAnswersKeepsTheLeaseAfterTenSeconds)
    {
        const stack_time bound = Leased();

        client.link_up(bound);

        const stack_time first = NextSent();
        stack_time when;

        CHECK_EQUAL(AsInt(Event::LEASED), AsInt(Polled(first + seconds(10), when)));
        CHECK_EQUAL(first + seconds(10), when);
        CHECK_EQUAL(AsInt(State::BOUND), AsInt(client.state()));
        CHECK(sender.count_ >= 4);
        CHECK_TRUE(client.current_lease().ip_address_ == LEASED);
    }

    TEST(Dhcpv6ClientTests, ALeaseThatEndsWhileItIsConfirmedIsLost)
    {
        const stack_time bound = Leased([](dhcpv6_message &m) { m.ia_->address_->valid_seconds_ = 7200; });
        const stack_time up = bound + seconds(7195);
        stack_time when;

        client.link_up(up);

        CHECK_EQUAL(AsInt(Event::LOST), AsInt(Polled(up + seconds(10), when)));
        CHECK_EQUAL(bound + seconds(7200), when);
    }

    TEST(Dhcpv6ClientTests, TheLinkComingUpWithoutALeaseStartsOver)
    {
        const stack_time at = Started(Mode::MANAGED);
        dhcpv6_message advertise = Answer(Type::ADVERTISE);

        advertise.preference_ = UINT8_MAX;
        client.input(advertise, at, sender);
        client.link_up(at + seconds(1));

        CHECK_EQUAL(AsInt(State::SOLICITING), AsInt(client.state()));
        CHECK(client.next_deadline() <= at + seconds(1) + Access::MAX_FIRST_DELAY);
        NextSent();
        CHECK_EQUAL(AsInt(Type::SOLICIT), AsInt(sender.last_.type_));
        CHECK_EQUAL(0, sender.last_.elapsed_);

        const stack_time informing = Started(Mode::OTHER_CONFIGURATION);

        client.input(Answer(Type::REPLY), informing, sender);
        CHECK_EQUAL(AsInt(State::INFORMED), AsInt(client.state()));
        client.link_up(informing);
        CHECK_EQUAL(AsInt(State::INFORMING), AsInt(client.state()));
    }

    TEST(Dhcpv6ClientTests, AnAddressAnotherHostHasIsDeclinedThenAnotherSolicited)
    {
        const stack_time bound = Leased();

        CHECK_EQUAL(AsInt(Event::LOST), AsInt(client.declined(bound)));
        CHECK_FALSE(client.has_lease());
        CHECK_EQUAL(AsInt(State::DECLINING), AsInt(client.state()));
        CHECK_EQUAL(1U, client.counts().declines_);
        CHECK_EQUAL(bound, client.next_deadline());

        NextSent();
        CHECK_EQUAL(AsInt(Type::DECLINE), AsInt(sender.last_.type_));
        CHECK_TRUE(equal_bytes(sender.last_.server_id_.view(), SERVER.view()));
        CHECK_TRUE(sender.last_.ia_->address_->ip_address_ == LEASED);

        CHECK_EQUAL(AsInt(Event::NONE), AsInt(client.input(Failed(Type::REPLY, Status::SUCCESS), bound, sender)));
        CHECK_EQUAL(AsInt(State::SOLICITING), AsInt(client.state()));
        CHECK_EQUAL(AsInt(Event::NONE), AsInt(client.declined(bound)));
    }

    TEST(Dhcpv6ClientTests, ADeclineUnansweredFiveTimesSolicitsAnyway)
    {
        client.declined(Leased());

        uint32_t declines = 0;

        while (AsInt(Type::SOLICIT) != AsInt(sender.last_.type_))
        {
            NextSent();
            declines += (sender.last_.type_ == Type::DECLINE) ? 1 : 0;
            CHECK(declines <= 5);
        }

        CHECK_EQUAL(5U, declines);
    }

    TEST(Dhcpv6ClientTests, InformationIsRefreshedWhenTheServerSays)
    {
        for (const uint32_t given : {21600U, 599U, 0U})
        {
            const stack_time at = Started(Mode::OTHER_CONFIGURATION);
            dhcpv6_message reply = Failed(Type::REPLY, Status::SUCCESS);

            reply.dns_servers_.push_back(FIRST_DNS);

            if (given != 0)
            {
                reply.refresh_seconds_ = given;
            }

            CHECK_EQUAL(AsInt(Event::NONE), AsInt(client.input(reply, at, sender)));
            CHECK_EQUAL(AsInt(State::INFORMED), AsInt(client.state()));
            CHECK_EQUAL(1U, client.learned_dns_servers().size());
            CHECK_TRUE(client.learned_dns_servers()[0] == FIRST_DNS);

            const seconds expected = (given == 0) ? seconds(86400) : minstd::max(seconds(given), Access::MIN_REFRESH);

            CHECK_EQUAL(at + expected, client.next_deadline());
            CHECK_EQUAL(at + expected, NextSent());
            CHECK_EQUAL(AsInt(Type::INFORMATION_REQUEST), AsInt(sender.last_.type_));
            CHECK_EQUAL(AsInt(State::INFORMING), AsInt(client.state()));
        }
    }

    TEST(Dhcpv6ClientTests, InformationOfAnInfiniteRefreshIsKept)
    {
        const stack_time at = Started(Mode::OTHER_CONFIGURATION);
        dhcpv6_message reply = Failed(Type::REPLY, Status::SUCCESS);

        reply.refresh_seconds_ = dhcpv6_message::INFINITY;
        client.input(reply, at, sender);

        CHECK_TRUE(client.next_deadline() == NO_DEADLINE);
    }

    TEST(Dhcpv6ClientTests, AFailedInformationReplyIsIgnored)
    {
        const stack_time at = Started(Mode::OTHER_CONFIGURATION);

        client.input(Failed(Type::REPLY, Status::UNSPECIFIED_FAILURE), at, sender);

        CHECK_EQUAL(AsInt(State::INFORMING), AsInt(client.state()));
        CHECK_EQUAL(1U, client.counts().ignored_);
    }

    TEST(Dhcpv6ClientTests, ItFollowsARouterThatAsksMoreButNeverLess)
    {
        const stack_time at = Started(Mode::OTHER_CONFIGURATION);

        client.input(Failed(Type::REPLY, Status::SUCCESS), at, sender);
        client.follow(Mode::OTHER_CONFIGURATION, at);
        CHECK_EQUAL(AsInt(State::INFORMED), AsInt(client.state()));

        client.follow(Mode::MANAGED, at);
        CHECK_EQUAL(AsInt(State::SOLICITING), AsInt(client.state()));
        CHECK(client.next_deadline() <= at + Access::MAX_FIRST_DELAY);

        client.follow(Mode::OTHER_CONFIGURATION, at);
        client.follow(Mode::NONE, at);
        CHECK_EQUAL(AsInt(State::SOLICITING), AsInt(client.state()));
    }

    TEST(Dhcpv6ClientTests, ReleaseSendsOneReleaseForALeaseAndStops)
    {
        const stack_time bound = Leased();
        const uint32_t before = sender.count_;

        client.poll(bound + seconds(3600) + seconds(25), sender);
        client.release(sender);

        CHECK_EQUAL(before + 2, sender.count_);
        CHECK_EQUAL(AsInt(Type::RELEASE), AsInt(sender.last_.type_));
        CHECK_TRUE(equal_bytes(sender.last_.server_id_.view(), SERVER.view()));
        CHECK_TRUE(sender.last_.ia_->address_->ip_address_ == LEASED);
        CHECK_EQUAL(0, sender.last_.elapsed_);
        CHECK_EQUAL(AsInt(State::STOPPED), AsInt(client.state()));
        CHECK_FALSE(client.has_lease());

        client.release(sender);
        CHECK_EQUAL(before + 2, sender.count_);
    }

    TEST(Dhcpv6ClientTests, DnsServersComeFromTheLatestReplyThatGaveAny)
    {
        const stack_time bound = Leased([](dhcpv6_message &m) { m.dns_servers_.push_back(FIRST_DNS); });

        client.poll(bound + seconds(3600), sender);
        client.input(Answer(Type::REPLY), bound + seconds(3600), sender);
        CHECK_TRUE(client.learned_dns_servers()[0] == FIRST_DNS);

        client.poll(bound + seconds(7200), sender);

        dhcpv6_message reply = Answer(Type::REPLY);

        reply.dns_servers_.push_back(SECOND_DNS);
        client.input(reply, bound + seconds(7200), sender);
        CHECK_EQUAL(1U, client.learned_dns_servers().size());
        CHECK_TRUE(client.learned_dns_servers()[0] == SECOND_DNS);
    }

    TEST(Dhcpv6ClientTests, AnAdvertisesDnsServersAreNotLearned)
    {
        const stack_time at = Started(Mode::MANAGED);
        dhcpv6_message advertise = Answer(Type::ADVERTISE);

        advertise.dns_servers_.push_back(FIRST_DNS);
        client.input(advertise, at, sender);

        CHECK_TRUE(client.learned_dns_servers().empty());
    }

    TEST(Dhcpv6ClientTests, StoppingForgetsEverythingButTheCounts)
    {
        Leased([](dhcpv6_message &m) { m.dns_servers_.push_back(FIRST_DNS); });
        client.stop();

        CHECK_EQUAL(AsInt(State::STOPPED), AsInt(client.state()));
        CHECK_FALSE(client.has_lease());
        CHECK_TRUE(client.learned_dns_servers().empty());
        CHECK_TRUE(client.next_deadline() == NO_DEADLINE);
        CHECK_EQUAL(1U, client.counts().leases_);

        client.start(HOST_MAC, random);
        CHECK_EQUAL(0U, client.counts().leases_);
        client.follow(Mode::MANAGED, At(0));
        CHECK_EQUAL(AsInt(State::SOLICITING), AsInt(client.state()));
    }

    TEST(Dhcpv6ClientTests, AMessageTheInterfaceRefusesIsNotCountedButIsRetried)
    {
        client.start(HOST_MAC, random);
        client.follow(Mode::MANAGED, At(0));
        sender.refusing_ = true;

        NextSent();
        NextSent();

        CHECK_EQUAL(0U, client.counts().sent_);
        CHECK_EQUAL(2U, sender.count_);
    }

    TEST(Dhcpv6ClientTests, EveryStateHasAName)
    {
        for (const State state : {State::STOPPED, State::IDLE, State::SOLICITING, State::REQUESTING, State::BOUND, State::RENEWING, State::REBINDING,
                                  State::CONFIRMING, State::DECLINING, State::INFORMING, State::INFORMED})
        {
            CHECK_FALSE(dhcpv6_client::to_string(state) == dhcpv6_client::to_string(static_cast<State>(99)));
        }
    }
} // namespace
