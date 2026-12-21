// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "ipv6_addresses.h"

#include <stddef.h>
#include <stdint.h>

#include <optional>
#include <string_view>

#include "neighbour_messages.h"
#include "stable_address.h"

namespace
{
    using namespace minimaltcpip;

    using Source = ipv6_addresses::address_source;
    using State = ipv6_addresses::address_state;
    using Event = ipv6_addresses::event;

    const ipv6_address LINK(0xFE80, 0, 0, 0, 0, 0, 0, 0);
    const ipv6_address NETWORK(0x2001, 0xDB8, 1, 0, 0, 0, 0, 0);
    const ipv6_address OTHER_NETWORK(0x2001, 0xDB8, 2, 0, 0, 0, 0, 0);
    const ipv6_address GIVEN(0x2001, 0xDB8, 1, 0, 0, 0, 0, 0x15);
    const ipv6_address PEER(0x2001, 0xDB8, 1, 0, 0, 0, 0, 2);
    const ipv6_address UNSPECIFIED;
    const mac_address HOST_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x01);
    const mac_address PEER_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x02);

    constexpr ipv6_lifetimes FOREVER;

    stack_key::bytes_type Secret()
    {
        stack_key::bytes_type secret{};

        secret[0] = 7;

        return secret;
    }

    ipv6_address Made(const ipv6_address &network, uint8_t conflicts = 0)
    {
        return stable_address_for(Secret(), {.network_ = network, .hardware_ = HOST_MAC, .conflicts_ = conflicts});
    }

    advertised_prefix Prefix(const ipv6_address &network, const ipv6_lifetimes &lifetimes = FOREVER)
    {
        return {.prefix_ = {.ip_address_ = network, .length_ = 64}, .on_link_ = true, .autonomous_ = true, .lifetimes_ = lifetimes};
    }

    //  Whether anyone has 'target', as another host asks.

    neighbour_solicitation Check(const ipv6_address &target, const minstd::optional<uint64_t> &nonce = minstd::nullopt)
    {
        return {.source_ = UNSPECIFIED, .target_ = target, .source_hardware_ = minstd::nullopt, .nonce_ = nonce};
    }

    neighbour_advertisement Claim(const ipv6_address &target, const minstd::optional<mac_address> &hardware = PEER_MAC)
    {
        return {.source_ = target, .target_ = target, .target_hardware_ = hardware, .override_ = true};
    }

    class RecordingSender : public ipv6_addresses_sender
    {
    public:
        bool refuses_ = false;
        uint32_t asked_ = 0;
        uint32_t answered_ = 0;
        minstd::optional<neighbour_solicitation> solicitation_;
        minstd::optional<neighbour_advertisement> advertisement_;
        ipv6_address destination_;

        minstd::simple_result send_neighbour_solicitation(const neighbour_solicitation &solicitation, const ipv6_address &destination) override
        {
            if (refuses_)
            {
                return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
            }

            asked_++;
            solicitation_ = solicitation;
            destination_ = destination;

            return {};
        }

        void send_neighbour_advertisement(const neighbour_advertisement &advertisement, const ipv6_address &destination) override
        {
            answered_++;
            advertisement_ = advertisement;
            destination_ = destination;
        }
    };

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(Ipv6AddressesTests)
    {
        ipv6_addresses addresses;
        RecordingSender sender;

        uint32_t usable = 0;
        uint32_t expired = 0;
        ipv6_address last_changed;

        void Start(uint64_t seed = 1)
        {
            addresses.start({.hardware_ = HOST_MAC, .secret_ = Secret(), .seed_ = seed}, At(0));
        }

        void Poll(stack_time now)
        {
            addresses.poll(now, sender, [&](const ipv6_address &ip_address, Event event)
                           {
                               CHECK_TRUE((event == Event::USABLE) || (event == Event::EXPIRED));
                               usable += (event == Event::USABLE) ? 1 : 0;
                               expired += (event == Event::EXPIRED) ? 1 : 0;
                               last_changed = ip_address;
                           });
        }

        //  At each deadline up to and including 'end'.

        void PollUntil(stack_time end)
        {
            while (addresses.next_deadline() <= end)
            {
                Poll(addresses.next_deadline());
            }
        }

        //  Started, with the link-local address usable and nothing yet recorded, 2 s in.

        void StartAndSettle()
        {
            Start();
            PollUntil(At(2000));
            CHECK_TRUE(addresses.link_local().has_value());
            usable = 0;
            sender = RecordingSender();
        }

        uint32_t Held() const
        {
            uint32_t held = 0;

            addresses.for_each([&](const ipv6_addresses::entry &)
                               { held++; });

            return held;
        }

        //  FREE if there is none.

        ipv6_addresses::entry EntryFor(const ipv6_address &ip_address) const
        {
            ipv6_addresses::entry found;

            addresses.for_each([&](const ipv6_addresses::entry &held)
                               {
                                   if (held.prefix_.ip_address_ == ip_address)
                                   {
                                       found = held;
                                   }
                               });

            return found;
        }

        void CheckState(State expected, const ipv6_address &ip_address) const
        {
            CHECK_EQUAL(static_cast<int>(expected), static_cast<int>(EntryFor(ip_address).state_));
        }

        void CheckEvent(Event expected, Event event) const
        {
            CHECK_EQUAL(static_cast<int>(expected), static_cast<int>(event));
        }
    };
#pragma GCC diagnostic pop

    TEST(Ipv6AddressesTests, AnAddressIsUsedOnceNobodyAnswersForIt)
    {
        const ipv6_address link_local = Made(LINK);

        Start();
        CheckState(State::CHECKING, link_local);
        CHECK_EQUAL(static_cast<int>(Source::LINK_LOCAL), static_cast<int>(EntryFor(link_local).source_));
        CHECK_EQUAL(64U, EntryFor(link_local).prefix_.length_);

        const stack_time asks = addresses.next_deadline();

        CHECK_TRUE((asks >= At(0)) && (asks <= At(1000)));
        Poll(asks - milliseconds(1));
        CHECK_EQUAL(0U, sender.asked_);
        Poll(asks);
        CHECK_EQUAL(1U, sender.asked_);
        CHECK_TRUE(sender.destination_ == link_local.solicited_node());
        CHECK_TRUE(sender.solicitation_->source_ == UNSPECIFIED);
        CHECK_TRUE(sender.solicitation_->target_ == link_local);
        CHECK_FALSE(sender.solicitation_->source_hardware_.has_value());
        CHECK_TRUE(sender.solicitation_->nonce_.has_value());
        CHECK_EQUAL(0U, sender.solicitation_->nonce_.value() >> 48);

        CHECK_EQUAL(asks + milliseconds(1000), addresses.next_deadline());
        Poll(asks + milliseconds(999));
        CHECK_EQUAL(0U, usable);
        CHECK_FALSE(addresses.link_local().has_value());
        Poll(asks + milliseconds(1000));
        CHECK_EQUAL(1U, usable);
        CHECK_TRUE(last_changed == link_local);
        CheckState(State::PREFERRED, link_local);
        CHECK_TRUE(addresses.link_local().value() == link_local);

        //  Then nothing, for good.

        CHECK_EQUAL(1U, sender.asked_);
        CHECK_EQUAL(NO_DEADLINE, addresses.next_deadline());
        Poll(At(1000000000));
        CHECK_EQUAL(1U, usable);
        CHECK_EQUAL(1U, sender.asked_);
    }

    TEST(Ipv6AddressesTests, HostsStartedTogetherAskAtDifferentTimesWithDifferentNonces)
    {
        stack_time least = NO_DEADLINE;
        stack_time most = At(0);
        uint64_t last_nonce = 0;

        for (uint64_t seed = 1; seed <= 200; seed++)
        {
            Start(seed);
            least = minstd::min(least, addresses.next_deadline());
            most = minstd::max(most, addresses.next_deadline());
            Poll(addresses.next_deadline());

            CHECK_FALSE(sender.solicitation_->nonce_.value() == last_nonce);
            last_nonce = sender.solicitation_->nonce_.value();
        }

        CHECK_TRUE(least < At(50));
        CHECK_TRUE((most > At(950)) && (most <= At(1000)));
    }

    TEST(Ipv6AddressesTests, TheSameSeedGivesTheSameWaitAndNonce)
    {
        stack_time asks[3];
        uint64_t nonces[3] = {};

        for (uint32_t i = 0; i < 3; i++)
        {
            Start((i < 2) ? 5 : 6);
            asks[i] = addresses.next_deadline();
            Poll(asks[i]);
            nonces[i] = sender.solicitation_->nonce_.value();
        }

        CHECK_EQUAL(asks[0], asks[1]);
        CHECK_TRUE(nonces[0] == nonces[1]);
        CHECK_FALSE(asks[0] == asks[2]);
        CHECK_FALSE(nonces[0] == nonces[2]);
    }

    TEST(Ipv6AddressesTests, ACheckTheInterfaceRefusesDoesNotCount)
    {
        sender.refuses_ = true;
        Start();
        PollUntil(At(10000));
        CheckState(State::CHECKING, Made(LINK));
        CHECK_EQUAL(0U, usable);

        //  Nor does another host's question match one never asked.

        CheckEvent(Event::CONFLICT, addresses.input(Check(Made(LINK)), At(10000), sender));

        sender.refuses_ = false;
        PollUntil(At(13000));
        CHECK_EQUAL(1U, sender.asked_);
        CheckState(State::PREFERRED, Made(LINK, 1));
    }

    TEST(Ipv6AddressesTests, AnAddressWeMadeThatAnotherHostHasGivesWayToTheNext)
    {
        for (const bool asks_too : {false, true})
        {
            addresses.stop();
            sender = RecordingSender();
            usable = 0;
            Start();

            for (uint8_t conflicts = 0; conflicts < 3; conflicts++)
            {
                const ipv6_address checked = Made(LINK, conflicts);

                CheckState(State::CHECKING, checked);
                Poll(addresses.next_deadline());
                CHECK_EQUAL(conflicts + 1U, sender.asked_);
                CHECK_TRUE(sender.solicitation_->target_ == checked);

                const stack_time now = addresses.next_deadline() - milliseconds(1);

                CheckEvent(Event::CONFLICT, asks_too ? addresses.input(Check(checked, 0x1234), now, sender) : addresses.input(Claim(checked), now));
                CheckState(State::FREE, checked);
                CHECK_TRUE((addresses.next_deadline() >= now) && (addresses.next_deadline() <= now + milliseconds(1000)));
            }

            //  The last is given up, and no poll brings it back.

            CheckEvent(Event::CONFLICT, addresses.input(Claim(Made(LINK, 3)), At(10000)));
            CheckState(State::DUPLICATE, Made(LINK, 3));
            CHECK_EQUAL(NO_DEADLINE, addresses.next_deadline());
            Poll(At(1000000));
            CheckState(State::DUPLICATE, Made(LINK, 3));
            CHECK_EQUAL(0U, usable);
            CHECK_EQUAL(0U, sender.answered_);
            CHECK_FALSE(addresses.link_local().has_value());
        }
    }

    TEST(Ipv6AddressesTests, AnAddressWeAreGivenIsNotReplaced)
    {
        for (const Source source : {Source::STATIC, Source::DHCPV6})
        {
            StartAndSettle();
            CHECK_TRUE(addresses.assign({.ip_address_ = GIVEN, .length_ = 48}, source, FOREVER, At(2000)).has_value());
            CheckState(State::CHECKING, GIVEN);
            CHECK_EQUAL(static_cast<int>(source), static_cast<int>(EntryFor(GIVEN).source_));
            CHECK_EQUAL(48U, EntryFor(GIVEN).prefix_.length_);

            CheckEvent(Event::CONFLICT, addresses.input(Claim(GIVEN), At(2000)));
            CheckState(State::DUPLICATE, GIVEN);

            //  More about it changes nothing, and it isn't answered for.

            CheckEvent(Event::NONE, addresses.input(Claim(GIVEN), At(2001)));
            CheckEvent(Event::NONE, addresses.input(Check(GIVEN), At(2001), sender));
            CHECK_EQUAL(0U, sender.answered_);
        }
    }

    //  An access point sends on to us what we multicast.

    TEST(Ipv6AddressesTests, OurOwnQuestionComingBackIsNoConflict)
    {
        const ipv6_address checked = Made(LINK);

        Start();

        const stack_time asks = addresses.next_deadline();

        Poll(asks);
        CheckEvent(Event::NONE, addresses.input(*sender.solicitation_, asks, sender));
        CheckState(State::CHECKING, checked);

        //  A host that only wants to reach it says nothing of who has it.

        neighbour_solicitation asked = Check(checked);

        asked.source_ = PEER;
        CheckEvent(Event::NONE, addresses.input(asked, asks, sender));
        CHECK_EQUAL(0U, sender.answered_);
        CheckState(State::CHECKING, checked);

        Poll(asks + milliseconds(1000));
        CheckState(State::PREFERRED, checked);

        //  Another's, whose nonce isn't ours, is one: so is one with none.

        for (const bool has_nonce : {false, true})
        {
            Start();
            Poll(addresses.next_deadline());
            CheckEvent(Event::CONFLICT, addresses.input(Check(checked, has_nonce ? minstd::optional<uint64_t>(*sender.solicitation_->nonce_ ^ 1) : minstd::nullopt), At(1000), sender));
        }
    }

    TEST(Ipv6AddressesTests, AUsableAddressIsAnsweredFor)
    {
        const ipv6_address link_local = Made(LINK);

        StartAndSettle();

        neighbour_solicitation asked = Check(link_local);

        asked.source_ = PEER;
        CheckEvent(Event::NONE, addresses.input(asked, At(3000), sender));
        CHECK_EQUAL(1U, sender.answered_);
        CHECK_TRUE(sender.destination_ == PEER);
        CHECK_TRUE(sender.advertisement_->source_ == link_local);
        CHECK_TRUE(sender.advertisement_->target_ == link_local);
        CHECK_TRUE(sender.advertisement_->target_hardware_ == HOST_MAC);
        CHECK_FALSE(sender.advertisement_->router_);
        CHECK_TRUE(sender.advertisement_->solicited_);
        CHECK_TRUE(sender.advertisement_->override_);

        //  A host checking it has no address to be answered at.

        CheckEvent(Event::NONE, addresses.input(Check(link_local), At(3000), sender));
        CHECK_EQUAL(2U, sender.answered_);
        CHECK_TRUE(sender.destination_ == ipv6_address::all_nodes());
        CHECK_FALSE(sender.advertisement_->solicited_);

        //  Nothing is said of anyone else's.

        CheckEvent(Event::NONE, addresses.input(Check(PEER), At(3000), sender));
        CheckEvent(Event::NONE, addresses.input(Check(UNSPECIFIED), At(3000), sender));
        CheckEvent(Event::NONE, addresses.input(Claim(PEER), At(3000)));
        CHECK_EQUAL(2U, sender.answered_);
    }

    TEST(Ipv6AddressesTests, AnAddressInUseIsKeptWhoeverClaimsIt)
    {
        const ipv6_address link_local = Made(LINK);

        StartAndSettle();

        CheckEvent(Event::DISPUTED, addresses.input(Claim(link_local), At(3000)));
        CheckEvent(Event::DISPUTED, addresses.input(Claim(link_local, minstd::nullopt), At(3000)));
        CheckEvent(Event::NONE, addresses.input(Claim(link_local, HOST_MAC), At(3000)));        //  what we sent
        CheckState(State::PREFERRED, link_local);
    }

    TEST(Ipv6AddressesTests, AnAutonomousPrefixGivesAnAddress)
    {
        const ipv6_address made = Made(NETWORK);

        StartAndSettle();
        addresses.learn_prefix(Prefix(NETWORK, {.valid_ = 100s, .preferred_ = 50s}), At(2000));
        CheckState(State::CHECKING, made);
        CHECK_EQUAL(static_cast<int>(Source::SLAAC), static_cast<int>(EntryFor(made).source_));
        CHECK_EQUAL(64U, EntryFor(made).prefix_.length_);

        PollUntil(At(4000));
        CheckState(State::PREFERRED, made);
        CHECK_EQUAL(1U, usable);
        CHECK_TRUE(addresses.link_local().value() == Made(LINK));

        //  Each time it is advertised it is the same one, and not checked again.

        addresses.learn_prefix(Prefix(NETWORK), At(5000));
        CHECK_EQUAL(2U, Held());
        CheckState(State::PREFERRED, made);
        CHECK_EQUAL(NO_DEADLINE, addresses.next_deadline());

        //  Also after a conflict.

        addresses.learn_prefix(Prefix(OTHER_NETWORK), At(5000));
        CheckEvent(Event::CONFLICT, addresses.input(Claim(Made(OTHER_NETWORK)), At(5000)));
        addresses.learn_prefix(Prefix(OTHER_NETWORK), At(5001));
        CHECK_EQUAL(3U, Held());
        CheckState(State::CHECKING, Made(OTHER_NETWORK, 1));
    }

    TEST(Ipv6AddressesTests, APrefixThatRulesOutAnAddressGivesNone)
    {
        StartAndSettle();

        advertised_prefix not_autonomous = Prefix(NETWORK);
        advertised_prefix shorter = Prefix(NETWORK);
        advertised_prefix longer = Prefix(NETWORK);

        not_autonomous.autonomous_ = false;
        shorter.prefix_.length_ = 63;
        longer.prefix_.length_ = 65;

        for (const advertised_prefix &prefix : {not_autonomous, shorter, longer, Prefix(LINK), Prefix(NETWORK, {.valid_ = 50s, .preferred_ = 51s}),
                                                Prefix(NETWORK, {.valid_ = 0s, .preferred_ = 0s}), Prefix(ipv6_address::all_nodes())})
        {
            addresses.learn_prefix(prefix, At(2000));
            CHECK_EQUAL(1U, Held());
        }

        //  One equal to it is fine, and off the link too.

        advertised_prefix off_link = Prefix(NETWORK, {.valid_ = 50s, .preferred_ = 50s});

        off_link.on_link_ = false;
        addresses.learn_prefix(off_link, At(2000));
        CHECK_EQUAL(2U, Held());
    }

    TEST(Ipv6AddressesTests, AnAddressIsDeprecatedThenGoesAsItsLifetimesEnd)
    {
        const ipv6_address made = Made(NETWORK);

        StartAndSettle();
        addresses.learn_prefix(Prefix(NETWORK, {.valid_ = 100s, .preferred_ = 50s}), At(2000));
        PollUntil(At(4000));

        CHECK_EQUAL(At(52000), addresses.next_deadline());
        Poll(At(51999));
        CheckState(State::PREFERRED, made);
        Poll(At(52000));
        CheckState(State::DEPRECATED, made);
        CHECK_EQUAL(1U, usable);

        //  Still ours, for what uses it.

        CHECK_TRUE(EntryFor(made).is_usable());
        (void)addresses.input(Check(made), At(52000), sender);
        CHECK_EQUAL(1U, sender.answered_);

        CHECK_EQUAL(At(102000), addresses.next_deadline());
        Poll(At(101999));
        CheckState(State::DEPRECATED, made);
        CHECK_EQUAL(0U, expired);
        Poll(At(102000));
        CheckState(State::FREE, made);
        CHECK_EQUAL(1U, expired);
        CHECK_TRUE(last_changed == made);
        CHECK_TRUE(addresses.link_local().has_value());
    }

    TEST(Ipv6AddressesTests, ADeprecatedAddressIsPreferredAgainOnceRenewed)
    {
        const ipv6_address made = Made(NETWORK);

        StartAndSettle();
        addresses.learn_prefix(Prefix(NETWORK, {.valid_ = 100s, .preferred_ = 50s}), At(2000));
        PollUntil(At(60000));
        CheckState(State::DEPRECATED, made);

        addresses.learn_prefix(Prefix(NETWORK, {.valid_ = 100s, .preferred_ = 50s}), At(60000));
        Poll(At(60000));
        CheckState(State::PREFERRED, made);
        CHECK_EQUAL(1U, usable);
        CHECK_EQUAL(At(110000), addresses.next_deadline());
    }

    TEST(Ipv6AddressesTests, AnAddressWhoseTimeEndsWhileCheckedIsNeverUsed)
    {
        for (const ipv6_lifetimes &lifetimes : {ipv6_lifetimes{.valid_ = 1s, .preferred_ = 1s}, ipv6_lifetimes{.valid_ = 100s, .preferred_ = 0s}})
        {
            StartAndSettle();
            expired = 0;
            CHECK_TRUE(addresses.assign({.ip_address_ = GIVEN, .length_ = 64}, Source::STATIC, lifetimes, At(2000)).has_value());

            for (stack_time now = At(2000); now <= At(4000); now += milliseconds(100))
            {
                Poll(now);
                CHECK_TRUE((expired > 0) || (addresses.next_deadline() <= At(2000) + lifetimes.valid_));
            }

            const bool ends = (lifetimes.valid_ == 1s);

            CHECK_EQUAL(ends ? 1U : 0U, expired);
            CHECK_EQUAL(ends ? 0U : 1U, usable);
            CheckState(ends ? State::FREE : State::DEPRECATED, GIVEN);
        }
    }

    //  RFC 4862 5.5.3 (e).

    TEST(Ipv6AddressesTests, AnAdvertisementCannotCutALifetimeBelowTwoHours)
    {
        struct Case
        {
            seconds had_, advertised_, has_;
        };

        for (const Case &given : {Case{86400s, 0s, 7200s}, Case{86400s, 7199s, 7200s}, Case{86400s, 7201s, 7201s}, Case{3600s, 0s, 3600s}, Case{3600s, 3599s, 3600s},
                                  Case{3600s, 3601s, 3601s}, Case{7200s, 86400s, 86400s}})
        {
            Start();
            addresses.learn_prefix(Prefix(NETWORK, {.valid_ = given.had_, .preferred_ = 0s}), At(0));
            addresses.learn_prefix(Prefix(NETWORK, {.valid_ = given.advertised_, .preferred_ = 0s}), At(0));
            CHECK_EQUAL(At(0) + given.has_, EntryFor(Made(NETWORK)).valid_until_);
        }

        //  But it can stop new use at once.

        Start();
        addresses.learn_prefix(Prefix(NETWORK), At(0));
        PollUntil(At(2000));
        addresses.learn_prefix(Prefix(NETWORK, {.valid_ = 0s, .preferred_ = 0s}), At(3000));
        Poll(At(3000));
        CheckState(State::DEPRECATED, Made(NETWORK));
        CHECK_EQUAL(At(3000) + 7200s, EntryFor(Made(NETWORK)).valid_until_);
    }

    TEST(Ipv6AddressesTests, ALeaseIsRenewedExactlyAsItsServerSays)
    {
        StartAndSettle();
        CHECK_TRUE(addresses.assign({.ip_address_ = GIVEN, .length_ = 64}, Source::DHCPV6, {.valid_ = 86400s, .preferred_ = 86400s}, At(2000)).has_value());
        PollUntil(At(4000));

        CHECK_TRUE(addresses.assign({.ip_address_ = GIVEN, .length_ = 64}, Source::DHCPV6, {.valid_ = 20s, .preferred_ = 10s}, At(5000)).has_value());
        CHECK_EQUAL(2U, Held());
        CheckState(State::PREFERRED, GIVEN);
        CHECK_EQUAL(At(15000), addresses.next_deadline());
        CHECK_EQUAL(At(25000), EntryFor(GIVEN).valid_until_);

        //  A preferred lifetime that is longer than the valid one doesn't keep it.

        CHECK_TRUE(addresses.assign({.ip_address_ = GIVEN, .length_ = 64}, Source::DHCPV6, {.valid_ = 20s, .preferred_ = 30s}, At(5000)).has_value());
        CHECK_EQUAL(At(25000), addresses.next_deadline());

        //  An address in a prefix that is advertised is not the one made from it.

        addresses.learn_prefix(Prefix(NETWORK), At(6000));
        CHECK_EQUAL(3U, Held());
        CHECK_EQUAL(At(25000), EntryFor(GIVEN).valid_until_);
    }

    TEST(Ipv6AddressesTests, AssigningFailsWithNoRoomOrAnAddressNoHostCanHave)
    {
        const auto address = [](uint32_t number)
        { return ipv6_prefix{.ip_address_ = ipv6_address(0x2001, 0xDB8, 1, 0, 0, 0, 0, static_cast<uint16_t>(number)), .length_ = 64}; };

        Start();

        for (const ipv6_address &none : {UNSPECIFIED, ipv6_address::loopback(), ipv6_address::all_nodes()})
        {
            CHECK_FALSE(addresses.assign({.ip_address_ = none, .length_ = 64}, Source::STATIC, FOREVER, At(0)).has_value());
        }

        for (uint32_t i = 1; i < ipv6_addresses::ENTRIES; i++)
        {
            CHECK_TRUE(addresses.assign(address(i), Source::STATIC, FOREVER, At(0)).has_value());
        }

        CHECK_FALSE(addresses.assign(address(ipv6_addresses::ENTRIES), Source::STATIC, FOREVER, At(0)).has_value());
        CHECK_TRUE(addresses.assign(address(1), Source::STATIC, FOREVER, At(0)).has_value());
        addresses.learn_prefix(Prefix(OTHER_NETWORK), At(0));
        CHECK_EQUAL(ipv6_addresses::ENTRIES, Held());
        CheckState(State::CHECKING, Made(LINK));
        CheckState(State::FREE, Made(OTHER_NETWORK));
    }

    TEST(Ipv6AddressesTests, ARemovedAddressIsForgottenWhateverItsState)
    {
        const ipv6_address other(0x2001, 0xDB8, 1, 0, 0, 0, 0, 2);

        StartAndSettle();
        CHECK_TRUE(addresses.assign({.ip_address_ = GIVEN, .length_ = 64}, Source::DHCPV6, FOREVER, At(2000)).has_value());
        PollUntil(At(4000));
        CHECK_TRUE(addresses.assign({.ip_address_ = other, .length_ = 64}, Source::DHCPV6, FOREVER, At(4000)).has_value());
        CheckState(State::PREFERRED, GIVEN);
        CheckState(State::CHECKING, other);

        addresses.remove(GIVEN);
        addresses.remove(other);
        addresses.remove(ipv6_address(0x2001, 0xDB8, 1, 0, 0, 0, 0, 3));

        CHECK_EQUAL(1U, Held());
        CheckState(State::FREE, GIVEN);
        CheckState(State::FREE, other);
        CHECK_FALSE(addresses.configuration().has(GIVEN));
        CHECK_TRUE(addresses.link_local().has_value());
        CHECK_TRUE(addresses.assign({.ip_address_ = GIVEN, .length_ = 64}, Source::DHCPV6, FOREVER, At(5000)).has_value());
        CheckState(State::CHECKING, GIVEN);
    }

    TEST(Ipv6AddressesTests, StartingAgainKeepsNothingAndMakesTheSameAddress)
    {
        StartAndSettle();

        const ipv6_address link_local = *addresses.link_local();

        addresses.learn_prefix(Prefix(NETWORK), At(2000));
        PollUntil(At(4000));

        Start();
        CHECK_EQUAL(1U, Held());
        CheckState(State::CHECKING, link_local);
        CHECK_FALSE(addresses.link_local().has_value());

        PollUntil(At(2000));
        CHECK_TRUE(*addresses.link_local() == link_local);
    }

    TEST(Ipv6AddressesTests, TheClassifierIsToldOfEachThatIsOursOrBeingChecked)
    {
        CHECK_FALSE(addresses.configuration().is_on());
        Start();

        const ipv6_address link_local = Made(LINK);

        CHECK_TRUE(addresses.configuration().is_on());
        CHECK_FALSE(addresses.configuration().has(link_local));
        CHECK_TRUE(addresses.configuration().receives(link_local.solicited_node()));

        PollUntil(At(2000));
        CHECK_TRUE(addresses.configuration().has(link_local));

        (void)addresses.assign({.ip_address_ = GIVEN, .length_ = 64}, Source::STATIC, {.valid_ = 100s, .preferred_ = 0s}, At(2000));
        PollUntil(At(4000));
        CheckState(State::DEPRECATED, GIVEN);
        CHECK_TRUE(addresses.configuration().has(GIVEN));

        const ipv6_address taken = ipv6_address(0x2001, 0xDB8, 2, 0, 0, 0, 0, 0x16);

        (void)addresses.assign({.ip_address_ = taken, .length_ = 64}, Source::STATIC, FOREVER, At(4000));
        CHECK_TRUE(addresses.configuration().receives(taken.solicited_node()));
        CheckEvent(Event::CONFLICT, addresses.input(Claim(taken), At(4000)));
        CHECK_FALSE(addresses.configuration().has(taken));
        CHECK_FALSE(addresses.configuration().receives(taken.solicited_node()));

        addresses.stop();
        CHECK_FALSE(addresses.configuration().is_on());
        CHECK_EQUAL(0U, Held());
        CHECK_EQUAL(NO_DEADLINE, addresses.next_deadline());
    }

    //  Sources

    TEST(Ipv6AddressesTests, TheSourceIsChosenByScopeThenPreferenceThenTheLongestMatch)
    {
        struct given
        {
            minstd::string_view address_;           //  empty: none
            uint32_t prefix_length_ = 64;
            bool deprecated_ = false;
        };

        struct row
        {
            given first_;
            given second_;
            minstd::string_view destination_;
            minstd::string_view source_;            //  empty: the link-local address
        };

        const given none = {.address_ = ""};
        const auto address_of = [](minstd::string_view text)
        { return *ipv6_address::from_string(text); };

        const row rows[] = {
            //  Rule 2: an address that reaches as far as the destination.

            {{"2001:db8::1"}, none, "fe80::9", ""},
            {{"2001:db8::1"}, none, "2001:db8:5::9", "2001:db8::1"},
            {{"fd00:1::1"}, none, "2001:db8:5::9", "fd00:1::1"},
            {{"2001:db8::1", 64, true}, none, "2001:db8:5::9", "2001:db8::1"},

            //  Rule 3: one that isn't deprecated, though the other matches for longer.

            {{"2001:db8:1::1", 64, true}, {"2001:db8:2::1"}, "2001:db8:1::9", "2001:db8:2::1"},
            {{"2001:db8:2::1"}, {"2001:db8:1::1", 64, true}, "2001:db8:1::9", "2001:db8:2::1"},

            //  Rule 8: the longest match, whichever came first, which keeps unique local addresses to themselves.

            {{"2001:db8:1::1"}, {"2001:db8:2::1"}, "2001:db8:2::9", "2001:db8:2::1"},
            {{"2001:db8:1::1"}, {"2001:db8:2::1"}, "2001:db8:1::9", "2001:db8:1::1"},
            {{"fd00:1::1"}, {"2001:db8::1"}, "2a00:1450::9", "2001:db8::1"},
            {{"2001:db8::1"}, {"fd00:1::1"}, "fd00:7::9", "fd00:1::1"},

            //  What lies past an address's prefix isn't counted, so these match alike, and the first is kept.

            {{"2001:db8::1:1"}, {"2001:db8::2:1"}, "2001:db8::2:9", "2001:db8::1:1"},
            {{"2001:db8::1:1", 128}, {"2001:db8::2:1", 128}, "2001:db8::2:9", "2001:db8::2:1"},
        };

        for (const row &each : rows)
        {
            StartAndSettle();

            for (const given &ours : {each.first_, each.second_})
            {
                if (!ours.address_.empty())
                {
                    CHECK_TRUE(addresses.assign({.ip_address_ = address_of(ours.address_), .length_ = ours.prefix_length_}, Source::STATIC,
                                                {.valid_ = INFINITE_LIFETIME, .preferred_ = ours.deprecated_ ? 0s : INFINITE_LIFETIME}, At(2000)).has_value());
                }
            }

            PollUntil(At(5000));

            const minstd::optional<ipv6_address> source = addresses.source_for(address_of(each.destination_));
            const ipv6_address expected = each.source_.empty() ? Made(LINK) : address_of(each.source_);

            CHECK_TRUE(source.has_value());
            STRCMP_EQUAL(expected.to_string().c_str(), source->to_string().c_str());
        }
    }

    TEST(Ipv6AddressesTests, AnAddressIsASourceOnlyOnceChecked)
    {
        Start();
        CHECK_FALSE(addresses.source_for(GIVEN).has_value());

        PollUntil(At(2000));
        CHECK_TRUE(*addresses.source_for(GIVEN) == Made(LINK));

        (void)addresses.assign({.ip_address_ = GIVEN, .length_ = 64}, Source::STATIC, FOREVER, At(2000));
        CHECK_TRUE(*addresses.source_for(OTHER_NETWORK) == Made(LINK));

        PollUntil(At(4000));
        CHECK_TRUE(*addresses.source_for(OTHER_NETWORK) == GIVEN);

        Start();
        CHECK_FALSE(addresses.source_for(GIVEN).has_value());
    }
} // namespace
