// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include <array>
#include <optional>
#include <random>
#include <result>

#include "ipv6_address.h"
#include "ipv6_configuration.h"
#include "mac_address.h"
#include "neighbour_messages.h"
#include "network_stack_limits.h"
#include "stack_key.h"
#include "stack_time.h"

namespace minimaltcpip
{
    class ipv6_addresses_sender
    {
    public:
        //  Fails when the interface refuses it.

        virtual minstd::simple_result send_neighbour_solicitation( const neighbour_solicitation &solicitation, const ipv6_address &destination ) = 0;

        virtual void send_neighbour_advertisement( const neighbour_advertisement &advertisement, const ipv6_address &destination ) = 0;

    protected:
        ~ipv6_addresses_sender() = default;
    };

    //  One interface's IPv6 addresses (RFC 4862): made from what a router advertises, or assigned.  Each is checked before
    //      it is used, answered for once it is, and goes when its lifetime runs out.  A check the interface refuses
    //      doesn't count.  When another host has an address we made, the next one is tried.  Single-threaded.
    //
    //      addresses.start({.hardware_ = mac, .secret_ = secret, .seed_ = random()}, now);         //  a link-local one
    //      ...  addresses.learn_prefix(prefix, now),  input(message, ...)  and  poll(now, sender, changed)

    class ipv6_addresses
    {
    public:
        static constexpr uint32_t ENTRIES = network_stack_limits::IPV6_ADDRESSES;

        static constexpr milliseconds MAX_FIRST_WAIT{1000};         //  so hosts started together don't check in step
        static constexpr milliseconds CHECK_TIME{1000};             //  that an answer is waited for
        static constexpr uint32_t MAX_CONFLICTS = 3;                //  before an address we make is given up
        static constexpr seconds TWO_HOURS{7200};                   //  RFC 4862 5.5.3 (e)

        enum class address_source : uint32_t
        {
            LINK_LOCAL = 0,
            STATIC,
            SLAAC,
            DHCPV6,
        };

        enum class address_state : uint32_t
        {
            FREE = 0,
            CHECKING,           //  must not be used yet
            PREFERRED,
            DEPRECATED,         //  for what already uses it
            DUPLICATE,          //  another host has it
        };

        enum class event : uint32_t
        {
            NONE = 0,
            USABLE,             //  nobody answered the check
            CONFLICT,           //  another host has the address being checked: another is now being, or it is DUPLICATE
            DISPUTED,           //  another host says it has an address in use here, which is kept
            EXPIRED,            //  its lifetime ran out, and it is gone
        };

        struct entry
        {
            address_state                       state_ = address_state::FREE;
            address_source                      source_ = address_source::LINK_LOCAL;
            ipv6_prefix                         prefix_{};                                  //  the address, and its prefix's length
            stack_time                          preferred_until_ = NO_DEADLINE;
            stack_time                          valid_until_ = NO_DEADLINE;
            stack_time                          check_at_ = NO_DEADLINE;                    //  CHECKING: when to ask, then when to stop waiting
            minstd::optional<uint64_t>          asked_;                                     //  CHECKING: the nonce of the question
            uint8_t                             conflicts_ = 0;

            bool is_usable() const noexcept
            {
                return (state_ == address_state::PREFERRED) || (state_ == address_state::DEPRECATED);
            }

            template <typename Archive, typename Self>
            static void transfer(Archive &archive, Self &self)
            {
                archive.enumeration(self.state_, address_state::DUPLICATE);
                archive.enumeration(self.source_, address_source::DHCPV6);
                archive(self.prefix_, self.preferred_until_, self.valid_until_, self.check_at_, self.asked_, self.conflicts_);
            }
        };

        struct identity
        {
            mac_address                 hardware_;
            stack_key::bytes_type       secret_{};                  //  as for stable_address_for()
            uint64_t                    seed_ = 0;                  //  drives the waits and the nonces
        };

        //  With a link-local address alone, about to be checked.

        void start( const identity &own, stack_time now ) noexcept;

        void stop() noexcept;

        //  One we are given, static or leased, or a lease renewed.  Fails when there is no room for
        //      another, or no host can have it.

        minstd::simple_result assign( const ipv6_prefix &address, address_source source, const ipv6_lifetimes &lifetimes, stack_time now ) noexcept;

        //  Forgets it, in whatever state, at once.

        void remove( const ipv6_address &ip_address ) noexcept;

        //  Makes an address from a prefix that allows it, or renews the one made.  Nobody vouches for an advertisement, so
        //      one can't cut what is left of a lifetime to less than two hours.

        void learn_prefix( const advertised_prefix &prefix, stack_time now ) noexcept;

        //  Every solicitation and advertisement the interface receives.  An answer to a solicitation goes to its source,
        //      so learn its hardware address first.  The event is about the message's target.

        event input( const neighbour_solicitation &solicitation, stack_time now, ipv6_addresses_sender &sender );

        event input( const neighbour_advertisement &advertisement, stack_time now ) noexcept;

        //  changed(ip_address, event) for each address that is now USABLE or EXPIRED.

        template <typename Changed>
        void poll( stack_time now, ipv6_addresses_sender &sender, Changed &&changed )
        {
            for (entry &slot : entries_)
            {
                const ipv6_address ip_address = slot.prefix_.ip_address_;
                const event happened = poll_entry(slot, now, sender);

                if (happened != event::NONE)
                {
                    changed(ip_address, happened);
                }
            }
        }

        stack_time next_deadline() const noexcept;

        //  What the classifier reads.  It changes with any call that isn't const.

        ipv6_configuration configuration() const noexcept;

        //  The link-local address, once it is usable.

        minstd::optional<ipv6_address> link_local() const noexcept;

        //  The one to send to 'destination' from, if any is usable.  RFC 6724 5 less what can't apply, as no destination
        //      here is our own address, and every address belongs to the interface it leaves by.

        minstd::optional<ipv6_address> source_for( const ipv6_address &destination ) const noexcept;

        //  visit(entry) for each, usable or not.

        template <typename Visit>
        void for_each( Visit &&visit ) const
        {
            for (const entry &slot : entries_)
            {
                if (slot.state_ != address_state::FREE)
                {
                    visit(slot);
                }
            }
        }

        //  Those that were read, on the interface that has this identity.

        void resume( const identity &own ) noexcept
        {
            own_ = own;
            random_.seed(own.seed_);
        }

        template <typename Archive, typename Self>
        static void transfer(Archive &archive, Self &self)
        {
            archive(self.entries_);
        }

    private:
        static constexpr uint32_t IDENTIFIER_BITS = 64;

        minstd::array<entry, ENTRIES>                       entries_;
        identity                                            own_;
        minstd::fast_single_threaded_low_quality_rng        random_;

        using find_result = minstd::reference_result<minstd::simple_success_or_failure, entry>;

        template <typename Matches>
        find_result find( Matches &&matches ) noexcept;

        find_result find_address( const ipv6_address &ip_address ) noexcept;

        //  For a new address, in a free place.

        void add( const ipv6_prefix &address, address_source source, const ipv6_lifetimes &lifetimes, stack_time now ) noexcept;

        ipv6_address make_address( const ipv6_address &network, uint8_t conflicts ) const noexcept;

        void begin_check( entry &slot, stack_time now ) noexcept;

        event conflict( entry &slot, stack_time now ) noexcept;

        static stack_time deadline_of( const entry &slot ) noexcept;

        event poll_entry( entry &slot, stack_time now, ipv6_addresses_sender &sender );
    };
} // namespace minimaltcpip
