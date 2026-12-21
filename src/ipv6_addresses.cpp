// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "ipv6_addresses.h"

#include <algorithm>

#include "stable_address.h"

namespace minimaltcpip
{
    namespace
    {
        constexpr ipv6_address LINK_LOCAL_NETWORK(0xFE80, 0, 0, 0, 0, 0, 0, 0);

        constexpr uint64_t NONCE_MASK = (1ULL << 48) - 1;

        //  The bits from the start that an address shares with 'destination', within its prefix.

        uint32_t shared_bits(const ipv6_prefix &address, const ipv6_address &destination) noexcept
        {
            uint32_t shared = 0;

            while ((shared < address.length_) && address.ip_address_.in_prefix(destination, shared + 1))
            {
                shared++;
            }

            return shared;
        }

        //  RFC 6724 5's rules 2, 3 and 8.

        bool is_better_source(const ipv6_addresses::entry &candidate, const ipv6_addresses::entry &best, const ipv6_address &destination) noexcept
        {
            const auto reaches = [&](const ipv6_addresses::entry &ours)
            { return ours.prefix_.ip_address_.is_link_local() == destination.is_link_local(); };

            if (reaches(candidate) != reaches(best))
            {
                return reaches(candidate);
            }

            if (candidate.state_ != best.state_)
            {
                return candidate.state_ == ipv6_addresses::address_state::PREFERRED;
            }

            return shared_bits(candidate.prefix_, destination) > shared_bits(best.prefix_, destination);
        }
    } // namespace

    void ipv6_addresses::stop() noexcept
    {
        for (entry &slot : entries_)
        {
            slot = entry();
        }
    }

    void ipv6_addresses::start(const identity &own, stack_time now) noexcept
    {
        stop();

        own_ = own;
        random_.seed(own.seed_);

        add({.ip_address_ = make_address(LINK_LOCAL_NETWORK, 0), .length_ = IDENTIFIER_BITS}, address_source::LINK_LOCAL, ipv6_lifetimes(), now);
    }

    template <typename Matches>
    ipv6_addresses::find_result ipv6_addresses::find(Matches &&matches) noexcept
    {
        for (entry &slot : entries_)
        {
            if (matches(slot))
            {
                return slot;
            }
        }

        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
    }

    ipv6_addresses::find_result ipv6_addresses::find_address(const ipv6_address &ip_address) noexcept
    {
        return find([&](const entry &slot)
                    { return (slot.state_ != address_state::FREE) && (slot.prefix_.ip_address_ == ip_address); });
    }

    void ipv6_addresses::add(const ipv6_prefix &address, address_source source, const ipv6_lifetimes &lifetimes, stack_time now) noexcept
    {
        const find_result place = find([](const entry &slot)
                                       { return slot.state_ == address_state::FREE; });

        if (place)
        {
            place->source_ = source;
            place->prefix_ = address;
            place->preferred_until_ = lifetime_end(now, lifetimes.preferred_);
            place->valid_until_ = lifetime_end(now, lifetimes.valid_);
            begin_check(*place, now);
        }
    }

    ipv6_address ipv6_addresses::make_address(const ipv6_address &network, uint8_t conflicts) const noexcept
    {
        return stable_address_for(own_.secret_, {.network_ = network, .hardware_ = own_.hardware_, .conflicts_ = conflicts});
    }

    void ipv6_addresses::begin_check(entry &slot, stack_time now) noexcept
    {
        slot.state_ = address_state::CHECKING;
        slot.asked_.reset();
        slot.check_at_ = now + milliseconds(static_cast<int64_t>(random_() % static_cast<uint64_t>(MAX_FIRST_WAIT.count() + 1)));
    }

    minstd::simple_result ipv6_addresses::assign(const ipv6_prefix &address, address_source source, const ipv6_lifetimes &lifetimes,
                                                 stack_time now) noexcept
    {
        if (const find_result held = find_address(address.ip_address_))
        {
            held->preferred_until_ = lifetime_end(now, lifetimes.preferred_);
            held->valid_until_ = lifetime_end(now, lifetimes.valid_);

            return {};
        }

        if (address.ip_address_.is_assignable_host())
        {
            add(address, source, lifetimes, now);
        }

        if (!find_address(address.ip_address_))
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        return {};
    }

    void ipv6_addresses::remove(const ipv6_address &ip_address) noexcept
    {
        if (const find_result held = find_address(ip_address))
        {
            *held = entry();
        }
    }

    //  RFC 4862 5.5.3.

    void ipv6_addresses::learn_prefix(const advertised_prefix &prefix, stack_time now) noexcept
    {
        const ipv6_address &network = prefix.prefix_.ip_address_;
        const ipv6_lifetimes &lifetimes = prefix.lifetimes_;

        if (!prefix.autonomous_ || (prefix.prefix_.length_ != IDENTIFIER_BITS) || network.is_link_local() || (lifetimes.preferred_ > lifetimes.valid_))
        {
            return;
        }

        const find_result made = find([&](const entry &slot)
                                      { return (slot.state_ != address_state::FREE) && (slot.source_ == address_source::SLAAC) &&
                                               slot.prefix_.ip_address_.in_prefix(network, IDENTIFIER_BITS); });

        if (!made)
        {
            const ipv6_address ip_address = make_address(network, 0);

            if ((lifetimes.valid_ > seconds(0)) && ip_address.is_assignable_host())
            {
                add({.ip_address_ = ip_address, .length_ = IDENTIFIER_BITS}, address_source::SLAAC, lifetimes, now);
            }

            return;
        }

        const stack_time least = minstd::min(made->valid_until_, now + TWO_HOURS);

        made->valid_until_ = minstd::max(lifetime_end(now, lifetimes.valid_), least);
        made->preferred_until_ = lifetime_end(now, lifetimes.preferred_);
    }

    ipv6_addresses::event ipv6_addresses::conflict(entry &slot, stack_time now) noexcept
    {
        const bool made_here = (slot.source_ == address_source::LINK_LOCAL) || (slot.source_ == address_source::SLAAC);

        if (made_here && (slot.conflicts_ < MAX_CONFLICTS))
        {
            slot.conflicts_++;
            slot.prefix_.ip_address_ = make_address(slot.prefix_.ip_address_, slot.conflicts_);
            begin_check(slot, now);
        }
        else
        {
            slot.state_ = address_state::DUPLICATE;
        }

        return event::CONFLICT;
    }

    //  RFC 4862 5.4.3, and RFC 7527 for a question of our own that came back, as an access point sends on what it
    //      receives.  RFC 7527 goes on asking for as long as they do, but those would never end.

    ipv6_addresses::event ipv6_addresses::input(const neighbour_solicitation &solicitation, stack_time now, ipv6_addresses_sender &sender)
    {
        const find_result target = find_address(solicitation.target_);
        const bool is_check = solicitation.source_.is_unspecified();

        if (!target)
        {
            return event::NONE;
        }

        if (target->state_ == address_state::CHECKING)
        {
            const bool our_own = target->asked_ && (solicitation.nonce_ == target->asked_);

            return (is_check && !our_own) ? conflict(*target, now) : event::NONE;
        }

        if (target->is_usable())
        {
            sender.send_neighbour_advertisement({.source_ = solicitation.target_,
                                                 .target_ = solicitation.target_,
                                                 .target_hardware_ = own_.hardware_,
                                                 .router_ = false,
                                                 .solicited_ = !is_check,
                                                 .override_ = true},
                                                is_check ? ipv6_address::all_nodes() : solicitation.source_);
        }

        return event::NONE;
    }

    //  RFC 4862 5.4.4.

    ipv6_addresses::event ipv6_addresses::input(const neighbour_advertisement &advertisement, stack_time now) noexcept
    {
        const find_result target = find_address(advertisement.target_);

        if (!target)
        {
            return event::NONE;
        }

        if (target->state_ == address_state::CHECKING)
        {
            return conflict(*target, now);
        }

        const bool our_own = (advertisement.target_hardware_ == own_.hardware_);

        return (target->is_usable() && !our_own) ? event::DISPUTED : event::NONE;
    }

    ipv6_addresses::event ipv6_addresses::poll_entry(entry &slot, stack_time now, ipv6_addresses_sender &sender)
    {
        if (slot.state_ == address_state::FREE)
        {
            return event::NONE;
        }

        if (now >= slot.valid_until_)
        {
            slot = entry();

            return event::EXPIRED;
        }

        if ((slot.state_ == address_state::DUPLICATE) || ((slot.state_ == address_state::CHECKING) && (now < slot.check_at_)))
        {
            return event::NONE;
        }

        if ((slot.state_ == address_state::CHECKING) && !slot.asked_)
        {
            const ipv6_address &ip_address = slot.prefix_.ip_address_;
            const uint64_t nonce = random_() & NONCE_MASK;

            slot.check_at_ = now + CHECK_TIME;

            if (sender.send_neighbour_solicitation({.source_ = ipv6_address(), .target_ = ip_address, .source_hardware_ = minstd::nullopt, .nonce_ = nonce},
                                                   ip_address.solicited_node()))
            {
                slot.asked_ = nonce;
            }

            return event::NONE;
        }

        //  Set each time, as a router can prefer an address again.

        const bool was_usable = slot.is_usable();

        slot.state_ = (now < slot.preferred_until_) ? address_state::PREFERRED : address_state::DEPRECATED;

        return was_usable ? event::NONE : event::USABLE;
    }

    stack_time ipv6_addresses::deadline_of(const entry &slot) noexcept
    {
        switch (slot.state_)
        {
        case address_state::CHECKING:
            return minstd::min(slot.check_at_, slot.valid_until_);

        case address_state::PREFERRED:
            return minstd::min(slot.preferred_until_, slot.valid_until_);

        default:
            return slot.valid_until_;
        }
    }

    stack_time ipv6_addresses::next_deadline() const noexcept
    {
        stack_time next = NO_DEADLINE;

        for (const entry &slot : entries_)
        {
            next = minstd::min(deadline_of(slot), next);
        }

        return next;
    }

    ipv6_configuration ipv6_addresses::configuration() const noexcept
    {
        ipv6_configuration configuration;

        for (uint32_t i = 0; i < ENTRIES; i++)
        {
            if ((entries_[i].state_ != address_state::FREE) && (entries_[i].state_ != address_state::DUPLICATE))
            {
                configuration.addresses_[i] = {.ip_address_ = entries_[i].prefix_.ip_address_, .usable_ = entries_[i].is_usable()};
            }
        }

        return configuration;
    }

    minstd::optional<ipv6_address> ipv6_addresses::link_local() const noexcept
    {
        minstd::optional<ipv6_address> found;

        for_each([&](const entry &slot)
                 {
                     if ((slot.source_ == address_source::LINK_LOCAL) && slot.is_usable())
                     {
                         found = slot.prefix_.ip_address_;
                     }
                 });

        return found;
    }

    minstd::optional<ipv6_address> ipv6_addresses::source_for(const ipv6_address &destination) const noexcept
    {
        minstd::optional<entry> best;

        for_each([&](const entry &slot)
                 {
                     if (slot.is_usable() && (!best || is_better_source(slot, *best, destination)))
                     {
                         best = slot;
                     }
                 });

        return best ? minstd::optional<ipv6_address>(best->prefix_.ip_address_) : minstd::nullopt;
    }
} // namespace minimaltcpip
