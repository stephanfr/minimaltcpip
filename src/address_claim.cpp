// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "address_claim.h"

namespace minimaltcpip
{
    void address_claim::start( const mac_address            &mac_address,
                               ipv4_address                 ip_address,
                               uint64_t                     random_seed,
                               stack_time                   now )
    {
        state_ = claim_state::PROBING;
        mac_address_ = mac_address;
        ip_address_ = ip_address;
        random_number_generator_.seed(random_seed);
        probes_sent_ = 0;
        announcements_left_ = 0;
        defended_.reset();
        deadline_ = now + random_up_to(PROBE_WAIT);
    }

    milliseconds address_claim::random_up_to(milliseconds most)
    {
        return milliseconds(static_cast<int64_t>(random_number_generator_() % static_cast<uint64_t>(most.count() + 1)));
    }

    void address_claim::stop()
    {
        state_ = claim_state::IDLE;
        deadline_ = NO_DEADLINE;
        defended_.reset();
    }

    void address_claim::announce( stack_time                now,
                                  address_claim_sender &sender)
    {
        sender.send_arp_announcement(ip_address_);
        announcements_left_--;
        deadline_ = (announcements_left_ > 0) ? now + ANNOUNCE_INTERVAL : NO_DEADLINE;
    }

    address_claim::event address_claim::input( const arp_packet             &packet,
                                               stack_time                   now,
                                               address_claim_sender         &sender)
    {
        if ((state_ == claim_state::IDLE) || (packet.sender_hardware() == mac_address_))
        {
            return event::NONE;
        }

        const bool claimed = (packet.sender_address() == ip_address_);

        if (state_ == claim_state::PROBING)
        {
            const bool probed = packet.sender_address().is_unspecified() && (packet.operation() == arp_packet::REQUEST) && (packet.target_address() == ip_address_);

            if (!claimed && !probed)
            {
                return event::NONE;
            }

            stop();
            return event::CONFLICT;
        }

        if (!claimed)
        {
            return event::NONE;
        }

        if (defended_ && (now - *defended_ < DEFEND_INTERVAL))
        {
            stop();
            return event::LOST;
        }

        defended_ = now;
        sender.send_arp_announcement(ip_address_);

        return event::DEFENDED;
    }

    address_claim::event address_claim::poll( stack_time                   now,
                                              address_claim_sender         &sender)
    {
        if (now < deadline_)
        {
            return event::NONE;
        }

        if (state_ == claim_state::CLAIMED)
        {
            announce(now, sender);
            return event::NONE;
        }

        if (probes_sent_ < PROBE_NUM)
        {
            if (sender.send_arp_probe(ip_address_))
            {
                probes_sent_++;
            }

            deadline_ = now + ((probes_sent_ < PROBE_NUM) ? PROBE_MIN + random_up_to(PROBE_MAX - PROBE_MIN) : ANNOUNCE_WAIT);
            return event::NONE;
        }

        state_ = claim_state::CLAIMED;
        announcements_left_ = ANNOUNCE_NUM;
        announce(now, sender);

        return event::CLAIMED;
    }

    minstd::string_view address_claim::to_string( claim_state   state ) noexcept
    {
        switch (state)
        {
        case claim_state::IDLE:
            return "idle";
        case claim_state::PROBING:
            return "probing";
        case claim_state::CLAIMED:
            return "claimed";
        }

        return "unknown";
    }
} // namespace minimaltcpip
