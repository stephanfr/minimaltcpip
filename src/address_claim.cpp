// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "address_claim.h"

namespace minimaltcpip
{
    void address_claim::start( const mac_address            &mac_address,
                               ipv4_address                 ip_address,
                               uint64_t                     random_seed,
                               uint64_t                     now_ms )
    {
        state_ = claim_state::PROBING;
        mac_address_ = mac_address;
        ip_address_ = ip_address;
        random_number_generator_.seed(random_seed);
        probes_sent_ = 0;
        announcements_left_ = 0;
        defended_ms_.reset();
        deadline_ms_ = now_ms + random_number_generator_() % (PROBE_WAIT_MS + 1);
    }

    void address_claim::stop()
    {
        state_ = claim_state::IDLE;
        deadline_ms_ = NO_DEADLINE;
        defended_ms_.reset();
    }

    void address_claim::announce( uint64_t                  now_ms,
                                  address_claim_sender &sender)
    {
        sender.send_arp_announcement(ip_address_);
        announcements_left_--;
        deadline_ms_ = (announcements_left_ > 0) ? now_ms + ANNOUNCE_INTERVAL_MS : NO_DEADLINE;
    }

    address_claim::event address_claim::input( const arp_packet             &packet,
                                               uint64_t                     now_ms,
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

        if (defended_ms_ && (now_ms - *defended_ms_ < DEFEND_INTERVAL_MS))
        {
            stop();
            return event::LOST;
        }

        defended_ms_ = now_ms;
        sender.send_arp_announcement(ip_address_);

        return event::DEFENDED;
    }

    address_claim::event address_claim::poll( uint64_t                     now_ms,
                                              address_claim_sender         &sender)
    {
        if (now_ms < deadline_ms_)
        {
            return event::NONE;
        }

        if (state_ == claim_state::CLAIMED)
        {
            announce(now_ms, sender);
            return event::NONE;
        }

        if (probes_sent_ < PROBE_NUM)
        {
            if (sender.send_arp_probe(ip_address_))
            {
                probes_sent_++;
            }

            deadline_ms_ = now_ms + ((probes_sent_ < PROBE_NUM) ? PROBE_MIN_MS + random_number_generator_() % (PROBE_MAX_MS - PROBE_MIN_MS + 1) : ANNOUNCE_WAIT_MS);
            return event::NONE;
        }

        state_ = claim_state::CLAIMED;
        announcements_left_ = ANNOUNCE_NUM;
        announce(now_ms, sender);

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
