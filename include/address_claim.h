// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include <optional>
#include <random>
#include <result>

#include "arp.h"
#include "ipv4_address.h"
#include "mac_address.h"
#include "stack_time.h"

namespace minimaltcpip
{
    //  IPv4 address conflict detection (RFC 5227) for one address on one interface: the address is probed with ARP
    //      before it is used, announced once nobody answers, then defended.  A second claim on it within
    //      DEFEND_INTERVAL of a defence gives it up (RFC 5227 2.4 (b)).  A probe the interface refuses, its link down
    //      or its driver gone, doesn't count: it is sent again PROBE_MIN to PROBE_MAX later, so the address is
    //      claimed only once PROBE_NUM probes went out unanswered.  Single-threaded.
    //
    //      claim.start(hardware, address, seed, now);
    //      ...  claim.input(arp_packet, now, sender)  and  claim.poll(now, sender)  report CLAIMED, CONFLICT or LOST.

    class address_claim_sender
    {
    public:

        //  Broadcast ARP requests from the interface's hardware address: a probe (sender 0.0.0.0) asks whether anyone
        //      has 'address'; an announcement (sender and target 'address') claims it.  A probe fails when the interface refuses it.

        virtual minstd::simple_result send_arp_probe(ipv4_address address) = 0;
        virtual void send_arp_announcement(ipv4_address address) = 0;

    protected:

        ~address_claim_sender() = default;
    };

#ifdef INCLUDE_TEST_HELPERS
    class address_claim_test_access;
#endif

    class address_claim
    {
    private:

        //  RFC 5227's timings, fixed by the protocol.

        static constexpr milliseconds PROBE_WAIT{1000};
        static constexpr milliseconds PROBE_MIN{1000};
        static constexpr milliseconds PROBE_MAX{2000};
        static constexpr milliseconds ANNOUNCE_WAIT{2000};
        static constexpr milliseconds DEFEND_INTERVAL{10000};

    public:

        static constexpr uint32_t PROBE_NUM = 3;
        static constexpr uint32_t ANNOUNCE_NUM = 2;
        static constexpr milliseconds ANNOUNCE_INTERVAL{2000};

        //  The longest a check takes from start() to CLAIMED, when the interface takes every probe.

        static constexpr milliseconds MAX_CHECK_TIME = PROBE_WAIT + (PROBE_NUM - 1) * PROBE_MAX + ANNOUNCE_WAIT;

        enum class claim_state : uint32_t
        {
            IDLE = 0,
            PROBING,        //  the address must not be used yet
            CLAIMED,
        };

        enum class event : uint32_t
        {
            NONE = 0,
            CLAIMED,        //  nobody answered the probes: the address may be used
            CONFLICT,       //  another host has the address being probed
            DEFENDED,
            LOST,           //  claimed again too soon after a defence: the address must no longer be used
        };

        //  The first probe waits up to PROBE_WAIT, so hosts started together don't probe in step.  'seed' drives that
        //      wait and the spacing of the probes.

        void start( const mac_address       &hardware,
                    ipv4_address            address,
                    uint64_t                seed,
                    stack_time              now );

        //  IDLE, sending nothing.

        void stop();

        //  Every ARP packet the interface receives.  While probing, another host's claim on the address, or its probe
        //      for it, is a CONFLICT; once claimed, another host's claim is answered with an announcement.

        event input( const arp_packet       &packet,
                     stack_time             now,
                     address_claim_sender   &sender );

        event poll( stack_time              now,
                    address_claim_sender    &sender );

        stack_time next_deadline() const noexcept
        {
            return deadline_;
        }

        claim_state state() const noexcept
        {
            return state_;
        }

        //  One that was read goes on with a seed of its own.

        void reseed( uint64_t seed )
        {
            random_number_generator_.seed(seed);
        }

        template <typename Archive, typename Self>
        static void transfer(Archive &archive, Self &self)
        {
            archive.enumeration(self.state_, claim_state::CLAIMED);
            archive(self.mac_address_, self.ip_address_, self.probes_sent_, self.announcements_left_, self.deadline_, self.defended_);
            archive.require(self.announcements_left_ <= ANNOUNCE_NUM);
            archive.require((self.state_ != claim_state::CLAIMED) || (self.deadline_ == NO_DEADLINE) || (self.announcements_left_ > 0));
        }

    private:

#ifdef INCLUDE_TEST_HELPERS
        friend class address_claim_test_access;
#endif

        //  Data members

        claim_state                                     state_ = claim_state::IDLE;
        mac_address                                     mac_address_;
        ipv4_address                                    ip_address_;
        minstd::fast_single_threaded_low_quality_rng    random_number_generator_;
        uint32_t                                        probes_sent_ = 0;
        uint32_t                                        announcements_left_ = 0;
        stack_time                                      deadline_ = NO_DEADLINE;
        minstd::optional<stack_time>                    defended_;

        //  Methods

        void announce( stack_time                now,
                       address_claim_sender      &sender);

        //  From none up to 'most', inclusive.

        milliseconds random_up_to( milliseconds          most );
    };
} // namespace minimaltcpip
