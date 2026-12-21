// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include <array>
#include <optional>
#include <random>
#include <result>

#include "ip_datagram.h"
#include "ipv6_address.h"
#include "ipv6_configuration.h"
#include "mld_messages.h"
#include "stack_time.h"

namespace minimaltcpip
{
    class mld_reporter_sender
    {
    public:
        //  Fails when the interface refuses it.

        virtual minstd::simple_result send_listener_report( const ip_datagram &report ) = 0;

    protected:
        ~mld_reporter_sender() = default;
    };

    //  Tells the link which groups one interface is in (RFC 3810, as a host): each one's start and end, and all of them
    //      when asked.  A switch or access point that listens for this may otherwise send us nothing for our
    //      solicited-node groups, and others can't find our addresses.  Every node's group is never reported, as everyone
    //      is in it.  Single-threaded.
    //
    //      reporter.follow(addresses.configuration(), addresses.link_local(), now);       //  after any change to them
    //      reporter.poll(now, sender);                                                    //  before addresses.poll()
    //
    //  In that order, a group is reported before the address it is for is checked, so a switch lets the answer through.

    class mld_reporter
    {
    public:
        static constexpr uint32_t TRANSMISSIONS = 2;                        //  of each change, in case one is lost
        static constexpr milliseconds REPORT_INTERVAL{1000};                //  within which it is sent again

        //  How long one query in version 1 has us use it: twice the usual time between queries, and the time to answer
        //      one (RFC 3810 9.12).

        static constexpr milliseconds VERSION_1_TIME{260000};

        //  In no group.  'seed' spreads when reports are sent.

        void start( uint64_t seed ) noexcept;

        //  The groups to be in, and the address to report from.  When that changes, every group is reported again, as
        //      routers ignore what came from no address (RFC 3590).

        void follow( const ipv6_configuration                  &configuration,
                     const minstd::optional<ipv6_address>      &link_local,
                     stack_time                                now ) noexcept;

        void input( const mld_query &query, stack_time now ) noexcept;

        //  A report the interface refuses is sent again within REPORT_INTERVAL.

        void poll( stack_time now, mld_reporter_sender &sender );

        stack_time next_deadline() const noexcept;

    private:
        //  Twice the addresses, so there is always a place for one we join beside those we left.

        static constexpr uint32_t ENTRIES = mld_report::MAX_RECORDS;

        struct entry
        {
            ipv6_address        group_;
            bool                listening_ = false;
            uint32_t            changes_left_ = 0;                  //  to send; with none, and not listening, the place is free
            stack_time          due_at_ = NO_DEADLINE;              //  its next record, a change if any is left
        };

        minstd::array<entry, ENTRIES>                       entries_;
        ipv6_address                                        source_;
        stack_time                                          version_1_until_;
        minstd::fast_single_threaded_low_quality_rng        random_;

        void join( const ipv6_address &group, stack_time now ) noexcept;

        static void report_change( entry &held, stack_time now ) noexcept;

        static void record_sent( entry &held, bool sent, stack_time again ) noexcept;

        milliseconds up_to( milliseconds most ) noexcept;
    };
} // namespace minimaltcpip
