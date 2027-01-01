// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <result>

#include "expiring_entries.h"
#include "network_stack_limits.h"
#include "stack_time.h"
#include "tcp.h"

namespace minimaltcpip
{
    //  A connection in TIME-WAIT, kept without its buffers: the next sequence numbers each way, and when it ends.

    struct tcp_time_wait_entry
    {
        uint32_t                link_ = 0;                  //  it was on: peers on two links can have one link-local address
        tcp_endpoints           endpoints_;
        tcp_sequence            snd_nxt_;
        tcp_sequence            rcv_nxt_;
        stack_time              expires_;

        template <typename Archive, typename Self>
        static void transfer(Archive &archive, Self &self)
        {
            archive(self.link_, self.endpoints_, self.snd_nxt_, self.rcv_nxt_, self.expires_);
        }
    };

    enum class tcp_time_wait_answer : uint32_t
    {
        NOTHING = 0,
        ACKNOWLEDGE,                //  with SND.NXT and RCV.NXT, as the connection would have
        REOPEN,                     //  a SYN past RCV.NXT, which a listener can take (RFC 9293 MAY-2): then remove() the entry
    };

    //  The connections in TIME-WAIT (RFC 9293 3.10.7.4), so a closed connection needs no slot or buffers.  When it is
    //      full, the entry that would end soonest makes room.
    //
    //      table.add({.link_ = link, .endpoints_ = endpoints, .snd_nxt_ = next, .rcv_nxt_ = expected, .expires_ = now + table.DURATION});
    //
    //      if (table.input(link, endpoints, segment, now) == tcp_time_wait_answer::ACKNOWLEDGE) ...

    class tcp_time_wait_table
    {
    public:
        static constexpr size_t ENTRIES = network_stack_limits::TCP_TIME_WAIT_ENTRIES;
        static constexpr milliseconds DURATION = network_stack_limits::TCP_TIME_WAIT;

        using find_result = minstd::reference_result<minstd::simple_success_or_failure, const tcp_time_wait_entry>;

        //  In place of any entry for the same connection.

        void add(const tcp_time_wait_entry &entry) noexcept;

        void remove(uint32_t link, const tcp_endpoints &endpoints) noexcept;

        find_result find(uint32_t link, const tcp_endpoints &endpoints) const noexcept;

        //  For a segment to the connection: a RST exactly at RCV.NXT ends the entry (RFC 5961 3.2), a FIN restarts it,
        //      and anything else that takes sequence numbers is acknowledged.  NOTHING for a connection it doesn't hold.

        tcp_time_wait_answer input(uint32_t link, const tcp_endpoints &endpoints, const tcp_segment &segment, stack_time now) noexcept;

        void poll(stack_time now) noexcept;

        stack_time next_deadline() const noexcept;

        size_t size() const noexcept;

        template <typename Archive, typename Self>
        static void transfer(Archive &archive, Self &self)
        {
            archive(self.entries_);
        }

    private:
        expiring_entries<tcp_time_wait_entry, ENTRIES> entries_;
    };
} // namespace minimaltcpip
