// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <optional>
#include <result>

#include "address_claim.h"
#include "arp.h"
#include "ip_endpoints.h"
#include "ipv4.h"
#include "ipv4_address.h"
#include "mac_address.h"
#include "net_bytes.h"
#include "network_stack_limits.h"
#include "port_number.h"
#include "secure_random.h"
#include "stack_time.h"

namespace minimaltcpip
{
    //  DHCP for IPv4 (RFC 2131, options from RFC 2132): its messages, and a client's state machine.

    inline constexpr udp_port DHCP_SERVER_PORT(67);
    inline constexpr udp_port DHCP_CLIENT_PORT(68);

#ifdef INCLUDE_TEST_HELPERS
    class dhcp_message_test_access;
    class dhcp_client_test_access;
#endif

    //  The fields of a message this client uses: a record, built with designated initializers to send one and by
    //      parse() on receipt.  An option that is absent reads as 0 or the unspecified address.

    class dhcp_message
    {
    public:

        static constexpr size_t MAX_SIZE = 548;                         //  what every host must take: 576 less the IP and UDP headers
        static constexpr uint32_t INFINITE_LEASE = 0xFFFFFFFFU;

        enum class message_type : uint8_t
        {
            NONE = 0,
            DISCOVER = 1,
            OFFER,
            REQUEST,
            DECLINE,
            ACK,
            NAK,
            RELEASE,
            INFORM,
        };

        uint8_t                 op_ = 0;
        uint32_t                xid_ = 0;
        uint16_t                seconds_ = 0;
        uint16_t                flags_ = 0;
        ipv4_address            client_ip_address_;
        ipv4_address            your_address_;
        mac_address             client_hardware_;
        message_type            type_ = message_type::NONE;
        ipv4_address            server_identifier_;
        ipv4_address            requested_ip_address_;
        ipv4_address            subnet_mask_;
        ipv4_address            router_ip_address_;
        ipv4_address            dns_server_ip_address_;
        uint32_t                lease_seconds_ = 0;
        uint32_t                renewal_seconds_ = 0;
        uint32_t                rebinding_seconds_ = 0;

        enum class parse_result_code : uint32_t
        {
            SUCCESS = 0,
            TOO_SHORT,                  //  less than MIN_SIZE
            NOT_ETHERNET,               //  another hardware type or address length
            NO_MAGIC_COOKIE,            //  BOOTP without DHCP's options
            OPTION_OVERRUN,             //  an option runs past the end
            NO_MESSAGE_TYPE,
        };

        using parse_result = minstd::value_result<parse_result_code, dhcp_message>;
        using message_buffer = byte_buffer<MAX_SIZE>;

        //  Option overload (52) isn't supported: the file and sname fields are never read.

        static parse_result parse(byte_view data) noexcept;

        static minstd::string_view to_string(parse_result_code code) noexcept;

        //  Each option that is set, the client identifier on every request a client sends, and on a DISCOVER or REQUEST the
        //      list of parameters this client wants.

        message_buffer to_bytes() const noexcept;

    private :

#ifdef INCLUDE_TEST_HELPERS
        friend class dhcp_message_test_access;
#endif

        friend class dhcp_client;

        static constexpr size_t     FIXED_SIZE = 236;
        static constexpr size_t     MIN_SIZE = FIXED_SIZE + 4;          //  the fixed fields and the magic cookie
        static constexpr uint8_t    BOOTREQUEST = 1;
        static constexpr uint8_t    BOOTREPLY = 2;
        static constexpr uint16_t   FLAG_BROADCAST = 0x8000;
    };

    //  The prefix length of a contiguous netmask of 1-32 bits; 0 for anything else.

    uint32_t prefix_length_of(ipv4_address netmask);

    //  A DHCP client for one interface.  Single-threaded, like the stack that owns it.  It sends through a dhcp_sender
    //      and reports what its lease did.  Every address a server grants, at first or by moving a renewal, is checked
    //      with an address_claim before it is used: declined if another host has it, then announced and defended
    //      (RFC 5227).  A renewal that moves the address keeps the old one in use until the new one is checked.  When
    //      the link comes back up, the address in use is taken out of use, since the link may now reach another
    //      network: the client asks a server to confirm the lease (INIT-REBOOT, RFC 2131 3.7), then checks the address
    //      again (RFC 5227 2.1).  With no answer it checks and keeps the lease it had, unless that has expired.
    //
    //      client.start(mac, random, now, sender);
    //      ...  client.input(message or arp_packet, now, sender)  and  client.poll(now, sender)  report LEASED, RENEWED
    //      or LOST.

    class dhcp_sender : public address_claim_sender
    {
    public:
        //  The source is unspecified while the client has no address; the destination is the limited broadcast or a
        //      server.

        virtual void send_dhcp( byte_view               message,
                                const ipv4_endpoints    &endpoints ) = 0;

    protected:

        ~dhcp_sender() = default;
    };

    class dhcp_client
    {
    public:

        enum class client_state : uint32_t
        {
            STOPPED = 0,
            SELECTING,
            REQUESTING,
            REBOOTING,              //  asking any server to confirm the lease held when the link came up
            CHECKING,               //  probing an address before using it, newly acknowledged or held when the link came up; a moved renewal's old address is still in use
            BOUND,
            RENEWING,
            REBINDING,
        };

        enum class event : uint32_t
        {
            NONE = 0,
            LEASED,                 //  a new lease, or a renewal that changed the address
            RENEWED,
            LOST,                   //  refused, expired, or taken by another host: the address is no longer ours
            SUSPENDED,              //  out of use while it is confirmed and checked again
            RESUMED,                //  confirmed or kept, checked again, and back in use
        };

        enum class dhcp_option : uint8_t
        {
            OPTION_PAD = 0,
            OPTION_SUBNET_MASK = 1,
            OPTION_ROUTER = 3,
            OPTION_DNS_SERVER = 6,
            OPTION_REQUESTED_ADDRESS = 50,
            OPTION_LEASE_TIME = 51,
            OPTION_MESSAGE_TYPE = 53,
            OPTION_SERVER_IDENTIFIER = 54,
            OPTION_PARAMETER_LIST = 55,
            OPTION_RENEWAL_TIME = 58,
            OPTION_REBINDING_TIME = 59,
            OPTION_CLIENT_IDENTIFIER = 61,
            OPTION_END = 255,
        };

        struct lease
        {
            ipv4_address        ip_address_;
            uint32_t            prefix_length_ = 0;
            ipv4_address        gateway_ip_address_;            //  unspecified: none
            ipv4_address        dns_server_ip_address_;         //  unspecified: none
            ipv4_address        server_;
            uint32_t            lease_seconds_ = 0;
            stack_time          acquired_;                      //  the first REQUEST of its transaction: its other times count from this (RFC 2131 4.4.1)
            stack_time          renew_;                         //  T1, NO_DEADLINE for an infinite lease
            stack_time          rebind_;                        //  T2
            stack_time          expires_;

            template <typename Archive, typename Self>
            static void transfer(Archive &archive, Self &self)
            {
                archive(self.ip_address_, self.prefix_length_, self.gateway_ip_address_, self.dns_server_ip_address_, self.server_);
                archive(self.lease_seconds_, self.acquired_, self.renew_, self.rebind_, self.expires_);
                archive.require(self.prefix_length_ <= 32);
            }
        };

        struct statistics
        {
            uint32_t discovers_ = 0;
            uint32_t requests_ = 0;
            uint32_t offers_ = 0;
            uint32_t acks_ = 0;
            uint32_t naks_ = 0;
            uint32_t ignored_ = 0;           //  replies to another transaction, or that made no sense in the state
            uint32_t leases_ = 0;
            uint32_t renewals_ = 0;
            uint32_t losses_ = 0;
            uint32_t releases_ = 0;
            uint32_t declines_ = 0;          //  another host had the address
            uint32_t defenses_ = 0;          //  announcements answering another host's claim on our address

            template <typename Archive, typename Self>
            static void transfer(Archive &archive, Self &self)
            {
                archive(self.discovers_, self.requests_, self.offers_, self.acks_, self.naks_, self.ignored_);
                archive(self.leases_, self.renewals_, self.losses_, self.releases_, self.declines_, self.defenses_);
            }
        };

        //  Begins with a DISCOVER at once, and counts afresh.  The transaction ids, the retry jitter and the address
        //      checks' seeds come from 'random'.

        void start( const mac_address               &hardware,
                    const secure_random             &random,
                    stack_time                      now,
                    dhcp_sender                     &sender );

        //  RELEASE to the server if a lease is held, then STOPPED.

        void release( dhcp_sender                   &sender );

        //  STOPPED, sending nothing.

        void stop();

        event input( const dhcp_message             &message,
                     stack_time                     now,
                     dhcp_sender                    &sender );

        //  Every ARP packet the interface receives.  Another host on the address being checked has it declined; one
        //      claiming the leased address is answered with an announcement, and a second claim within
        //      address_claim::DEFEND_INTERVAL gives the address up.

        event input( const arp_packet               &packet,
                     stack_time                     now,
                     dhcp_sender                    &sender );

        event poll( stack_time                      now,
                    dhcp_sender                     &sender );

        //  The link came up again, perhaps on another network.  A lease held is SUSPENDED until it is confirmed and its
        //      address checked, and one already SUSPENDED is confirmed afresh.  Otherwise discovery starts again at once,
        //      unless a DECLINE's wait isn't over: a lease granted but still being checked is dropped, and with it the
        //      old address of a renewal that moved, which is LOST.

        event link_up( stack_time           now,
                       dhcp_sender          &sender );

        stack_time next_deadline() const noexcept;

        client_state state() const noexcept
        {
            return state_;
        }

        bool has_lease() const noexcept
        {
            return !lease_.ip_address_.is_unspecified();
        }

        //  The lease in use: empty until an address has been checked.

        const lease &current_lease() const noexcept
        {
            return lease_;
        }

        const statistics &counts() const noexcept
        {
            return statistics_;
        }

        static minstd::string_view to_string( client_state      state ) noexcept;

        //  One that was read goes on with random numbers of its own.

        void resume( const secure_random        &random );

        template <typename Archive, typename Self>
        static void transfer(Archive &archive, Self &self)
        {
            archive.enumeration(self.state_, client_state::REBINDING);
            archive(self.mac_address_, self.xid_, self.began_, self.discover_seconds_, self.request_sent_, self.retry_interval_, self.deadline_);
            archive(self.requests_sent_, self.recent_conflicts_, self.suspended_, self.offered_ip_address_, self.offer_server_ip_address_);
            archive(self.lease_, self.claim_, self.candidate_, self.checking_, self.statistics_);
        }

    private:

#ifdef INCLUDE_TEST_HELPERS
        friend class dhcp_client_test_access;
#endif

        static constexpr milliseconds FIRST_RETRY{4000};
        static constexpr milliseconds MAX_RETRY{64000};
        static constexpr milliseconds RETRY_JITTER{1000};
        static constexpr uint32_t MAX_REQUESTS = network_stack_limits::DHCP_MAX_REQUESTS;
        static constexpr uint32_t MAX_REBOOT_REQUESTS = network_stack_limits::DHCP_MAX_REBOOT_REQUESTS;
        static constexpr milliseconds MIN_RENEW_RETRY{60000};
        static constexpr uint32_t MAX_CONFLICTS = 10;
        static constexpr milliseconds RATE_LIMIT_INTERVAL{60000};
        static constexpr milliseconds DECLINE_WAIT{10000};

        //  What a message sets beyond what the client always sends.  An address left out is the unspecified one, as an
        //      absent field is on the wire.

        struct outgoing_message
        {
            dhcp_message::message_type      type_ = dhcp_message::message_type::NONE;
            ipv4_address                    client_ip_address_;
            ipv4_address                    requested_ip_address_;
            ipv4_address                    server_identifier_;
            bool                            broadcast_ = false;
            uint16_t                        seconds_ = 0;
        };

        //  Data members

        using lease_result = minstd::value_result<minstd::simple_success_or_failure, lease>;

        client_state            state_ = client_state::STOPPED;

        mac_address             mac_address_;
        minstd::optional<secure_random>     random_;            //  empty until it is started
        uint32_t                xid_ = 0;
        stack_time              began_;                         //  of this acquisition, renewal or confirmation, for 'secs'
        uint16_t                discover_seconds_ = 0;          //  a REQUEST repeats its DISCOVER's 'secs', for relays (RFC 2131 3.1)
        stack_time              request_sent_;                  //  the first REQUEST of this transaction
        milliseconds            retry_interval_ = FIRST_RETRY;
        stack_time              deadline_ = NO_DEADLINE;        //  in CHECKING, when the candidate or a held lease expires
        uint32_t                requests_sent_ = 0;
        uint32_t                recent_conflicts_ = 0;          //  since the last lease bound
        lease                   suspended_;                     //  held when the link came up, until it is confirmed, kept or lost
        ipv4_address            offered_ip_address_;
        ipv4_address            offer_server_ip_address_;
        lease                   lease_;
        address_claim           claim_;                         //  of lease_'s address
        lease                   candidate_;
        address_claim           checking_;                      //  of candidate_'s address
        statistics              statistics_;

        //  Methods

        uint64_t        random();

        uint32_t        new_xid();

        uint16_t        seconds_since_began( stack_time     now ) const noexcept;

        void            next_retry( stack_time              now );

        void            drop_leases();

        void            reset_selecting( stack_time         began );

        void            begin_selecting( stack_time         now,
                                         dhcp_sender        &sender );

        void            send_discover( stack_time           now,
                                       dhcp_sender          &sender );

        void            send_request( stack_time            now,
                                      dhcp_sender           &sender );

        void            send_renewal( stack_time            now,
                                      dhcp_sender           &sender );

        void            begin_rebooting( stack_time         now,
                                         dhcp_sender        &sender );

        void            send_reboot_request( stack_time     now,
                                             dhcp_sender    &sender );

        //  Counts the message as ignored.

        event           ignore() noexcept;

        event           input_selecting( const dhcp_message     &message,
                                         stack_time             now,
                                         dhcp_sender            &sender );

        event           input_requesting( const dhcp_message    &message,
                                          stack_time            now,
                                          dhcp_sender           &sender );

        event           input_renewing( const dhcp_message      &message,
                                        stack_time              now,
                                        dhcp_sender             &sender );

        event           input_rebooting( const dhcp_message     &message,
                                         stack_time             now,
                                         dhcp_sender            &sender );

        //  Begins checking the address an ACK grants.

        event           check_acknowledged( const dhcp_message  &message,
                                            stack_time          now );

        //  Fails unless the message is an ACK granting a usable address.

        lease_result    lease_from( const dhcp_message      &message ) const;

        void            begin_checking( const lease         &granted,
                                        stack_time          now );

        //  Drops the candidate and starts over.  LOST if a lease was held or suspended.

        event           abandon_check( stack_time           now,
                                       dhcp_sender          &sender );

        event           bind();

        void            decline( const lease                &declined,
                                 stack_time                 now,
                                 dhcp_sender                &sender);

        event           give_up_old_address();

        event           lose( stack_time                    now,
                              dhcp_sender                   &sender);

        void            send( const outgoing_message        &outgoing,
                              const ipv4_endpoints          &endpoints,
                              dhcp_sender                   &sender );
    };
} // namespace minimaltcpip
