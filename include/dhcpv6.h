// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <inplace_vector>
#include <optional>
#include <result>

#include "ipv6_address.h"
#include "mac_address.h"
#include "net_bytes.h"
#include "network_stack_limits.h"
#include "port_number.h"
#include "secure_random.h"
#include "stack_time.h"

namespace minimaltcpip
{
    //  DHCP for IPv6 (RFC 8415): its messages, and a client that leases one address and learns DNS servers (RFC 3646).
    //      No prefix delegation, reconfiguration, rapid commit, authentication or temporary addresses.

    inline constexpr udp_port DHCPV6_CLIENT_PORT(546);
    inline constexpr udp_port DHCPV6_SERVER_PORT(547);

    //  All_DHCP_Relay_Agents_and_Servers, where this client sends everything.

    inline constexpr ipv6_address DHCPV6_SERVERS(0xFF02, 0, 0, 0, 0, 0, 1, 2);

#ifdef INCLUDE_TEST_HELPERS
    class dhcpv6_client_test_access;
#endif

    //  The fields this client uses: a record, built with designated initializers to send one and by parse() on receipt.
    //      Of the IA_NAs, only the first is read, and of its addresses only the first.

    class dhcpv6_message
    {
    public:
        static constexpr size_t MAX_DUID_SIZE = 130;                    //  its type and 128 bytes (RFC 8415 11.1)
        static constexpr size_t MAX_SIZE = 256;                         //  of what this client sends
        static constexpr uint32_t INFINITY = 0xFFFFFFFFU;               //  of a lifetime, T1 or T2
        static constexpr uint32_t DNS_SERVERS = network_stack_limits::IPV6_DNS_SERVERS;

        enum class message_type : uint8_t
        {
            NONE = 0,
            SOLICIT = 1,
            ADVERTISE,
            REQUEST,
            CONFIRM,
            RENEW,
            REBIND,
            REPLY,
            RELEASE,
            DECLINE,
            RECONFIGURE,
            INFORMATION_REQUEST,
        };

        enum class status : uint16_t
        {
            SUCCESS = 0,
            UNSPECIFIED_FAILURE,
            NO_ADDRESSES_AVAILABLE,
            NO_BINDING,
            NOT_ON_LINK,
            USE_MULTICAST,
        };

        using duid = byte_buffer<MAX_DUID_SIZE>;
        using dns_server_list = minstd::inplace_vector<ipv6_address, DNS_SERVERS>;

        struct leased_address
        {
            ipv6_address        ip_address_;
            uint32_t            preferred_seconds_ = 0;
            uint32_t            valid_seconds_ = 0;
        };

        //  An IA_NA: what is asked for, or given.

        struct identity_association
        {
            uint32_t                                iaid_ = 0;
            uint32_t                                t1_seconds_ = 0;            //  0: the client chooses
            uint32_t                                t2_seconds_ = 0;
            minstd::optional<leased_address>        address_;
            status                                  status_ = status::SUCCESS;
        };

        message_type                                            type_ = message_type::NONE;
        uint32_t                                                transaction_id_ = 0;        //  24 bits
        duid                                                    client_id_;
        duid                                                    server_id_;                 //  empty: none
        minstd::optional<identity_association>                  ia_;
        status                                                  status_ = status::SUCCESS;
        uint8_t                                                 preference_ = 0;
        uint16_t                                                elapsed_ = 0;               //  in hundredths of a second
        dns_server_list                                         dns_servers_;
        minstd::optional<uint32_t>                              refresh_seconds_;
        minstd::optional<uint32_t>                              sol_max_rt_seconds_;
        minstd::optional<uint32_t>                              inf_max_rt_seconds_;

        enum class parse_result_code : uint32_t
        {
            SUCCESS = 0,
            TOO_SHORT,                  //  less than its type and transaction id
            OPTION_OVERRUN,             //  an option runs past what holds it
            BAD_OPTION,                 //  shorter than its fixed fields, or a DUID too long
        };

        using parse_result = minstd::value_result<parse_result_code, dhcpv6_message>;
        using message_buffer = byte_buffer<MAX_SIZE>;

        static parse_result parse( byte_view data ) noexcept;

        static minstd::string_view to_string( parse_result_code code ) noexcept;

        //  What a client sends: each field that is set, but none of a server's, and the options this client asks for,
        //      but not on a RELEASE or DECLINE: the DNS servers, and on an INFORMATION_REQUEST the refresh time and
        //      INF_MAX_RT, on the others SOL_MAX_RT.

        message_buffer to_bytes() const noexcept;
    };

    class dhcpv6_sender
    {
    public:
        //  To DHCPV6_SERVERS from the link-local address.  Fails when the interface refuses it.

        virtual minstd::simple_result send_dhcpv6( byte_view message ) = 0;

    protected:
        ~dhcpv6_sender() = default;
    };

    //  A DHCPv6 client for one interface.  Single-threaded, like the stack that owns it.  It does as much as routers
    //      ask: MANAGED leases an address and learns DNS servers, OTHER_CONFIGURATION only learns them.  It follows a
    //      router that asks more, never one that asks less, so a lease goes on as long as it can be renewed.  It names
    //      itself by the interface's hardware address (DUID-LL), so a server can reserve an address for it.
    //
    //      client.start(mac, random);
    //      client.follow(mode, now);           //  as routers' flags say, once the link-local address is usable
    //      ...  client.input(message, now, sender)  and  client.poll(now, sender)  report LEASED, RENEWED or LOST.

    class dhcpv6_client
    {
    private:
#ifdef INCLUDE_TEST_HELPERS
        friend class dhcpv6_client_test_access;
#endif

        static constexpr milliseconds MAX_FIRST_DELAY{1000};
        static constexpr milliseconds DEFAULT_MAX_RETRY{3600000};       //  SOL_MAX_RT and INF_MAX_RT until a server sets them
        static constexpr seconds MIN_MAX_RETRY{60};
        static constexpr seconds MAX_MAX_RETRY{86400};
        static constexpr seconds DEFAULT_REFRESH{86400};
        static constexpr seconds MIN_REFRESH{600};

        struct offer
        {
            dhcpv6_message::duid            server_;
            ipv6_address                    ip_address_;
            uint8_t                         preference_ = 0;

            template <typename Archive, typename Self>
            static void transfer(Archive &archive, Self &self)
            {
                archive(self.server_, self.ip_address_, self.preference_);
            }
        };

    public:
        static constexpr uint32_t IAID = 1;                             //  its only IA_NA: the DUID is the interface's own

        enum class mode : uint32_t
        {
            NONE = 0,
            OTHER_CONFIGURATION,
            MANAGED,
        };

        enum class client_state : uint32_t
        {
            STOPPED = 0,
            IDLE,                       //  started, and asked for nothing
            SOLICITING,
            REQUESTING,
            BOUND,
            RENEWING,
            REBINDING,
            CONFIRMING,                 //  asking whether the lease held when the link came up is good on this link
            DECLINING,                  //  another host had the address
            INFORMING,
            INFORMED,
        };

        enum class event : uint32_t
        {
            NONE = 0,
            LEASED,                     //  an address to check and use: new, moved by a renewal, or confirmed
            RENEWED,                    //  the same address, for longer
            LOST,                       //  the address is no longer ours
        };

        struct lease
        {
            ipv6_address                ip_address_;                    //  unspecified: none
            dhcpv6_message::duid        server_;
            stack_time                  renew_ = NO_DEADLINE;           //  T1
            stack_time                  rebind_ = NO_DEADLINE;          //  T2
            stack_time                  preferred_until_ = NO_DEADLINE;
            stack_time                  valid_until_ = NO_DEADLINE;

            template <typename Archive, typename Self>
            static void transfer(Archive &archive, Self &self)
            {
                archive(self.ip_address_, self.server_, self.renew_, self.rebind_, self.preferred_until_, self.valid_until_);
            }
        };

        struct statistics
        {
            uint32_t sent_ = 0;             //  that the interface took
            uint32_t ignored_ = 0;          //  for another client or transaction, or that made no sense in the state
            uint32_t leases_ = 0;
            uint32_t renewals_ = 0;
            uint32_t losses_ = 0;
            uint32_t declines_ = 0;

            template <typename Archive, typename Self>
            static void transfer(Archive &archive, Self &self)
            {
                archive(self.sent_, self.ignored_, self.leases_, self.renewals_, self.losses_, self.declines_);
            }
        };

        using dns_servers = dhcpv6_message::dns_server_list;

        //  IDLE, counting afresh.  The transaction ids and the waits come from 'random'.

        void start( const mac_address &hardware, const secure_random &random ) noexcept;

        //  Begins what the routers ask for, after a random wait of up to a second, unless it does as much already.

        void follow( mode wanted, stack_time now ) noexcept;

        //  One RELEASE if a lease is held, then STOPPED.

        void release( dhcpv6_sender &sender );

        void stop() noexcept;

        event input( const dhcpv6_message &message, stack_time now, dhcpv6_sender &sender );

        event poll( stack_time now, dhcpv6_sender &sender );

        //  The link came up again, perhaps on another network.  A lease held is confirmed, then LEASED again unless the
        //      server says it is not for this link; anything else starts over.

        void link_up( stack_time now ) noexcept;

        //  Another host has the leased address: DECLINE it, then solicit another.  LOST.

        event declined( stack_time now ) noexcept;

        stack_time next_deadline() const noexcept;

        client_state state() const noexcept
        {
            return state_;
        }

        bool has_lease() const noexcept
        {
            return !lease_.ip_address_.is_unspecified();
        }

        const lease &current_lease() const noexcept
        {
            return lease_;
        }

        //  From the latest reply that gave any.

        const dns_servers &learned_dns_servers() const noexcept
        {
            return dns_servers_;
        }

        const statistics &counts() const noexcept
        {
            return statistics_;
        }

        static minstd::string_view to_string( client_state state ) noexcept;

        //  One that was read goes on with random numbers of its own.

        void resume( const secure_random &random ) noexcept
        {
            random_ = random;
        }

        template <typename Archive, typename Self>
        static void transfer(Archive &archive, Self &self)
        {
            archive.enumeration(self.state_, client_state::INFORMED);
            archive.enumeration(self.mode_, mode::MANAGED);
            archive(self.hardware_, self.transaction_id_, self.began_, self.retry_at_, self.retry_interval_, self.sent_, self.sol_max_rt_, self.inf_max_rt_);
            archive(self.offer_, self.refresh_at_, self.lease_, self.declining_, self.dns_servers_, self.statistics_);
            archive.require((self.state_ != client_state::REQUESTING) || self.offer_);
        }

    private:
        client_state                        state_ = client_state::STOPPED;
        mode                                mode_ = mode::NONE;
        mac_address                         hardware_;
        minstd::optional<secure_random>     random_;
        uint32_t                            transaction_id_ = 0;
        stack_time                          began_;                         //  when this exchange's first message went
        stack_time                          retry_at_ = NO_DEADLINE;        //  the next message, or the end of the exchange
        milliseconds                        retry_interval_{0};
        uint32_t                            sent_ = 0;                      //  in this exchange
        milliseconds                        sol_max_rt_ = DEFAULT_MAX_RETRY;
        milliseconds                        inf_max_rt_ = DEFAULT_MAX_RETRY;
        minstd::optional<offer>             offer_;                         //  SOLICITING: the best yet; REQUESTING: the one asked for
        stack_time                          refresh_at_ = NO_DEADLINE;
        lease                               lease_;
        lease                               declining_;
        dns_servers                         dns_servers_;
        statistics                          statistics_;

        uint64_t random() noexcept;

        dhcpv6_message::duid own_duid() const noexcept;

        //  A new transaction, its first message after 'delay'.

        void begin( client_state state, stack_time now, milliseconds delay ) noexcept;

        void begin_acquiring( stack_time now, milliseconds delay ) noexcept;

        //  RFC 8415 15: the wait before the next message.

        void schedule_retry( stack_time now ) noexcept;

        bool retries_exhausted( stack_time now ) const noexcept;

        event give_up( stack_time now ) noexcept;

        void send( dhcpv6_message::message_type type, stack_time now, dhcpv6_sender &sender );

        bool answers( const dhcpv6_message &message ) const noexcept;

        //  The address an IA_NA gives, if one a host can have, for times that make sense.

        static minstd::optional<dhcpv6_message::leased_address> usable_address( const dhcpv6_message &message ) noexcept;

        void take_max_retries( const dhcpv6_message &message ) noexcept;

        void take_dns_servers( const dhcpv6_message &message ) noexcept;

        event ignore() noexcept;

        event input_advertise( const dhcpv6_message &message, stack_time now, dhcpv6_sender &sender );

        event input_reply( const dhcpv6_message &message, stack_time now );

        event input_lease_reply( const dhcpv6_message &message, stack_time now ) noexcept;

        event bind( const dhcpv6_message &message, const dhcpv6_message::leased_address &address, stack_time now ) noexcept;

        void request( stack_time now, dhcpv6_sender &sender );

        event lose( stack_time now ) noexcept;
    };
} // namespace minimaltcpip
