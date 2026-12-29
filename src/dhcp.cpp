// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "dhcp.h"

#include <algorithm>

#include "net_bytes.h"

namespace minimaltcpip
{
    namespace
    {
        using dhcp_option = dhcp_client::dhcp_option;

        constexpr uint32_t MAGIC_COOKIE = 0x63825363;
        constexpr uint8_t HARDWARE_ETHERNET = 1;
        constexpr size_t CHADDR_OFFSET = 28;
        constexpr size_t CHADDR_SIZE = 16;
        constexpr size_t MIN_SENT = 300;            //  BOOTP relays drop anything shorter (RFC 1542)

        const minstd::array<dhcp_option, 6>         DESIRED_OPTIONS{ dhcp_option::OPTION_SUBNET_MASK, 
                                                                     dhcp_option::OPTION_ROUTER,
                                                                     dhcp_option::OPTION_DNS_SERVER,
                                                                     dhcp_option::OPTION_LEASE_TIME,
                                                                     dhcp_option::OPTION_RENEWAL_TIME,
                                                                     dhcp_option::OPTION_REBINDING_TIME};

        //  RFC 1122's default when a server sends no mask.

        uint32_t classful_prefix( ipv4_address      ip_address )
        {
            const uint32_t first = ip_address.value() >> 24;

            return (first < 128) ? 8 : (first < 192) ? 16 : 24;
        }

        //  It would expire before its address could be checked, however soon the check began.

        bool is_too_short_to_check( uint32_t        lease_seconds )
        {
            return seconds(lease_seconds) <= address_claim::MAX_CHECK_TIME;
        }

        void append( dhcp_message::message_buffer            &bytes,
                     dhcp_option                         option,
                     byte_view                           value )
        {
            bytes.append(static_cast<uint8_t>(option));
            bytes.append(static_cast<uint8_t>(value.length()));
            bytes.append(value);
        }

        void append( dhcp_message::message_buffer           &bytes,
                     dhcp_option                        option,
                     uint32_t                           value )
        {
            bytes.append(static_cast<uint8_t>(option));
            bytes.append(4);
            bytes.append_be32(value);
        }

        //  Each is empty for an option of the wrong length.

        minstd::optional<uint32_t> number_in( byte_view      value )
        {
            return (value.length() == 4) ? minstd::optional<uint32_t>(value.be32(0)) : minstd::nullopt;
        }

        minstd::optional<uint32_t> first_number_in( byte_view      list )
        {
            return (list.length() % 4 == 0) ? number_in(list.first(4)) : minstd::nullopt;
        }

        minstd::optional<uint32_t> first_of( const minstd::optional<uint32_t>      &earlier,
                                             const minstd::optional<uint32_t>      &later )
        {
            return earlier ? earlier : later;
        }

        //  The first instance of each option that is the right length counts.

        struct received_options
        {
            void take( dhcp_option      option,
                       byte_view        value ) noexcept
            {
                switch (option)
                {
                    case dhcp_option::OPTION_MESSAGE_TYPE:
                        if ((value.length() == 1) && (type_ == dhcp_message::message_type::NONE) && (value[0] >= 1) && (value[0] <= 8))
                        {
                            type_ = static_cast<dhcp_message::message_type>(value[0]);
                        }
                        break;

                    case dhcp_option::OPTION_SUBNET_MASK:
                        mask_ = first_of(mask_, number_in(value));
                        break;

                    case dhcp_option::OPTION_ROUTER:
                        router_ = first_of(router_, first_number_in(value));
                        break;

                    case dhcp_option::OPTION_DNS_SERVER:
                        dns_server_ = first_of(dns_server_, first_number_in(value));
                        break;

                    case dhcp_option::OPTION_SERVER_IDENTIFIER:
                        server_ = first_of(server_, number_in(value));
                        break;

                    case dhcp_option::OPTION_REQUESTED_ADDRESS:
                        requested_ = first_of(requested_, number_in(value));
                        break;

                    case dhcp_option::OPTION_LEASE_TIME:
                        lease_ = first_of(lease_, number_in(value));
                        break;

                    case dhcp_option::OPTION_RENEWAL_TIME:
                        renewal_ = first_of(renewal_, number_in(value));
                        break;

                    case dhcp_option::OPTION_REBINDING_TIME:
                        rebinding_ = first_of(rebinding_, number_in(value));
                        break;

                    default:
                        break;
                }
            }

            dhcp_message::message_type type_ = dhcp_message::message_type::NONE;
            minstd::optional<uint32_t> mask_;
            minstd::optional<uint32_t> router_;
            minstd::optional<uint32_t> dns_server_;
            minstd::optional<uint32_t> server_;
            minstd::optional<uint32_t> requested_;
            minstd::optional<uint32_t> lease_;
            minstd::optional<uint32_t> renewal_;
            minstd::optional<uint32_t> rebinding_;
        };

        struct lease_times
        {
            stack_time renew_ = NO_DEADLINE;
            stack_time rebind_ = NO_DEADLINE;
            stack_time expires_ = NO_DEADLINE;
        };

        lease_times times_of( const dhcp_message        &message,
                              stack_time                acquired )
        {
            if (message.lease_seconds_ == dhcp_message::INFINITE_LEASE)
            {
                return lease_times();
            }

            const milliseconds length = seconds(message.lease_seconds_);
            const milliseconds renew = seconds(message.renewal_seconds_);
            const milliseconds rebind = seconds(message.rebinding_seconds_);

            //  The defaults are RFC 2131's: half the lease, and seven eighths.

            const bool usable = (renew != milliseconds(0)) && (rebind != milliseconds(0)) && (renew < rebind) && (rebind <= length);

            return {.renew_ = acquired + (usable ? renew : length / 2),
                    .rebind_ = acquired + (usable ? rebind : length * 7 / 8),
                    .expires_ = acquired + length};
        }
    } // namespace

    dhcp_message::parse_result dhcp_message::parse(byte_view data) noexcept
    {
        const size_t length = data.length();

        if (length < MIN_SIZE)
        {
            return minstd::unexpected(parse_result_code::TOO_SHORT);
        }

        if ((data[1] != HARDWARE_ETHERNET) || (data[2] != mac_address::LENGTH))
        {
            return minstd::unexpected(parse_result_code::NOT_ETHERNET);
        }

        if (data.be32(FIXED_SIZE) != MAGIC_COOKIE)
        {
            return minstd::unexpected(parse_result_code::NO_MAGIC_COOKIE);
        }

        dhcp_message message;

        message.op_ = data[0];
        message.xid_ = data.be32(4);
        message.seconds_ = data.be16(8);
        message.flags_ = data.be16(10);
        message.client_ip_address_ = ipv4_address(data.be32(12));
        message.your_address_ = ipv4_address(data.be32(16));
        message.client_hardware_ = mac_address(data.subview(CHADDR_OFFSET));

        received_options options;

        for (size_t offset = MIN_SIZE; offset < length;)
        {
            const dhcp_option option = static_cast<dhcp_option>(data[offset]);

            if (option == dhcp_option::OPTION_PAD)
            {
                offset++;
                continue;
            }

            if (option == dhcp_option::OPTION_END)
            {
                break;
            }

            if ((offset + 2 > length) || (offset + 2 + data[offset + 1] > length))
            {
                return minstd::unexpected(parse_result_code::OPTION_OVERRUN);
            }

            const uint8_t option_length = data[offset + 1];

            options.take(option, data.subview(offset + 2, option_length));
            offset += 2 + option_length;
        }

        if (options.type_ == message_type::NONE)
        {
            return minstd::unexpected(parse_result_code::NO_MESSAGE_TYPE);
        }

        message.type_ = options.type_;
        message.subnet_mask_ = ipv4_address(options.mask_.value_or(0U));
        message.router_ip_address_ = ipv4_address(options.router_.value_or(0U));
        message.dns_server_ip_address_ = ipv4_address(options.dns_server_.value_or(0U));
        message.server_identifier_ = ipv4_address(options.server_.value_or(0U));
        message.requested_ip_address_ = ipv4_address(options.requested_.value_or(0U));
        message.lease_seconds_ = options.lease_.value_or(0U);
        message.renewal_seconds_ = options.renewal_.value_or(0U);
        message.rebinding_seconds_ = options.rebinding_.value_or(0U);

        return message;
    }

    minstd::string_view dhcp_message::to_string(parse_result_code code) noexcept
    {
        switch (code)
        {
            case parse_result_code::SUCCESS:
                return "success";

            case parse_result_code::TOO_SHORT:
                return "too short";

            case parse_result_code::NOT_ETHERNET:
                return "not for Ethernet";

            case parse_result_code::NO_MAGIC_COOKIE:
                return "no magic cookie";

            case parse_result_code::OPTION_OVERRUN:
                return "an option runs past the end";

            case parse_result_code::NO_MESSAGE_TYPE:
                return "no message type";
        }

        return "unknown";
    }

    dhcp_message::message_buffer dhcp_message::to_bytes() const noexcept
    {
        constexpr size_t SNAME_AND_FILE = 64 + 128;

        message_buffer buffer;

        buffer.append(op_);
        buffer.append(HARDWARE_ETHERNET);
        buffer.append(mac_address::LENGTH);
        buffer.append(0);                                    //  hops
        buffer.append_be32(xid_);
        buffer.append_be16(seconds_);
        buffer.append_be16(flags_);
        buffer.append_be32(client_ip_address_.value());
        buffer.append_be32(your_address_.value());
        buffer.append_be32(0);                               //  siaddr
        buffer.append_be32(0);                               //  giaddr
        buffer.append(client_hardware_.bytes());
        buffer.append_zeros(CHADDR_SIZE - mac_address::LENGTH + SNAME_AND_FILE);
        buffer.append_be32(MAGIC_COOKIE);

        byte_buffer<1> type;

        type.append(static_cast<uint8_t>(type_));
        append(buffer, dhcp_option::OPTION_MESSAGE_TYPE, type.view());

        //  Once sent, the identifier goes in every later message, so a server can match them to the lease (RFC 2131 4.2).

        if (op_ == BOOTREQUEST)
        {
            byte_buffer<1 + mac_address::LENGTH> identifier;

            identifier.append(HARDWARE_ETHERNET);
            identifier.append(client_hardware_.bytes());
            append(buffer, dhcp_option::OPTION_CLIENT_IDENTIFIER, identifier.view());
        }

        if ((type_ == message_type::DISCOVER) || (type_ == message_type::REQUEST))
        {
            byte_buffer<DESIRED_OPTIONS.size()> parameters;

            for (const dhcp_option option : DESIRED_OPTIONS)
            {
                parameters.append(static_cast<uint8_t>(option));
            }

            append(buffer, dhcp_option::OPTION_PARAMETER_LIST, parameters.view());
        }

        const struct
        {
            dhcp_option option_;
            ipv4_address ip_address_;
        } addresses[] = {{dhcp_option::OPTION_REQUESTED_ADDRESS, requested_ip_address_},
                         {dhcp_option::OPTION_SERVER_IDENTIFIER, server_identifier_},
                         {dhcp_option::OPTION_SUBNET_MASK, subnet_mask_},
                         {dhcp_option::OPTION_ROUTER, router_ip_address_},
                         {dhcp_option::OPTION_DNS_SERVER, dns_server_ip_address_}};

        for (const auto &option : addresses)
        {
            if (!option.ip_address_.is_unspecified())
            {
                append(buffer, option.option_, option.ip_address_.value());
            }
        }

        const struct
        {
            dhcp_option option_;
            uint32_t seconds_;
        } durations[] = {{dhcp_option::OPTION_LEASE_TIME, lease_seconds_},
                         {dhcp_option::OPTION_RENEWAL_TIME, renewal_seconds_},
                         {dhcp_option::OPTION_REBINDING_TIME, rebinding_seconds_}};

        for (const auto &option : durations)
        {
            if (option.seconds_ != 0)
            {
                append(buffer, option.option_, option.seconds_);
            }
        }

        buffer.append(static_cast<uint8_t>(dhcp_option::OPTION_END));

        if (buffer.length() < MIN_SENT)
        {
            buffer.append_zeros(MIN_SENT - buffer.length());
        }

        return buffer;
    }

    uint32_t prefix_length_of(ipv4_address netmask)
    {
        uint32_t prefix = 0;

        while ((prefix < 32) && ((netmask.value() & (0x80000000U >> prefix)) != 0))
        {
            prefix++;
        }

        return ((prefix >= 1) && (netmask == ipv4_address::netmask(prefix))) ? prefix : 0;
    }

    //  Only a client that has been started draws any.

    uint64_t dhcp_client::random()
    {
        return (*random_)();
    }

    uint32_t dhcp_client::new_xid()
    {
        return static_cast<uint32_t>(random());
    }

    uint16_t dhcp_client::seconds_since_began(stack_time now) const noexcept
    {
        const int64_t elapsed = (now > began_) ? minstd::chrono::duration_cast<seconds>(now - began_).count() : 0;

        return static_cast<uint16_t>(minstd::min<int64_t>(elapsed, UINT16_MAX));
    }

    //  RFC 2131's exponential backoff, randomised by up to a second either way.

    void dhcp_client::next_retry(stack_time now)
    {
        const milliseconds jitter(static_cast<int64_t>(random() % static_cast<uint64_t>(2 * RETRY_JITTER.count() + 1)));

        deadline_ = now + retry_interval_ + jitter - RETRY_JITTER;
        retry_interval_ = minstd::min(retry_interval_ * 2, MAX_RETRY);
    }

    void dhcp_client::send(const outgoing_message &outgoing, const ipv4_endpoints &endpoints, dhcp_sender &sender)
    {
        const dhcp_message message = {.op_ = dhcp_message::BOOTREQUEST,
                                      .xid_ = xid_,
                                      .seconds_ = outgoing.seconds_,
                                      .flags_ = outgoing.broadcast_ ? dhcp_message::FLAG_BROADCAST : static_cast<uint16_t>(0),
                                      .client_ip_address_ = outgoing.client_ip_address_,
                                      .client_hardware_ = mac_address_,
                                      .type_ = outgoing.type_,
                                      .server_identifier_ = outgoing.server_identifier_,
                                      .requested_ip_address_ = outgoing.requested_ip_address_};

        const dhcp_message::message_buffer bytes = message.to_bytes();

        sender.send_dhcp(bytes.view(), endpoints);
    }

    void dhcp_client::start(const mac_address &hardware, const secure_random &random, stack_time now, dhcp_sender &sender)
    {
        mac_address_ = hardware;
        random_ = random;
        drop_leases();
        statistics_ = statistics();
        recent_conflicts_ = 0;

        begin_selecting(now, sender);
    }

    void dhcp_client::resume(const secure_random &random)
    {
        random_ = random;
        claim_.reseed((*random_)());
        checking_.reseed((*random_)());
    }

    void dhcp_client::release(dhcp_sender &sender)
    {
        if (has_lease())
        {
            xid_ = new_xid();
            send({.type_ = dhcp_message::message_type::RELEASE, .client_ip_address_ = lease_.ip_address_, .server_identifier_ = lease_.server_},
                 {.source_ = lease_.ip_address_, .destination_ = lease_.server_}, sender);
            statistics_.releases_++;
        }

        stop();
    }

    void dhcp_client::stop()
    {
        state_ = client_state::STOPPED;
        drop_leases();
        deadline_ = NO_DEADLINE;
        recent_conflicts_ = 0;
    }

    void dhcp_client::drop_leases()
    {
        lease_ = lease();
        candidate_ = lease();
        suspended_ = lease();
        claim_.stop();
        checking_.stop();
    }

    stack_time dhcp_client::next_deadline() const noexcept
    {
        if (state_ == client_state::STOPPED)
        {
            return NO_DEADLINE;
        }

        return minstd::min(deadline_, minstd::min(claim_.next_deadline(), checking_.next_deadline()));
    }

    //  SELECTING with a fresh transaction, before its first DISCOVER is sent.

    void dhcp_client::reset_selecting(stack_time began)
    {
        state_ = client_state::SELECTING;
        xid_ = new_xid();
        began_ = began;
        retry_interval_ = FIRST_RETRY;
        offered_ip_address_ = ipv4_address();
        offer_server_ip_address_ = ipv4_address();
    }

    void dhcp_client::begin_selecting(stack_time now, dhcp_sender &sender)
    {
        reset_selecting(now);
        send_discover(now, sender);
    }

    void dhcp_client::send_discover(stack_time now, dhcp_sender &sender)
    {
        discover_seconds_ = seconds_since_began(now);
        send({.type_ = dhcp_message::message_type::DISCOVER, .broadcast_ = true, .seconds_ = discover_seconds_},
             {.source_ = ipv4_address(), .destination_ = ipv4_address::broadcast()}, sender);
        statistics_.discovers_++;
        next_retry(now);
    }

    void dhcp_client::send_request(stack_time now, dhcp_sender &sender)
    {
        send({.type_ = dhcp_message::message_type::REQUEST,
              .requested_ip_address_ = offered_ip_address_,
              .server_identifier_ = offer_server_ip_address_,
              .broadcast_ = true,
              .seconds_ = discover_seconds_},
             {.source_ = ipv4_address(), .destination_ = ipv4_address::broadcast()}, sender);
        requests_sent_++;
        statistics_.requests_++;
        next_retry(now);
    }

    //  RENEWING asks the server that granted the lease, REBINDING any server.  Each retries at half the time left to its
    //      limit, but not more often than once a minute (RFC 2131 4.4.5).

    void dhcp_client::send_renewal(stack_time now, dhcp_sender &sender)
    {
        const bool rebinding = (state_ == client_state::REBINDING);
        const stack_time limit = rebinding ? lease_.expires_ : lease_.rebind_;
        const milliseconds half = (limit > now) ? (limit - now) / 2 : milliseconds(0);

        send({.type_ = dhcp_message::message_type::REQUEST, .client_ip_address_ = lease_.ip_address_, .seconds_ = seconds_since_began(now)},
             {.source_ = lease_.ip_address_, .destination_ = rebinding ? ipv4_address::broadcast() : lease_.server_}, sender);
        statistics_.requests_++;

        deadline_ = (half >= MIN_RENEW_RETRY) ? now + half : limit;
    }

    dhcp_client::lease_result dhcp_client::lease_from(const dhcp_message &message) const
    {
        const ipv4_address address = message.your_address_;

        if ((message.type_ != dhcp_message::message_type::ACK) || !address.is_assignable_host() || (message.lease_seconds_ == 0))
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        //  A server that only confirms the address may leave out what it sent before.

        const lease &held = (state_ == client_state::REBOOTING) ? suspended_ : lease_;
        const lease previous = (held.ip_address_ == address) ? held : lease();

        uint32_t prefix = prefix_length_of(message.subnet_mask_);

        if (prefix == 0)
        {
            prefix = (previous.prefix_length_ != 0) ? previous.prefix_length_ : classful_prefix(address);
        }

        if (address.is_network_or_broadcast_of(address, prefix))
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        lease lease;

        lease.ip_address_ = address;
        lease.prefix_length_ = prefix;
        lease.gateway_ip_address_ = message.router_ip_address_.is_gateway_for(address, prefix)       ? message.router_ip_address_
                                    : previous.gateway_ip_address_.is_gateway_for(address, prefix) ? previous.gateway_ip_address_
                                                                                                   : ipv4_address();
        lease.dns_server_ip_address_ = message.dns_server_ip_address_.is_another_host_from(address, prefix)       ? message.dns_server_ip_address_
                                       : previous.dns_server_ip_address_.is_another_host_from(address, prefix) ? previous.dns_server_ip_address_
                                                                                                               : ipv4_address();
        lease.server_ = !message.server_identifier_.is_unspecified() ? message.server_identifier_
                        : (state_ == client_state::REQUESTING)       ? offer_server_ip_address_
                                                                     : held.server_;
        lease.lease_seconds_ = message.lease_seconds_;

        const lease_times times = times_of(message, request_sent_);

        lease.acquired_ = request_sent_;
        lease.renew_ = times.renew_;
        lease.rebind_ = times.rebind_;
        lease.expires_ = times.expires_;

        return lease;
    }

    //  A held lease keeps its own expiry while the new address is checked.

    void dhcp_client::begin_checking(const lease &granted, stack_time now)
    {
        state_ = client_state::CHECKING;
        candidate_ = granted;
        checking_.start(mac_address_, granted.ip_address_, random(), now);
        deadline_ = (has_lease() && (lease_.expires_ < granted.expires_)) ? lease_.expires_ : granted.expires_;
    }

    dhcp_client::event dhcp_client::abandon_check(stack_time now, dhcp_sender &sender)
    {
        const bool held = has_lease() || !suspended_.ip_address_.is_unspecified();

        candidate_ = lease();
        checking_.stop();
        suspended_ = lease();

        if (held)
        {
            return lose(now, sender);
        }

        begin_selecting(now, sender);

        return event::NONE;
    }

    //  Nobody answered the probes: the checked address is ours, already announced once.  The lease's times still count
    //      from its REQUEST.

    dhcp_client::event dhcp_client::bind()
    {
        lease_ = candidate_;
        claim_ = checking_;
        candidate_ = lease();
        checking_.stop();

        state_ = client_state::BOUND;
        deadline_ = lease_.renew_;
        recent_conflicts_ = 0;

        const bool resumed = !suspended_.ip_address_.is_unspecified() && (lease_.ip_address_ == suspended_.ip_address_);

        suspended_ = lease();

        if (resumed)
        {
            return event::RESUMED;
        }

        statistics_.leases_++;

        return event::LEASED;
    }

    //  Tells the server the address is taken, drops any lease held, and starts again once RFC 2131's wait, or RFC 5227's
    //      rate limit, is over.

    void dhcp_client::decline(const lease &declined, stack_time now, dhcp_sender &sender)
    {
        send({.type_ = dhcp_message::message_type::DECLINE, .requested_ip_address_ = declined.ip_address_, .server_identifier_ = declined.server_},
             {.source_ = ipv4_address(), .destination_ = ipv4_address::broadcast()}, sender);
        statistics_.declines_++;
        recent_conflicts_++;

        drop_leases();

        const stack_time restart = now + ((recent_conflicts_ >= MAX_CONFLICTS) ? RATE_LIMIT_INTERVAL : DECLINE_WAIT);

        reset_selecting(restart);
        deadline_ = restart;
    }

    //  While a moved renewal's address is checked: the server has the old address back already, so it is only dropped.

    dhcp_client::event dhcp_client::give_up_old_address()
    {
        statistics_.losses_++;
        lease_ = lease();
        claim_.stop();
        deadline_ = candidate_.expires_;

        return event::LOST;
    }

    dhcp_client::event dhcp_client::lose(stack_time now, dhcp_sender &sender)
    {
        statistics_.losses_++;
        lease_ = lease();
        claim_.stop();
        begin_selecting(now, sender);

        return event::LOST;
    }

    dhcp_client::event dhcp_client::input(const dhcp_message &message, stack_time now, dhcp_sender &sender)
    {
        if (state_ == client_state::STOPPED)
        {
            return event::NONE;
        }

        if ((message.op_ != dhcp_message::BOOTREPLY) || (message.xid_ != xid_) || (message.client_hardware_ != mac_address_))
        {
            return ignore();
        }

        switch (state_)
        {
        case client_state::SELECTING:
            return input_selecting(message, now, sender);

        case client_state::REQUESTING:
            return input_requesting(message, now, sender);

        case client_state::RENEWING:
        case client_state::REBINDING:
            return input_renewing(message, now, sender);

        case client_state::REBOOTING:
            return input_rebooting(message, now, sender);

        default:
            return ignore();
        }
    }

    dhcp_client::event dhcp_client::ignore() noexcept
    {
        statistics_.ignored_++;

        return event::NONE;
    }

    dhcp_client::event dhcp_client::input_selecting(const dhcp_message &message, stack_time now, dhcp_sender &sender)
    {
        const bool names_a_lease = message.your_address_.is_assignable_host() && !message.server_identifier_.is_unspecified();
        const bool too_short = (message.lease_seconds_ != 0) && is_too_short_to_check(message.lease_seconds_);

        if ((message.type_ != dhcp_message::message_type::OFFER) || !names_a_lease || too_short)
        {
            return ignore();
        }

        statistics_.offers_++;
        offered_ip_address_ = message.your_address_;
        offer_server_ip_address_ = message.server_identifier_;
        state_ = client_state::REQUESTING;
        requests_sent_ = 0;
        retry_interval_ = FIRST_RETRY;
        request_sent_ = now;
        send_request(now, sender);

        return event::NONE;
    }

    dhcp_client::event dhcp_client::input_requesting(const dhcp_message &message, stack_time now, dhcp_sender &sender)
    {
        if (!message.server_identifier_.is_unspecified() && (message.server_identifier_ != offer_server_ip_address_))
        {
            return ignore();
        }

        if (message.type_ == dhcp_message::message_type::NAK)
        {
            statistics_.naks_++;
            begin_selecting(now, sender);

            return event::NONE;
        }

        if ((message.your_address_ != offered_ip_address_) || is_too_short_to_check(message.lease_seconds_))
        {
            return ignore();
        }

        return check_acknowledged(message, now);
    }

    dhcp_client::event dhcp_client::input_renewing(const dhcp_message &message, stack_time now, dhcp_sender &sender)
    {
        if (message.type_ == dhcp_message::message_type::NAK)
        {
            statistics_.naks_++;

            return lose(now, sender);
        }

        if (message.your_address_ != lease_.ip_address_)
        {
            return check_acknowledged(message, now);
        }

        const lease_result granted = lease_from(message);

        if (!granted)
        {
            return ignore();
        }

        statistics_.acks_++;
        statistics_.renewals_++;
        lease_ = *granted;
        state_ = client_state::BOUND;
        deadline_ = lease_.renew_;

        return event::RENEWED;
    }

    dhcp_client::event dhcp_client::input_rebooting(const dhcp_message &message, stack_time now, dhcp_sender &sender)
    {
        if (message.type_ == dhcp_message::message_type::NAK)
        {
            statistics_.naks_++;
            suspended_ = lease();

            return lose(now, sender);
        }

        return check_acknowledged(message, now);
    }

    dhcp_client::event dhcp_client::check_acknowledged(const dhcp_message &message, stack_time now)
    {
        const lease_result granted = lease_from(message);

        if (!granted)
        {
            return ignore();
        }

        statistics_.acks_++;
        begin_checking(*granted, now);

        return event::NONE;
    }

    dhcp_client::event dhcp_client::input(const arp_packet &packet, stack_time now, dhcp_sender &sender)
    {
        if (checking_.input(packet, now, sender) == address_claim::event::CONFLICT)
        {
            const bool held = has_lease() || !suspended_.ip_address_.is_unspecified();

            decline(candidate_, now, sender);

            if (held)
            {
                statistics_.losses_++;
                return event::LOST;
            }

            return event::NONE;
        }

        switch (claim_.input(packet, now, sender))
        {
        case address_claim::event::DEFENDED:
            statistics_.defenses_++;
            return event::NONE;

        case address_claim::event::LOST:
            if (state_ == client_state::CHECKING)
            {
                return give_up_old_address();
            }

            statistics_.losses_++;
            decline(lease_, now, sender);
            return event::LOST;

        default:
            return event::NONE;
        }
    }

    dhcp_client::event dhcp_client::link_up(stack_time now, dhcp_sender &sender)
    {
        if ((state_ == client_state::REBOOTING) || ((state_ == client_state::CHECKING) && !suspended_.ip_address_.is_unspecified()))
        {
            checking_.stop();
            candidate_ = lease();
            begin_rebooting(now, sender);
            return event::NONE;
        }

        if (state_ == client_state::CHECKING)
        {
            return abandon_check(now, sender);
        }

        if (!has_lease())
        {
            //  The retries may have backed off for a minute, and any offer may be another network's.  A DECLINE's wait
            //      ends at began_.

            if ((state_ != client_state::STOPPED) && (now >= began_))
            {
                begin_selecting(now, sender);
            }

            return event::NONE;
        }

        suspended_ = lease_;
        lease_ = lease();
        claim_.stop();
        begin_rebooting(now, sender);

        return event::SUSPENDED;
    }

    //  A fresh transaction asking for the suspended lease's address, from no address and with no server named, so any
    //      server that knows the lease answers (RFC 2131 4.4.2).

    void dhcp_client::begin_rebooting(stack_time now, dhcp_sender &sender)
    {
        state_ = client_state::REBOOTING;
        xid_ = new_xid();
        began_ = now;
        request_sent_ = now;
        retry_interval_ = FIRST_RETRY;
        requests_sent_ = 0;
        send_reboot_request(now, sender);
    }

    void dhcp_client::send_reboot_request(stack_time now, dhcp_sender &sender)
    {
        send({.type_ = dhcp_message::message_type::REQUEST,
              .requested_ip_address_ = suspended_.ip_address_,
              .broadcast_ = true,
              .seconds_ = seconds_since_began(now)},
             {.source_ = ipv4_address(), .destination_ = ipv4_address::broadcast()}, sender);
        requests_sent_++;
        statistics_.requests_++;
        next_retry(now);
    }

    dhcp_client::event dhcp_client::poll(stack_time now, dhcp_sender &sender)
    {
        if (state_ == client_state::STOPPED)
        {
            return event::NONE;
        }

        //  Only announcements are left to a claimed address's poll.

        claim_.poll(now, sender);

        if (state_ == client_state::CHECKING)
        {
            if (now >= candidate_.expires_)
            {
                return abandon_check(now, sender);
            }

            if (checking_.poll(now, sender) == address_claim::event::CLAIMED)
            {
                return bind();
            }

            return (now >= deadline_) ? give_up_old_address() : event::NONE;
        }

        if (now < deadline_)
        {
            return event::NONE;
        }

        switch (state_)
        {
        case client_state::SELECTING:
            send_discover(now, sender);
            break;

        case client_state::REQUESTING:
            if (requests_sent_ >= MAX_REQUESTS)
            {
                begin_selecting(now, sender);
            }
            else
            {
                send_request(now, sender);
            }
            break;

        case client_state::REBOOTING:
            if (requests_sent_ < MAX_REBOOT_REQUESTS)
            {
                send_reboot_request(now, sender);
                break;
            }

            //  No server answered: the lease held is kept for what is left of it (RFC 2131 3.7), once checked.

            if (now >= suspended_.expires_)
            {
                suspended_ = lease();
                return lose(now, sender);
            }

            begin_checking(suspended_, now);
            break;

        case client_state::BOUND:
        case client_state::RENEWING:
        case client_state::REBINDING:
            if (now >= lease_.expires_)
            {
                return lose(now, sender);
            }

            if (state_ == client_state::BOUND)
            {
                began_ = now;
            }

            if ((now >= lease_.rebind_) && (state_ != client_state::REBINDING))
            {
                state_ = client_state::REBINDING;
                xid_ = new_xid();
                request_sent_ = now;
            }
            else if (state_ == client_state::BOUND)
            {
                state_ = client_state::RENEWING;
                xid_ = new_xid();
                request_sent_ = now;
            }

            send_renewal(now, sender);
            break;

        default:
            break;
        }

        return event::NONE;
    }

    minstd::string_view dhcp_client::to_string(client_state state) noexcept
    {
        switch (state)
        {
        case dhcp_client::client_state::STOPPED:
            return "stopped";
        case dhcp_client::client_state::SELECTING:
            return "selecting";
        case dhcp_client::client_state::REQUESTING:
            return "requesting";
        case dhcp_client::client_state::REBOOTING:
            return "rebooting";
        case dhcp_client::client_state::CHECKING:
            return "checking";
        case dhcp_client::client_state::BOUND:
            return "bound";
        case dhcp_client::client_state::RENEWING:
            return "renewing";
        case dhcp_client::client_state::REBINDING:
            return "rebinding";
        }

        return "unknown";
    }
} // namespace minimaltcpip
