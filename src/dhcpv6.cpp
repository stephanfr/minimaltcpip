// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "dhcpv6.h"

#include <algorithm>

namespace minimaltcpip
{
    namespace
    {
        constexpr size_t HEADER_SIZE = 4;
        constexpr size_t OPTION_HEADER_SIZE = 4;
        constexpr size_t IA_NA_FIXED_SIZE = 12;
        constexpr size_t IAADDR_FIXED_SIZE = 24;
        constexpr size_t STATUS_FIXED_SIZE = 2;

        enum class option : uint16_t
        {
            CLIENTID = 1,
            SERVERID = 2,
            IA_NA = 3,
            IAADDR = 5,
            ORO = 6,
            PREFERENCE = 7,
            ELAPSED_TIME = 8,
            STATUS_CODE = 13,
            DNS_SERVERS = 23,
            INFORMATION_REFRESH_TIME = 32,
            SOL_MAX_RT = 82,
            INF_MAX_RT = 83,
        };

        using parse_result_code = dhcpv6_message::parse_result_code;
        using leased_address = dhcpv6_message::leased_address;

        template <typename T>
        using read_result = minstd::value_result<parse_result_code, T>;

        //  visit(code, data) for each option, until one fails.

        template <typename Visit>
        parse_result_code for_each_option(byte_view options, Visit &&visit)
        {
            for (size_t offset = 0; offset < options.length();)
            {
                const size_t length = options.be16(offset + 2);

                //  A header cut short fails too, as be16() reads zero past the end.

                if (offset + OPTION_HEADER_SIZE + length > options.length())
                {
                    return parse_result_code::OPTION_OVERRUN;
                }

                const parse_result_code visited = visit(static_cast<option>(options.be16(offset)), options.subview(offset + OPTION_HEADER_SIZE, length));

                if (visited != parse_result_code::SUCCESS)
                {
                    return visited;
                }

                offset += OPTION_HEADER_SIZE + length;
            }

            return parse_result_code::SUCCESS;
        }

        //  What was read, if it was.

        template <typename T, typename Field>
        parse_result_code keep(const read_result<T> &read, Field &field)
        {
            if (read)
            {
                field = *read;
            }

            return read.result_code();
        }

        read_result<uint8_t> byte_in(byte_view data)
        {
            if (data.empty())
            {
                return minstd::unexpected(parse_result_code::BAD_OPTION);
            }

            return data[0];
        }

        read_result<uint16_t> be16_in(byte_view data)
        {
            if (data.length() < sizeof(uint16_t))
            {
                return minstd::unexpected(parse_result_code::BAD_OPTION);
            }

            return data.be16(0);
        }

        read_result<uint32_t> be32_in(byte_view data)
        {
            if (data.length() < sizeof(uint32_t))
            {
                return minstd::unexpected(parse_result_code::BAD_OPTION);
            }

            return data.be32(0);
        }

        read_result<dhcpv6_message::status> status_in(byte_view data)
        {
            const read_result<uint16_t> code = be16_in(data);

            if (!code)
            {
                return minstd::unexpected(code.result_code());
            }

            return static_cast<dhcpv6_message::status>(*code);
        }

        read_result<dhcpv6_message::duid> duid_in(byte_view data)
        {
            if (data.length() > dhcpv6_message::MAX_DUID_SIZE)
            {
                return minstd::unexpected(parse_result_code::BAD_OPTION);
            }

            return dhcpv6_message::duid(data);
        }

        //  As many as are kept.

        read_result<dhcpv6_message::dns_server_list> dns_servers_in(byte_view data)
        {
            if ((data.length() % ipv6_address::LENGTH) != 0)
            {
                return minstd::unexpected(parse_result_code::BAD_OPTION);
            }

            dhcpv6_message::dns_server_list servers;

            for (size_t offset = 0; (offset < data.length()) && (servers.size() < servers.capacity()); offset += ipv6_address::LENGTH)
            {
                servers.push_back(ipv6_address(data.subview(offset, ipv6_address::LENGTH)));
            }

            return servers;
        }

        //  None if a status of its own is a failure.

        read_result<minstd::optional<leased_address>> address_in(byte_view data)
        {
            if (data.length() < IAADDR_FIXED_SIZE)
            {
                return minstd::unexpected(parse_result_code::BAD_OPTION);
            }

            dhcpv6_message::status given = dhcpv6_message::status::SUCCESS;
            const parse_result_code read = for_each_option(data.subview(IAADDR_FIXED_SIZE),
                                                           [&given](option code, byte_view inner)
                                                           { return (code == option::STATUS_CODE) ? keep(status_in(inner), given) : parse_result_code::SUCCESS; });

            if (read != parse_result_code::SUCCESS)
            {
                return minstd::unexpected(read);
            }

            if (given != dhcpv6_message::status::SUCCESS)
            {
                return minstd::optional<leased_address>();
            }

            return minstd::optional<leased_address>(
                leased_address{.ip_address_ = ipv6_address(data.first(ipv6_address::LENGTH)), .preferred_seconds_ = data.be32(16), .valid_seconds_ = data.be32(20)});
        }

        //  The first address given, if any.

        read_result<dhcpv6_message::identity_association> ia_in(byte_view data)
        {
            if (data.length() < IA_NA_FIXED_SIZE)
            {
                return minstd::unexpected(parse_result_code::BAD_OPTION);
            }

            dhcpv6_message::identity_association ia = {.iaid_ = data.be32(0), .t1_seconds_ = data.be32(4), .t2_seconds_ = data.be32(8)};

            const auto take = [&ia](option code, byte_view inner)
            {
                if (code == option::STATUS_CODE)
                {
                    return keep(status_in(inner), ia.status_);
                }

                if (code != option::IAADDR)
                {
                    return parse_result_code::SUCCESS;
                }

                const read_result<minstd::optional<leased_address>> address = address_in(inner);

                return ia.address_ ? address.result_code() : keep(address, ia.address_);
            };

            const parse_result_code read = for_each_option(data.subview(IA_NA_FIXED_SIZE), take);

            if (read != parse_result_code::SUCCESS)
            {
                return minstd::unexpected(read);
            }

            return ia;
        }

        void append_option(dhcpv6_message::message_buffer &bytes, option code, byte_view data)
        {
            bytes.append_be16(static_cast<uint16_t>(code));
            bytes.append_be16(static_cast<uint16_t>(data.length()));
            bytes.append(data);
        }
    } // namespace

    dhcpv6_message::parse_result dhcpv6_message::parse(byte_view data) noexcept
    {
        if (data.length() < HEADER_SIZE)
        {
            return minstd::unexpected(parse_result_code::TOO_SHORT);
        }

        dhcpv6_message message = {.type_ = static_cast<message_type>(data[0]), .transaction_id_ = data.be32(0) & 0xFFFFFF};

        const auto take = [&message](option code, byte_view option_data)
        {
            switch (code)
            {
            case option::CLIENTID:
                return keep(duid_in(option_data), message.client_id_);
            case option::SERVERID:
                return keep(duid_in(option_data), message.server_id_);
            case option::IA_NA:
                return message.ia_ ? ia_in(option_data).result_code() : keep(ia_in(option_data), message.ia_);
            case option::STATUS_CODE:
                return keep(status_in(option_data), message.status_);
            case option::PREFERENCE:
                return keep(byte_in(option_data), message.preference_);
            case option::ELAPSED_TIME:
                return keep(be16_in(option_data), message.elapsed_);
            case option::DNS_SERVERS:
                return keep(dns_servers_in(option_data), message.dns_servers_);
            case option::INFORMATION_REFRESH_TIME:
                return keep(be32_in(option_data), message.refresh_seconds_);
            case option::SOL_MAX_RT:
                return keep(be32_in(option_data), message.sol_max_rt_seconds_);
            case option::INF_MAX_RT:
                return keep(be32_in(option_data), message.inf_max_rt_seconds_);
            default:
                return parse_result_code::SUCCESS;
            }
        };

        const parse_result_code read = for_each_option(data.subview(HEADER_SIZE), take);

        if (read != parse_result_code::SUCCESS)
        {
            return minstd::unexpected(read);
        }

        return message;
    }

    minstd::string_view dhcpv6_message::to_string(parse_result_code code) noexcept
    {
        switch (code)
        {
        case parse_result_code::SUCCESS:
            return "success";
        case parse_result_code::TOO_SHORT:
            return "too short";
        case parse_result_code::OPTION_OVERRUN:
            return "option overrun";
        case parse_result_code::BAD_OPTION:
            return "bad option";
        }

        return "unknown";
    }

    dhcpv6_message::message_buffer dhcpv6_message::to_bytes() const noexcept
    {
        message_buffer bytes;

        bytes.append_be32((static_cast<uint32_t>(type_) << 24) | (transaction_id_ & 0xFFFFFF));
        append_option(bytes, option::CLIENTID, client_id_.view());

        if (server_id_.length() > 0)
        {
            append_option(bytes, option::SERVERID, server_id_.view());
        }

        if (ia_)
        {
            byte_buffer<IA_NA_FIXED_SIZE + OPTION_HEADER_SIZE + IAADDR_FIXED_SIZE> ia;

            ia.append_be32(ia_->iaid_);
            ia.append_be32(ia_->t1_seconds_);
            ia.append_be32(ia_->t2_seconds_);

            if (ia_->address_)
            {
                ia.append_be16(static_cast<uint16_t>(option::IAADDR));
                ia.append_be16(IAADDR_FIXED_SIZE);
                ia.append(ia_->address_->ip_address_.bytes());
                ia.append_be32(ia_->address_->preferred_seconds_);
                ia.append_be32(ia_->address_->valid_seconds_);
            }

            append_option(bytes, option::IA_NA, ia.view());
        }

        byte_buffer<sizeof(uint16_t)> elapsed;

        elapsed.append_be16(elapsed_);
        append_option(bytes, option::ELAPSED_TIME, elapsed.view());

        if ((type_ != message_type::RELEASE) && (type_ != message_type::DECLINE))
        {
            byte_buffer<3 * sizeof(uint16_t)> requested;

            requested.append_be16(static_cast<uint16_t>(option::DNS_SERVERS));

            if (type_ == message_type::INFORMATION_REQUEST)
            {
                requested.append_be16(static_cast<uint16_t>(option::INFORMATION_REFRESH_TIME));
                requested.append_be16(static_cast<uint16_t>(option::INF_MAX_RT));
            }
            else
            {
                requested.append_be16(static_cast<uint16_t>(option::SOL_MAX_RT));
            }

            append_option(bytes, option::ORO, requested.view());
        }

        return bytes;
    }
    namespace
    {
        using client_state = dhcpv6_client::client_state;
        using message_type = dhcpv6_message::message_type;

        constexpr uint16_t DUID_LL = 3;
        constexpr uint16_t HARDWARE_ETHERNET = 1;

        struct retransmission
        {
            milliseconds        initial_;
            milliseconds        maximum_;               //  0: none
            uint32_t            count_;                 //  of messages; 0: no limit
            milliseconds        duration_;              //  0: no limit
        };

        //  RFC 8415 7.6.  A renewal is limited by T2 and a rebinding by the lease, not by a count or a duration.

        retransmission retransmission_of(client_state state, milliseconds sol_max_rt, milliseconds inf_max_rt) noexcept
        {
            switch (state)
            {
            case client_state::SOLICITING:
                return {.initial_ = milliseconds(1000), .maximum_ = sol_max_rt, .count_ = 0, .duration_ = milliseconds(0)};
            case client_state::REQUESTING:
                return {.initial_ = milliseconds(1000), .maximum_ = milliseconds(30000), .count_ = 10, .duration_ = milliseconds(0)};
            case client_state::CONFIRMING:
                return {.initial_ = milliseconds(1000), .maximum_ = milliseconds(4000), .count_ = 0, .duration_ = milliseconds(10000)};
            case client_state::RENEWING:
            case client_state::REBINDING:
                return {.initial_ = milliseconds(10000), .maximum_ = milliseconds(600000), .count_ = 0, .duration_ = milliseconds(0)};
            case client_state::DECLINING:
                return {.initial_ = milliseconds(1000), .maximum_ = milliseconds(0), .count_ = 5, .duration_ = milliseconds(0)};
            default:
                return {.initial_ = milliseconds(1000), .maximum_ = inf_max_rt, .count_ = 0, .duration_ = milliseconds(0)};
            }
        }

        message_type message_of(client_state state) noexcept
        {
            switch (state)
            {
            case client_state::SOLICITING:
                return message_type::SOLICIT;
            case client_state::REQUESTING:
                return message_type::REQUEST;
            case client_state::RENEWING:
                return message_type::RENEW;
            case client_state::REBINDING:
                return message_type::REBIND;
            case client_state::CONFIRMING:
                return message_type::CONFIRM;
            case client_state::DECLINING:
                return message_type::DECLINE;
            default:
                return message_type::INFORMATION_REQUEST;
            }
        }

        dhcpv6_message::identity_association asking_for(const ipv6_address &address) noexcept
        {
            return {.iaid_ = dhcpv6_client::IAID, .address_ = dhcpv6_message::leased_address{.ip_address_ = address}};
        }

        stack_time after(stack_time now, uint32_t seconds_from_now) noexcept
        {
            return (seconds_from_now == dhcpv6_message::INFINITY) ? NO_DEADLINE : now + seconds(seconds_from_now);
        }

        //  A fraction of a lifetime, which stays infinite.

        uint32_t part_of(uint32_t lifetime, uint32_t tenths) noexcept
        {
            return (lifetime == dhcpv6_message::INFINITY) ? lifetime : static_cast<uint32_t>(static_cast<uint64_t>(lifetime) * tenths / 10);
        }

    } // namespace

    void dhcpv6_client::start(const mac_address &hardware, const secure_random &random) noexcept
    {
        stop();
        hardware_ = hardware;
        random_ = random;
        statistics_ = statistics();
        state_ = client_state::IDLE;
    }

    void dhcpv6_client::stop() noexcept
    {
        state_ = client_state::STOPPED;
        mode_ = mode::NONE;
        retry_at_ = NO_DEADLINE;
        refresh_at_ = NO_DEADLINE;
        sol_max_rt_ = DEFAULT_MAX_RETRY;
        inf_max_rt_ = DEFAULT_MAX_RETRY;
        offer_.reset();
        lease_ = lease();
        declining_ = lease();
        dns_servers_.clear();
    }

    void dhcpv6_client::follow(mode wanted, stack_time now) noexcept
    {
        if ((state_ == client_state::STOPPED) || (wanted <= mode_))
        {
            return;
        }

        mode_ = wanted;
        begin_acquiring(now, milliseconds(static_cast<int64_t>(random() % static_cast<uint64_t>(MAX_FIRST_DELAY.count() + 1))));
    }

    void dhcpv6_client::release(dhcpv6_sender &sender)
    {
        if (has_lease())
        {
            sent_ = 0;
            send(message_type::RELEASE, stack_time(), sender);
        }

        stop();
    }

    void dhcpv6_client::link_up(stack_time now) noexcept
    {
        if ((state_ == client_state::STOPPED) || (state_ == client_state::IDLE))
        {
            return;
        }

        const milliseconds delay(static_cast<int64_t>(random() % static_cast<uint64_t>(MAX_FIRST_DELAY.count() + 1)));

        if (has_lease())
        {
            begin(client_state::CONFIRMING, now, delay);
        }
        else
        {
            begin_acquiring(now, delay);
        }
    }

    dhcpv6_client::event dhcpv6_client::declined(stack_time now) noexcept
    {
        if (!has_lease())
        {
            return event::NONE;
        }

        declining_ = lease_;
        lease_ = lease();
        statistics_.declines_++;
        begin(client_state::DECLINING, now, milliseconds(0));

        return event::LOST;
    }

    dhcpv6_client::event dhcpv6_client::input(const dhcpv6_message &message, stack_time now, dhcpv6_sender &sender)
    {
        if (!answers(message))
        {
            return ignore();
        }

        if ((message.type_ == message_type::ADVERTISE) && (state_ == client_state::SOLICITING))
        {
            return input_advertise(message, now, sender);
        }

        if (message.type_ == message_type::REPLY)
        {
            return input_reply(message, now);
        }

        return ignore();
    }

    dhcpv6_client::event dhcpv6_client::poll(stack_time now, dhcpv6_sender &sender)
    {
        if (has_lease() && (now >= lease_.valid_until_))
        {
            return lose(now);
        }

        if (((state_ == client_state::BOUND) || (state_ == client_state::RENEWING)) && (now >= lease_.rebind_))
        {
            begin(client_state::REBINDING, now, milliseconds(0));
        }
        else if ((state_ == client_state::BOUND) && (now >= lease_.renew_))
        {
            begin(client_state::RENEWING, now, milliseconds(0));
        }
        else if ((state_ == client_state::INFORMED) && (now >= refresh_at_))
        {
            begin(client_state::INFORMING, now, milliseconds(0));
        }

        if (now < retry_at_)
        {
            return event::NONE;
        }

        if ((state_ == client_state::SOLICITING) && offer_)
        {
            request(now, sender);
            return event::NONE;
        }

        if ((sent_ > 0) && retries_exhausted(now))
        {
            return give_up(now);
        }

        send(message_of(state_), now, sender);
        schedule_retry(now);

        return event::NONE;
    }

    stack_time dhcpv6_client::next_deadline() const noexcept
    {
        stack_time next = retry_at_;

        if (has_lease())
        {
            next = minstd::min(next, lease_.valid_until_);
        }

        if ((state_ == client_state::BOUND) || (state_ == client_state::RENEWING))
        {
            next = minstd::min(next, lease_.rebind_);
        }

        if (state_ == client_state::BOUND)
        {
            next = minstd::min(next, lease_.renew_);
        }

        if (state_ == client_state::INFORMED)
        {
            next = minstd::min(next, refresh_at_);
        }

        return next;
    }

    minstd::string_view dhcpv6_client::to_string(client_state state) noexcept
    {
        switch (state)
        {
        case client_state::STOPPED:
            return "stopped";
        case client_state::IDLE:
            return "idle";
        case client_state::SOLICITING:
            return "soliciting";
        case client_state::REQUESTING:
            return "requesting";
        case client_state::BOUND:
            return "bound";
        case client_state::RENEWING:
            return "renewing";
        case client_state::REBINDING:
            return "rebinding";
        case client_state::CONFIRMING:
            return "confirming";
        case client_state::DECLINING:
            return "declining";
        case client_state::INFORMING:
            return "informing";
        case client_state::INFORMED:
            return "informed";
        }

        return "unknown";
    }

    uint64_t dhcpv6_client::random() noexcept
    {
        return (*random_)();
    }

    dhcpv6_message::duid dhcpv6_client::own_duid() const noexcept
    {
        dhcpv6_message::duid duid;

        duid.append_be16(DUID_LL);
        duid.append_be16(HARDWARE_ETHERNET);

        for (size_t i = 0; i < mac_address::LENGTH; i++)
        {
            duid.append(hardware_[i]);
        }

        return duid;
    }

    void dhcpv6_client::begin(client_state state, stack_time now, milliseconds delay) noexcept
    {
        state_ = state;
        transaction_id_ = static_cast<uint32_t>(random()) & 0xFFFFFF;
        sent_ = 0;
        retry_interval_ = milliseconds(0);
        retry_at_ = now + delay;

        if (state == client_state::SOLICITING)
        {
            offer_.reset();
        }
    }

    void dhcpv6_client::begin_acquiring(stack_time now, milliseconds delay) noexcept
    {
        if (mode_ == mode::MANAGED)
        {
            begin(client_state::SOLICITING, now, delay);
        }
        else if (mode_ == mode::OTHER_CONFIGURATION)
        {
            begin(client_state::INFORMING, now, delay);
        }
        else
        {
            state_ = client_state::IDLE;
            retry_at_ = NO_DEADLINE;
        }
    }

    //  Each wait is twice the last, randomised by a tenth either way, up to the maximum, randomised the same.  The first
    //      SOLICIT's wait is only ever longer, so that answers to it can be collected.

    void dhcpv6_client::schedule_retry(stack_time now) noexcept
    {
        const retransmission times = retransmission_of(state_, sol_max_rt_, inf_max_rt_);
        const bool first = (sent_ == 1);
        const int64_t permille = (first && (state_ == client_state::SOLICITING)) ? static_cast<int64_t>(1 + random() % 100)
                                                                                 : static_cast<int64_t>(random() % 201) - 100;
        const milliseconds previous = first ? times.initial_ : retry_interval_;
        milliseconds wait = first ? times.initial_ : 2 * previous;
        wait += previous * permille / 1000;

        if ((times.maximum_.count() > 0) && (wait > times.maximum_))
        {
            wait = times.maximum_ + times.maximum_ * permille / 1000;
        }

        retry_interval_ = wait;
        retry_at_ = now + wait;

        if (times.duration_.count() > 0)
        {
            retry_at_ = minstd::min(retry_at_, began_ + times.duration_);
        }
    }

    bool dhcpv6_client::retries_exhausted(stack_time now) const noexcept
    {
        const retransmission times = retransmission_of(state_, sol_max_rt_, inf_max_rt_);

        return ((times.count_ > 0) && (sent_ >= times.count_)) || ((times.duration_.count() > 0) && (now >= began_ + times.duration_));
    }

    //  A confirmation no server answers keeps the lease (RFC 8415 18.2.3).

    dhcpv6_client::event dhcpv6_client::give_up(stack_time now) noexcept
    {
        if (state_ == client_state::CONFIRMING)
        {
            state_ = client_state::BOUND;
            retry_at_ = NO_DEADLINE;
            return event::LEASED;
        }

        begin(client_state::SOLICITING, now, milliseconds(0));

        return event::NONE;
    }

    void dhcpv6_client::send(message_type type, stack_time now, dhcpv6_sender &sender)
    {
        if (sent_ == 0)
        {
            began_ = now;
        }

        dhcpv6_message message = {.type_ = type,
                                  .transaction_id_ = transaction_id_,
                                  .client_id_ = own_duid(),
                                  .elapsed_ = static_cast<uint16_t>(minstd::min<int64_t>((now - began_).count() / 10, UINT16_MAX))};

        switch (type)
        {
        case message_type::SOLICIT:
            message.ia_ = dhcpv6_message::identity_association{.iaid_ = IAID};
            break;
        case message_type::REQUEST:
            message.server_id_ = offer_->server_;
            message.ia_ = asking_for(offer_->ip_address_);
            break;
        case message_type::RENEW:
        case message_type::RELEASE:
            message.server_id_ = lease_.server_;
            message.ia_ = asking_for(lease_.ip_address_);
            break;
        case message_type::REBIND:
        case message_type::CONFIRM:
            message.ia_ = asking_for(lease_.ip_address_);
            break;
        case message_type::DECLINE:
            message.server_id_ = declining_.server_;
            message.ia_ = asking_for(declining_.ip_address_);
            break;
        default:
            break;
        }

        const dhcpv6_message::message_buffer bytes = message.to_bytes();

        sent_++;

        if (sender.send_dhcpv6(bytes.view()))
        {
            statistics_.sent_++;
        }
    }

    bool dhcpv6_client::answers(const dhcpv6_message &message) const noexcept
    {
        const dhcpv6_message::duid own = own_duid();

        return (sent_ > 0) && (message.transaction_id_ == transaction_id_) && equal_bytes(message.client_id_.view(), own.view()) && (message.server_id_.length() > 0);
    }

    minstd::optional<dhcpv6_message::leased_address> dhcpv6_client::usable_address(const dhcpv6_message &message) noexcept
    {
        if (!message.ia_ || (message.ia_->iaid_ != IAID) || (message.ia_->status_ != dhcpv6_message::status::SUCCESS) || !message.ia_->address_)
        {
            return {};
        }

        const dhcpv6_message::identity_association &ia = *message.ia_;
        const dhcpv6_message::leased_address &address = *ia.address_;

        if (!address.ip_address_.is_assignable_host() || address.ip_address_.is_link_local() || (address.valid_seconds_ == 0) ||
            (address.preferred_seconds_ > address.valid_seconds_) || ((ia.t1_seconds_ != 0) && (ia.t2_seconds_ != 0) && (ia.t1_seconds_ > ia.t2_seconds_)))
        {
            return {};
        }

        return address;
    }

    //  Values outside RFC 8415 21.24's range are ignored.

    void dhcpv6_client::take_max_retries(const dhcpv6_message &message) noexcept
    {
        const auto accepted = [](const minstd::optional<uint32_t> &given)
        { return given && (seconds(*given) >= MIN_MAX_RETRY) && (seconds(*given) <= MAX_MAX_RETRY); };

        if (accepted(message.sol_max_rt_seconds_))
        {
            sol_max_rt_ = seconds(*message.sol_max_rt_seconds_);
        }

        if (accepted(message.inf_max_rt_seconds_))
        {
            inf_max_rt_ = seconds(*message.inf_max_rt_seconds_);
        }
    }

    void dhcpv6_client::take_dns_servers(const dhcpv6_message &message) noexcept
    {
        if (!message.dns_servers_.empty())
        {
            dns_servers_ = message.dns_servers_;
        }
    }

    dhcpv6_client::event dhcpv6_client::ignore() noexcept
    {
        statistics_.ignored_++;
        return event::NONE;
    }

    //  The first SOLICIT's answers are collected until it would be sent again, unless one has the highest preference;
    //      after that, the first is taken.

    dhcpv6_client::event dhcpv6_client::input_advertise(const dhcpv6_message &message, stack_time now, dhcpv6_sender &sender)
    {
        take_max_retries(message);

        const minstd::optional<dhcpv6_message::leased_address> address = usable_address(message);

        if (!address || (message.status_ != dhcpv6_message::status::SUCCESS))
        {
            return ignore();
        }

        if (!offer_ || (message.preference_ > offer_->preference_))
        {
            offer_ = offer{.server_ = message.server_id_, .ip_address_ = address->ip_address_, .preference_ = message.preference_};
        }

        if ((message.preference_ == UINT8_MAX) || (sent_ > 1))
        {
            request(now, sender);
        }

        return event::NONE;
    }

    dhcpv6_client::event dhcpv6_client::input_reply(const dhcpv6_message &message, stack_time now)
    {
        take_max_retries(message);

        switch (state_)
        {
        case client_state::REQUESTING:
        case client_state::RENEWING:
        case client_state::REBINDING:
            return input_lease_reply(message, now);

        case client_state::CONFIRMING:
            if (message.status_ == dhcpv6_message::status::NOT_ON_LINK)
            {
                return lose(now);
            }

            if (message.status_ != dhcpv6_message::status::SUCCESS)
            {
                return ignore();
            }

            take_dns_servers(message);
            state_ = client_state::BOUND;
            retry_at_ = NO_DEADLINE;
            return event::LEASED;

        case client_state::DECLINING:
            begin(client_state::SOLICITING, now, milliseconds(0));
            return event::NONE;

        case client_state::INFORMING:
        {
            if (message.status_ != dhcpv6_message::status::SUCCESS)
            {
                return ignore();
            }

            const uint32_t refresh = message.refresh_seconds_ ? *message.refresh_seconds_ : static_cast<uint32_t>(DEFAULT_REFRESH.count());

            take_dns_servers(message);
            state_ = client_state::INFORMED;
            retry_at_ = NO_DEADLINE;
            refresh_at_ = after(now, minstd::max(refresh, static_cast<uint32_t>(MIN_REFRESH.count())));
            return event::NONE;
        }

        default:
            return ignore();
        }
    }

    //  A server that has forgotten the lease is asked for it again; one with no address to give is passed over.  A
    //      renewal that gives the leased address no time takes it away.

    dhcpv6_client::event dhcpv6_client::input_lease_reply(const dhcpv6_message &message, stack_time now) noexcept
    {
        const dhcpv6_message::status ia_status = message.ia_ ? message.ia_->status_ : dhcpv6_message::status::SUCCESS;

        if ((state_ != client_state::REQUESTING) && (ia_status == dhcpv6_message::status::NO_BINDING))
        {
            offer_ = offer{.server_ = message.server_id_, .ip_address_ = lease_.ip_address_};
            begin(client_state::REQUESTING, now, milliseconds(0));
            return event::NONE;
        }

        if ((state_ == client_state::REQUESTING) &&
            ((message.status_ == dhcpv6_message::status::NO_ADDRESSES_AVAILABLE) || (ia_status == dhcpv6_message::status::NO_ADDRESSES_AVAILABLE)))
        {
            begin(client_state::SOLICITING, now, milliseconds(0));
            return event::NONE;
        }

        const minstd::optional<dhcpv6_message::leased_address> address = usable_address(message);

        if ((message.status_ != dhcpv6_message::status::SUCCESS) || !address)
        {
            const bool taken_away = (state_ != client_state::REQUESTING) && message.ia_ && message.ia_->address_ &&
                                    (message.ia_->address_->ip_address_ == lease_.ip_address_) && (message.ia_->address_->valid_seconds_ == 0);

            return taken_away ? lose(now) : ignore();
        }

        take_dns_servers(message);

        return bind(message, *address, now);
    }

    //  Times count from the reply, and a T1 or T2 left to the client is half or four fifths of the preferred lifetime.

    dhcpv6_client::event dhcpv6_client::bind(const dhcpv6_message &message, const dhcpv6_message::leased_address &address, stack_time now) noexcept
    {
        const bool renewed = (address.ip_address_ == lease_.ip_address_);
        const uint32_t t1 = (message.ia_->t1_seconds_ != 0) ? message.ia_->t1_seconds_ : part_of(address.preferred_seconds_, 5);
        const uint32_t t2 = (message.ia_->t2_seconds_ != 0) ? message.ia_->t2_seconds_ : part_of(address.preferred_seconds_, 8);

        lease_ = {.ip_address_ = address.ip_address_,
                  .server_ = message.server_id_,
                  .renew_ = after(now, t1),
                  .rebind_ = after(now, t2),
                  .preferred_until_ = after(now, address.preferred_seconds_),
                  .valid_until_ = after(now, address.valid_seconds_)};
        state_ = client_state::BOUND;
        retry_at_ = NO_DEADLINE;
        offer_.reset();

        if (renewed)
        {
            statistics_.renewals_++;
            return event::RENEWED;
        }

        statistics_.leases_++;
        return event::LEASED;
    }

    void dhcpv6_client::request(stack_time now, dhcpv6_sender &sender)
    {
        begin(client_state::REQUESTING, now, milliseconds(0));
        send(message_type::REQUEST, now, sender);
        schedule_retry(now);
    }

    dhcpv6_client::event dhcpv6_client::lose(stack_time now) noexcept
    {
        lease_ = lease();
        statistics_.losses_++;
        begin_acquiring(now, milliseconds(0));

        return event::LOST;
    }
} // namespace minimaltcpip
