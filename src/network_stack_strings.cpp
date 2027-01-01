// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "network_stack.h"

namespace minimaltcpip
{
    minstd::string_view network_stack::to_string(create_result_code code) noexcept
    {
        switch (code)
        {
        case create_result_code::SUCCESS:
            return "created";
        case create_result_code::OUT_OF_MEMORY:
            return "out of memory";
        case create_result_code::LIMITS_DIFFER:
            return "limits differ";
        case create_result_code::BAD_BUFFER_SIZES:
            return "bad TCP buffer sizes";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(start_echo_result_code code) noexcept
    {
        switch (code)
        {
        case start_echo_result_code::SUCCESS:
            return "started";
        case start_echo_result_code::TOO_LONG:
            return "too long";
        case start_echo_result_code::NO_FREE_SLOT:
            return "no free echo slot";
        case start_echo_result_code::BAD_TIMEOUT:
            return "bad timeout";
        case start_echo_result_code::BAD_DESTINATION:
            return "bad destination";
        case start_echo_result_code::NO_ROUTE:
            return "no route";
        case start_echo_result_code::AMBIGUOUS_LINK:
            return "ambiguous link";
        case start_echo_result_code::NOT_SENT:
            return "not sent";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(start_lookup_result_code code) noexcept
    {
        switch (code)
        {
        case start_lookup_result_code::SUCCESS:
            return "started";
        case start_lookup_result_code::NO_FREE_SLOT:
            return "no free lookup slot";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(open_udp_result_code code) noexcept
    {
        switch (code)
        {
        case open_udp_result_code::SUCCESS:
            return "opened";
        case open_udp_result_code::PORT_IN_USE:
            return "port in use";
        case open_udp_result_code::NO_FREE_SOCKET:
            return "no free socket";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(send_udp_result_code code) noexcept
    {
        switch (code)
        {
        case send_udp_result_code::SUCCESS:
            return "sent or held";
        case send_udp_result_code::CLOSED:
            return "closed";
        case send_udp_result_code::BAD_PORT:
            return "bad port";
        case send_udp_result_code::TOO_LONG:
            return "too long";
        case send_udp_result_code::BAD_DESTINATION:
            return "bad destination";
        case send_udp_result_code::NO_ROUTE:
            return "no route";
        case send_udp_result_code::AMBIGUOUS_LINK:
            return "ambiguous link";
        case send_udp_result_code::NOT_SENT:
            return "not sent";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(receive_udp_result_code code) noexcept
    {
        switch (code)
        {
        case receive_udp_result_code::SUCCESS:
            return "success";
        case receive_udp_result_code::CLOSED:
            return "closed";
        case receive_udp_result_code::EMPTY:
            return "empty";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(connect_tcp_result_code code) noexcept
    {
        switch (code)
        {
        case connect_tcp_result_code::SUCCESS:
            return "connecting";
        case connect_tcp_result_code::BAD_PORT:
            return "bad port";
        case connect_tcp_result_code::BAD_TIMEOUT:
            return "bad timeout";
        case connect_tcp_result_code::BAD_LOCAL_ADDRESS:
            return "not an address in use";
        case connect_tcp_result_code::BAD_DESTINATION:
            return "bad destination";
        case connect_tcp_result_code::NO_ROUTE:
            return "no route";
        case connect_tcp_result_code::AMBIGUOUS_LINK:
            return "ambiguous link";
        case connect_tcp_result_code::NO_FREE_CONNECTION:
            return "no free connection";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(listen_tcp_result_code code) noexcept
    {
        switch (code)
        {
        case listen_tcp_result_code::SUCCESS:
            return "listening";
        case listen_tcp_result_code::BAD_PORT:
            return "bad port";
        case listen_tcp_result_code::PORT_IN_USE:
            return "port in use";
        case listen_tcp_result_code::NO_FREE_LISTENER:
            return "no free listener";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(accept_tcp_result_code code) noexcept
    {
        switch (code)
        {
        case accept_tcp_result_code::SUCCESS:
            return "accepted";
        case accept_tcp_result_code::EMPTY:
            return "none to accept";
        case accept_tcp_result_code::CLOSED:
            return "closed";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(tcp_connection_result_code code) noexcept
    {
        switch (code)
        {
        case tcp_connection_result_code::SUCCESS:
            return "success";
        case tcp_connection_result_code::FULL:
            return "send buffer full";
        case tcp_connection_result_code::EMPTY:
            return "empty";
        case tcp_connection_result_code::END:
            return "end";
        case tcp_connection_result_code::CLOSING:
            return "closing";
        case tcp_connection_result_code::CLOSED:
            return "closed";
        }

        return "unknown";
    }

    //  RFC 9293's names.

    minstd::string_view network_stack::to_string(tcp_state state) noexcept
    {
        switch (state)
        {
        case tcp_state::CLOSED:
            return "CLOSED";
        case tcp_state::SYN_SENT:
            return "SYN-SENT";
        case tcp_state::SYN_RECEIVED:
            return "SYN-RECEIVED";
        case tcp_state::ESTABLISHED:
            return "ESTABLISHED";
        case tcp_state::FIN_WAIT_1:
            return "FIN-WAIT-1";
        case tcp_state::FIN_WAIT_2:
            return "FIN-WAIT-2";
        case tcp_state::CLOSE_WAIT:
            return "CLOSE-WAIT";
        case tcp_state::CLOSING:
            return "CLOSING";
        case tcp_state::LAST_ACK:
            return "LAST-ACK";
        case tcp_state::TIME_WAIT:
            return "TIME-WAIT";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(tcp_ending ending) noexcept
    {
        switch (ending)
        {
        case tcp_ending::OPEN:
            return "open";
        case tcp_ending::CLOSED:
            return "closed";
        case tcp_ending::REFUSED:
            return "refused";
        case tcp_ending::RESET:
            return "reset";
        case tcp_ending::TIMED_OUT:
            return "timed out";
        case tcp_ending::ABORTED:
            return "aborted";
        case tcp_ending::ADDRESS_LOST:
            return "address lost";
        case tcp_ending::UNREACHABLE:
            return "unreachable";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(address_state state) noexcept
    {
        switch (state)
        {
        case address_state::NONE:
            return "none";
        case address_state::CHECKING:
            return "checking";
        case address_state::IN_USE:
            return "in use";
        case address_state::CONFLICT:
            return "conflict";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(ipv6_state state) noexcept
    {
        switch (state)
        {
        case ipv6_state::OFF:
            return "off";
        case ipv6_state::CHECKING:
            return "checking";
        case ipv6_state::LINK_LOCAL:
            return "link-local";
        case ipv6_state::GLOBAL:
            return "global";
        case ipv6_state::CONFLICT:
            return "conflict";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(start_ipv6_result_code code) noexcept
    {
        switch (code)
        {
        case start_ipv6_result_code::SUCCESS:
            return "started";
        case start_ipv6_result_code::BAD_PREFIX:
            return "bad prefix";
        case start_ipv6_result_code::BAD_ADDRESS:
            return "bad address";
        case start_ipv6_result_code::BAD_GATEWAY:
            return "bad gateway";
        case start_ipv6_result_code::BAD_DNS_SERVER:
            return "bad DNS server";
        case start_ipv6_result_code::MTU_TOO_SMALL:
            return "MTU too small for IPv6";
        case start_ipv6_result_code::DETACHED:
            return "detached";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(attach_result_code code) noexcept
    {
        switch (code)
        {
        case attach_result_code::SUCCESS:
            return "attached";
        case attach_result_code::ALREADY_ATTACHED:
            return "already attached";
        case attach_result_code::TABLE_FULL:
            return "no free interface";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(restore_result_code code) noexcept
    {
        switch (code)
        {
        case restore_result_code::SUCCESS:
            return "success";
        case restore_result_code::NOT_FRESH:
            return "the stack is in use already";
        case restore_result_code::OTHER_LAYOUT:
            return "from another version";
        case restore_result_code::OTHER_INTERFACES:
            return "other interfaces";
        case restore_result_code::BAD_STATE:
            return "damaged";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(group_result_code code) noexcept
    {
        switch (code)
        {
        case group_result_code::SUCCESS:
            return "success";
        case group_result_code::TOO_MANY_MEMBERS:
            return "too many members";
        case group_result_code::DETACHED:
            return "member detached";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(interface_result_code code) noexcept
    {
        switch (code)
        {
        case interface_result_code::SUCCESS:
            return "success";
        case interface_result_code::DETACHED:
            return "detached";
        case interface_result_code::NO_ADDRESS:
            return "no address in use";
        case interface_result_code::NOT_DHCP:
            return "not DHCP";
        case interface_result_code::RELEASING:
            return "release under way";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(configure_result_code code) noexcept
    {
        switch (code)
        {
        case configure_result_code::SUCCESS:
            return "configured";
        case configure_result_code::BAD_PREFIX:
            return "bad prefix";
        case configure_result_code::BAD_ADDRESS:
            return "bad address";
        case configure_result_code::BAD_GATEWAY:
            return "bad gateway";
        case configure_result_code::BAD_DNS_SERVER:
            return "bad DNS server";
        case configure_result_code::DETACHED:
            return "detached";
        case configure_result_code::RELEASING:
            return "release under way";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(echo_state state) noexcept
    {
        switch (state)
        {
        case network_stack::echo_state::CLOSED:
            return "closed";
        case network_stack::echo_state::WAITING:
            return "waiting";
        case network_stack::echo_state::REPLIED:
            return "replied";
        case network_stack::echo_state::UNREACHABLE:
            return "unreachable";
        case network_stack::echo_state::UNRESOLVED:
            return "next hop did not answer";
        case network_stack::echo_state::NOT_SENT:
            return "not sent";
        case network_stack::echo_state::TIMED_OUT:
            return "timed out";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(lookup_state state) noexcept
    {
        switch (state)
        {
        case network_stack::lookup_state::CLOSED:
            return "closed";
        case network_stack::lookup_state::WAITING:
            return "waiting";
        case network_stack::lookup_state::RESOLVED:
            return "resolved";
        case network_stack::lookup_state::NOT_FOUND:
            return "not found";
        case network_stack::lookup_state::SERVER_FAILED:
            return "server failed";
        case network_stack::lookup_state::TRUNCATED:
            return "answer too long for UDP";
        case network_stack::lookup_state::SERVER_UNREACHABLE:
            return "server unreachable";
        case network_stack::lookup_state::TIMED_OUT:
            return "timed out";
        case network_stack::lookup_state::NO_SERVER:
            return "no DNS server";
        case network_stack::lookup_state::BAD_NAME:
            return "bad name";
        }

        return "unknown";
    }

    minstd::string_view network_stack::to_string(counter which) noexcept
    {
        return (which < counter::COUNT) ? stack_statistics::describe(which).name_ : minstd::string_view("unknown");
    }
} // namespace minimaltcpip
