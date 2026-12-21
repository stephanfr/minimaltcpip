// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <fixed_string>
#include <optional>
#include <result>
#include <string_view>

#include "control_block.h"
#include "expiring_entries.h"
#include "ip_address.h"
#include "net_bytes.h"
#include "network_stack_limits.h"
#include "port_number.h"
#include "stack_time.h"

namespace minimaltcpip
{
    //  DNS (RFC 1035) for a stub resolver: A and AAAA queries (RFC 3596) over UDP, their responses, and a cache.

    inline constexpr udp_port DNS_SERVER_PORT(53);
    constexpr size_t DNS_HEADER_SIZE = 12;

    //  A host name: labels of 1-63 letters, digits and hyphens joined by dots, at most MAX_LENGTH characters, the last
    //      label not all digits.  Held lower case without a trailing dot.  Only parse() makes a non-empty one, so any
    //      that exists is valid.
    //
    //      const dns_name::parse_result name = dns_name::parse("Example.COM.");     //  "example.com"

    class dns_name
    {
    public:
        static constexpr size_t MAX_LENGTH = 253;
        static constexpr size_t MAX_LABEL = 63;
        static constexpr size_t MAX_ENCODED_LENGTH = MAX_LENGTH + 2; //  each label's length byte, and the root's

        enum class parse_result_code : uint32_t
        {
            SUCCESS = 0,
            EMPTY,
            TOO_LONG,
            BAD_LABEL,      //  empty, or longer than MAX_LABEL
            BAD_CHARACTER,
            NUMERIC,        //  the last label is all digits: a mistyped address, not a name (RFC 3696)
        };

        using parse_result = minstd::value_result<parse_result_code, dns_name>;
        using string_type = minstd::fixed_string<MAX_LENGTH>;

        //  The empty name, which nothing is looked up by.

        dns_name() noexcept = default;

        //  One trailing dot is allowed.

        static parse_result parse(minstd::string_view text) noexcept;

        static minstd::string_view to_string(parse_result_code code) noexcept;

        const minstd::string &text() const & noexcept
        {
            return text_;
        }

        const minstd::string &text() const && = delete;

        bool empty() const noexcept
        {
            return text_.empty();
        }

        //  "localhost", or any name under it.

        bool is_localhost() const noexcept;

        bool operator==(const dns_name &other) const noexcept
        {
            return text_ == other.text_;
        }

    private:
        string_type text_;
    };

    //  A query for a name's addresses of one family, A or AAAA, recursion desired.
    //
    //      const dns_query::bytes_type query = dns_query{id, name, ip_family::IPV6}.to_bytes();
    //      send(query.view());

    class dns_query
    {
    public:
        static constexpr size_t MAX_SIZE = DNS_HEADER_SIZE + dns_name::MAX_ENCODED_LENGTH + 4;

        using bytes_type = byte_buffer<MAX_SIZE>;

        dns_query(uint16_t id, const dns_name &name, ip_family family) noexcept
            : id_(id),
              name_(name),
              family_(family)
        {
        }

        bytes_type to_bytes() const noexcept;

    private:
        uint16_t id_;
        dns_name name_;
        ip_family family_;
    };

    //  What a response to a query says: an address, or that there is none, and how long that may be cached.

    class dns_response
    {
    public:
        enum class parse_result_code : uint32_t
        {
            SUCCESS = 0,
            SERVER_FAILED, //  any error the server reported but that the name doesn't exist
            TRUNCATED,     //  cut to fit UDP, so not to be used (RFC 2181 9), and this resolver has no TCP
            NOT_OURS,      //  not a response to our query: id, question or flags differ
            MALFORMED,
        };

        using parse_result = minstd::value_result<parse_result_code, dns_response>;

        //  The response to query 'id' for the addresses of 'family' that 'name' has.  Follows CNAMEs within the answer
        //      section; names may be compressed, and a pointer loop or a name too long is MALFORMED.

        static parse_result parse(byte_view message, uint16_t id, const dns_name &name, ip_family family) noexcept;

        static minstd::string_view to_string(parse_result_code code) noexcept;

        //  None when the name doesn't exist, or has no address of the family that a host can have.

        const minstd::optional<ip_address> &address() const noexcept
        {
            return ip_address_;
        }

        //  With an address, the least TTL along the CNAME chain to it.  Without, how long that may be remembered: what the
        //      zone's SOA says (RFC 2308 5), or 0 when the response carries none.

        uint32_t ttl_seconds() const noexcept
        {
            return ttl_seconds_;
        }

    private:
        dns_response() noexcept = default;

        minstd::optional<ip_address> ip_address_;
        uint32_t ttl_seconds_ = 0;
    };

    //  What a server said of a name's addresses of one family.

    struct dns_answer
    {
        ip_family                       family_ = ip_family::IPV4;
        minstd::optional<ip_address>    ip_address_;                //  none: it has none of the family
        uint32_t                        ttl_seconds_ = 0;
        stack_time                      received_;
    };

    //  A server, and what tells its link's network from another: the same server address can be on both.

    struct dns_source
    {
        ip_address               server_;
        ip_address               our_address_;
        control_block_id         binding_;             //  another each time an interface is bound
        uint32_t                 link_ups_ = 0;

        bool operator==( const dns_source & ) const noexcept = default;
    };

    //  Names to an address of each family, or to having none, until their TTLs run out, all from one source.

    class dns_cache
    {
    private:
        static constexpr size_t FAMILIES = 2;

    public:
        static constexpr uint32_t ENTRIES = network_stack_limits::DNS_CACHE_ENTRIES;
        static constexpr seconds MAX_TTL = network_stack_limits::DNS_MAX_TTL;
        static constexpr seconds MAX_NEGATIVE_TTL = network_stack_limits::DNS_MAX_NEGATIVE_TTL;

        //  No address: the name is known to have none of the family.

        using lookup_result = minstd::value_result<minstd::simple_success_or_failure, minstd::optional<ip_address>>;

        //  Forgets any other source's answers.

        void use_source(const dns_source &source) noexcept;

        //  FAILURE: nothing is known of the name's addresses of the family.

        lookup_result lookup(const dns_name &name, ip_family family, stack_time now) const noexcept;

        //  Replaces what was known of the name's addresses of the answer's family.  Nothing for a TTL of 0, or an answer
        //      from a source other than the one in use.  When full, the name whose answers expire first makes way.

        void insert(const dns_source &source, const dns_name &name, const dns_answer &answer) noexcept;

        void clear() noexcept;

    private:
        struct record
        {
            minstd::optional<ip_address> ip_address_;
            stack_time expires_;                            //  the default, long past: nothing known
        };

        struct entry
        {
            dns_name name_;
            minstd::array<record, FAMILIES> records_;       //  by ip_family
            stack_time expires_;                            //  the later of its records'
        };

        dns_source source_;
        expiring_entries<entry, ENTRIES> entries_;
    };
} // namespace minimaltcpip
