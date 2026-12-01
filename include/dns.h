// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <fixed_string>
#include <result>
#include <string_view>

#include "ipv4_address.h"
#include "net_bytes.h"
#include "network_stack_limits.h"

namespace minimaltcpip
{
    //  DNS (RFC 1035) for a stub resolver: A queries over UDP, their responses, and a cache.

    constexpr uint16_t DNS_SERVER_PORT = 53;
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

        const minstd::string &text() const noexcept
        {
            return text_;
        }

        bool empty() const noexcept
        {
            return text_.empty();
        }

        bool operator==(const dns_name &other) const noexcept
        {
            return text_ == other.text_;
        }

    private:
        string_type text_;
    };

    //  An A query for a name, recursion desired.
    //
    //      send(dns_query{id, name}.to_bytes().view());

    class dns_query
    {
    public:
        static constexpr size_t MAX_SIZE = DNS_HEADER_SIZE + dns_name::MAX_ENCODED_LENGTH + 4;

        using bytes_type = byte_buffer<MAX_SIZE>;

        dns_query(uint16_t id, const dns_name &name) noexcept
            : id_(id),
              name_(name)
        {
        }

        bytes_type to_bytes() const noexcept;

        uint16_t id() const noexcept
        {
            return id_;
        }

        const dns_name &name() const noexcept
        {
            return name_;
        }

    private:
        uint16_t id_;
        dns_name name_;
    };

    //  What a response to a query says: the address, and the smallest TTL along the CNAME chain to it.

    class dns_response
    {
    public:
        enum class parse_result_code : uint32_t
        {
            SUCCESS = 0,
            NO_ADDRESS,    //  the name doesn't exist, or has no A record
            SERVER_FAILED, //  any other error the server reported
            TRUNCATED,     //  cut to fit UDP, so not to be used (RFC 2181 9), and this resolver has no TCP
            NOT_OURS,      //  not a response to our query: id, question or flags differ
            MALFORMED,
        };

        using parse_result = minstd::value_result<parse_result_code, dns_response>;

        //  The response to query 'id' for 'name'.  Follows CNAMEs within the answer section; names may be compressed, and a
        //      pointer loop or a name too long is MALFORMED.

        static parse_result parse(byte_view message, uint16_t id, const dns_name &name) noexcept;

        static minstd::string_view to_string(parse_result_code code) noexcept;

        ipv4_address address() const noexcept
        {
            return ip_address_;
        }

        uint32_t ttl_seconds() const noexcept
        {
            return ttl_seconds_;
        }

    private:
        dns_response() noexcept = default;

        ipv4_address ip_address_;
        uint32_t ttl_seconds_ = 0;
    };

    //  Names to addresses until their TTLs run out.  Times are milliseconds on any monotonic clock.

    class dns_cache
    {
    public:
        static constexpr uint32_t ENTRIES = network_stack_limits::DNS_CACHE_ENTRIES;
        static constexpr uint32_t MAX_TTL_SECONDS = network_stack_limits::DNS_MAX_TTL_SECONDS;

        using lookup_result = minstd::value_result<minstd::simple_success_or_failure, ipv4_address>;

        lookup_result lookup(const dns_name &name, uint64_t now_ms) const noexcept;

        //  A TTL of 0 isn't cached.  When full, the entry that expires first makes way.

        void insert(const dns_name &name, ipv4_address address, uint32_t ttl_seconds, uint64_t now_ms) noexcept;

        void clear() noexcept;

    private:
        struct entry
        {
            bool used_ = false;
            dns_name name_;
            ipv4_address ip_address_;
            uint64_t expires_ms_ = 0;
        };

        minstd::array<entry, ENTRIES> entries_;
    };
} // namespace minimaltcpip
