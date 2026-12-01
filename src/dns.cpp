// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "dns.h"

namespace minimaltcpip
{
    namespace
    {
        constexpr uint16_t FLAG_RESPONSE = 0x8000;
        constexpr uint16_t FLAG_OPCODE = 0x7800;
        constexpr uint16_t FLAG_TRUNCATED = 0x0200;
        constexpr uint16_t FLAG_RECURSION_DESIRED = 0x0100;
        constexpr uint16_t RCODE_MASK = 0x000F;
        constexpr uint16_t RCODE_NAME_ERROR = 3;

        constexpr uint16_t TYPE_A = 1;
        constexpr uint16_t TYPE_CNAME = 5;
        constexpr uint16_t CLASS_IN = 1;

        constexpr uint32_t MAX_POINTERS = 16;
        constexpr uint32_t TTL_TOP_BIT = 0x80000000U;
        constexpr uint32_t MAX_CHAIN = 8;           //  CNAMEs followed before giving up
        constexpr size_t RECORD_FIXED = 10;         //  type, class, TTL, data length

        char lower(char c)
        {
            return ((c >= 'A') && (c <= 'Z')) ? static_cast<char>(c - 'A' + 'a') : c;
        }

        bool is_label_character(char c)
        {
            return ((c >= 'a') && (c <= 'z')) || ((c >= 'A') && (c <= 'Z')) || ((c >= '0') && (c <= '9')) || (c == '-');
        }

        struct name_read
        {
            dns_name::string_type name_;
            size_t next_ = 0;           //  just past the name where it sits; a pointer counts two bytes
        };

        using read_name_result = minstd::value_result<minstd::simple_success_or_failure, name_read>;

        //  The name at 'offset' in the message, dotted and lower case.  A label holding a dot or a NUL can't be told apart
        //      once dotted, so it is refused, as are pointer loops and names too long.

        read_name_result read_name(byte_view message, size_t offset)
        {
            name_read read;
            size_t at = offset;
            uint32_t pointers = 0;
            bool jumped = false;

            for (;;)
            {
                if (at >= message.length())
                {
                    return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
                }

                const uint8_t label = message[at];

                if (label == 0)
                {
                    if (!jumped)
                    {
                        read.next_ = at + 1;
                    }

                    return read;
                }

                if ((label & 0xC0) == 0xC0)
                {
                    if ((at + 1 >= message.length()) || (++pointers > MAX_POINTERS))
                    {
                        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
                    }

                    if (!jumped)
                    {
                        read.next_ = at + 2;
                        jumped = true;
                    }

                    at = ((label & 0x3F) << 8) | message[at + 1];
                    continue;
                }

                const size_t dot = read.name_.empty() ? 0 : 1;

                if (((label & 0xC0) != 0) || (at + 1 + label > message.length()) || (read.name_.length() + dot + label > dns_name::MAX_LENGTH))
                {
                    return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
                }

                if (dot != 0)
                {
                    read.name_ += '.';
                }

                for (size_t i = 0; i < label; i++)
                {
                    const char c = static_cast<char>(message[at + 1 + i]);

                    if ((c == '.') || (c == '\0'))
                    {
                        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
                    }

                    read.name_ += lower(c);
                }

                at += 1 + label;
            }
        }
    } // namespace

    dns_name::parse_result dns_name::parse(minstd::string_view text) noexcept
    {
        if (text[text.length() - 1] == '.')
        {
            text = text.substr(0, text.length() - 1);
        }

        if (text.empty())
        {
            return minstd::unexpected(parse_result_code::EMPTY);
        }

        if (text.length() > MAX_LENGTH)
        {
            return minstd::unexpected(parse_result_code::TOO_LONG);
        }

        dns_name name;
        size_t label = 0;
        bool numeric = true;            //  the current label, so far

        for (size_t i = 0; i < text.length(); i++)
        {
            const char c = text[i];

            if (c == '.')
            {
                if (label == 0)
                {
                    return minstd::unexpected(parse_result_code::BAD_LABEL);
                }

                label = 0;
                numeric = true;
            }
            else if (!is_label_character(c))
            {
                return minstd::unexpected(parse_result_code::BAD_CHARACTER);
            }
            else if (++label > MAX_LABEL)
            {
                return minstd::unexpected(parse_result_code::BAD_LABEL);
            }
            else
            {
                numeric = numeric && (c >= '0') && (c <= '9');
            }

            name.text_ += lower(c);
        }

        if (label == 0)
        {
            return minstd::unexpected(parse_result_code::BAD_LABEL);
        }

        if (numeric)
        {
            return minstd::unexpected(parse_result_code::NUMERIC);
        }

        return name;
    }

    bool dns_name::is_localhost() const noexcept
    {
        const minstd::string_view localhost("localhost");
        const minstd::string_view name(text_);

        if (name.length() < localhost.length())
        {
            return false;
        }

        const size_t start = name.length() - localhost.length();

        return (name.substr(start) == localhost) && ((start == 0) || (name[start - 1] == '.'));
    }

    minstd::string_view dns_name::to_string(parse_result_code code) noexcept
    {
        switch (code)
        {
        case parse_result_code::SUCCESS:
            return "success";
        case parse_result_code::EMPTY:
            return "empty";
        case parse_result_code::TOO_LONG:
            return "too long";
        case parse_result_code::BAD_LABEL:
            return "bad label";
        case parse_result_code::BAD_CHARACTER:
            return "bad character";
        case parse_result_code::NUMERIC:
            return "numeric";
        }

        return "unknown";
    }

    dns_query::bytes_type dns_query::to_bytes() const noexcept
    {
        bytes_type bytes;

        bytes.append_be16(id_);
        bytes.append_be16(FLAG_RECURSION_DESIRED);
        bytes.append_be16(1);
        bytes.append_be16(0);
        bytes.append_be16(0);
        bytes.append_be16(0);

        const minstd::string_view name(name_.text());

        for (size_t start = 0; start < name.length();)
        {
            const size_t dot = name.find('.', start);
            const size_t end = (dot == minstd::string_view::npos) ? name.length() : dot;

            bytes.append(static_cast<uint8_t>(end - start));

            for (size_t i = start; i < end; i++)
            {
                bytes.append(static_cast<uint8_t>(name[i]));
            }

            start = end + 1;
        }

        bytes.append(0);
        bytes.append_be16(TYPE_A);
        bytes.append_be16(CLASS_IN);

        return bytes;
    }

    dns_response::parse_result dns_response::parse(byte_view message, uint16_t id, const dns_name &name) noexcept
    {
        if (message.length() < DNS_HEADER_SIZE)
        {
            return minstd::unexpected(parse_result_code::MALFORMED);
        }

        const uint16_t flags = message.be16(2);

        if ((message.be16(0) != id) || ((flags & FLAG_RESPONSE) == 0) || ((flags & FLAG_OPCODE) != 0) || (message.be16(4) != 1))
        {
            return minstd::unexpected(parse_result_code::NOT_OURS);
        }

        const read_name_result question = read_name(message, DNS_HEADER_SIZE);

        if (!question || (question->next_ + 4 > message.length()))
        {
            return minstd::unexpected(parse_result_code::MALFORMED);
        }

        size_t offset = question->next_;

        if (!(question->name_ == name.text()) || (message.be16(offset) != TYPE_A) || (message.be16(offset + 2) != CLASS_IN))
        {
            return minstd::unexpected(parse_result_code::NOT_OURS);
        }

        offset += 4;

        if ((flags & FLAG_TRUNCATED) != 0)
        {
            return minstd::unexpected(parse_result_code::TRUNCATED);
        }

        const uint16_t rcode = flags & RCODE_MASK;

        if (rcode == RCODE_NAME_ERROR)
        {
            return minstd::unexpected(parse_result_code::NO_ADDRESS);
        }

        if (rcode != 0)
        {
            return minstd::unexpected(parse_result_code::SERVER_FAILED);
        }

        //  Check every answer record once, then follow the chain over them.

        const uint16_t answers = message.be16(6);
        const size_t first_answer = offset;

        for (uint16_t i = 0; i < answers; i++)
        {
            const read_name_result owner = read_name(message, offset);

            if (!owner || (owner->next_ + RECORD_FIXED > message.length()) ||
                (owner->next_ + RECORD_FIXED + message.be16(owner->next_ + 8) > message.length()))
            {
                return minstd::unexpected(parse_result_code::MALFORMED);
            }

            offset = owner->next_ + RECORD_FIXED + message.be16(owner->next_ + 8);
        }

        dns_name::string_type current(name.text());
        uint32_t ttl = 0xFFFFFFFFU;

        for (uint32_t link = 0; link <= MAX_CHAIN; link++)
        {
            bool moved = false;

            offset = first_answer;

            for (uint16_t i = 0; (i < answers) && !moved; i++)
            {
                const read_name_result owner = read_name(message, offset);
                const size_t fields = owner->next_;
                const uint16_t type = message.be16(fields);
                const uint16_t record_class = message.be16(fields + 2);
                const uint32_t received_ttl = message.be32(fields + 4);
                const uint32_t record_ttl = ((received_ttl & TTL_TOP_BIT) != 0) ? 0 : received_ttl; //  RFC 2181 8
                const uint16_t data_length = message.be16(fields + 8);
                const size_t record_data = fields + RECORD_FIXED;

                offset = record_data + data_length;

                if ((record_class != CLASS_IN) || !(owner->name_ == current))
                {
                    continue;
                }

                const bool is_address = (type == TYPE_A) && (data_length == 4);
                const ipv4_address address(message.be32(record_data));

                if (is_address && !address.is_assignable_host())
                {
                    continue;
                }

                ttl = (record_ttl < ttl) ? record_ttl : ttl;

                if (is_address)
                {
                    dns_response response;

                    response.ip_address_ = address;
                    response.ttl_seconds_ = ttl;
                    return response;
                }

                if (type == TYPE_CNAME)
                {
                    const read_name_result target = read_name(message.first(record_data + data_length), record_data);

                    if (!target)
                    {
                        return minstd::unexpected(parse_result_code::MALFORMED);
                    }

                    current = target->name_;
                    moved = true;
                }
            }

            if (!moved)
            {
                break;
            }
        }

        return minstd::unexpected(parse_result_code::NO_ADDRESS);
    }

    minstd::string_view dns_response::to_string(parse_result_code code) noexcept
    {
        switch (code)
        {
        case parse_result_code::SUCCESS:
            return "success";
        case parse_result_code::NO_ADDRESS:
            return "no address";
        case parse_result_code::SERVER_FAILED:
            return "server failed";
        case parse_result_code::TRUNCATED:
            return "truncated";
        case parse_result_code::NOT_OURS:
            return "not ours";
        case parse_result_code::MALFORMED:
            return "malformed";
        }

        return "unknown";
    }

    void dns_cache::use_source(const dns_source &source) noexcept
    {
        if (source != source_)
        {
            clear();
            source_ = source;
        }
    }

    dns_cache::lookup_result dns_cache::lookup(const dns_name &name, uint64_t now_ms) const noexcept
    {
        for (const entry &cached : entries_)
        {
            if (cached.used_ && (now_ms < cached.expires_ms_) && (cached.name_ == name))
            {
                return cached.ip_address_;
            }
        }

        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
    }

    void dns_cache::insert(const dns_source &source, const dns_name &name, ipv4_address address, uint32_t ttl_seconds, uint64_t now_ms) noexcept
    {
        if ((ttl_seconds == 0) || (source != source_))
        {
            return;
        }

        //  The entry for the name if there is one; else a free one; else the one that expires first.

        uint32_t chosen = 0;

        for (uint32_t i = 0; i < ENTRIES; i++)
        {
            const entry &candidate = entries_[i];
            const entry &current = entries_[chosen];

            if (candidate.used_ && (candidate.name_ == name))
            {
                chosen = i;
                break;
            }

            if (current.used_ && (!candidate.used_ || (candidate.expires_ms_ < current.expires_ms_)))
            {
                chosen = i;
            }
        }

        const uint32_t ttl = (ttl_seconds < MAX_TTL_SECONDS) ? ttl_seconds : MAX_TTL_SECONDS;
        entry &slot = entries_[chosen];

        slot.used_ = true;
        slot.name_ = name;
        slot.ip_address_ = address;
        slot.expires_ms_ = now_ms + static_cast<uint64_t>(ttl) * 1000;
    }

    void dns_cache::clear() noexcept
    {
        for (entry &cached : entries_)
        {
            cached.used_ = false;
        }
    }
} // namespace minimaltcpip
