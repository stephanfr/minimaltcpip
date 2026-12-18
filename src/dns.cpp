// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "dns.h"

#include <algorithm>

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

        struct answer_record
        {
            bool matches_ = false;      //  of the Internet class, and for the name asked about
            uint16_t type_ = 0;
            uint32_t ttl_ = 0;
            size_t data_ = 0;
            size_t next_ = 0;           //  just past its data

            bool is_address() const noexcept
            {
                return (type_ == TYPE_A) && (next_ - data_ == 4);
            }
        };

        using read_record_result = minstd::value_result<minstd::simple_success_or_failure, answer_record>;

        read_record_result read_record(byte_view message, size_t offset, minstd::string_view name)
        {
            const read_name_result owner = read_name(message, offset);

            if (!owner || (owner->next_ + RECORD_FIXED > message.length()))
            {
                return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
            }

            const size_t fields = owner->next_;
            const uint32_t ttl = message.be32(fields + 4);
            const size_t data = fields + RECORD_FIXED;
            const size_t next = data + message.be16(fields + 8);

            if (next > message.length())
            {
                return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
            }

            return answer_record{.matches_ = (message.be16(fields + 2) == CLASS_IN) && (owner->name_ == name),
                                 .type_ = message.be16(fields),
                                 .ttl_ = ((ttl & TTL_TOP_BIT) != 0) ? 0 : ttl,          //  RFC 2181 8
                                 .data_ = data,
                                 .next_ = next};
        }

        struct answer_section
        {
            size_t first_ = 0;
            uint16_t count_ = 0;
        };

        using answers_result = minstd::value_result<dns_response::parse_result_code, answer_section>;

        //  The answers to our query, every one of them whole.

        answers_result answers_to(byte_view message, uint16_t id, const dns_name &name)
        {
            using parse_result_code = dns_response::parse_result_code;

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

            const answer_section answers = {.first_ = offset, .count_ = message.be16(6)};

            for (uint16_t i = 0; i < answers.count_; i++)
            {
                const read_record_result record = read_record(message, offset, name.text());

                if (!record)
                {
                    return minstd::unexpected(parse_result_code::MALFORMED);
                }

                offset = record->next_;
            }

            return answers;
        }

        //  The address or the CNAME a name leads to.  Its TTL is the least of the name's records up to that one.

        read_record_result next_in_chain(byte_view message, const answer_section &answers, minstd::string_view name)
        {
            size_t offset = answers.first_;
            uint32_t ttl = 0xFFFFFFFFU;

            for (uint16_t i = 0; i < answers.count_; i++)
            {
                read_record_result record = read_record(message, offset, name);

                offset = record->next_;

                if (!record->matches_ || (record->is_address() && !ipv4_address(message.be32(record->data_)).is_assignable_host()))
                {
                    continue;
                }

                ttl = minstd::min(record->ttl_, ttl);

                if (record->is_address() || (record->type_ == TYPE_CNAME))
                {
                    record->ttl_ = ttl;
                    return record;
                }
            }

            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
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
        const answers_result answers = answers_to(message, id, name);

        if (!answers)
        {
            return minstd::unexpected(answers.error());
        }

        dns_name::string_type current(name.text());
        uint32_t ttl = 0xFFFFFFFFU;

        for (uint32_t link = 0; link <= MAX_CHAIN; link++)
        {
            const read_record_result record = next_in_chain(message, *answers, current);

            if (!record)
            {
                break;
            }

            ttl = minstd::min(record->ttl_, ttl);

            if (record->is_address())
            {
                dns_response response;

                response.ip_address_ = ipv4_address(message.be32(record->data_));
                response.ttl_seconds_ = ttl;
                return response;
            }

            const read_name_result target = read_name(message.first(record->next_), record->data_);

            if (!target)
            {
                return minstd::unexpected(parse_result_code::MALFORMED);
            }

            current = target->name_;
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

    dns_cache::lookup_result dns_cache::lookup(const dns_name &name, stack_time now) const noexcept
    {
        const auto cached = entries_.find([&](const entry &held)
                                          { return (now < held.expires_) && (held.name_ == name); });

        if (!cached)
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        return cached->ip_address_;
    }

    void dns_cache::insert(const dns_source &source, const dns_name &name, ipv4_address address, uint32_t ttl_seconds, stack_time now) noexcept
    {
        if ((ttl_seconds == 0) || (source != source_))
        {
            return;
        }

        const seconds ttl = minstd::min(seconds(ttl_seconds), MAX_TTL);

        entries_.replace([&](const entry &held)
                         { return held.name_ == name; },
                         {.name_ = name, .ip_address_ = address, .expires_ = now + ttl});
    }

    void dns_cache::clear() noexcept
    {
        entries_.forget([](const entry &)
                        { return true; });
    }
} // namespace minimaltcpip
