// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "tcp.h"

#include "net_bytes.h"

namespace minimaltcpip
{
    namespace
    {
        constexpr size_t CHECKSUM_OFFSET = 16;

        constexpr uint8_t OPTION_END = 0;
        constexpr uint8_t OPTION_NO_OPERATION = 1;
        constexpr uint8_t OPTION_MSS = 2;
        constexpr uint8_t MSS_OPTION_LENGTH = 4;
        constexpr uint8_t OPTION_WINDOW_SCALE = 3;
        constexpr uint8_t WINDOW_SCALE_OPTION_LENGTH = 3;
        constexpr uint8_t OPTION_SACK_PERMITTED = 4;
        constexpr uint8_t SACK_PERMITTED_OPTION_LENGTH = 2;
        constexpr uint8_t OPTION_SACK = 5;
        constexpr uint8_t SACK_HEADER_LENGTH = 2;
        constexpr uint8_t SACK_BLOCK_LENGTH = 8;

        constexpr uint8_t URG = 0x20;
        constexpr uint8_t ACK = 0x10;
        constexpr uint8_t PSH = 0x08;
        constexpr uint8_t RST = 0x04;
        constexpr uint8_t SYN = 0x02;
        constexpr uint8_t FIN = 0x01;

        tcp_control control_from(uint8_t bits) noexcept
        {
            return {.urg_ = (bits & URG) != 0,
                    .ack_ = (bits & ACK) != 0,
                    .psh_ = (bits & PSH) != 0,
                    .rst_ = (bits & RST) != 0,
                    .syn_ = (bits & SYN) != 0,
                    .fin_ = (bits & FIN) != 0};
        }

        uint8_t bits_of(const tcp_control &control) noexcept
        {
            return static_cast<uint8_t>((control.urg_ ? URG : 0) | (control.ack_ ? ACK : 0) | (control.psh_ ? PSH : 0) | (control.rst_ ? RST : 0) |
                                        (control.syn_ ? SYN : 0) | (control.fin_ ? FIN : 0));
        }

        //  Of a kind known here, its length is the kind's.

        bool is_option_length(uint8_t kind, size_t length) noexcept
        {
            switch (kind)
            {
            case OPTION_MSS:
                return length == MSS_OPTION_LENGTH;
            case OPTION_WINDOW_SCALE:
                return length == WINDOW_SCALE_OPTION_LENGTH;
            case OPTION_SACK_PERMITTED:
                return length == SACK_PERMITTED_OPTION_LENGTH;
            case OPTION_SACK:
                return (length >= SACK_HEADER_LENGTH) && (((length - SACK_HEADER_LENGTH) % SACK_BLOCK_LENGTH) == 0);
            default:
                return length >= 2;
            }
        }
    } // namespace

    tcp_segment::parse_result tcp_segment::parse(const ipv4_header &packet) noexcept
    {
        const byte_view data = packet.payload();

        if (packet.protocol() != ipv4_header::PROTOCOL_TCP)
        {
            return minstd::unexpected(parse_result_code::NOT_TCP);
        }

        if (data.length() < HEADER_SIZE)
        {
            return minstd::unexpected(parse_result_code::TOO_SHORT);
        }

        const size_t header_length = static_cast<size_t>(data[12] >> 4) * 4;

        if ((header_length < HEADER_SIZE) || (header_length > data.length()))
        {
            return minstd::unexpected(parse_result_code::BAD_HEADER_LENGTH);
        }

        //  Unlike UDP's, a TCP checksum is never left out, and a computed 0 is sent as 0.

        if (checksum_finish(checksum_add(ipv4_pseudo_header_sum({.source_ = packet.source(), .destination_ = packet.destination()},
                                                                ipv4_header::PROTOCOL_TCP, data.length()),
                                         data)) != 0)
        {
            return minstd::unexpected(parse_result_code::BAD_CHECKSUM);
        }

        tcp_segment segment;

        //  A byte at a time, so an option can be at any offset (RFC 9293 3.1, MUST-64).

        for (size_t at = HEADER_SIZE; at < header_length;)
        {
            const uint8_t kind = data[at];

            if (kind == OPTION_END)
            {
                break;
            }

            if (kind == OPTION_NO_OPERATION)
            {
                at++;
                continue;
            }

            const size_t length = (at + 1 < header_length) ? data[at + 1] : 0;

            if (!is_option_length(kind, length) || (at + length > header_length))
            {
                return minstd::unexpected(parse_result_code::BAD_OPTION);
            }

            switch (kind)
            {
            case OPTION_MSS:
                segment.mss_ = data.be16(at + 2);
                break;
            case OPTION_WINDOW_SCALE:
                segment.window_shift_ = data[at + 2];
                break;
            case OPTION_SACK_PERMITTED:
                segment.sack_permitted_ = true;
                break;
            case OPTION_SACK:
                segment.sack_ = data.subview(at + SACK_HEADER_LENGTH, length - SACK_HEADER_LENGTH);
                break;
            default:
                break;
            }

            at += length;
        }

        segment.source_port_ = tcp_port(data.be16(0));
        segment.destination_port_ = tcp_port(data.be16(2));
        segment.sequence_ = tcp_sequence(data.be32(4));
        segment.acknowledgment_ = tcp_sequence(data.be32(8));
        segment.control_ = control_from(data[13]);
        segment.window_ = data.be16(14);
        segment.urgent_pointer_ = data.be16(18);
        segment.payload_ = data.subview(header_length);

        return segment;
    }

    tcp_sack_blocks tcp_segment::sack() const noexcept
    {
        tcp_sack_blocks blocks;

        for (size_t at = 0; at < sack_.length(); at += SACK_BLOCK_LENGTH)
        {
            blocks.append({.begin_ = tcp_sequence(sack_.be32(at)), .end_ = tcp_sequence(sack_.be32(at + 4))});
        }

        return blocks;
    }

    size_t tcp_segment_fields::header_length() const noexcept
    {
        if (control_.syn_)
        {
            //  Each is padded to a multiple of 4.

            return tcp_segment::HEADER_SIZE + (mss_ ? 4 : 0) + (sack_permitted_ ? 4 : 0) + (window_shift_ ? 4 : 0);
        }

        return tcp_segment::HEADER_SIZE + ((sack_.size() > 0) ? (2 + SACK_HEADER_LENGTH + sack_.size() * SACK_BLOCK_LENGTH) : 0);
    }

    minstd::string_view tcp_segment::to_string(parse_result_code code) noexcept
    {
        switch (code)
        {
        case parse_result_code::SUCCESS:
            return "success";
        case parse_result_code::NOT_TCP:
            return "not TCP";
        case parse_result_code::TOO_SHORT:
            return "too short";
        case parse_result_code::BAD_HEADER_LENGTH:
            return "bad header length";
        case parse_result_code::BAD_CHECKSUM:
            return "bad checksum";
        case parse_result_code::BAD_OPTION:
            return "bad option";
        }

        return "unknown";
    }

    ipv4_datagram tcp_segment_for(const ipv4_endpoints &endpoints, uint16_t identification, const tcp_segment_fields &fields,
                                  byte_pieces payload) noexcept
    {
        const size_t header_length = fields.header_length();

        payload = payload.cut(ipv4_datagram::MAX_CONTENTS - header_length);

        byte_buffer<tcp_segment::MAX_HEADER_SIZE> header;

        header.append_be16(fields.ports_.source_.value());
        header.append_be16(fields.ports_.destination_.value());
        header.append_be32(fields.sequence_.value());
        header.append_be32(fields.acknowledgment_.value());
        header.append(static_cast<uint8_t>((header_length / 4) << 4));
        header.append(bits_of(fields.control_));
        header.append_be16(fields.window_);
        header.append_be16(0);
        header.append_be16(fields.urgent_pointer_);

        if (fields.control_.syn_ && fields.mss_)
        {
            header.append(OPTION_MSS);
            header.append(MSS_OPTION_LENGTH);
            header.append_be16(*fields.mss_);
        }

        if (fields.control_.syn_ && fields.sack_permitted_)
        {
            header.append(OPTION_NO_OPERATION);
            header.append(OPTION_NO_OPERATION);
            header.append(OPTION_SACK_PERMITTED);
            header.append(SACK_PERMITTED_OPTION_LENGTH);
        }

        if (fields.control_.syn_ && fields.window_shift_)
        {
            header.append(OPTION_NO_OPERATION);
            header.append(OPTION_WINDOW_SCALE);
            header.append(WINDOW_SCALE_OPTION_LENGTH);
            header.append(*fields.window_shift_);
        }

        if (!fields.control_.syn_ && (fields.sack_.size() > 0))
        {
            header.append(OPTION_NO_OPERATION);
            header.append(OPTION_NO_OPERATION);
            header.append(OPTION_SACK);
            header.append(static_cast<uint8_t>(SACK_HEADER_LENGTH + fields.sack_.size() * SACK_BLOCK_LENGTH));

            for (size_t i = 0; i < fields.sack_.size(); i++)
            {
                header.append_be32(fields.sack_[i].begin_.value());
                header.append_be32(fields.sack_[i].end_.value());
            }
        }

        //  The header is of even length, so the payload's sum carries on from it.

        const uint32_t sum = checksum_add(checksum_add(ipv4_pseudo_header_sum(endpoints, ipv4_header::PROTOCOL_TCP, header_length + payload.length()),
                                                       header.view()),
                                          payload);

        header.put_be16(CHECKSUM_OFFSET, checksum_finish(sum));

        return ipv4_datagram(ipv4_header::PROTOCOL_TCP, endpoints, identification, {.header_ = header.view(), .data_ = payload});
    }
} // namespace minimaltcpip
