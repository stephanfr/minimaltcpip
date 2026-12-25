// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <result>

#include "net_bytes.h"
#include "mac_address.h"

namespace minimaltcpip
{
    class ethernet_frame;

    //  A received frame's Ethernet II header.  Its fields are copied from the wire one at a time, so its layout isn't the
    //      header's.

    class ethernet_header
    {
    public:
        static constexpr size_t SIZE = 14;
        static constexpr size_t ETHERTYPE_OFFSET = 2 * mac_address::LENGTH;

        static constexpr uint16_t ETHERTYPE_IPV4 = 0x0800;
        static constexpr uint16_t ETHERTYPE_ARP = 0x0806;
        static constexpr uint16_t ETHERTYPE_IPV6 = 0x86DD;

        enum class parse_result_code : uint32_t
        {
            SUCCESS = 0,
            TOO_SHORT,
        };

        using parse_result = minstd::value_result<parse_result_code, ethernet_header>;

        ethernet_header(const mac_address &destination, const mac_address &source, uint16_t ethertype) noexcept
            : destination_(destination),
              source_(source),
              ethertype_(ethertype)
        {
        }

        //  For frames that aren't in an ethernet_frame, such as traced copies.

        static parse_result parse(byte_view frame) noexcept
        {
            if (frame.length() < SIZE)
            {
                return minstd::unexpected(parse_result_code::TOO_SHORT);
            }

            return ethernet_header(mac_address(frame), mac_address(frame.subview(mac_address::LENGTH)), frame.be16(ETHERTYPE_OFFSET));
        }

        static parse_result parse(const ethernet_frame &frame) noexcept;

        static minstd::string_view to_string(parse_result_code code) noexcept
        {
            switch (code)
            {
            case parse_result_code::SUCCESS:
                return "success";
            case parse_result_code::TOO_SHORT:
                return "too short";
            }

            return "unknown";
        }

        const mac_address &destination() const noexcept
        {
            return destination_;
        }

        const mac_address &source() const noexcept
        {
            return source_;
        }

        uint16_t ethertype() const noexcept
        {
            return ethertype_;
        }

    private:
        mac_address destination_;
        mac_address source_;
        uint16_t ethertype_ = 0;
    };

    constexpr size_t ETHERNET_MIN_FRAME = 60; //  without the FCS; shorter frames are padded with zeros
    constexpr size_t ETHERNET_MAX_PAYLOAD = 1500;
    constexpr size_t ETHERNET_MAX_FRAME = ethernet_header::SIZE + ETHERNET_MAX_PAYLOAD;

    //  Who a frame is from and to.  Build it with designated initializers so each address is named where it is chosen:
    //
    //      {.source_ = our_mac, .destination_ = ETHERNET_BROADCAST}

    struct link_addresses
    {
        mac_address source_;
        mac_address destination_;
    };

    //  A whole frame without its FCS.  A frame to send is built whole, header and payload in one construction; a
    //      received one is copied in whole.  It holds CAPACITY bytes inline, about 1.5 KB, which is a lot for a task
    //      stack.

    class ethernet_frame
    {
    public:
        static constexpr size_t CAPACITY = ETHERNET_MAX_FRAME;

        ethernet_frame() noexcept = default;

        //  The header and the payload, padded with zeros to ETHERNET_MIN_FRAME.  A payload past ETHERNET_MAX_PAYLOAD is
        //      cut off.

        ethernet_frame(const link_addresses &link, uint16_t ethertype, byte_view payload) noexcept
        {
            bytes_.append(link.destination_.bytes());
            bytes_.append(link.source_.bytes());
            bytes_.append_be16(ethertype);
            bytes_.append(payload.first(ETHERNET_MAX_PAYLOAD));

            if (bytes_.length() < ETHERNET_MIN_FRAME)
            {
                bytes_.append_zeros(ETHERNET_MIN_FRAME - bytes_.length());
            }
        }

        //  One built in place, with no addresses yet: append() its payload, then address() it.

        static ethernet_frame unaddressed(uint16_t ethertype) noexcept
        {
            return ethernet_frame(ethertype);
        }

        //  What doesn't fit is cut off.

        void append(const byte_pieces &payload) noexcept
        {
            append_pieces(bytes_, payload);
        }

        //  Finishes the frame, or sends it to another address: the addresses, and zeros up to ETHERNET_MIN_FRAME.

        void address(const link_addresses &link) noexcept
        {
            bytes_.put(0, link.destination_.bytes());
            bytes_.put(mac_address::LENGTH, link.source_.bytes());

            if (bytes_.length() < ETHERNET_MIN_FRAME)
            {
                bytes_.append_zeros(ETHERNET_MIN_FRAME - bytes_.length());
            }
        }

        //  A frame as received, cut off at CAPACITY.

        explicit ethernet_frame(byte_view received) noexcept
            : bytes_(received)
        {
        }

        byte_view bytes() const & noexcept
        {
            return bytes_.view();
        }

        byte_view bytes() const && = delete;

        size_t length() const noexcept
        {
            return bytes_.length();
        }

        uint16_t ethertype() const noexcept
        {
            return bytes().be16(ethernet_header::ETHERTYPE_OFFSET);
        }

        byte_view payload() const & noexcept
        {
            return bytes().subview(ethernet_header::SIZE);
        }

        byte_view payload() const && = delete;

    private:
        explicit ethernet_frame(uint16_t ethertype) noexcept
        {
            bytes_.append_zeros(ethernet_header::ETHERTYPE_OFFSET);
            bytes_.append_be16(ethertype);
        }

        byte_buffer<CAPACITY> bytes_;
    };

    inline ethernet_header::parse_result ethernet_header::parse(const ethernet_frame &frame) noexcept
    {
        return parse(frame.bytes());
    }

    inline constexpr mac_address ETHERNET_BROADCAST(0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF);

    //  Group (multicast or broadcast) addresses have the low bit of their first byte set.

    inline bool is_group_address(const mac_address &address) noexcept
    {
        return (address[0] & 0x01) != 0;
    }
} // namespace minimaltcpip
