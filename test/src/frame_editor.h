// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "ethernet.h"
#include "ipv4.h"
#include <array>

#include "net_bytes.h"

namespace minimaltcpip
{
    //  Up to CAPACITY bytes for a test to write at any offset, as a broken or hostile sender would.  Writes past CAPACITY
    //      are dropped; bytes never written read as zero.

    template <size_t CAPACITY>
    class byte_editor
    {
    public:
        byte_editor() noexcept = default;

        explicit byte_editor(byte_view bytes) noexcept
        {
            set_bytes(0, bytes);
            set_length(bytes.length());
        }

        uint8_t operator[](size_t offset) const noexcept
        {
            return bytes()[offset];
        }

        void set(size_t offset, uint8_t value) noexcept
        {
            if (offset < CAPACITY)
            {
                bytes_[offset] = value;
            }
        }

        void flip(size_t offset, uint8_t bits) noexcept
        {
            if (offset < CAPACITY)
            {
                bytes_[offset] ^= bits;
            }
        }

        void set_be16(size_t offset, uint16_t value) noexcept
        {
            set(offset, static_cast<uint8_t>(value >> 8));
            set(offset + 1, static_cast<uint8_t>(value));
        }

        void set_be32(size_t offset, uint32_t value) noexcept
        {
            set_be16(offset, static_cast<uint16_t>(value >> 16));
            set_be16(offset + 2, static_cast<uint16_t>(value));
        }

        void set_bytes(size_t offset, byte_view bytes) noexcept
        {
            for (size_t i = 0; i < bytes.length(); i++)
            {
                set(offset + i, bytes[i]);
            }
        }

        //  Clamped to CAPACITY.

        void set_length(size_t length) noexcept
        {
            length_ = (length < CAPACITY) ? length : CAPACITY;
        }

        size_t length() const noexcept
        {
            return length_;
        }

        byte_view bytes() const noexcept
        {
            return byte_view(bytes_, length_);
        }

    private:
        minstd::array<uint8_t, CAPACITY> bytes_{};
        size_t length_ = 0;
    };

    //  A frame's bytes to change, then made a frame again.
    //
    //      frame_editor edited(frame);
    //      edited.set(frame_editor::IP + 9, ipv4_header::PROTOCOL_UDP);
    //      edited.reseal_ipv4();
    //      input(stack, nic, edited.frame(), now);

    class frame_editor : public byte_editor<ethernet_frame::CAPACITY>
    {
    public:
        static constexpr size_t IP = ethernet_header::SIZE; //  where the IPv4 header starts

        frame_editor() noexcept = default;

        explicit frame_editor(const ethernet_frame &frame) noexcept
            : byte_editor(frame.bytes())
        {
        }

        //  The IPv4 header's checksum, recomputed after a change to it.

        void reseal_ipv4(size_t header_length = ipv4_header::SIZE) noexcept
        {
            set_be16(IP + 10, 0);
            set_be16(IP + 10, internet_checksum(bytes().subview(IP, header_length)));
        }

        ethernet_frame frame() const noexcept
        {
            return ethernet_frame(bytes());
        }
    };
} // namespace minimaltcpip
