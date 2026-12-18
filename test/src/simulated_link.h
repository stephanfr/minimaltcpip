// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <optional>

#include "network_interface.h"

namespace minimaltcpip
{
    //  The byte at 'position' of the stream 'salt' names: no short period, so a segment put in the wrong place shows.

    inline uint8_t stream_byte( uint32_t salt, size_t position ) noexcept
    {
        return static_cast<uint8_t>(((static_cast<uint32_t>(position) + salt) * 0x9E3779B1U) >> 24);
    }

    //  xorshift64*: the same seed throws the same dice.

    class die
    {
    public:

        explicit die( uint64_t seed ) noexcept
            : state_(seed | 1)
        {
        }

        uint32_t below( uint32_t limit ) noexcept
        {
            state_ ^= state_ >> 12;
            state_ ^= state_ << 25;
            state_ ^= state_ >> 27;

            return static_cast<uint32_t>(((state_ * 0x2545F4914F6CDD1DULL) >> 32) % limit);
        }

        bool per_mille( uint32_t chance ) noexcept
        {
            return below(1000) < chance;
        }

    private:

        uint64_t        state_;
    };

    //  A stack's interface on a simulated link: what it transmits waits here until the link takes it, and is refused as
    //      FULL when there is no room, or while set_full().

    class queued_interface : public link_device
    {
    public:

        static constexpr uint32_t CAPACITY = 64;

        using take_result = minstd::reference_result<minstd::simple_success_or_failure, const ethernet_frame>;

        explicit queued_interface( const mac_address &address, uint32_t room = CAPACITY )
            : address_(address),
              room_((room < CAPACITY) ? room : CAPACITY)
        {
        }

        mac_address address() const override
        {
            return address_;
        }

        minstd::optional<uint32_t> mtu() const override
        {
            return 1500;
        }

        bool link_up() const override
        {
            return true;
        }

        uint32_t link_ups() const override
        {
            return 1;
        }

        void set_full( bool full ) noexcept
        {
            full_ = full;
        }

        uint64_t refused() const noexcept
        {
            return refused_;
        }

        transmit_result transmit( const ethernet_frame &frame ) override
        {
            if (full_ || (count_ >= room_))
            {
                refused_++;

                return minstd::unexpected(transmit_result_code::FULL);
            }

            frames_[count_++] = frame;

            return {};
        }

        //  Valid until the interface next transmits.

        take_result take()
        {
            if (taken_ >= count_)
            {
                taken_ = count_ = 0;

                return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
            }

            return frames_[taken_++];
        }

    private:

        mac_address                                 address_;
        uint32_t                                    room_;
        bool                                        full_ = false;
        minstd::array<ethernet_frame, CAPACITY>     frames_;
        uint32_t                                    count_ = 0;
        uint32_t                                    taken_ = 0;
        uint64_t                                    refused_ = 0;
    };
} // namespace minimaltcpip
