// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include "cpputest_support.h"

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <optional>

#include "frame_editor.h"
#include "link_device.h"

#ifndef NETWORK_FUZZ_SEED
#define NETWORK_FUZZ_SEED 1
#endif

namespace minimaltcpip
{
    //  xorshift64 from NETWORK_FUZZ_SEED: the same frames on every run.

    class Dice
    {
    public:
        uint64_t Roll()
        {
            state_ ^= state_ << 13;
            state_ ^= state_ >> 7;
            state_ ^= state_ << 17;

            return state_;
        }

        uint64_t Below(uint64_t limit)
        {
            return Roll() % limit;
        }

        bool OneIn(uint64_t odds)
        {
            return Below(odds) == 0;
        }

        uint8_t Byte()
        {
            return static_cast<uint8_t>(Roll());
        }

    private:
        static_assert(NETWORK_FUZZ_SEED != 0, "xorshift never leaves zero");

        uint64_t state_ = 0x9E3779B97F4A7C15ULL * NETWORK_FUZZ_SEED;
    };

    //  Keeps what the stack sends until the test takes it.  Always up.

    class FuzzInterface : public link_device
    {
    public:
        static constexpr uint32_t CAPACITY = 16;

        explicit FuzzInterface(const mac_address &address)
            : address_(address)
        {
        }

        mac_address address() const override
        {
            return address_;
        }

        minstd::optional<uint32_t> mtu() const override
        {
            return 1500U;
        }

        bool link_up() const override
        {
            return true;
        }

        uint32_t link_ups() const override
        {
            return link_ups_;
        }

        //  Down and up again, so the stack checks its addresses again.

        void Bounce()
        {
            link_ups_++;
        }

        transmit_result transmit(const ethernet_frame &frame) override
        {
            if (count_ >= CAPACITY)
            {
                return minstd::unexpected(transmit_result_code::FULL);
            }

            frames_[count_++] = frame;

            return {};
        }

        //  Each frame sent since the last call, oldest first.

        template <typename VISITOR>
        void TakeSent(VISITOR &&visit)
        {
            for (uint32_t i = 0; i < count_; i++)
            {
                visit(frames_[i]);
            }

            count_ = 0;
        }

    private:
        mac_address address_;
        uint32_t link_ups_ = 1;
        minstd::array<ethernet_frame, CAPACITY> frames_;
        uint32_t count_ = 0;
    };

    struct FuzzFixture : public Utest
    {
        Dice dice_;

        //  Half the time nothing; else a few bytes changed, and perhaps cut short or run on.

        template <size_t CAPACITY>
        void Damage(byte_editor<CAPACITY> &bytes)
        {
            if (dice_.OneIn(2) || (bytes.length() == 0))
            {
                return;
            }

            for (uint64_t changes = 1 + dice_.Below(4); changes > 0; changes--)
            {
                bytes.set(dice_.Below(bytes.length()), dice_.Byte());
            }

            if (dice_.OneIn(4))
            {
                bytes.set_length(dice_.Below(bytes.length() + 1));
            }
            else if (dice_.OneIn(8))
            {
                bytes.set_length(bytes.length() + dice_.Below(64));
            }
        }

        template <size_t CAPACITY>
        void FillRandom(byte_editor<CAPACITY> &bytes, size_t offset, size_t length)
        {
            for (size_t i = 0; i < length; i++)
            {
                bytes.set(offset + i, dice_.Byte());
            }
        }
    };
} // namespace minimaltcpip
