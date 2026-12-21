// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include "cpputest_support.h"

#include <stdint.h>

#include <array>
#include <optional>

#include "control_block.h"
#include "ethernet.h"
#include "held_datagrams.h"
#include "link_device.h"
#include "mac_address.h"

namespace minimaltcpip
{
    //  Records what is transmitted.  With the link down, it refuses every frame.

    class RecordingInterface : public link_device
    {
    public:
        static constexpr uint32_t CAPACITY = 32;

        explicit RecordingInterface(const mac_address &address)
            : address_(address)
        {
        }

        mac_address address() const override
        {
            return address_;
        }

        minstd::optional<uint32_t> mtu() const override
        {
            return mtu_;
        }

        bool link_up() const override
        {
            return link_up_;
        }

        uint32_t link_ups() const override
        {
            return link_ups_;
        }

        transmit_result transmit(const ethernet_frame &frame) override
        {
            if (!link_up_)
            {
                return minstd::unexpected(transmit_result_code::LINK_DOWN);
            }

            if (count_ == CAPACITY)
            {
                return minstd::unexpected(transmit_result_code::FULL);
            }

            frames_[count_++] = frame;

            return {};
        }

        bool link_up_ = true;
        uint32_t link_ups_ = 1;
        minstd::optional<uint32_t> mtu_ = 1500;
        minstd::array<ethernet_frame, CAPACITY> frames_;
        uint32_t count_ = 0;

    private:
        mac_address address_;
    };

    class RecordingListener : public send_failure_listener
    {
    public:
        static constexpr uint32_t CAPACITY = 16;

        struct report
        {
            control_block_id owner_;
            send_failure failure_ = send_failure::NOT_SENT;
        };

        void on_send_failed(control_block_id owner, send_failure failure) override
        {
            CHECK_TRUE(count_ < CAPACITY);
            reports_[count_++] = {.owner_ = owner, .failure_ = failure};
        }

        minstd::array<report, CAPACITY> reports_;
        uint32_t count_ = 0;
    };
} // namespace minimaltcpip
