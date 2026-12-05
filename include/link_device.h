// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include <basic_string>
#include <optional>
#include <result>

#include "ethernet.h"
#include "mac_address.h"

namespace minimaltcpip
{
    //  What the stack needs of a link: its address and MTU, whether it is up, and a way to send a frame.  The stack
    //      keeps a reference to a device while it is bound, so a device must outlive its binding.  transmit() may be
    //      called from any task.

    class link_device
    {
    public:
        enum class transmit_result_code : uint32_t
        {
            SUCCESS = 0,
            LINK_DOWN,  //  also while no driver serves the device
            FULL,       //  dropped: the driver isn't keeping up
            BAD_LENGTH,
            DRIVER_FAILED, //  the driver broke the protocol and is restarting
        };

        using transmit_result = minstd::status_result<transmit_result_code>;

        static minstd::string_view to_string(transmit_result_code code) noexcept
        {
            switch (code)
            {
            case transmit_result_code::SUCCESS:
                return "sent";

            case transmit_result_code::LINK_DOWN:
                return "link down";

            case transmit_result_code::FULL:
                return "ring full";

            case transmit_result_code::BAD_LENGTH:
                return "bad length";

            case transmit_result_code::DRIVER_FAILED:
                return "driver failed";
            }

            return "unknown";
        }

        virtual mac_address address() const = 0;

        //  The largest IPv4 datagram it carries; empty until the link has reported one.

        virtual minstd::optional<uint32_t> mtu() const = 0;

        virtual bool link_up() const = 0;

        //  Counts every time the link comes up, however briefly it was down.

        virtual uint32_t link_ups() const = 0;

        virtual transmit_result transmit(const ethernet_frame &frame) = 0;

    protected:
        ~link_device() = default;
    };
} // namespace minimaltcpip
