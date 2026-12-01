// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <basic_string>
#include <chrono>
#include <result>

#include "ethernet.h"
#include "mac_address.h"
#include "network_stack_limits.h"

namespace minimaltcpip
{
    //  Told when an interface has frames or its link changed.  May be called from any task with a spinlock held: it
    //      only wakes its consumer.

    class network_activity_listener
    {
    public:
        virtual void activity() = 0;

    protected:
        ~network_activity_listener() = default;
    };

    //  A frame an interface carried, cut to its first BYTES bytes, for `net trace`.

    struct frame_trace
    {
        static constexpr size_t BYTES = network_stack_limits::FRAME_TRACE_BYTES;

        bool outbound_;
        uint16_t length_;            //  the whole frame's
        byte_buffer<BYTES> bytes_;   //  the first BYTES of it
    };

    //  Since boot: the frames an interface's driver took and gave, and their bytes.

    struct interface_counters
    {
        uint64_t frames_received_;
        uint64_t bytes_received_;
        uint64_t frames_sent_;
        uint64_t bytes_sent_;
    };

    //  A network interface: Ethernet frames in and out of one link.  transmit() may be called from any task; receive() and
    //      wait_for_activity() belong to one task, the interface's consumer: the network stack while the interface is
    //      configured, else a test.

    class network_interface
    {
    public:
        enum class transmit_result_code : uint32_t
        {
            SUCCESS = 0,
            LINK_DOWN,  //  also while no driver serves the interface
            FULL,       //  dropped: the driver isn't keeping up
            BAD_LENGTH,
            DRIVER_FAILED, //  the driver broke the protocol and is restarting
        };

        using transmit_result = minstd::status_result<transmit_result_code>;

        enum class receive_result_code : uint32_t
        {
            SUCCESS = 0,
            EMPTY,
            NO_MEMORY,     //  the frame waits for the next call
            DRIVER_FAILED, //  the driver broke the protocol and is restarting
        };

        //  A frame received is the caller's to keep; it is freed to the interface's memory when let go, so it must not
        //      outlive the interface.

        using receive_result = minstd::pointer_result<receive_result_code, ethernet_frame>;

        using trace_result = minstd::value_result<minstd::simple_success_or_failure, frame_trace>;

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

        static minstd::string_view to_string(receive_result_code code) noexcept
        {
            switch (code)
            {
            case receive_result_code::SUCCESS:
                return "success";

            case receive_result_code::EMPTY:
                return "empty";

            case receive_result_code::NO_MEMORY:
                return "no memory";

            case receive_result_code::DRIVER_FAILED:
                return "driver failed";
            }

            return "unknown";
        }

        virtual const minstd::string &name() const = 0;
        virtual mac_address address() const = 0;

        //  The largest IPv4 datagram it carries; 0 until the link has reported one.

        virtual uint32_t mtu() const = 0;

        virtual bool link_up() const = 0;

        //  Counts every time the link comes up, however briefly it was down.

        virtual uint32_t link_ups() const = 0;

        virtual transmit_result transmit(const ethernet_frame &frame) = 0;

        virtual receive_result receive() = 0;

        //  Until frames arrive, the link changes, or 'timeout' passes.  False on the timeout.

        virtual bool wait_for_activity(minstd::chrono::microseconds timeout) = 0;

        //  Also told of activity, until cleared.  The listener must outlive its registration.

        virtual void set_activity_listener(network_activity_listener &listener) = 0;
        virtual void clear_activity_listener() = 0;

        virtual interface_counters counters() const
        {
            return interface_counters{};
        }

        //  Captures the ARP and unicast IPv4 frames that follow, both ways, until a fixed number are held.  Starting
        //      again drops the frames held.  False where the interface can't trace.

        virtual bool start_trace()
        {
            return false;
        }

        //  The 'index'th frame captured, oldest first; a failure past the last.

        virtual trace_result traced_frame(uint32_t) const
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

    protected:
        ~network_interface() = default;
    };
} // namespace minimaltcpip
