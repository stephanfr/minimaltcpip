// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "shared_output.h"

#include <algorithm>

namespace minimaltcpip
{
    shared_output::shared_output(stack_statistics &statistics, send_failure_listener &listener) noexcept
        : statistics_(statistics),
          held_(statistics, listener)
    {
    }

    shared_output::send_result shared_output::transmit(link_device &device, const ethernet_frame &frame)
    {
        const link_device::transmit_result taken = device.transmit(frame);

        if (!taken)
        {
            const bool is_full = (taken.result_code() == link_device::transmit_result_code::FULL);

            statistics_.increment(stack_counters::TRANSMIT_FAILURES);

            return minstd::unexpected(is_full ? control_block_sender::send_result_code::BUSY : control_block_sender::send_result_code::NOT_SENT);
        }

        if (frame.ethertype() != ethernet_header::ETHERTYPE_ARP)
        {
            statistics_.increment(stack_counters::IP_SENT);
        }

        return {};
    }

    uint32_t shared_output::path_mtu(uint32_t link, const ip_address &destination, uint32_t link_mtu) const noexcept
    {
        return minstd::min(paths_.mtu_for(link, destination).value_or(link_mtu), link_mtu);
    }

    void shared_output::forget_link(uint32_t link, ip_family family)
    {
        held_.drop_link(link, family);
        routes_.forget(link, family);
        paths_.forget(link, family);
    }

    void shared_output::poll(stack_time now)
    {
        routes_.poll(now);
        paths_.poll(now);
        held_.poll(now);
    }

    stack_time shared_output::next_deadline() const noexcept
    {
        return minstd::min(minstd::min(routes_.next_deadline(), paths_.next_deadline()), held_.next_deadline());
    }
} // namespace minimaltcpip
