// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include "byte_ring.h"
#include "net_bytes.h"
#include "network_stack_limits.h"
#include "tcp.h"

namespace minimaltcpip
{
    //  What a connection has to send, from SND.UNA: the bytes sent and not yet acknowledged, then those not yet sent.
    //      Each stays until it is acknowledged, so it can be sent again.  Single-threaded.

    template <size_t CAPACITY>
    class tcp_send_buffer
    {
    public:
        using payload_type = byte_buffer<tcp_segment::MAX_PAYLOAD>;

        size_t length() const noexcept
        {
            return ring_.length();
        }

        size_t remaining() const noexcept
        {
            return ring_.remaining();
        }

        //  Queues as much of 'data' as fits, and returns how much that was: maybe less, or 0 when full.

        size_t append(byte_view data) noexcept
        {
            return ring_.append(data);
        }

        //  What a segment carries: at most 'length' bytes from 'offset' after SND.UNA, and no more than a segment holds.

        payload_type copy(size_t offset, size_t length) const noexcept
        {
            return ring_.template copy<tcp_segment::MAX_PAYLOAD>(offset, length);
        }

        //  Frees the first 'length' bytes, which the peer has acknowledged.

        void acknowledge(size_t length) noexcept
        {
            ring_.consume(length);
        }

    private:
        byte_ring<CAPACITY>     ring_;
    };

    //  What a connection has received, in order, and the application hasn't read.  Its free space is the window the
    //      connection offers.  Single-threaded.

    template <size_t CAPACITY>
    class tcp_receive_buffer
    {
    public:
        static constexpr size_t MAX_READ = network_stack_limits::MAX_TCP_READ;

        using read_type = byte_buffer<MAX_READ>;

        size_t length() const noexcept
        {
            return ring_.length();
        }

        size_t window() const noexcept
        {
            return ring_.remaining();
        }

        //  Adds the bytes that start at RCV.NXT, as many as fit, and returns how many that was.

        size_t write(byte_view data) noexcept
        {
            return ring_.append(data);
        }

        //  Takes out the oldest bytes, up to MAX_READ: none when there are none.

        read_type read() noexcept
        {
            const read_type bytes = ring_.template copy<MAX_READ>(0, MAX_READ);

            ring_.consume(bytes.length());

            return bytes;
        }

    private:
        byte_ring<CAPACITY>     ring_;
    };
} // namespace minimaltcpip
