// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>

#include "byte_ring.h"
#include "net_bytes.h"
#include "network_stack_limits.h"
#include "tcp_buffers.h"
#include "tcp_connection_block.h"

//  Rings and TCP buffers with storage of their own, for tests.  The storage is a base, so it is built before what
//      writes into it and outlives it.
//
//      SizedByteRing<16> ring;
//      ring.append(bytes);

namespace minimaltcpip
{
    template <size_t LENGTH>
    struct TestStorage
    {
        minstd::array<uint8_t, LENGTH>      bytes_{};
    };

    template <size_t CAPACITY>
    class SizedByteRing : private TestStorage<CAPACITY>, public byte_ring
    {
    public:
        SizedByteRing()
            : byte_ring(byte_region(this->bytes_))
        {
        }
    };

    template <size_t CAPACITY>
    class SizedSendBuffer : private TestStorage<CAPACITY>, public tcp_send_buffer
    {
    public:
        SizedSendBuffer()
            : tcp_send_buffer(byte_region(this->bytes_))
        {
        }
    };

    template <size_t CAPACITY, size_t RANGES = network_stack_limits::TCP_OUT_OF_ORDER_RANGES>
    class SizedReceiveBuffer : private TestStorage<CAPACITY>, public tcp_receive_buffer<RANGES>
    {
    public:
        SizedReceiveBuffer()
            : tcp_receive_buffer<RANGES>(byte_region(this->bytes_))
        {
        }
    };

    //  A connection's buffers, by default the sizes a stack gives when create() is given none.

    template <size_t SEND = network_stack_limits::TCP_SEND_BUFFER, size_t RECEIVE = network_stack_limits::TCP_RECEIVE_BUFFER>
    class ConnectionBuffers
    {
    public:
        tcp_buffer_regions regions()
        {
            return tcp_buffer_regions{.send_ = byte_region(send_), .receive_ = byte_region(receive_)};
        }

    private:
        minstd::array<uint8_t, SEND>        send_{};
        minstd::array<uint8_t, RECEIVE>     receive_{};
    };
} // namespace minimaltcpip
