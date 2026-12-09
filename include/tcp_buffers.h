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

    //  What a connection has received and the application hasn't read: in order, then up to RANGES ranges past a gap,
    //      held in the free space until the gap fills.  Its free space is the window the connection offers.
    //      Single-threaded.

    template <size_t CAPACITY, size_t RANGES = network_stack_limits::TCP_OUT_OF_ORDER_RANGES>
    class tcp_receive_buffer
    {
    private:
        //  Offsets from the end of what is in order: [begin_, end_).

        struct range
        {
            size_t              begin_ = 0;
            size_t              end_ = 0;
        };

    public:
        static constexpr size_t MAX_READ = network_stack_limits::MAX_TCP_READ;

        using read_type = byte_buffer<MAX_READ>;

        //  What is in order, which read() gives.

        size_t length() const noexcept
        {
            return ring_.length();
        }

        size_t window() const noexcept
        {
            return ring_.remaining();
        }

        size_t ranges_past_a_gap() const noexcept
        {
            return range_count_;
        }

        //  Writes the bytes that start 'offset' past RCV.NXT, as many as fit, and returns how far what is in order grew:
        //      0 for bytes past a gap, and more than were written when they fill it.  When more than RANGES ranges are
        //      past a gap, the furthest is forgotten, and the peer sends it again.

        size_t write(byte_view data, size_t offset = 0) noexcept
        {
            const size_t written = ring_.put_past_end(offset, data);

            if (written == 0)
            {
                return 0;
            }

            hold({.begin_ = offset, .end_ = offset + written});

            if (ranges_[0].begin_ > 0)
            {
                return 0;
            }

            const size_t grown = ranges_[0].end_;

            ring_.extend(grown);
            range_count_--;

            for (size_t i = 0; i < range_count_; i++)
            {
                ranges_[i] = {.begin_ = ranges_[i + 1].begin_ - grown, .end_ = ranges_[i + 1].end_ - grown};
            }

            return grown;
        }

        //  Takes out the oldest bytes, up to MAX_READ: none when there are none.

        read_type read() noexcept
        {
            const read_type bytes = ring_.template copy<MAX_READ>(0, MAX_READ);

            ring_.consume(bytes.length());

            return bytes;
        }

    private:
        byte_ring<CAPACITY>                 ring_;
        minstd::array<range, RANGES + 1>    ranges_;            //  in order, apart; one more while one is added
        size_t                              range_count_ = 0;

        //  Adds 'added' to the ranges, joining any it overlaps or touches, and forgets the furthest if there are too many.

        void hold(range added) noexcept
        {
            size_t count = 0;
            bool placed = false;
            minstd::array<range, RANGES + 1> joined;

            const auto keep = [&joined, &count](range next)
            {
                if ((count > 0) && (next.begin_ <= joined[count - 1].end_))
                {
                    joined[count - 1].end_ = (next.end_ > joined[count - 1].end_) ? next.end_ : joined[count - 1].end_;
                }
                else
                {
                    joined[count++] = next;
                }
            };

            for (size_t i = 0; i < range_count_; i++)
            {
                if (!placed && (added.begin_ < ranges_[i].begin_))
                {
                    keep(added);
                    placed = true;
                }

                keep(ranges_[i]);
            }

            if (!placed)
            {
                keep(added);
            }

            ranges_ = joined;
            range_count_ = (count < RANGES) ? count : RANGES;
        }
    };
} // namespace minimaltcpip
