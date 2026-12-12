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
    //      Each stays until it is acknowledged, so it can be sent again.
    //
    //      The application appends, on one task at a time, and may do so without the stack's lock; the stack does the
    //      rest.  An append that finds too little room asks to hear when there is more: take_wants_room() tells the
    //      stack, which never misses one.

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

        //  Queues as much of 'data' as fits, and returns how much that was: maybe less, or 0 when full or sealed.

        size_t append(byte_view data) noexcept
        {
            size_t taken = ring_.append(data);

            //  Room the stack freed after the flag is set is taken here; room it freed before was seen by the append.

            while ((taken < data.length()) && !ring_.sealed())
            {
                __atomic_store_n(&wants_room_, 1U, __ATOMIC_SEQ_CST);

                if (ring_.remaining() == 0)
                {
                    break;
                }

                taken += ring_.append(data.subview(taken, data.length() - taken));
            }

            return taken;
        }

        bool sealed() const noexcept
        {
            return ring_.sealed();
        }

        //  Takes no more: a FIN follows what is already queued.

        void seal() noexcept
        {
            ring_.seal();
        }

        //  Whether an append found too little room and there is room now, clearing it if so.

        bool take_wants_room() noexcept
        {
            return (ring_.remaining() > 0) && !ring_.sealed() && (__atomic_exchange_n(&wants_room_, 0U, __ATOMIC_SEQ_CST) != 0);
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
        uint32_t                wants_room_ = 0;
    };

    //  What a connection has received and the application hasn't read: in order, then up to RANGES ranges past a gap,
    //      held in the free space until the gap fills.  Its free space is the window the connection offers.
    //
    //      The application reads, on one task at a time, and may do so without the stack's lock; the stack does the
    //      rest.  A read that finds nothing leaves a flag for take_reader_waiting(), so the stack tells the reader when
    //      there is more, and window_update_due() tells the reader when it has freed enough that the stack should
    //      offer a wider window.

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

        //  The peer's FIN came after everything in order.

        bool finished() const noexcept
        {
            return __atomic_load_n(&finished_, __ATOMIC_SEQ_CST) != 0;
        }

        void finish() noexcept
        {
            __atomic_store_n(&finished_, 1U, __ATOMIC_SEQ_CST);
        }

        //  Whether a read left nothing since this last returned true, clearing it.  True before the first read.

        bool take_reader_waiting() noexcept
        {
            return (__atomic_load_n(&reader_waiting_, __ATOMIC_SEQ_CST) != 0) && (__atomic_exchange_n(&reader_waiting_, 0U, __ATOMIC_SEQ_CST) != 0);
        }

        //  The stack sets the free space at which it would offer more, and checks window() against it after setting it.

        void set_window_update_at(size_t free) noexcept
        {
            __atomic_store_n(&window_update_at_, static_cast<uint32_t>((free < NO_WINDOW_UPDATE) ? free : NO_WINDOW_UPDATE), __ATOMIC_SEQ_CST);
        }

        bool window_update_due() const noexcept
        {
            return window() >= __atomic_load_n(&window_update_at_, __ATOMIC_SEQ_CST);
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
            read_type bytes = take();

            //  Bytes the stack added after the flag is set get a take_reader_waiting(); those added before are taken here.

            if (ring_.length() == 0)
            {
                __atomic_store_n(&reader_waiting_, 1U, __ATOMIC_SEQ_CST);

                if (bytes.length() == 0)
                {
                    bytes = take();
                }
            }

            return bytes;
        }

    private:
        static constexpr uint32_t NO_WINDOW_UPDATE = UINT32_MAX;

        byte_ring<CAPACITY>                 ring_;
        uint32_t                            finished_ = 0;
        uint32_t                            reader_waiting_ = 1;
        uint32_t                            window_update_at_ = NO_WINDOW_UPDATE;
        minstd::array<range, RANGES + 1>    ranges_;            //  in order, apart; one more while one is added
        size_t                              range_count_ = 0;

        read_type take() noexcept
        {
            const read_type bytes = ring_.template copy<MAX_READ>(0, MAX_READ);

            ring_.consume(bytes.length());

            return bytes;
        }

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
