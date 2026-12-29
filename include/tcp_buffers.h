// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <inplace_vector>
#include <optional>

#include "byte_ring.h"
#include "net_bytes.h"
#include "network_stack_limits.h"
#include "stack_state.h"
#include "tcp.h"
#include "wake_flag.h"

namespace minimaltcpip
{
    //  A ring's bytes on their way to another, which may be smaller if they fit.

    inline void write_state(state_writer &archive, const byte_pieces &bytes)
    {
        archive(bytes.length());
        archive.bytes(bytes.first());
        archive.bytes(bytes.second());
    }

    inline void read_state(state_reader &archive, byte_ring &ring)
    {
        minstd::array<uint8_t, 256> part;
        size_t left = 0;

        archive(left);
        archive.require(left <= ring.remaining());

        while (archive.ok() && (left > 0))
        {
            const byte_region next = byte_region(part).subregion(0, left);

            archive.bytes(next);
            left -= ring.append(next.view());
        }
    }

    //  What a connection has to send, from SND.UNA: the bytes sent and not yet acknowledged, then those not yet sent.
    //      Each stays until it is acknowledged, so it can be sent again.
    //
    //      The application appends, on one task at a time, and may do so without the stack's lock; the stack does the
    //      rest.  An append that finds too little room asks to hear when there is more: take_wants_room() tells the
    //      stack, which never misses one.

    class tcp_send_buffer
    {
    public:
        //  The region must outlive the buffer.

        explicit tcp_send_buffer(byte_region storage) noexcept
            : ring_(storage)
        {
        }

        size_t capacity() const noexcept
        {
            return ring_.capacity();
        }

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
                wants_room_.set();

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

        //  Whether an append found too little room and another would fare differently, as there is room now or it is
        //      sealed, clearing it if so.

        bool take_wants_room() noexcept
        {
            return ((ring_.remaining() > 0) || ring_.sealed()) && wants_room_.take();
        }

        //  What a segment carries: at most 'length' bytes from 'offset' after SND.UNA, and no more than a segment holds.
        //      They lie in the buffer until acknowledged.

        byte_pieces payload(size_t offset, size_t length) const noexcept
        {
            return ring_.pieces(offset, minstd::min(length, tcp_segment::MAX_PAYLOAD));
        }

        //  Frees the first 'length' bytes, which the peer has acknowledged.

        void acknowledge(size_t length) noexcept
        {
            ring_.consume(length);
        }

        static void transfer(state_writer &archive, const tcp_send_buffer &self)
        {
            write_state(archive, self.ring_.pieces(0, self.capacity()));
            archive(self.sealed(), self.wants_room_.is_set());
        }

        //  Into an empty one.

        static void transfer(state_reader &archive, tcp_send_buffer &self)
        {
            bool sealed = false;
            bool wants_room = false;

            read_state(archive, self.ring_);
            archive(sealed, wants_room);

            if (sealed)
            {
                self.seal();
            }

            if (wants_room)
            {
                self.wants_room_.set();
            }
        }

    private:
        byte_ring               ring_;
        wake_flag               wants_room_;
    };

    //  What a connection has received and the application hasn't read: in order, then up to RANGES ranges past a gap,
    //      held in the free space until the gap fills.  Its free space is the window the connection offers.
    //
    //      The application reads, on one task at a time, and may do so without the stack's lock; the stack does the
    //      rest.  A read that finds nothing leaves a flag for take_reader_waiting(), so the stack tells the reader when
    //      there is more, and window_update_due() tells the reader when it has freed enough that the stack should
    //      offer a wider window.  What a read gave stays in the buffer until the next read, so it is not yet free.

    template <size_t RANGES = network_stack_limits::TCP_OUT_OF_ORDER_RANGES>
    class tcp_receive_buffer
    {
    private:
        //  Offsets from the end of what is in order: [begin_, end_).

        struct range
        {
            size_t              begin_ = 0;
            size_t              end_ = 0;
            uint32_t            written_ = 0;           //  the count of writes when one last touched it
        };

    public:
        //  Bytes held past a gap, as offsets from RCV.NXT.

        struct held_range
        {
            size_t              begin_ = 0;
            size_t              end_ = 0;
        };

        using held_ranges = minstd::array<minstd::optional<held_range>, tcp_sack_blocks::capacity()>;

        static constexpr size_t MAX_READ = network_stack_limits::MAX_TCP_READ;

        //  The region must outlive the buffer.

        explicit tcp_receive_buffer(byte_region storage) noexcept
            : ring_(storage)
        {
        }

        size_t capacity() const noexcept
        {
            return ring_.capacity();
        }

        //  What is in order and hasn't been read.

        size_t length() const noexcept
        {
            return ring_.unread();
        }

        size_t window() const noexcept
        {
            return ring_.remaining();
        }

        size_t ranges_past_a_gap() const noexcept
        {
            return ranges_.size();
        }

        //  The ranges past a gap written to last, the latest first: what a SACK option reports (RFC 2018 4).

        held_ranges latest_ranges() const noexcept
        {
            held_ranges latest;
            uint32_t older_than = writes_ + 1;

            for (minstd::optional<held_range> &next : latest)
            {
                minstd::optional<size_t> found;

                for (size_t i = 0; i < ranges_.size(); i++)
                {
                    if (before(ranges_[i].written_, older_than) && (!found || before(ranges_[*found].written_, ranges_[i].written_)))
                    {
                        found = i;
                    }
                }

                if (!found)
                {
                    break;
                }

                next = held_range{.begin_ = ranges_[*found].begin_, .end_ = ranges_[*found].end_};
                older_than = ranges_[*found].written_;
            }

            return latest;
        }

        //  The peer's FIN came after everything in order.

        bool finished() const noexcept
        {
            return finished_.load() != 0;
        }

        void finish() noexcept
        {
            finished_.store(1);
        }

        //  Whether a read found or left nothing since this last returned true, clearing it.  True before the first read.

        bool take_reader_waiting() noexcept
        {
            return reader_waiting_.take();
        }

        //  The stack sets the free space at which it would offer more, and checks window() against it after setting it.

        void set_window_update_at(size_t free) noexcept
        {
            window_update_at_.store(static_cast<uint32_t>(minstd::min<size_t>(free, NO_WINDOW_UPDATE)));
        }

        bool window_update_due() const noexcept
        {
            return window() >= window_update_at_.load();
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

            if ((offset == 0) && ranges_.empty())
            {
                return ring_.extend(written);
            }

            hold({.begin_ = offset, .end_ = offset + written, .written_ = ++writes_});

            if (ranges_[0].begin_ > 0)
            {
                return 0;
            }

            const size_t grown = ranges_[0].end_;

            ring_.extend(grown);

            for (size_t i = 1; i < ranges_.size(); i++)
            {
                ranges_[i - 1] = {.begin_ = ranges_[i].begin_ - grown, .end_ = ranges_[i].end_ - grown, .written_ = ranges_[i].written_};
            }

            ranges_.pop_back();

            return grown;
        }

        //  Takes out what the last read gave, then gives the oldest bytes, up to 'most', MAX_READ or the ring's wrap:
        //      none when there are none.  A 'most' of 0 counts as 1.

        byte_view read(size_t most = MAX_READ) noexcept
        {
            const size_t limit = minstd::max<size_t>(minstd::min(most, MAX_READ), 1);
            byte_view bytes = ring_.next(limit);

            //  A read that found nothing sets the flag and looks again whatever has come since: bytes the stack adds
            //      after the flag is set get a take_reader_waiting(), and those added before are taken here.

            if (bytes.empty())
            {
                reader_waiting_.set();
                bytes = ring_.next(limit);
            }
            else if (ring_.unread() == 0)
            {
                reader_waiting_.set();
            }

            return bytes;
        }

        //  What is in order and hasn't been read.  The ranges past a gap stay behind, as they may (RFC 2018 8), and the
        //      peer sends them again.  The new owner sets when a window update is due.

        static void transfer(state_writer &archive, const tcp_receive_buffer &self)
        {
            write_state(archive, self.ring_.unread_pieces());
            archive(self.finished(), self.reader_waiting_.is_set());
        }

        //  Into an empty one.

        static void transfer(state_reader &archive, tcp_receive_buffer &self)
        {
            bool finished = false;
            bool reader_waiting = false;

            read_state(archive, self.ring_);
            archive(finished, reader_waiting);

            if (finished)
            {
                self.finish();
            }

            if (!reader_waiting)
            {
                (void)self.reader_waiting_.take();
            }
        }

    private:
        static constexpr uint32_t NO_WINDOW_UPDATE = UINT32_MAX;

        byte_ring                           ring_;
        minstd::atomic<uint32_t>            finished_{0};
        wake_flag                           reader_waiting_{true};
        minstd::atomic<uint32_t>            window_update_at_{NO_WINDOW_UPDATE};
        minstd::inplace_vector<range, RANGES + 1>    ranges_;            //  in order, apart; one more while one is added
        uint32_t                            writes_ = 0;        //  that found or made a gap

        //  Counts of writes, which wrap.

        static bool before(uint32_t first, uint32_t second) noexcept
        {
            return static_cast<int32_t>(first - second) < 0;
        }

        //  Adds 'added' to the ranges, joining any it overlaps or touches, and forgets the furthest if there are too many.

        void hold(range added) noexcept
        {
            bool placed = false;
            minstd::inplace_vector<range, RANGES + 1> joined;

            const auto keep = [&joined](range next)
            {
                if (!joined.empty() && (next.begin_ <= joined.back().end_))
                {
                    range &last = joined.back();

                    last.end_ = minstd::max(next.end_, last.end_);
                    last.written_ = before(last.written_, next.written_) ? next.written_ : last.written_;
                }
                else
                {
                    joined.push_back(next);
                }
            };

            for (const range &held : ranges_)
            {
                if (!placed && (added.begin_ < held.begin_))
                {
                    keep(added);
                    placed = true;
                }

                keep(held);
            }

            if (!placed)
            {
                keep(added);
            }

            if (joined.size() > RANGES)
            {
                joined.pop_back();
            }

            ranges_ = joined;
        }
    };
} // namespace minimaltcpip
