// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <algorithm>
#include <array>
#include <bytes>

namespace minimaltcpip
{
    using minstd::byte_buffer;
    using minstd::byte_region;
    using minstd::byte_view;
    using minstd::equal_bytes;

    //  Bytes in two places, the second after the first, as what a ring holds is where it wraps.  They are still someone
    //      else's.

    class byte_pieces
    {
    public:
        constexpr byte_pieces() noexcept = default;

        constexpr byte_pieces(byte_view first, byte_view second = byte_view()) noexcept
            : first_(first),
              second_(second)
        {
        }

        constexpr byte_view first() const noexcept
        {
            return first_;
        }

        constexpr byte_view second() const noexcept
        {
            return second_;
        }

        constexpr size_t length() const noexcept
        {
            return first_.length() + second_.length();
        }

        //  At most the first 'length' bytes.

        constexpr byte_pieces cut(size_t length) const noexcept
        {
            const byte_view first = first_.first(length);

            return byte_pieces(first, second_.first(length - first.length()));
        }

    private:
        byte_view first_;
        byte_view second_;
    };

    //  What doesn't fit is cut off.

    template <size_t CAPACITY>
    void append_pieces(byte_buffer<CAPACITY> &buffer, const byte_pieces &bytes) noexcept
    {
        buffer.append(bytes.first());
        buffer.append(bytes.second());
    }

    //  The Internet checksum (RFC 1071).

    //  The one's-complement sum of 'bytes' added to 'sum', not yet folded: chain calls to cover a pseudo-header.  Every
    //      call but the last must cover an even number of bytes.

    inline uint32_t checksum_add(uint32_t sum, byte_view bytes) noexcept
    {
        const size_t length = bytes.length();
        size_t i = 0;

        for (; i + 1 < length; i += 2)
        {
            sum += bytes.be16(i);
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        if (i < length)
        {
            sum += static_cast<uint32_t>(bytes[i]) << 8;
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        return sum;
    }

    //  The same for both pieces, whatever the first's length: after an odd one, each byte of the second is the other half
    //      of its 16-bit word, which swaps the bytes of its sum (RFC 1071 2 (B)).

    inline uint32_t checksum_add(uint32_t sum, const byte_pieces &bytes) noexcept
    {
        sum = checksum_add(sum, bytes.first());

        if ((bytes.first().length() % 2) == 0)
        {
            return checksum_add(sum, bytes.second());
        }

        uint32_t second = checksum_add(0, bytes.second());

        second = (second & 0xFFFF) + (second >> 16);

        return sum + (((second & 0xFF) << 8) | (second >> 8));
    }

    //  The checksum to store, from a sum.  Over data that holds its own correct checksum, this is 0.

    inline uint16_t checksum_finish(uint32_t sum) noexcept
    {
        while ((sum >> 16) != 0)
        {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        return static_cast<uint16_t>(~sum);
    }

    inline uint16_t internet_checksum(byte_view bytes) noexcept
    {
        return checksum_finish(checksum_add(0, bytes));
    }
} // namespace minimaltcpip
