// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <algorithm>
#include <array>

namespace minimaltcpip
{
    //  Bytes someone else owns, read-only, which must outlive the view.  Every read is bounds-checked: past the end it
    //      gives zeros, never the bytes beyond, and a subview past the end is empty.

    class byte_view
    {
    public:
        constexpr byte_view() noexcept = default;

        //  Bytes from outside the library: a device's ring or a C structure.

        constexpr byte_view(const uint8_t *data, size_t length) noexcept
            : data_((length == 0) ? nullptr : data),
              length_((data == nullptr) ? 0 : length)
        {
        }

        template <size_t LENGTH>
        constexpr byte_view(const uint8_t (&bytes)[LENGTH]) noexcept
            : data_(bytes),
              length_(LENGTH)
        {
        }

        template <size_t LENGTH>
        constexpr byte_view(const minstd::array<uint8_t, LENGTH> &bytes) noexcept
            : data_(bytes.data()),
              length_(LENGTH)
        {
        }

        template <size_t LENGTH>
        constexpr byte_view(const minstd::array<uint8_t, LENGTH> &bytes, size_t length) noexcept
            : data_((length == 0) ? nullptr : bytes.data()),
              length_((bytes.data() == nullptr) ? 0 : minstd::min(length, LENGTH))
        {
        }

        //  For copying out to something outside the library; null when empty.

        constexpr const uint8_t *data() const noexcept
        {
            return data_;
        }

        constexpr size_t length() const noexcept
        {
            return length_;
        }

        constexpr bool empty() const noexcept
        {
            return length_ == 0;
        }

        constexpr uint8_t operator[](size_t index) const noexcept
        {
            return (index < length_) ? data_[index] : 0;
        }

        //  Network byte order (big-endian), at any alignment.  Past the end is checked first, so adding to the offset
        //      can't wrap.

        constexpr uint16_t be16(size_t offset) const noexcept
        {
            if (offset >= length_)
            {
                return 0;
            }

            return static_cast<uint16_t>((operator[](offset) << 8) | operator[](offset + 1));
        }

        constexpr uint32_t be32(size_t offset) const noexcept
        {
            if (offset >= length_)
            {
                return 0;
            }

            return (static_cast<uint32_t>(be16(offset)) << 16) | be16(offset + 2);
        }

        constexpr uint32_t le32(size_t offset) const noexcept
        {
            return operator[](offset) | (static_cast<uint32_t>(operator[](offset + 1)) << 8) | (static_cast<uint32_t>(operator[](offset + 2)) << 16) |
                   (static_cast<uint32_t>(operator[](offset + 3)) << 24);
        }

        constexpr uint64_t le64(size_t offset) const noexcept
        {
            return le32(offset) | (static_cast<uint64_t>(le32(offset + 4)) << 32);
        }

        constexpr byte_view first(size_t length) const noexcept
        {
            return byte_view(data_, minstd::min(length, length_));
        }

        //  At most 'length' bytes from 'offset'.

        constexpr byte_view subview(size_t offset, size_t length = SIZE_MAX) const noexcept
        {
            if (offset >= length_)
            {
                return byte_view();
            }

            const size_t available = length_ - offset;
            return byte_view(data_ + offset, minstd::min(length, available));
        }

        bool operator==(const byte_view &other) const noexcept
        {
            return (length_ == other.length_) && ((length_ == 0) || (memcmp(data_, other.data_, length_) == 0));
        }

    private:
        const uint8_t *data_ = nullptr;
        size_t length_ = 0;
    };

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

    //  Bytes someone else owns, to write into, which must outlive the region.  A write is cut to fit, and a subregion
    //      past the end is empty, so nothing is written outside it.

    class byte_region
    {
    public:
        constexpr byte_region() noexcept = default;

        //  Memory from outside the library: an allocation from a memory resource.

        constexpr byte_region(uint8_t *data, size_t length) noexcept
            : data_((length == 0) ? nullptr : data),
              length_((data == nullptr) ? 0 : length)
        {
        }

        template <size_t LENGTH>
        constexpr explicit byte_region(minstd::array<uint8_t, LENGTH> &bytes) noexcept
            : data_(bytes.data()),
              length_(LENGTH)
        {
        }

        constexpr size_t length() const noexcept
        {
            return length_;
        }

        constexpr byte_view view() const noexcept
        {
            return byte_view(data_, length_);
        }

        //  At most 'length' bytes from 'offset'.

        constexpr byte_region subregion(size_t offset, size_t length = SIZE_MAX) const noexcept
        {
            if (offset >= length_)
            {
                return byte_region();
            }

            return byte_region(data_ + offset, minstd::min(length, length_ - offset));
        }

        //  Writes as much of 'bytes' as fits from 'offset', and returns how much that was.

        size_t put(size_t offset, byte_view bytes) noexcept
        {
            const byte_region room = subregion(offset, bytes.length());

            if (room.length_ > 0)
            {
                memcpy(room.data_, bytes.data(), room.length_);
            }

            return room.length_;
        }

    private:
        uint8_t *data_ = nullptr;
        size_t length_ = 0;
    };

    //  Up to CAPACITY bytes of its own, written in order.  What doesn't fit is cut off, so nothing is written past the
    //      storage, and only what was written can be read.
    //
    //      byte_buffer<8> header;
    //      header.append_be16(source_port);  ...  send(header.view());

    template <size_t CAPACITY>
    class byte_buffer
    {
    public:
        byte_buffer() noexcept
        {
        }

        explicit byte_buffer(byte_view bytes) noexcept
        {
            append(bytes);
        }

        //  Only the bytes in use are copied: a frame-sized buffer is mostly empty.

        byte_buffer(const byte_buffer &other) noexcept
        {
            append(other.view());
        }

        byte_buffer &operator=(const byte_buffer &other) noexcept
        {
            if (this != &other)
            {
                clear();
                append(other.view());
            }

            return *this;
        }

        byte_view view() const & noexcept
        {
            return byte_view(bytes_, length_);
        }

        byte_view view() const && = delete;

        size_t length() const noexcept
        {
            return length_;
        }

        size_t remaining() const noexcept
        {
            return CAPACITY - length_;
        }

        void clear() noexcept
        {
            length_ = 0;
        }

        void append(uint8_t value) noexcept
        {
            if (length_ < CAPACITY)
            {
                bytes_[length_++] = value;
            }
        }

        void append_be16(uint16_t value) noexcept
        {
            append(static_cast<uint8_t>(value >> 8));
            append(static_cast<uint8_t>(value));
        }

        void append_be32(uint32_t value) noexcept
        {
            append_be16(static_cast<uint16_t>(value >> 16));
            append_be16(static_cast<uint16_t>(value));
        }

        void append(byte_view bytes) noexcept
        {
            const size_t count = minstd::min(bytes.length(), remaining());

            if (count > 0)
            {
                memcpy(bytes_.data() + length_, bytes.data(), count);
                length_ += count;
            }
        }

        void append(const byte_pieces &bytes) noexcept
        {
            append(bytes.first());
            append(bytes.second());
        }

        void append_zeros(size_t count) noexcept
        {
            count = minstd::min(count, remaining());

            memset(bytes_.data() + length_, 0, count);
            length_ += count;
        }

        //  Rewrites two bytes already written, as a checksum or a length filled in last.  Past length() it does nothing.

        void put_be16(size_t offset, uint16_t value) noexcept
        {
            if ((offset < length_) && (length_ - offset >= 2))
            {
                bytes_[offset] = static_cast<uint8_t>(value >> 8);
                bytes_[offset + 1] = static_cast<uint8_t>(value);
            }
        }

        //  Rewrites bytes already written, from 'offset'.  What would run past length() is cut off.  'bytes' can be this
        //      buffer's own.

        void put(size_t offset, byte_view bytes) noexcept
        {
            if (offset < length_)
            {
                const size_t room = length_ - offset;
                const size_t count = minstd::min(bytes.length(), room);

                if (count > 0)
                {
                    memmove(bytes_.data() + offset, bytes.data(), count);
                }
            }
        }

    private:
        size_t length_ = 0;
        minstd::array<uint8_t, CAPACITY> bytes_;
    };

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
