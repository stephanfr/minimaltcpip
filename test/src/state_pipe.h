// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include "cpputest_support.h"

#include <stddef.h>
#include <stdint.h>

#include <array>

#include "stack_state.h"

namespace minimaltcpip
{
    //  A stack's state on its way to another, as bytes a test can change.  Large, so make it static.

    class state_pipe final : public state_sink, public state_source
    {
    public:
        static constexpr size_t CAPACITY = 1024 * 1024;

        void clear() noexcept
        {
            length_ = 0;
            read_ = 0;
        }

        void rewind() noexcept
        {
            read_ = 0;
        }

        size_t length() const noexcept
        {
            return length_;
        }

        void cut( size_t length ) noexcept
        {
            length_ = length;
        }

        uint8_t &at( size_t position ) noexcept
        {
            return bytes_[position];
        }

        bool read_all() const noexcept
        {
            return read_ == length_;
        }

        void write( byte_view bytes ) override
        {
            CHECK_EQUAL(bytes.length(), byte_region(bytes_).copy_in(length_, bytes));
            length_ += bytes.length();
        }

        minstd::simple_result read( byte_region bytes ) override
        {
            if (bytes.length() > length_ - read_)
            {
                return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
            }

            (void)bytes.copy_in(0, byte_region(bytes_).subregion(read_, bytes.length()).view());
            read_ += bytes.length();

            return {};
        }

    private:
        minstd::array<uint8_t, CAPACITY>        bytes_;
        size_t                                  length_ = 0;
        size_t                                  read_ = 0;
    };
} // namespace minimaltcpip
