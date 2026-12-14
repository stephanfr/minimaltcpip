// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>

#include <array>

namespace minimaltcpip
{
    //  Up to CAPACITY elements held inline.  One more than fit is dropped.  An element past size() keeps an old value.

    template <typename T, size_t CAPACITY_>
    class inline_vector
    {
    public:
        static constexpr size_t CAPACITY = CAPACITY_;

        size_t size() const noexcept
        {
            return size_;
        }

        bool empty() const noexcept
        {
            return size_ == 0;
        }

        void append(const T &value) noexcept
        {
            if (size_ < CAPACITY)
            {
                elements_[size_++] = value;
            }
        }

        //  Keeps only the first 'count'.

        void truncate(size_t count) noexcept
        {
            size_ = (count < size_) ? count : size_;
        }

        void clear() noexcept
        {
            size_ = 0;
        }

        //  'index' must be below size(), as size() must be above 0 for back().

        T &operator[](size_t index) noexcept
        {
            return elements_[index];
        }

        const T &operator[](size_t index) const noexcept
        {
            return elements_[index];
        }

        T &back() noexcept
        {
            return elements_[size_ - 1];
        }

        //  For a range-based for.

        const T *begin() const noexcept
        {
            return elements_.data();
        }

        const T *end() const noexcept
        {
            return elements_.data() + size_;
        }

    private:
        minstd::array<T, CAPACITY>      elements_;
        size_t                          size_ = 0;
    };
} // namespace minimaltcpip
