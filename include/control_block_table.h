// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <optional>
#include <result>
#include <string_view>
#include <utility>

#include "control_block.h"

namespace minimaltcpip
{
#ifdef INCLUDE_TEST_HELPERS
    class control_block_table_test_access;
#endif

    //  Up to COUNT control blocks of one kind, held inline.  An id names its control block until release(), and nothing
    //      ever after, even once the slot is reused.

    template <typename T, control_block_kind KIND, size_t COUNT>
    class control_block_table
    {
    private:

        //  The generation advances when the slot is taken and again when it is freed, so it matches only the id issued
        //      for the slot's current use.

        struct slot
        {
            uint32_t                 generation_ = 0;
            minstd::optional<T>      control_block_;
        };

    public:

        enum class allocate_result_code : uint32_t
        {
            SUCCESS = 0,
            FULL,
        };

        using allocate_result = minstd::value_result<allocate_result_code, control_block_id>;
        using find_result = minstd::reference_result<minstd::simple_success_or_failure, T>;
        using const_find_result = minstd::reference_result<minstd::simple_success_or_failure, const T>;

        static minstd::string_view to_string( allocate_result_code code ) noexcept
        {
            switch (code)
            {
                case allocate_result_code::SUCCESS:
                    return "success";
                case allocate_result_code::FULL:
                    return "full";
            }

            return "unknown";
        }

        //  Constructs a T in the first free slot.  Arguments depend on the constructor arguments for type T.

        template <typename... ARGS>
        allocate_result allocate( ARGS &&...args )
        {
            const minstd::optional<control_block_id> next = peek_free();

            if (!next)
            {
                return minstd::unexpected(allocate_result_code::FULL);
            }

            slot &taken = slots_[next->slot_];

            taken.generation_ = next->generation_;
            taken.control_block_.emplace(minstd::forward<ARGS>(args)...);

            return *next;
        }

        //  Constructs a T under an id that another table issued.  FULL if this one can't: the slot is taken, or there is
        //      no such id.

        template <typename... ARGS>
        allocate_result allocate_as( control_block_id which, ARGS &&...args )
        {
            if ((which.kind_ != KIND) || (which.slot_ >= COUNT) || (which.generation_ == 0) || slots_[which.slot_].control_block_)
            {
                return minstd::unexpected(allocate_result_code::FULL);
            }

            slot &taken = slots_[which.slot_];

            taken.generation_ = which.generation_;
            taken.control_block_.emplace(minstd::forward<ARGS>(args)...);

            return which;
        }

        //  The id allocate() would issue next, or none when full.  An echo's identifier is made from it, before the echo is built.

        minstd::optional<control_block_id> peek_free() const
        {
            for (uint32_t i = 0; i < COUNT; i++)
            {
                if (!slots_[i].control_block_)
                {
                    return minstd::optional<control_block_id>(
                        control_block_id{.kind_ = KIND, .slot_ = i, .generation_ = next_generation(slots_[i].generation_)});
                }
            }

            return minstd::nullopt;
        }

        find_result find( control_block_id which )
        {
            if (!names(which))
            {
                return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
            }

            return *slots_[which.slot_].control_block_;
        }

        const_find_result find( control_block_id which ) const
        {
            if (!names(which))
            {
                return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
            }

            return *slots_[which.slot_].control_block_;
        }

        //  Nothing for an id that names nothing.

        void release( control_block_id which )
        {
            if (names(which))
            {
                slot &freed = slots_[which.slot_];

                freed.control_block_.reset();
                freed.generation_ = next_generation(freed.generation_);
            }
        }

        //  f(control_block_id, T &) for each control block, in slot order.

        template <typename F>
        void for_each( F &&f )
        {
            for (uint32_t i = 0; i < COUNT; i++)
            {
                if (slots_[i].control_block_)
                {
                    f(control_block_id{.kind_ = KIND, .slot_ = i, .generation_ = slots_[i].generation_}, *slots_[i].control_block_);
                }
            }
        }

        //  f(control_block_id, const T &) for each control block, in slot order.

        template <typename F>
        void for_each( F &&f ) const
        {
            for (uint32_t i = 0; i < COUNT; i++)
            {
                if (slots_[i].control_block_)
                {
                    f(control_block_id{.kind_ = KIND, .slot_ = i, .generation_ = slots_[i].generation_}, *slots_[i].control_block_);
                }
            }
        }

    private:
#ifdef INCLUDE_TEST_HELPERS
        friend class control_block_table_test_access;
#endif

        minstd::array<slot, COUNT>        slots_;

        bool names( control_block_id which ) const noexcept
        {
            return (which.kind_ == KIND) && (which.slot_ < COUNT) && slots_[which.slot_].control_block_ &&
                   (slots_[which.slot_].generation_ == which.generation_);
        }
    };
} // namespace minimaltcpip
