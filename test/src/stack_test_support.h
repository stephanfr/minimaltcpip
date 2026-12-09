// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include "cpputest_support.h"

#include <stddef.h>
#include <stdint.h>

#include <array>

#include "__memory_resource/malloc_free_wrapper_memory_resource.h"

#include "control_block.h"
#include "network_stack.h"

namespace minimaltcpip
{
    //  The bytes 'first', 'first' + 1, ...

    inline stack_key test_key( uint8_t first = 1 )
    {
        stack_key::bytes_type bytes{};

        for (size_t i = 0; i < bytes.size(); i++)
        {
            bytes[i] = static_cast<uint8_t>(first + i);
        }

        const stack_key::parse_result key = stack_key::from_bytes(byte_view(bytes));

        CHECK_TRUE(key.has_value());

        return *key;
    }

    //  Its owner, which a test keeps beside a reference to the stack.

    inline network_stack::create_result create_test_stack( const stack_key &key = test_key() )
    {
        static minstd::pmr::malloc_free_wrapper_memory_resource resource;

        network_stack::create_result created = network_stack::create(resource, key);

        CHECK_TRUE(created.has_value());

        return created;
    }

    using counter_values = minstd::array<uint64_t, stack_statistics::SIZE>;

    struct counter_change
    {
        stack_counters      which_;
        uint64_t            by_ = 1;
    };

    inline counter_values counter_snapshot( const network_stack &stack )
    {
        counter_values values{};

        stack.statistics().for_each([&values](const stack_statistics::descriptor_type &descriptor, uint64_t value) {
            values[static_cast<size_t>(descriptor.which_)] = value;
        });

        return values;
    }

    //  Each counter listed moved by its amount since 'before', and every other one stayed put.  A failure names
    //      the counter.
    template <typename... CHANGES>
    void check_counter_changes( const counter_values &before, const network_stack &stack, CHANGES... changes )
    {
        counter_values expected = before;

        ((expected[static_cast<size_t>(changes.which_)] += changes.by_), ...);

        //  CppUTest takes a C string: a descriptor's name is a literal, so its data() is null-terminated.

        stack.statistics().for_each([&expected](const stack_statistics::descriptor_type &descriptor, uint64_t value) {
            CHECK_EQUAL_TEXT(expected[static_cast<size_t>(descriptor.which_)], value, descriptor.name_.data());
        });
    }

    //  What take_completions() drained, oldest first.

    class completion_log
    {
    public:

        static constexpr size_t CAPACITY = network_stack_limits::COMPLETION_CAPACITY;

        void add( const completion &done )
        {
            CHECK_TRUE(size_ < CAPACITY);
            completions_[size_++] = done;
        }

        size_t size() const noexcept
        {
            return size_;
        }

        const completion &operator[]( size_t index ) const
        {
            CHECK_TRUE(index < size_);
            return completions_[index];
        }

    private:

        minstd::array<completion, CAPACITY>        completions_;
        size_t                                     size_ = 0;
    };

    //  Everything the stack has completed since the last call.  Fails the test if any was lost.

    inline completion_log take_completions( network_stack &stack )
    {
        completion_log log;

        for (;;)
        {
            const network_stack::take_completion_result taken = stack.take_completion();

            if (!taken)
            {
                CHECK_EQUAL_TEXT(static_cast<int>(network_stack::take_completion_result_code::EMPTY), static_cast<int>(taken.result_code()),
                                 "the completion queue overflowed");
                return log;
            }

            log.add(*taken);
        }
    }

    //  That 'which' completed with 'event', and nothing else did, since the last call.

    inline void check_only_completion( network_stack &stack, control_block_id which, completion_event event )
    {
        const completion_log log = take_completions(stack);

        CHECK_EQUAL(1, log.size());
        CHECK_EQUAL(static_cast<int>(which.kind_), static_cast<int>(log[0].which_.kind_));
        CHECK_EQUAL(which.slot_, log[0].which_.slot_);
        CHECK_EQUAL(which.generation_, log[0].which_.generation_);
        CHECK_EQUAL(static_cast<int>(event), static_cast<int>(log[0].event_));
    }

    inline void check_no_completions( network_stack &stack )
    {
        CHECK_EQUAL(0, take_completions(stack).size());
    }
} // namespace minimaltcpip
