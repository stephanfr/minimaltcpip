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
#include "interface_group.h"
#include "network_stack.h"
#include "network_stack_test_access.h"
#include "test_platform.h"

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

    //  The platform a test stack runs on unless given another: one for every test, its lock let go of whenever a stack is
    //      made, so a test stopped while the lock was held doesn't fail the next.

    inline test_platform &shared_test_platform()
    {
        static test_platform platform;

        return platform;
    }

    //  Its owner, which a test keeps beside a reference to the stack.

    inline network_stack::create_result create_test_stack( const stack_key &key, stack_platform &platform )
    {
        static minstd::pmr::malloc_free_wrapper_memory_resource resource;

        network_stack::create_result created = network_stack::create(resource, key, platform);

        CHECK_TRUE(created.has_value());

        return created;
    }

    inline network_stack::create_result create_test_stack( const stack_key &key = test_key() )
    {
        shared_test_platform().held_ = false;

        return create_test_stack(key, shared_test_platform());
    }

    //  The network task's calls, for a test that feeds frames itself: run_once() without the interface or the sleep.
    //      Given a time, the test clock is set to it first.

    inline network_stack::attach_result attach( network_stack &stack, network_interface &device )
    {
        return stack.attach(device);
    }

    inline network_stack::attach_result attach( network_stack &stack, link_device &device )
    {
        return network_stack_test_access::attach(stack, device);
    }

    inline void input( network_stack &stack, link_device &device, const ethernet_frame &frame )
    {
        network_stack_test_access::input(stack, device, frame);
    }

    inline void input( network_stack &stack, link_device &device, const ethernet_frame &frame, stack_time now )
    {
        test_clock() = now;
        network_stack_test_access::input(stack, device, frame);
    }

    inline void poll( network_stack &stack )
    {
        network_stack_test_access::poll(stack);
    }

    inline void poll( network_stack &stack, stack_time now )
    {
        test_clock() = now;
        network_stack_test_access::poll(stack);
    }

    inline stack_time next_deadline( network_stack &stack )
    {
        return network_stack_test_access::next_deadline(stack);
    }

    //  'device' attached and given a static address, or its DHCP client started; fails the test if either fails.  A
    //      network_interface is attached as one, for run_once() to read.

    template <typename DEVICE>
    attached_interface attach_static( network_stack &stack, DEVICE &device, const interface_configuration &configuration )
    {
        network_stack::attach_result attached = attach(stack, device);

        CHECK_TRUE(attached.has_value());
        CHECK_TRUE(attached->configure(configuration).has_value());

        return minstd::move(*attached);
    }

    template <typename DEVICE>
    attached_interface attach_static( network_stack &stack, DEVICE &device, const interface_configuration &configuration, stack_time now )
    {
        test_clock() = now;

        return attach_static(stack, device, configuration);
    }

    template <typename DEVICE>
    attached_interface attach_dhcp( network_stack &stack, DEVICE &device )
    {
        network_stack::attach_result attached = attach(stack, device);

        CHECK_TRUE(attached.has_value());
        CHECK_TRUE(attached->start_dhcp().has_value());

        return minstd::move(*attached);
    }

    template <typename DEVICE>
    attached_interface attach_dhcp( network_stack &stack, DEVICE &device, stack_time now )
    {
        test_clock() = now;

        return attach_dhcp(stack, device);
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

    //  The owners take_completions() found signalled, lowest signal index first, each with every event signalled for it.

    class completion_log
    {
    public:

        using entry = network_stack_test_access::signalled;

        static constexpr size_t CAPACITY = network_stack::MAX_OWNERS;

        void add( const entry &signalled )
        {
            CHECK_TRUE(size_ < CAPACITY);
            entries_[size_++] = signalled;
        }

        size_t size() const noexcept
        {
            return size_;
        }

        const entry &operator[]( size_t index ) const
        {
            CHECK_TRUE(index < size_);
            return entries_[index];
        }

        bool contains( control_block_id which, completion_event event ) const
        {
            for (size_t i = 0; i < size_; i++)
            {
                if ((entries_[i].which_ == which) && entries_[i].events_.contains(event))
                {
                    return true;
                }
            }

            return false;
        }

    private:

        minstd::array<entry, CAPACITY>        entries_;
        size_t                                size_ = 0;
    };

    //  Every owner with events since the last call, and what for, taking them.  An owner that took its events itself is
    //      left out.  Also checks each owner's published state.

    inline completion_log take_completions( network_stack &stack )
    {
        completion_log log;

        for (uint32_t index = 0; index < network_stack::MAX_OWNERS; index++)
        {
            const completion_log::entry taken = network_stack_test_access::take_slot(stack, index);

            if (!taken.events_.empty())
            {
                log.add(taken);
            }
        }

        CHECK_TRUE_TEXT(network_stack_test_access::published_states_agree(stack), "an owner's published state is stale");

        return log;
    }

    //  That 'which' completed 'event', and nothing else completed, since the last call.

    inline void check_only_completion( network_stack &stack, control_block_id which, completion_event event )
    {
        const completion_log log = take_completions(stack);

        CHECK_EQUAL(1, log.size());
        CHECK_EQUAL(static_cast<int>(which.kind_), static_cast<int>(log[0].which_.kind_));
        CHECK_EQUAL(which.slot_, log[0].which_.slot_);
        CHECK_EQUAL(which.generation_, log[0].which_.generation_);
        CHECK_TRUE(log[0].events_ == completion_events().add(event));
    }

    inline void check_no_completions( network_stack &stack )
    {
        CHECK_EQUAL(0, take_completions(stack).size());
    }
} // namespace minimaltcpip
