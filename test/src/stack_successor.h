// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include "cpputest_support.h"

#include <stdint.h>

#include <array>
#include <optional>
#include <utility>

#include "network_stack.h"
#include "stack_test_support.h"
#include "state_pipe.h"

namespace minimaltcpip
{
    //  In the order they came.

    template <typename OWNER, size_t COUNT>
    class owner_list
    {
    public:
        void push_back( OWNER &&owner )
        {
            CHECK_TRUE(size_ < COUNT);
            owners_[size_++].emplace(minstd::move(owner));
        }

        size_t size() const
        {
            return size_;
        }

        OWNER &operator[]( size_t index )
        {
            return owners_[index].value();
        }

    private:
        minstd::array<minstd::optional<OWNER>, COUNT>       owners_;
        size_t                                              size_ = 0;
    };

    //  A new stack on 'device', for another's state, and the owners it gave out.
    //
    //      stack_successor next(nic);
    //
    //      stack.save(pipe);
    //      CHECK_TRUE(next.restore(pipe).has_value());

    class stack_successor final : public restored_owners
    {
    public:
        explicit stack_successor( link_device &device )
            : owner_(create_test_stack(test_key(77)))
        {
            network_stack::attach_result attached = attach(stack(), device);

            CHECK_TRUE(attached.has_value());
            bound_.emplace(minstd::move(*attached));
        }

        network_stack &stack()
        {
            return **owner_;
        }

        network_stack::restore_result restore( state_source &source )
        {
            return stack().restore(source, *this);
        }

        void take( tcp_listener &&listener ) override
        {
            listeners_.push_back(minstd::move(listener));
        }

        void take( tcp_connection &&connection ) override
        {
            connections_.push_back(minstd::move(connection));
        }

        //  The network task, for this long.  A corrupted state may leave a timer that is always due.

        void run( milliseconds time, uint32_t most_polls = 1000 )
        {
            const stack_time end = test_clock() + time;

            for (uint32_t polls = 0; (polls < most_polls) && (next_deadline(stack()) <= end); polls++)
            {
                poll(stack(), minstd::max(test_clock(), next_deadline(stack())));
            }

            test_clock() = end;
        }

        network_stack::create_result                                                            owner_;
        minstd::optional<attached_interface>                                                    bound_;
        owner_list<tcp_listener, network_stack_limits::MAX_TCP_LISTENERS>                       listeners_;
        owner_list<tcp_connection, network_stack_limits::MAX_TCP_CONNECTIONS>                   connections_;
    };

    //  A stack that took over from 'stack' gives the same state.  Fails the test if it doesn't.

    inline void check_state_survives( network_stack &stack, link_device &device )
    {
        static state_pipe before;
        static state_pipe after;
        stack_successor next(device);

        before.clear();
        after.clear();
        stack.save(before);
        CHECK_TRUE(next.restore(before).has_value());
        CHECK_TRUE(before.read_all());
        next.stack().save(after);
        CHECK_EQUAL(before.length(), after.length());

        for (size_t i = 0; i < before.length(); i++)
        {
            if (before.at(i) != after.at(i))
            {
                FAIL(StringFromFormat("the state differs at byte %lu of %lu", static_cast<unsigned long>(i), static_cast<unsigned long>(before.length())).asCharString());
            }
        }
    }
} // namespace minimaltcpip
