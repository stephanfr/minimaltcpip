// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <pthread.h>

#include <fixed_string>
#include <functional>
#include "__memory_resource/malloc_free_wrapper_memory_resource.h"
#include <new>
#include <optional>

#include "network_interface.h"

namespace minimaltcpip
{
    //  An interface whose frames a test feeds it, from any thread, and which drops what the stack sends unless linked to
    //      a peer, which it then feeds.  Feeding tells the activity listener, as a driver's interrupt would.

    class fed_interface : public network_interface
    {
    public:
        static constexpr uint32_t CAPACITY = 64;

        explicit fed_interface( mac_address address )
            : address_(address)
        {
            pthread_mutex_init(&lock_, nullptr);
        }

        ~fed_interface()
        {
            pthread_mutex_destroy(&lock_);
        }

        fed_interface( const fed_interface & ) = delete;
        fed_interface &operator=( const fed_interface & ) = delete;

        //  Before the stack sends anything through either.

        void link( fed_interface &peer )
        {
            peer_ = minstd::reference_wrapper<fed_interface>(peer);
            peer.peer_ = minstd::reference_wrapper<fed_interface>(*this);
        }

        //  False when CAPACITY frames wait already.

        bool feed( const ethernet_frame &frame )
        {
            pthread_mutex_lock(&lock_);

            const bool fits = (count_ < CAPACITY);

            if (fits)
            {
                frames_[(first_ + count_) % CAPACITY] = frame;
                count_++;

                if (listener_)
                {
                    listener_->get().activity();
                }
            }

            pthread_mutex_unlock(&lock_);

            return fits;
        }

        uint32_t waiting()
        {
            pthread_mutex_lock(&lock_);

            const uint32_t count = count_;

            pthread_mutex_unlock(&lock_);

            return count;
        }

        bool has_listener()
        {
            pthread_mutex_lock(&lock_);

            const bool has = listener_.has_value();

            pthread_mutex_unlock(&lock_);

            return has;
        }

        const minstd::string &name() const override
        {
            return name_;
        }

        receive_result receive() override
        {
            pthread_mutex_lock(&lock_);

            if (count_ == 0)
            {
                pthread_mutex_unlock(&lock_);
                return minstd::unexpected(receive_result_code::EMPTY);
            }

            void *memory = resource_.allocate(sizeof(ethernet_frame), alignof(ethernet_frame));
            minstd::unique_ptr<ethernet_frame> frame(new (memory) ethernet_frame(frames_[first_]), resource_);

            first_ = (first_ + 1) % CAPACITY;
            count_--;

            pthread_mutex_unlock(&lock_);

            return frame;
        }

        bool wait_for_activity( minstd::chrono::microseconds ) override
        {
            return false;
        }

        void set_activity_listener( network_activity_listener &listener ) override
        {
            pthread_mutex_lock(&lock_);
            listener_ = minstd::reference_wrapper<network_activity_listener>(listener);
            pthread_mutex_unlock(&lock_);
        }

        void clear_activity_listener() override
        {
            pthread_mutex_lock(&lock_);
            listener_.reset();
            pthread_mutex_unlock(&lock_);
        }

        mac_address address() const override
        {
            return address_;
        }

        minstd::optional<uint32_t> mtu() const override
        {
            return 1500;
        }

        bool link_up() const override
        {
            return true;
        }

        uint32_t link_ups() const override
        {
            return 1;
        }

        //  A frame the peer has no room for is lost on the way.

        transmit_result transmit( const ethernet_frame &frame ) override
        {
            if (peer_)
            {
                (void)peer_->get().feed(frame);
            }

            return {};
        }

    private:
        const mac_address address_;
        const minstd::fixed_string<8> name_{"fed0"};
        minstd::pmr::malloc_free_wrapper_memory_resource resource_;
        pthread_mutex_t lock_;
        minstd::array<ethernet_frame, CAPACITY> frames_;
        uint32_t first_ = 0;
        uint32_t count_ = 0;
        minstd::optional<minstd::reference_wrapper<network_activity_listener>> listener_;
        minstd::optional<minstd::reference_wrapper<fed_interface>> peer_;
    };
} // namespace minimaltcpip
