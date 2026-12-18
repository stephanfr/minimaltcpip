// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <memory_resource>
#include <result>

#include "net_bytes.h"
#include "network_stack_limits.h"
#include "tcp_connection_block.h"

namespace minimaltcpip
{
    //  The send and receive buffers of a number of TCP connections, in one allocation from a memory resource that must
    //      outlive it.  Slot N's are always the same bytes, not cleared between connections.
    //
    //      const tcp_buffer_storage::allocate_result buffers = tcp_buffer_storage::allocate(resource, sizes, 8);
    //      tcp_connection_block block(setup, buffers->for_slot(3));

    class tcp_buffer_storage
    {
    private:
        static constexpr size_t ALIGNMENT = 64;

    public:
        using allocate_result = minstd::value_result<minstd::simple_success_or_failure, tcp_buffer_storage>;

        static allocate_result allocate( minstd::pmr::memory_resource&        resource,
                                         tcp_buffer_sizes                     sizes,
                                         uint32_t                             slots ) noexcept
        {
            const size_t per_slot = sizes.send_ + sizes.receive_;
            const size_t length = per_slot * slots;

            if ((slots == 0) || (per_slot < sizes.send_) || ((length / slots) != per_slot))
            {
                return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
            }

            void *const allocation = resource.allocate(length, ALIGNMENT);

            if (allocation == nullptr)
            {
                return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
            }

            return tcp_buffer_storage(resource, sizes, slots, allocation);
        }

        tcp_buffer_storage( tcp_buffer_storage&&        other ) noexcept
            : resource_(other.resource_),
              sizes_(other.sizes_),
              slots_(other.slots_),
              allocation_(other.allocation_)
        {
            other.allocation_ = nullptr;
        }

        tcp_buffer_storage( const tcp_buffer_storage& ) = delete;
        tcp_buffer_storage&          operator=( const tcp_buffer_storage& ) = delete;
        tcp_buffer_storage&          operator=( tcp_buffer_storage&& ) = delete;

        ~tcp_buffer_storage()
        {
            if (allocation_ != nullptr)
            {
                resource_.deallocate(allocation_, length(), ALIGNMENT);
            }
        }

        tcp_buffer_sizes             sizes() const noexcept
        {
            return sizes_;
        }

        size_t                       length() const noexcept
        {
            return (sizes_.send_ + sizes_.receive_) * slots_;
        }

        //  Empty regions for a slot past the last.

        tcp_buffer_regions           for_slot( uint32_t        slot ) const noexcept
        {
            const byte_region all(static_cast<uint8_t *>(allocation_), length());
            const byte_region mine = (slot < slots_) ? all.subregion(slot * (sizes_.send_ + sizes_.receive_)) : byte_region();

            return tcp_buffer_regions{.send_ = mine.subregion(0, sizes_.send_), .receive_ = mine.subregion(sizes_.send_, sizes_.receive_)};
        }

    private:
        minstd::pmr::memory_resource&        resource_;
        tcp_buffer_sizes                     sizes_;
        uint32_t                             slots_;
        void*                                allocation_;

        tcp_buffer_storage( minstd::pmr::memory_resource&        resource,
                            tcp_buffer_sizes                     sizes,
                            uint32_t                             slots,
                            void*                                allocation ) noexcept
            : resource_(resource),
              sizes_(sizes),
              slots_(slots),
              allocation_(allocation)
        {
        }
    };
} // namespace minimaltcpip
