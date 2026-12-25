// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "net_bytes.h"
#include "tcp_buffer_storage.h"

#include "__memory_resource/malloc_free_wrapper_memory_resource.h"

#include <memory_resource>
#include <utility>

namespace
{
    using namespace minimaltcpip;

    //  Gives out memory while 'allowed_', and counts what it gave and took back.

    class CountingResource : public minstd::pmr::memory_resource
    {
    public:
        bool allowed_ = true;
        uint32_t given_ = 0;
        uint32_t returned_ = 0;

    private:
        void *do_allocate(size_t bytes, size_t alignment) override
        {
            if (!allowed_)
            {
                return nullptr;
            }

            given_++;

            return memory_.allocate(bytes, alignment);
        }

        void do_deallocate(void *block, size_t bytes, size_t alignment) override
        {
            returned_++;
            memory_.deallocate(block, bytes, alignment);
        }

        bool do_is_equal(const minstd::pmr::memory_resource &other) const noexcept override
        {
            return this == &other;
        }

        minstd::pmr::malloc_free_wrapper_memory_resource memory_;
    };

    //  Fills a region with 'value', and checks it still holds only that.

    void Fill(byte_region region, uint8_t value)
    {
        for (size_t i = 0; i < region.length(); i++)
        {
            const uint8_t byte[] = {value};

            CHECK_EQUAL(1U, region.copy_in(i, byte_view(byte)));
        }
    }

    bool HoldsOnly(byte_region region, uint8_t value)
    {
        for (size_t i = 0; i < region.length(); i++)
        {
            if (region.view()[i] != value)
            {
                return false;
            }
        }

        return true;
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(TcpBufferStorageTests)
    {
        CountingResource resource;
    };
#pragma GCC diagnostic pop

    TEST(TcpBufferStorageTests, EachSlotHasRegionsOfItsOwnOfTheSizesGiven)
    {
        constexpr uint32_t SLOTS = 4;
        const tcp_buffer_storage::allocate_result storage = tcp_buffer_storage::allocate(resource, {.send_ = 100, .receive_ = 300}, SLOTS);

        CHECK_TRUE(storage.has_value());
        CHECK_EQUAL(1U, resource.given_);
        CHECK_EQUAL(100U, storage->sizes().send_);
        CHECK_EQUAL(300U, storage->sizes().receive_);
        CHECK_EQUAL(SLOTS * 400U, storage->length());

        for (uint32_t slot = 0; slot < SLOTS; slot++)
        {
            const tcp_buffer_regions regions = storage->for_slot(slot);

            CHECK_EQUAL(100U, regions.send_.length());
            CHECK_EQUAL(300U, regions.receive_.length());
            Fill(regions.send_, static_cast<uint8_t>((2 * slot) + 1));
            Fill(regions.receive_, static_cast<uint8_t>((2 * slot) + 2));
        }

        for (uint32_t slot = 0; slot < SLOTS; slot++)
        {
            CHECK_TRUE(HoldsOnly(storage->for_slot(slot).send_, static_cast<uint8_t>((2 * slot) + 1)));
            CHECK_TRUE(HoldsOnly(storage->for_slot(slot).receive_, static_cast<uint8_t>((2 * slot) + 2)));
        }

        CHECK_EQUAL(0U, storage->for_slot(SLOTS).send_.length());
        CHECK_EQUAL(0U, storage->for_slot(SLOTS).receive_.length());
    }

    //  Sizes whose total doesn't fit in a size_t are refused without asking the resource.

    TEST(TcpBufferStorageTests, WhatCantBeAllocatedIsAFailure)
    {
        CHECK_FALSE(tcp_buffer_storage::allocate(resource, {.send_ = 100, .receive_ = 100}, 0).has_value());
        CHECK_FALSE(tcp_buffer_storage::allocate(resource, {.send_ = SIZE_MAX, .receive_ = 2}, 1).has_value());
        CHECK_FALSE(tcp_buffer_storage::allocate(resource, {.send_ = SIZE_MAX / 4, .receive_ = 1}, 8).has_value());
        CHECK_EQUAL(0U, resource.given_);

        resource.allowed_ = false;

        CHECK_FALSE(tcp_buffer_storage::allocate(resource, {.send_ = 100, .receive_ = 100}, 1).has_value());
    }

    TEST(TcpBufferStorageTests, TheAllocationIsReturnedOnceWhereverItMoved)
    {
        {
            tcp_buffer_storage::allocate_result storage = tcp_buffer_storage::allocate(resource, {.send_ = 100, .receive_ = 100}, 2);
            const tcp_buffer_storage moved(minstd::move(*storage));

            CHECK_EQUAL(200U, moved.for_slot(1).send_.length() + moved.for_slot(1).receive_.length());
            CHECK_EQUAL(0U, resource.returned_);
        }

        CHECK_EQUAL(1U, resource.given_);
        CHECK_EQUAL(1U, resource.returned_);
    }
} // namespace
