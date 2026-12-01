// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "ring_queue.h"

#include <stddef.h>
#include <stdint.h>

namespace
{
    using namespace minimaltcpip;

    constexpr size_t CAPACITY = 3;

    using Queue = ring_queue<uint32_t, CAPACITY>;
    using Code = ring_queue_result_code;

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(RingQueueTests)
    {
        Queue queue;

        void CheckPushes(uint32_t value)
        {
            CHECK_EQUAL(static_cast<int>(Code::SUCCESS), static_cast<int>(queue.push_back(value).result_code()));
        }

        void CheckPops(uint32_t value)
        {
            const Queue::front_result oldest = queue.front();

            CHECK_TRUE(oldest.has_value());
            CHECK_EQUAL(value, *oldest);
            CHECK_EQUAL(static_cast<int>(Code::SUCCESS), static_cast<int>(queue.pop_front().result_code()));
        }

        void CheckEmpty()
        {
            CHECK_TRUE(queue.empty());
            CHECK_EQUAL(static_cast<int>(Code::EMPTY), static_cast<int>(queue.front().result_code()));
            CHECK_EQUAL(static_cast<int>(Code::EMPTY), static_cast<int>(queue.pop_front().result_code()));
        }
    };
#pragma GCC diagnostic pop

    TEST(RingQueueTests, StartsEmptyAndStaysUsableAfterFailedPops)
    {
        CheckEmpty();
        CheckEmpty();

        CheckPushes(1);
        CHECK_FALSE(queue.empty());
        CheckPops(1);
        CheckEmpty();
    }

    TEST(RingQueueTests, KeepsItsOrderFromEveryStartAndAtEveryLength)
    {
        uint32_t next = 1;

        for (size_t start = 0; start < CAPACITY; start++)
        {
            for (size_t length = 1; length <= CAPACITY; length++)
            {
                queue = Queue();

                for (size_t i = 0; i < start; i++)
                {
                    CheckPushes(0);
                    CheckPops(0);
                }

                const uint32_t first = next;

                for (size_t i = 0; i < length; i++)
                {
                    CheckPushes(next++);
                }

                for (uint32_t value = first; value < next; value++)
                {
                    CheckPops(value);
                }

                CheckEmpty();
            }
        }
    }

    TEST(RingQueueTests, AFullQueueRefusesMoreAndKeepsWhatItHas)
    {
        //  Full with its oldest element in the middle of the ring.

        CheckPushes(0);
        CheckPops(0);

        for (uint32_t i = 1; i <= CAPACITY; i++)
        {
            CheckPushes(i);
        }

        CHECK_EQUAL(static_cast<int>(Code::FULL), static_cast<int>(queue.push_back(99).result_code()));
        CHECK_EQUAL(static_cast<int>(Code::FULL), static_cast<int>(queue.claim_back().result_code()));

        //  Popping one makes room for exactly one.

        CheckPops(1);
        CheckPushes(CAPACITY + 1);
        CHECK_EQUAL(static_cast<int>(Code::FULL), static_cast<int>(queue.push_back(99).result_code()));

        for (uint32_t i = 2; i <= CAPACITY + 1; i++)
        {
            CheckPops(i);
        }

        CheckEmpty();
    }

    TEST(RingQueueTests, AClaimedElementIsTheNewestAndIsFilledInPlace)
    {
        CheckPushes(1);

        const Queue::claim_result claimed = queue.claim_back();

        CHECK_TRUE(claimed.has_value());
        *claimed = 2;
        CheckPushes(3);

        CheckPops(1);
        POINTERS_EQUAL(&*claimed, &*queue.front());
        CheckPops(2);
        CheckPops(3);
        CheckEmpty();
    }

    TEST(RingQueueTests, FrontLeavesTheElementInTheQueue)
    {
        CheckPushes(1);
        CheckPushes(2);

        CHECK_EQUAL(1, *queue.front());
        CHECK_EQUAL(1, *queue.front());
        CheckPops(1);
        CheckPops(2);
        CheckEmpty();
    }

    TEST(RingQueueTests, AClearedQueueIsEmptyAndHoldsAsManyAsANewOne)
    {
        //  Full with its oldest element in the middle of the ring.

        CheckPushes(0);
        CheckPops(0);

        for (uint32_t i = 1; i <= CAPACITY; i++)
        {
            CheckPushes(i);
        }

        queue.clear();
        CheckEmpty();

        for (uint32_t i = 10; i < 10 + CAPACITY; i++)
        {
            CheckPushes(i);
        }

        CHECK_EQUAL(static_cast<int>(Code::FULL), static_cast<int>(queue.push_back(99).result_code()));

        for (uint32_t i = 10; i < 10 + CAPACITY; i++)
        {
            CheckPops(i);
        }

        CheckEmpty();
    }

    TEST(RingQueueTests, ACapacityOfOneHoldsOne)
    {
        ring_queue<uint32_t, 1> one;

        for (uint32_t i = 0; i < 3; i++)
        {
            CHECK_TRUE(one.push_back(i).has_value());
            CHECK_EQUAL(static_cast<int>(Code::FULL), static_cast<int>(one.push_back(99).result_code()));
            CHECK_EQUAL(i, *one.front());
            CHECK_TRUE(one.pop_front().has_value());
            CHECK_TRUE(one.empty());
        }
    }

    TEST(RingQueueTests, EveryResultCodeHasItsName)
    {
        CHECK_TRUE(to_string(Code::SUCCESS) == minstd::string_view("success"));
        CHECK_TRUE(to_string(Code::FULL) == minstd::string_view("full"));
        CHECK_TRUE(to_string(Code::EMPTY) == minstd::string_view("empty"));
    }
} // namespace
