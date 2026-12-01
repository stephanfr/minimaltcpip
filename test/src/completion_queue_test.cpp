// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "completion_queue.h"

#include <stdint.h>

namespace
{
    using namespace minimaltcpip;

    constexpr size_t CAPACITY = 3;

    using Queue = completion_queue<CAPACITY>;
    using TakeCode = Queue::take_result_code;

    completion Settled(uint32_t slot)
    {
        return {.which_ = {.kind_ = control_block_kind::ECHO, .slot_ = slot, .generation_ = 1}, .event_ = completion_event::SETTLED};
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(CompletionQueueTests)
    {
        Queue queue;

        void CheckTakes(uint32_t slot)
        {
            const Queue::take_result taken = queue.take();

            CHECK_TRUE(taken.has_value());
            CHECK_TRUE(*taken == Settled(slot));
        }

        void CheckFails(TakeCode code)
        {
            CHECK_EQUAL(static_cast<int>(code), static_cast<int>(queue.take().result_code()));
        }
    };
#pragma GCC diagnostic pop

    TEST(CompletionQueueTests, TakesInTheOrderPushed)
    {
        //  More than CAPACITY in all, so the ring wraps.

        for (uint32_t i = 0; i < 3 * CAPACITY; i += 2)
        {
            queue.push(Settled(i));
            queue.push(Settled(i + 1));
            CHECK_FALSE(queue.empty());
            CheckTakes(i);
            CheckTakes(i + 1);
            CHECK_TRUE(queue.empty());
        }
    }

    TEST(CompletionQueueTests, KeepsTheWholeCompletion)
    {
        const completion error = {.which_ = {.kind_ = control_block_kind::UDP_SOCKET, .slot_ = 2, .generation_ = 7},
                                  .event_ = completion_event::ERROR_REPORTED};

        queue.push(error);

        const Queue::take_result taken = queue.take();

        CHECK_TRUE(taken.has_value());
        CHECK_TRUE(*taken == error);
    }

    TEST(CompletionQueueTests, EmptyHasNothingToTake)
    {
        CHECK_TRUE(queue.empty());
        CheckFails(TakeCode::EMPTY);
        CheckFails(TakeCode::EMPTY);
    }

    TEST(CompletionQueueTests, AnOverflowIsReportedOnceThenWhatSurvived)
    {
        for (uint32_t i = 0; i < CAPACITY + 2; i++)
        {
            queue.push(Settled(i));
        }

        CheckFails(TakeCode::OVERFLOWED);

        for (uint32_t i = 0; i < CAPACITY; i++)
        {
            CheckTakes(i);
        }

        CheckFails(TakeCode::EMPTY);
    }

    TEST(CompletionQueueTests, APushAfterAnOverflowIsKept)
    {
        for (uint32_t i = 0; i < CAPACITY + 1; i++)
        {
            queue.push(Settled(i));
        }

        CheckFails(TakeCode::OVERFLOWED);
        CheckTakes(0);
        queue.push(Settled(50));
        CheckTakes(1);
        CheckTakes(2);
        CheckTakes(50);
        CHECK_TRUE(queue.empty());
    }

    TEST(CompletionQueueTests, EveryResultCodeHasItsName)
    {
        CHECK_TRUE(Queue::to_string(TakeCode::SUCCESS) == minstd::string_view("success"));
        CHECK_TRUE(Queue::to_string(TakeCode::EMPTY) == minstd::string_view("empty"));
        CHECK_TRUE(Queue::to_string(TakeCode::OVERFLOWED) == minstd::string_view("overflowed"));
    }
} // namespace
