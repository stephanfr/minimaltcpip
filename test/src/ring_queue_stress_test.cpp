// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "latest_value.h"
#include "ring_queue.h"
#include "thread_test_support.h"

#include <array>

//  A producer and a consumer racing on a ring_queue, and on a latest_value: what a UDP socket's receiver races the stack
//      on.  Run under `make tsan` to have the races checked as well as the values.

namespace
{
    using namespace minimaltcpip;

    constexpr size_t ODD = 3;           //  not a power of two, so the indices wrap at twice it
    constexpr uint32_t ELEMENTS = 200000;
    constexpr size_t WORDS = 16;

    //  Every word follows from the first, so a torn element shows.

    struct element
    {
        minstd::array<uint32_t, WORDS> words_ = {};

        static element numbered(uint32_t number)
        {
            element made;

            for (size_t i = 0; i < WORDS; i++)
            {
                made.words_[i] = number * 31 + static_cast<uint32_t>(i);
            }

            return made;
        }

        bool whole() const
        {
            for (size_t i = 0; i < WORDS; i++)
            {
                if (words_[i] != words_[0] + i)
                {
                    return false;
                }
            }

            return true;
        }

        uint32_t number() const
        {
            return words_[0] / 31;
        }
    };

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(RingQueueStressTests)
    {};
#pragma GCC diagnostic pop

    //  Some elements filled in place, as a socket's datagrams are, and every one comes out whole and in order.

    TEST(RingQueueStressTests, AProducerAndAConsumerShareTheQueueWithoutALock)
    {
        ring_queue<element, ODD> queue;
        Failures failures;
        uint32_t taken = 0;

        auto produce = [&]()
        {
            for (uint32_t added = 0; added < ELEMENTS;)
            {
                if ((added % 2) == 0)
                {
                    added += queue.push_back(element::numbered(added)).has_value() ? 1 : 0;
                }
                else if (const ring_queue<element, ODD>::claim_result claimed = queue.claim_back())
                {
                    *claimed = element::numbered(added);
                    added += queue.commit_back().has_value() ? 1 : 0;
                }
            }
        };

        auto consume = [&]()
        {
            while (taken < ELEMENTS)
            {
                const ring_queue<element, ODD>::front_result oldest = queue.front();

                if (!oldest)
                {
                    continue;
                }

                if (!oldest->whole() || (oldest->number() != taken))
                {
                    failures.Add();
                }

                if (!queue.pop_front())
                {
                    failures.Add();
                }

                taken++;
            }
        };

        Thread producing(produce);
        Thread consuming(consume);

        producing.Join();
        consuming.Join();

        CHECK_EQUAL(0U, failures.Count());
        CHECK_EQUAL(ELEMENTS, taken);
        CHECK_TRUE(queue.empty());
    }

    //  The consumer takes whatever is latest: always whole, never older than what it took before, never twice, and
    //      the last value put once the producer is done.

    TEST(RingQueueStressTests, ALatestValueIsTakenWholeAndNeverGoesBack)
    {
        latest_value<element> latest;
        Failures failures;
        Flag done;
        uint32_t taken = 0;
        uint32_t last = 0;

        auto produce = [&]()
        {
            for (uint32_t number = 1; number <= ELEMENTS; number++)
            {
                latest.put(element::numbered(number));
            }

            done.Set();
        };

        auto consume = [&]()
        {
            for (bool finishing = false;;)
            {
                const bool finished = finishing;

                finishing = done.IsSet();

                if (const minstd::optional<element> value = latest.take())
                {
                    if (!value->whole() || (value->number() <= last))
                    {
                        failures.Add();
                    }

                    last = value->number();
                    taken++;
                }
                else if (finished)
                {
                    return;
                }
            }
        };

        Thread producing(produce);
        Thread consuming(consume);

        producing.Join();
        consuming.Join();

        CHECK_EQUAL(0U, failures.Count());
        CHECK_EQUAL(ELEMENTS, last);
        CHECK_TRUE(taken > 0);
    }
} // namespace
