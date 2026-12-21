// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "expiring_entries.h"

namespace
{
    using namespace minimaltcpip;

    struct Entry
    {
        uint32_t key_ = 0;
        uint32_t value_ = 0;
        stack_time expires_;
    };

    stack_time At(int64_t ms)
    {
        return stack_time(milliseconds(ms));
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(ExpiringEntriesTests)
    {
        expiring_entries<Entry, 3> entries;

        void Put(uint32_t key, uint32_t value, int64_t expires)
        {
            entries.replace([&](const Entry &held)
                            { return held.key_ == key; },
                            {.key_ = key, .value_ = value, .expires_ = At(expires)});
        }

        //  0 when there is none.

        uint32_t ValueOf(uint32_t key)
        {
            const auto found = entries.find([&](const Entry &held)
                                            { return held.key_ == key; });

            return found ? found->value_ : 0;
        }
    };
#pragma GCC diagnostic pop

    TEST(ExpiringEntriesTests, AFreePlaceIsTakenBeforeAnyEntryIsLost)
    {
        Put(1, 10, 300);
        Put(2, 20, 100);
        entries.forget([](const Entry &held)
                       { return held.key_ == 1; });
        Put(3, 30, 200);
        Put(4, 40, 400);

        CHECK_EQUAL(3, entries.size());
        CHECK_EQUAL(0, ValueOf(1));
        CHECK_EQUAL(20, ValueOf(2));
        CHECK_EQUAL(30, ValueOf(3));
        CHECK_EQUAL(40, ValueOf(4));
    }

    TEST(ExpiringEntriesTests, EachEntryIsVisitedOnce)
    {
        uint32_t visited = 0;
        uint32_t keys = 0;

        const auto visit = [&](const Entry &held)
        {
            visited++;
            keys += held.key_;
        };

        entries.for_each(visit);
        CHECK_EQUAL(0U, visited);

        Put(1, 10, 300);
        Put(20, 20, 100);
        entries.forget([](const Entry &held)
                       { return held.key_ == 1; });
        Put(300, 30, 200);
        Put(4000, 40, 200);
        entries.for_each(visit);

        CHECK_EQUAL(3U, visited);
        CHECK_EQUAL(4320U, keys);
    }

    TEST(ExpiringEntriesTests, WhenFullTheEntryThatMatchesGoesElseTheFirstToExpire)
    {
        Put(1, 10, 300);
        Put(2, 20, 100);
        Put(3, 30, 200);

        Put(1, 11, 350);
        CHECK_EQUAL(11, ValueOf(1));
        CHECK_EQUAL(20, ValueOf(2));

        Put(4, 40, 400);
        CHECK_EQUAL(0, ValueOf(2));
        CHECK_EQUAL(3, entries.size());
        CHECK_TRUE(entries.next_deadline() == At(200));
    }

    TEST(ExpiringEntriesTests, AnEntryPastItsTimeStaysUntilPolled)
    {
        CHECK_TRUE(entries.next_deadline() == NO_DEADLINE);

        Put(1, 10, 100);
        Put(2, 20, 200);

        entries.poll(At(99));
        CHECK_EQUAL(10, ValueOf(1));

        entries.poll(At(100));
        CHECK_EQUAL(0, ValueOf(1));
        CHECK_EQUAL(20, ValueOf(2));
        CHECK_TRUE(entries.next_deadline() == At(200));
    }
} // namespace
