// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "latest_value.h"

#include <stdint.h>

namespace
{
    using namespace minimaltcpip;

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(LatestValueTests)
    {
        latest_value<uint32_t> latest;
    };
#pragma GCC diagnostic pop

    TEST(LatestValueTests, StartsWithNothingToTake)
    {
        CHECK_FALSE(latest.take().has_value());
        CHECK_FALSE(latest.take().has_value());
    }

    TEST(LatestValueTests, AValuePutIsTakenOnce)
    {
        latest.put(7);

        const minstd::optional<uint32_t> taken = latest.take();

        CHECK_TRUE(taken.has_value());
        CHECK_EQUAL(7U, *taken);
        CHECK_FALSE(latest.take().has_value());
    }

    TEST(LatestValueTests, APutReplacesAValueNotYetTaken)
    {
        latest.put(1);
        latest.put(2);
        latest.put(3);

        CHECK_EQUAL(3U, *latest.take());
        CHECK_FALSE(latest.take().has_value());
    }

    //  The slots rotate through every pattern of puts and takes, and the latest value always comes out.

    TEST(LatestValueTests, EveryMixOfPutsAndTakesGivesTheLatest)
    {
        uint32_t next = 1;

        for (uint32_t round = 0; round < 64; round++)
        {
            const uint32_t puts = 1 + (round % 4);

            for (uint32_t i = 0; i < puts; i++)
            {
                latest.put(next++);
            }

            CHECK_EQUAL(next - 1, *latest.take());
            CHECK_FALSE(latest.take().has_value());
        }
    }
} // namespace
