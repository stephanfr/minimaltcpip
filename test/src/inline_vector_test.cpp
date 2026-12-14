// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "inline_vector.h"

namespace
{
    using namespace minimaltcpip;

    using Vector = inline_vector<uint32_t, 3>;

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(InlineVectorTests)
    {
        Vector vector;

        void CheckHolds(uint32_t count)
        {
            uint32_t next = 0;

            for (const uint32_t value : vector)
            {
                CHECK_EQUAL(next, value);
                next++;
            }

            CHECK_EQUAL(count, next);
            CHECK_EQUAL(count, vector.size());
            CHECK_EQUAL(count == 0, vector.empty());
        }
    };
#pragma GCC diagnostic pop

    TEST(InlineVectorTests, KeepsWhatFitsInOrderAndDropsTheRest)
    {
        CheckHolds(0);

        for (uint32_t i = 0; i < Vector::CAPACITY + 2; i++)
        {
            vector.append(i);

            CheckHolds((i < Vector::CAPACITY) ? i + 1 : Vector::CAPACITY);
        }

        CHECK_EQUAL(Vector::CAPACITY - 1, vector.back());
    }

    TEST(InlineVectorTests, TruncateOnlyShortens)
    {
        vector.append(0);
        vector.append(1);

        vector.truncate(5);
        CheckHolds(2);

        vector.truncate(1);
        CheckHolds(1);

        vector.append(1);
        CheckHolds(2);

        vector.clear();
        CheckHolds(0);
    }
} // namespace
