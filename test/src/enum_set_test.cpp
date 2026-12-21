// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <concepts>

#include "enum_set.h"

namespace
{
    using namespace minimaltcpip;

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(EnumSetTests)
    {};
#pragma GCC diagnostic pop

    enum class number : uint32_t
    {
    };

    using one_word = enum_set<number, uint32_t>;
    using two_words = enum_set<number, uint64_t, 2>;

    //  Only a set of one word is made of its bits or gives them, so none of another's are lost.

    template <typename Set>
    concept gives_bits = requires { Set::bit(number(0)); };

    static_assert(minstd::constructible_from<one_word, uint32_t> && !minstd::constructible_from<two_words, uint64_t>);
    static_assert(gives_bits<one_word> && !gives_bits<two_words>);
    static_assert((one_word::CAPACITY == 32) && (two_words::CAPACITY == 128));

    static_assert(two_words().empty() && two_words().add(number(64)).contains(number(64)));

    template <typename Set>
    void CheckEachValueIsItsOwn()
    {
        for (uint32_t added = 0; added < Set::CAPACITY; added++)
        {
            const Set set = Set().add(number(added));

            CHECK_FALSE(set.empty());

            for (uint32_t value = 0; value < Set::CAPACITY; value++)
            {
                CHECK_EQUAL(value == added, set.contains(number(value)));
                CHECK_EQUAL(value == added, set == Set().add(number(value)));
            }
        }

        CHECK_TRUE(Set().empty());
    }

    TEST(EnumSetTests, EachValueIsItsOwnInEveryWord)
    {
        CheckEachValueIsItsOwn<one_word>();
        CheckEachValueIsItsOwn<two_words>();
    }

    TEST(EnumSetTests, ForEachGivesTheValuesInOrderAcrossWords)
    {
        const minstd::array<uint32_t, 6> expected = {0, 5, 63, 64, 100, 127};
        const two_words set = two_words().add(number(100)).add(number(64)).add(number(5)).add(number(127)).add(number(0)).add(number(63)).add(number(5));
        size_t seen = 0;

        set.for_each([&](number value)
                     {
                         CHECK_TRUE(seen < expected.size());
                         CHECK_EQUAL(expected[seen], static_cast<uint32_t>(value));
                         seen++; });

        CHECK_EQUAL(expected.size(), seen);

        two_words().for_each([](number) { FAIL("an empty set has no values"); });
    }

    TEST(EnumSetTests, OneWordIsItsBits)
    {
        CHECK_EQUAL(0x80000001U, one_word::bit(number(0)) | one_word::bit(number(31)));
        CHECK_TRUE(one_word(0x80000001U) == one_word().add(number(0)).add(number(31)));
        CHECK_TRUE(one_word(0U).empty());
    }
} // namespace
