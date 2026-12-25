// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include <array>

#include "chacha20.h"
#include "secure_random.h"
#include "stack_key.h"
#include "stack_test_support.h"

namespace
{
    using namespace minimaltcpip;

    using Purpose = secure_random::purpose;

    const mac_address FIRST_MAC(0x02, 0, 0, 0, 0, 0x01);
    const mac_address SECOND_MAC(0x02, 0, 0, 0, 0, 0x02);

    //  'count' numbers from each, none of them the same.

    void CheckUnrelated(secure_random first, secure_random second, uint32_t count = 16)
    {
        for (uint32_t i = 0; i < count; i++)
        {
            CHECK_TRUE(first() != second());
        }
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(StackKeyTests)
    {};

    TEST_GROUP(ChaCha20Tests)
    {};

    TEST_GROUP(SecureRandomTests)
    {};
#pragma GCC diagnostic pop

    TEST(StackKeyTests, OnlyTheRightLengthAndNotAllZeroIsAKey)
    {
        minstd::array<uint8_t, stack_key::LENGTH + 1> bytes{};

        CHECK_PARSE_ERROR(stack_key::parse_result_code::WRONG_LENGTH, stack_key::from_bytes(byte_view()));
        CHECK_PARSE_ERROR(stack_key::parse_result_code::ALL_ZERO, stack_key::from_bytes(byte_view(bytes, stack_key::LENGTH)));

        //  Even one bit, at either end, is enough.

        for (const size_t at : {size_t(0), stack_key::LENGTH - 1})
        {
            bytes = {};
            bytes[at] = 1;

            CHECK_PARSE_ERROR(stack_key::parse_result_code::WRONG_LENGTH, stack_key::from_bytes(byte_view(bytes, stack_key::LENGTH - 1)));
            CHECK_PARSE_ERROR(stack_key::parse_result_code::WRONG_LENGTH, stack_key::from_bytes(byte_view(bytes)));

            const stack_key::parse_result key = stack_key::from_bytes(byte_view(bytes, stack_key::LENGTH));

            CHECK_TRUE(key.has_value());
            CHECK_TRUE(equal_bytes(byte_view(key->bytes()), byte_view(bytes, stack_key::LENGTH)));
        }
    }

    TEST(ChaCha20Tests, MatchesRfc8439)
    {
        //  2.3.2.

        chacha20_input input{.counter_ = 1, .nonce_ = {0, 0, 0, 0x09, 0, 0, 0, 0x4A, 0, 0, 0, 0}};

        for (size_t i = 0; i < input.key_.size(); i++)
        {
            input.key_[i] = static_cast<uint8_t>(i);
        }

        const chacha20_output example = {0x10, 0xF1, 0xE7, 0xE4, 0xD1, 0x3B, 0x59, 0x15, 0x50, 0x0F, 0xDD, 0x1F, 0xA3, 0x20, 0x71, 0xC4,
                                         0xC7, 0xD1, 0xF4, 0xC7, 0x33, 0xC0, 0x68, 0x03, 0x04, 0x22, 0xAA, 0x9A, 0xC3, 0xD4, 0x6C, 0x4E,
                                         0xD2, 0x82, 0x64, 0x46, 0x07, 0x9F, 0xAA, 0x09, 0x14, 0xC2, 0xD7, 0x05, 0xD9, 0x8B, 0x02, 0xA2,
                                         0xB5, 0x12, 0x9C, 0xD1, 0xDE, 0x16, 0x4E, 0xB9, 0xCB, 0xD0, 0x83, 0xE8, 0xA2, 0x50, 0x3C, 0x4E};

        CHECK_TRUE(equal_bytes(byte_view(chacha20_block(input)), byte_view(example)));

        //  A.1, test vector 1: all zeros.

        const chacha20_output zeros = {0x76, 0xB8, 0xE0, 0xAD, 0xA0, 0xF1, 0x3D, 0x90, 0x40, 0x5D, 0x6A, 0xE5, 0x53, 0x86, 0xBD, 0x28,
                                       0xBD, 0xD2, 0x19, 0xB8, 0xA0, 0x8D, 0xED, 0x1A, 0xA8, 0x36, 0xEF, 0xCC, 0x8B, 0x77, 0x0D, 0xC7,
                                       0xDA, 0x41, 0x59, 0x7C, 0x51, 0x57, 0x48, 0x8D, 0x77, 0x24, 0xE0, 0x3F, 0xB8, 0xD8, 0x4A, 0x37,
                                       0x6A, 0x43, 0xB8, 0xF4, 0x15, 0x18, 0xA1, 0x1C, 0xC3, 0x87, 0xB6, 0x69, 0xB2, 0xEE, 0x65, 0x86};

        CHECK_TRUE(equal_bytes(byte_view(chacha20_block(chacha20_input())), byte_view(zeros)));
    }

    //  Worked out by a separate implementation: the first 32 bytes of each block are the next key, and the rest the
    //      numbers.

    TEST(SecureRandomTests, EachBlockGivesTheNextKeyThenItsNumbers)
    {
        secure_random random(test_key(), Purpose::DNS);
        minstd::array<uint64_t, 9> numbers{};

        for (uint64_t &number : numbers)
        {
            number = random();
        }

        CHECK_EQUAL(0x2D913CA221D127AEULL, numbers[0]);
        CHECK_EQUAL(0x3A7EE16894CFD8F0ULL, numbers[3]);
        CHECK_EQUAL(0x3DD1858147598F4EULL, numbers[4]);
        CHECK_EQUAL(0xF8853FDA3DAF94C5ULL, numbers[8]);
    }

    TEST(SecureRandomTests, KeysPurposesForksAndHardwareEachMakeAnUnrelatedGenerator)
    {
        secure_random parent(test_key(), Purpose::LOCAL_NETWORK);
        secure_random same(test_key(), Purpose::LOCAL_NETWORK);

        CheckUnrelated(parent, secure_random(test_key(), Purpose::DNS));
        CheckUnrelated(parent, secure_random(test_key(), Purpose::TCP));
        CheckUnrelated(parent, secure_random(test_key(2), Purpose::LOCAL_NETWORK));

        //  Two devices with the same key, forking alike.

        const secure_random fork = parent.fork(FIRST_MAC);

        CheckUnrelated(fork, same.fork(SECOND_MAC));
        CheckUnrelated(fork, parent.fork(FIRST_MAC));
        CheckUnrelated(fork, parent);
    }
} // namespace
