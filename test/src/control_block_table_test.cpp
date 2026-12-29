// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "control_block_table_test_access.h"
#include "control_block_table.h"

#include <stdint.h>

namespace
{
    using namespace minimaltcpip;

    constexpr size_t COUNT = 3;

    //  Not copyable, so the table must build it in its slot.

    class Block
    {
    public:
        Block(uint32_t first, uint32_t second)
            : sum_(first + second)
        {
            live_++;
        }

        ~Block()
        {
            live_--;
        }

        Block(const Block &) = delete;
        Block &operator=(const Block &) = delete;

        uint32_t sum_;

        static inline int32_t live_ = 0;
    };

    using Table = control_block_table<Block, control_block_kind::LOOKUP, COUNT>;
    using AllocateCode = Table::allocate_result_code;

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(ControlBlockTableTests)
    {
        Table table;

        control_block_id Allocated(uint32_t value)
        {
            const Table::allocate_result allocated = table.allocate(value, 0U);

            CHECK_TRUE(allocated.has_value());
            return *allocated;
        }
    };
#pragma GCC diagnostic pop

    TEST(ControlBlockTableTests, AllocatesEverySlotThenIsFull)
    {
        for (uint32_t i = 0; i < COUNT; i++)
        {
            const Table::allocate_result allocated = table.allocate(10U, i);

            CHECK_TRUE(allocated.has_value());
            CHECK_EQUAL(static_cast<int>(control_block_kind::LOOKUP), static_cast<int>(allocated->kind_));
            CHECK_EQUAL(i, allocated->slot_);
            CHECK_TRUE(allocated->generation_ != 0);
            CHECK_EQUAL(10 + i, table.find(*allocated)->sum_);
        }

        CHECK_EQUAL(static_cast<int>(AllocateCode::FULL), static_cast<int>(table.allocate(1U, 1U).result_code()));
    }

    TEST(ControlBlockTableTests, AnIdNamesNothingOnceReleasedEvenWithItsSlotReused)
    {
        const control_block_id first = Allocated(1);

        table.release(first);
        CHECK_FALSE(table.find(first).has_value());

        const control_block_id second = Allocated(2);

        CHECK_EQUAL(first.slot_, second.slot_);
        CHECK_FALSE(first == second);
        CHECK_FALSE(table.find(first).has_value());
        CHECK_EQUAL(2, table.find(second)->sum_);

        //  Releasing the old id again leaves its successor alone.

        table.release(first);
        CHECK_TRUE(table.find(second).has_value());
    }

    TEST(ControlBlockTableTests, OnlyTheIdIssuedIsFound)
    {
        const control_block_id issued = Allocated(1);
        const Table &read_only = table;

        control_block_id another_kind = issued;
        control_block_id past_the_end = issued;
        control_block_id free_slot = issued;
        control_block_id another_generation = issued;

        another_kind.kind_ = control_block_kind::ECHO;
        past_the_end.slot_ = COUNT;
        free_slot.slot_ = issued.slot_ + 1;
        another_generation.generation_++;

        for (const control_block_id &wrong : {control_block_id(), another_kind, past_the_end, free_slot, another_generation})
        {
            CHECK_FALSE(table.find(wrong).has_value());
            CHECK_FALSE(read_only.find(wrong).has_value());
            table.release(wrong);
        }

        CHECK_EQUAL(1, table.find(issued)->sum_);
        CHECK_EQUAL(1, read_only.find(issued)->sum_);
    }

    TEST(ControlBlockTableTests, AFreeSlotThatWasNeverUsedIsNotFoundByItsGeneration)
    {
        CHECK_FALSE(table.find({.kind_ = control_block_kind::LOOKUP, .slot_ = 0, .generation_ = 0}).has_value());
    }

    TEST(ControlBlockTableTests, PeekFreeIsWhatAllocateIssuesNext)
    {
        control_block_id last;

        for (uint32_t i = 0; i < COUNT; i++)
        {
            const minstd::optional<control_block_id> next = table.peek_free();

            CHECK_TRUE(next.has_value());
            CHECK_TRUE(*next == *table.peek_free());
            CHECK_FALSE(table.find(*next).has_value());

            last = Allocated(i);
            CHECK_TRUE(*next == last);
        }

        CHECK_FALSE(table.peek_free().has_value());

        table.release(last);
        CHECK_EQUAL(last.slot_, table.peek_free()->slot_);
        CHECK_FALSE(*table.peek_free() == last);
    }

    TEST(ControlBlockTableTests, GenerationsWrapPastZero)
    {
        control_block_table_test_access::set_generation(table, 0, UINT32_MAX);

        const control_block_id wrapped = Allocated(1);

        CHECK_EQUAL(0, wrapped.slot_);
        CHECK_EQUAL(1, wrapped.generation_);

        //  And when a slot is freed.

        control_block_table_test_access::set_generation(table, 0, UINT32_MAX);
        table.release({.kind_ = control_block_kind::LOOKUP, .slot_ = 0, .generation_ = UINT32_MAX});
        CHECK_EQUAL(2, table.peek_free()->generation_);
    }

    TEST(ControlBlockTableTests, ForEachVisitsOnlyWhatIsAllocatedInSlotOrder)
    {
        const control_block_id first = Allocated(1);
        const control_block_id second = Allocated(2);
        const control_block_id third = Allocated(3);
        const Table &read_only = table;

        table.release(second);

        uint32_t visits = 0;

        table.for_each([&](control_block_id which, Block &block)
                       {
                           CHECK_TRUE(which == ((visits == 0) ? first : third));
                           block.sum_ += 10;
                           visits++; });
        CHECK_EQUAL(2, visits);

        uint32_t sum = 0;

        read_only.for_each([&](control_block_id, const Block &block)
                           { sum += block.sum_; });
        CHECK_EQUAL(24, sum);
    }

    TEST(ControlBlockTableTests, ReleaseAndDestructionDestroyTheBlocks)
    {
        {
            Table scoped;
            const Table::allocate_result first = scoped.allocate(1U, 1U);

            CHECK_TRUE(scoped.allocate(1U, 1U).has_value());
            CHECK_EQUAL(2, Block::live_);
            scoped.release(*first);
            CHECK_EQUAL(1, Block::live_);
        }

        CHECK_EQUAL(0, Block::live_);
    }

    TEST(ControlBlockTableTests, EveryResultCodeHasItsName)
    {
        CHECK_TRUE(Table::to_string(AllocateCode::SUCCESS) == minstd::string_view("success"));
        CHECK_TRUE(Table::to_string(AllocateCode::FULL) == minstd::string_view("full"));
    }

    TEST(ControlBlockTableTests, AnotherTablesIdIsTakenOnlyIntoItsOwnFreeSlot)
    {
        const control_block_id which = {.kind_ = control_block_kind::LOOKUP, .slot_ = 1, .generation_ = 40};

        CHECK_TRUE(table.allocate_as(which, 3U, 4U).has_value());
        CHECK_EQUAL(7U, table.find(which)->sum_);
        CHECK_FALSE(table.allocate_as(which, 3U, 4U).has_value());
        CHECK_FALSE(table.allocate_as({.kind_ = control_block_kind::ECHO, .slot_ = 0, .generation_ = 40}, 3U, 4U).has_value());
        CHECK_FALSE(table.allocate_as({.kind_ = control_block_kind::LOOKUP, .slot_ = COUNT, .generation_ = 40}, 3U, 4U).has_value());
        CHECK_FALSE(table.allocate_as({.kind_ = control_block_kind::LOOKUP, .slot_ = 0, .generation_ = 0}, 3U, 4U).has_value());
        table.release(which);
        CHECK_FALSE(table.find(which).has_value());
    }
} // namespace
