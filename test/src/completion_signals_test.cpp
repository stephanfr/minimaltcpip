// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "completion_signals.h"

namespace
{
    using namespace minimaltcpip;

    constexpr uint32_t OWNERS = 8;
    constexpr uint32_t FIRST = 3;           //  a generation
    constexpr uint32_t SECOND = 4;

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(CompletionEventsTests)
    {};

    TEST_GROUP(CompletionSignalsTests)
    {
        completion_signals<OWNERS> signals;
    };
#pragma GCC diagnostic pop

    TEST(CompletionEventsTests, AddedEventsAreContainedAndOthersAreNot)
    {
        completion_events events;

        CHECK_TRUE(events.empty());

        events.add(completion_event::RECEIVED).add(completion_event::ACCEPTABLE);

        CHECK_FALSE(events.empty());
        CHECK_TRUE(events.contains(completion_event::RECEIVED));
        CHECK_TRUE(events.contains(completion_event::ACCEPTABLE));
        CHECK_FALSE(events.contains(completion_event::SETTLED));
        CHECK_FALSE(events.contains(completion_event::SENDABLE));
    }

    TEST(CompletionSignalsTests, NothingIsSignalledAtFirst)
    {
        for (uint32_t index = 0; index < OWNERS; index++)
        {
            CHECK_EQUAL(0, signals.sequence(index));
            CHECK_TRUE(signals.take_events(index, FIRST).empty());
        }

        CHECK_TRUE(signals.take_signalled().empty());
    }

    TEST(CompletionSignalsTests, ASignalAdvancesOnlyItsSlotsSequence)
    {
        signals.signal(2, FIRST, completion_event::RECEIVED);
        signals.signal(2, FIRST, completion_event::RECEIVED);

        CHECK_EQUAL(2, signals.sequence(2));
        CHECK_EQUAL(0, signals.sequence(1));
        CHECK_EQUAL(0, signals.sequence(3));
    }

    TEST(CompletionSignalsTests, RepeatedEventsCollapseAndATakeEmptiesTheSlot)
    {
        signals.signal(5, FIRST, completion_event::RECEIVED);
        signals.signal(5, FIRST, completion_event::SENDABLE);
        signals.signal(5, FIRST, completion_event::RECEIVED);

        const completion_events taken = signals.take_events(5, FIRST);

        CHECK_TRUE(taken == completion_events().add(completion_event::RECEIVED).add(completion_event::SENDABLE));
        CHECK_TRUE(signals.take_events(5, FIRST).empty());
        CHECK_EQUAL(3, signals.sequence(5));
    }

    TEST(CompletionSignalsTests, AnOwnerTakesOnlyItsOwnGenerationsEvents)
    {
        signals.signal(1, FIRST, completion_event::SETTLED);

        CHECK_TRUE(signals.take_events(1, SECOND).empty());

        signals.signal(1, SECOND, completion_event::CONNECTED);

        CHECK_TRUE(signals.take_events(1, FIRST).empty());
        CHECK_TRUE(signals.take_events(1, SECOND) == completion_events().add(completion_event::CONNECTED));
    }

    TEST(CompletionSignalsTests, TakeSignalledNamesEachSignalledSlotOnce)
    {
        signals.signal(0, FIRST, completion_event::RECEIVED);
        signals.signal(6, FIRST, completion_event::SETTLED);
        signals.signal(6, FIRST, completion_event::RECEIVED);

        const signalled_owners signalled = signals.take_signalled();
        uint32_t named = 0;

        CHECK_TRUE(signalled.contains(0));
        CHECK_TRUE(signalled.contains(6));
        CHECK_FALSE(signalled.contains(3));

        signalled.for_each([&](uint32_t) { named++; });

        CHECK_EQUAL(2, named);
        CHECK_TRUE(signals.take_signalled().empty());
    }

    TEST(CompletionSignalsTests, SlotsInEitherWordOfTheMaskAreNamed)
    {
        completion_signals<64> wide;

        wide.signal(31, FIRST, completion_event::RECEIVED);
        wide.signal(32, FIRST, completion_event::RECEIVED);
        wide.signal(63, FIRST, completion_event::RECEIVED);

        const signalled_owners signalled = wide.take_signalled();
        uint32_t named = 0;

        CHECK_TRUE(signalled.contains(31));
        CHECK_TRUE(signalled.contains(32));
        CHECK_TRUE(signalled.contains(63));

        signalled.for_each([&](uint32_t) { named++; });

        CHECK_EQUAL(3, named);
        CHECK_TRUE(wide.take_signalled().empty());
    }

    //  A slot keeps 24 bits of the generation, so generations 2^24 apart look alike.

    TEST(CompletionSignalsTests, OnlyTheGenerationsLow24BitsAreCompared)
    {
        signals.signal(1, FIRST + (1U << 24), completion_event::RECEIVED);

        CHECK_TRUE(signals.take_events(1, FIRST).contains(completion_event::RECEIVED));

        signals.signal(1, FIRST + (1U << 23), completion_event::RECEIVED);

        CHECK_TRUE(signals.take_events(1, FIRST).empty());
    }

    TEST(CompletionSignalsTests, AnIndexPastTheOwnersIsIgnored)
    {
        signals.signal(OWNERS, FIRST, completion_event::RECEIVED);

        CHECK_EQUAL(0, signals.sequence(OWNERS));
        CHECK_TRUE(signals.take_events(OWNERS, FIRST).empty());
        CHECK_TRUE(signals.take_signalled().empty());
        CHECK_FALSE(signalled_owners(~0ULL).contains(64));

        signals.publish(OWNERS, FIRST, 3);
        CHECK_EQUAL(0, signals.published(OWNERS, FIRST));
    }

    TEST(CompletionSignalsTests, APublishedStateIsReadByItsGenerationOnly)
    {
        CHECK_EQUAL(0, signals.published(1, FIRST));

        signals.publish(1, FIRST, 3);
        signals.publish(2, FIRST, completion_signals<OWNERS>::MAX_STATE);

        CHECK_EQUAL(3, signals.published(1, FIRST));
        CHECK_EQUAL(completion_signals<OWNERS>::MAX_STATE, signals.published(2, FIRST));
        CHECK_EQUAL(0, signals.published(1, FIRST + 1));
        CHECK_EQUAL(0, signals.sequence(1));
        CHECK_TRUE(signals.take_signalled().empty());

        signals.publish(1, FIRST + 1, 5);

        CHECK_EQUAL(0, signals.published(1, FIRST));
        CHECK_EQUAL(5, signals.published(1, FIRST + 1));
    }
}
