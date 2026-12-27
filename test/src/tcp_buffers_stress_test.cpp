// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "net_bytes.h"
#include "tcp_buffers.h"

#include "sized_buffers.h"
#include "thread_test_support.h"

#include <sched.h>

//  A reader racing the stack over a receive buffer.  Run it under `make tsan` to have the races checked as well.

namespace
{
    using namespace minimaltcpip;

    uint32_t Load(const uint32_t &count)
    {
        return __atomic_load_n(&count, __ATOMIC_SEQ_CST);
    }

    void Add(uint32_t &count, uint32_t more)
    {
        __atomic_fetch_add(&count, more, __ATOMIC_SEQ_CST);
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(TcpReceiveBufferStressTests)
    {};
#pragma GCC diagnostic pop

    //  The stack writes a byte at a time and signals a waiting reader, as network_stack::tell_owner() does.  Few are
    //      left unread, so the buffer is nearly always about to be empty.  A wake-up is lost when a read finds nothing,
    //      the stack is done with a byte that is there, and it hasn't signalled since before the read.

    TEST(TcpReceiveBufferStressTests, AReadThatFindsNothingIsAlwaysToldOfWhatComes)
    {
        constexpr uint32_t BYTES = 1000000;
        constexpr uint32_t MOST_UNREAD = 2;

        SizedReceiveBuffer<64> buffer;
        uint32_t signals = 0;
        uint32_t handled = 0;           //  bytes written, and signalled if the reader was waiting
        uint32_t taken = 0;

        auto stack = [&]()
        {
            Random random(1);

            for (uint32_t sent = 0; sent < BYTES; sent++)
            {
                while ((sent - Load(taken)) >= MOST_UNREAD)
                {
                    sched_yield();
                }

                for (uint32_t pause = random.Next() % 64; pause > 0; pause--)
                {
                    __asm__ volatile("");
                }

                byte_buffer<1> byte;

                byte.append(static_cast<uint8_t>(sent % 251));
                (void)buffer.write(byte.view());

                if ((buffer.length() > 0) && buffer.take_reader_waiting())
                {
                    Add(signals, 1);
                }

                Add(handled, 1);
            }
        };

        Thread thread(stack);
        uint32_t lost = 0;
        uint32_t misplaced = 0;

        while (taken < BYTES)
        {
            const uint32_t seen = Load(signals);
            const byte_view bytes = buffer.read();

            for (size_t i = 0; i < bytes.length(); i++)
            {
                misplaced += (bytes[i] != ((taken + i) % 251)) ? 1 : 0;
            }

            if (!bytes.empty())
            {
                Add(taken, static_cast<uint32_t>(bytes.length()));
                continue;
            }

            while (Load(signals) == seen)
            {
                //  In this order, as the stack signals before it counts the byte as handled.

                if ((Load(handled) > taken) && (Load(signals) == seen))
                {
                    lost++;
                    break;
                }

                sched_yield();
            }
        }

        thread.Join();

        CHECK_EQUAL(0U, lost);
        CHECK_EQUAL(0U, misplaced);
    }
} // namespace
