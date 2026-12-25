// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "byte_ring.h"
#include "net_bytes.h"
#include "sized_buffers.h"
#include "thread_test_support.h"

//  A producer and a consumer racing on one ring.  Run under `make tsan` to have the races checked as well as the bytes.

namespace
{
    using namespace minimaltcpip;

    constexpr size_t ODD = 13;          //  not a power of two, so the indices wrap at twice it
    constexpr uint32_t STREAM = 200000;
    constexpr size_t MOST = 8;

    using ring_type = SizedByteRing<ODD>;

    uint8_t StreamByte(uint32_t position)
    {
        return static_cast<uint8_t>(position * 7 + (position >> 8));
    }

    //  Writes the stream in random pieces, some straight in, some past the end first and added after.

    class Producer
    {
    public:
        explicit Producer(ring_type &ring)
            : ring_(ring)
        {
        }

        void operator()()
        {
            Random random(0x2545F491);
            uint32_t written = 0;

            while (written < STREAM)
            {
                const uint32_t left = STREAM - written;
                const size_t wanted = 1 + (random.Next() % ((left < MOST) ? left : MOST));
                byte_buffer<MOST> piece;

                for (size_t i = 0; i < wanted; i++)
                {
                    piece.append(StreamByte(written + i));
                }

                if (random.Next() % 2)
                {
                    written += ring_.append(piece.view());
                }
                else
                {
                    const size_t split = wanted / 2;
                    const size_t later = ring_.put_past_end(split, piece.view().subview(split, wanted - split));
                    const size_t first = ring_.put_past_end(0, piece.view().first(split));

                    ring_.extend((first == split) ? split + later : first);
                    written += (first == split) ? split + later : first;
                }
            }
        }

    private:
        ring_type &ring_;
    };

    //  Reads the stream in random pieces, peeking before taking, and counts every byte out of place.

    class Consumer
    {
    public:
        Consumer(ring_type &ring, Failures &failures)
            : ring_(ring),
              failures_(failures)
        {
        }

        void operator()()
        {
            Random random(0x9E3779B9);
            uint32_t read = 0;

            while (read < STREAM)
            {
                const size_t offset = random.Next() % 3;
                byte_buffer<MOST> peeked;

                append_pieces(peeked, ring_.pieces(offset, 1 + (random.Next() % MOST)));

                for (size_t i = 0; i < peeked.length(); i++)
                {
                    if (peeked.view()[i] != StreamByte(read + offset + i))
                    {
                        failures_.Add();
                    }
                }

                const size_t taken = (peeked.length() > 0) ? offset + peeked.length() : 0;

                ring_.consume(taken);
                read += taken;
            }
        }

    private:
        ring_type &ring_;
        Failures &failures_;
    };

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(ByteRingStressTests)
    {};
#pragma GCC diagnostic pop

    TEST(ByteRingStressTests, AProducerAndAConsumerShareTheRingWithoutALock)
    {
        ring_type ring;
        Failures failures;
        Producer producer(ring);
        Consumer consumer(ring, failures);

        Thread producing(producer);
        Thread consuming(consumer);

        producing.Join();
        consuming.Join();

        CHECK_EQUAL(0U, failures.Count());
        CHECK_EQUAL(0U, ring.length());
    }

    //  The consumer seals the ring partway, as a shutdown does: the producer's appends stop at once, and what it was told
    //      went in is exactly what comes out.

    TEST(ByteRingStressTests, SealingRacesTheProducerWithoutLosingOrAddingAByte)
    {
        ring_type ring;
        uint32_t written = 0;
        uint32_t read = 0;
        Failures failures;

        auto produce = [&]()
        {
            Random random(0x1B873593);

            while (!ring.sealed())
            {
                byte_buffer<MOST> piece;
                const size_t wanted = 1 + (random.Next() % MOST);

                for (size_t i = 0; i < wanted; i++)
                {
                    piece.append(StreamByte(written + i));
                }

                written += ring.append(piece.view());
            }
        };

        auto consume = [&]()
        {
            while (!ring.sealed() || (ring.length() > 0))
            {
                byte_buffer<MOST> taken;

                append_pieces(taken, ring.pieces(0, MOST));

                for (size_t i = 0; i < taken.length(); i++)
                {
                    if (taken.view()[i] != StreamByte(read + i))
                    {
                        failures.Add();
                    }
                }

                ring.consume(taken.length());
                read += taken.length();

                if (read >= STREAM / 4)
                {
                    ring.seal();
                }
            }
        };

        Thread producing(produce);
        Thread consuming(consume);

        producing.Join();
        consuming.Join();

        CHECK_EQUAL(0U, failures.Count());
        CHECK_EQUAL(written, read);
        CHECK_TRUE(read >= STREAM / 4);
    }
} // namespace
