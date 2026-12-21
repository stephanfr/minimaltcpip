// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "ipv4.h"
#include "stack_test_support.h"
#include "stack_time.h"
#include "tcp.h"
#include "tcp_isn_generator.h"

namespace
{
    using namespace minimaltcpip;

    const ipv4_address HOST(10, 0, 2, 15);
    const ipv4_address PEER(10, 0, 2, 2);
    const ipv4_endpoints HOST_TO_PEER = {.source_ = HOST, .destination_ = PEER};
    const ipv6_address HOST6(0x2001, 0xDB8, 0, 0, 0, 0, 0, 0x15);
    const ipv6_address PEER6(0x2001, 0xDB8, 1, 0, 0, 0, 0, 2);
    const ip_endpoints HOST6_TO_PEER6 = {.source_ = HOST6, .destination_ = PEER6};
    const tcp_ports PORTS = {.source_ = tcp_port(49152), .destination_ = tcp_port(80)};

    stack_time At(int64_t milliseconds_since_start)
    {
        return stack_time(milliseconds(milliseconds_since_start));
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(TcpIsnGeneratorTests)
    {};
#pragma GCC diagnostic pop

    //  Worked out by a separate implementation of ChaCha20, checked against RFC 8439 2.3.2: the key is the first numbers of
    //      secure_random's TCP generator, and the nonce the addresses, then the ports, in network byte order.

    TEST(TcpIsnGeneratorTests, MatchesRfc6528WithChaCha20)
    {
        const tcp_isn_generator generator(test_key());
        const tcp_isn_generator other_key(test_key(2));

        CHECK_EQUAL(0x1C2D40FDU, generator.initial_sequence(HOST_TO_PEER, PORTS, At(0)).value());
        CHECK_EQUAL(0x1C31118DU, generator.initial_sequence(HOST_TO_PEER, PORTS, At(1000)).value());
        CHECK_EQUAL(0x7420A974U, other_key.initial_sequence(HOST_TO_PEER, PORTS, At(0)).value());
    }

    //  From the same implementation.  The key is the generator's next numbers, and three blocks take 16 bytes each as their
    //      counter and nonce: the source, the destination, then the ports and zeros.  The first two give the next one's key.

    TEST(TcpIsnGeneratorTests, MatchesAChainOfThreeBlocksForIpv6)
    {
        const tcp_isn_generator generator(test_key());
        const tcp_isn_generator other_key(test_key(2));

        CHECK_EQUAL(0xECF9DFE5U, generator.initial_sequence(HOST6_TO_PEER6, PORTS, At(0)).value());
        CHECK_EQUAL(0xECFDB075U, generator.initial_sequence(HOST6_TO_PEER6, PORTS, At(1000)).value());
        CHECK_EQUAL(0x2338CB3EU, other_key.initial_sequence(HOST6_TO_PEER6, PORTS, At(0)).value());
    }

    TEST(TcpIsnGeneratorTests, TheSameKeyFourTupleAndTimeGiveTheSameNumber)
    {
        const tcp_isn_generator generator(test_key());
        const tcp_isn_generator same_key(test_key());

        const tcp_sequence first = generator.initial_sequence(HOST_TO_PEER, PORTS, At(5000));

        CHECK_TRUE(generator.initial_sequence(HOST_TO_PEER, PORTS, At(5000)) == first);
        CHECK_TRUE(same_key.initial_sequence(HOST_TO_PEER, PORTS, At(5000)) == first);
    }

    TEST(TcpIsnGeneratorTests, EachPartOfTheFourTupleAndTheKeyChangeTheNumber)
    {
        const tcp_isn_generator generator(test_key());
        const tcp_sequence base = generator.initial_sequence(HOST_TO_PEER, PORTS, At(0));
        const ipv4_address OTHER(10, 0, 2, 16);

        CHECK_TRUE(generator.initial_sequence({.source_ = OTHER, .destination_ = PEER}, PORTS, At(0)) != base);
        CHECK_TRUE(generator.initial_sequence({.source_ = HOST, .destination_ = OTHER}, PORTS, At(0)) != base);
        CHECK_TRUE(generator.initial_sequence(HOST_TO_PEER, {.source_ = tcp_port(49153), .destination_ = tcp_port(80)}, At(0)) != base);
        CHECK_TRUE(generator.initial_sequence(HOST_TO_PEER, {.source_ = tcp_port(49152), .destination_ = tcp_port(81)}, At(0)) != base);
        CHECK_TRUE(generator.initial_sequence({.source_ = PEER, .destination_ = HOST},
                                              {.source_ = tcp_port(80), .destination_ = tcp_port(49152)}, At(0)) != base);
        CHECK_TRUE(tcp_isn_generator(test_key(2)).initial_sequence(HOST_TO_PEER, PORTS, At(0)) != base);
    }

    TEST(TcpIsnGeneratorTests, EachPartOfAnIpv6FourTupleChangesTheNumber)
    {
        const tcp_isn_generator generator(test_key());
        const tcp_sequence base = generator.initial_sequence(HOST6_TO_PEER6, PORTS, At(0));

        //  In an address's first bytes, which go into the counter, and in its last.

        const ipv6_address other_network(0x2002, 0xDB8, 0, 0, 0, 0, 0, 0x15);
        const ipv6_address other_host(0x2001, 0xDB8, 0, 0, 0, 0, 0, 0x16);

        CHECK_TRUE(generator.initial_sequence({.source_ = other_network, .destination_ = PEER6}, PORTS, At(0)) != base);
        CHECK_TRUE(generator.initial_sequence({.source_ = other_host, .destination_ = PEER6}, PORTS, At(0)) != base);
        CHECK_TRUE(generator.initial_sequence({.source_ = HOST6, .destination_ = other_network}, PORTS, At(0)) != base);
        CHECK_TRUE(generator.initial_sequence({.source_ = HOST6, .destination_ = other_host}, PORTS, At(0)) != base);
        CHECK_TRUE(generator.initial_sequence({.source_ = PEER6, .destination_ = HOST6}, PORTS, At(0)) != base);
        CHECK_TRUE(generator.initial_sequence(HOST6_TO_PEER6, {.source_ = tcp_port(49153), .destination_ = tcp_port(80)}, At(0)) != base);
        CHECK_TRUE(generator.initial_sequence(HOST6_TO_PEER6, {.source_ = tcp_port(49152), .destination_ = tcp_port(81)}, At(0)) != base);
    }

    TEST(TcpIsnGeneratorTests, GrowsBy250AMillisecondAcrossTheWrap)
    {
        //  250 ticks a millisecond pass 2^32 after 17,179,869.184 ms, about 4.8 hours.

        const tcp_isn_generator generator(test_key());
        const tcp_sequence start = generator.initial_sequence(HOST_TO_PEER, PORTS, At(0));

        for (const int64_t later : {1LL, 999LL, 1000LL, 60000LL, 17179869LL, 17179870LL, 100000000LL})
        {
            const tcp_sequence number = generator.initial_sequence(HOST_TO_PEER, PORTS, At(later));

            CHECK_EQUAL(static_cast<uint32_t>(later * 250), number - start);
        }

        CHECK_TRUE(generator.initial_sequence(HOST_TO_PEER, PORTS, At(17179870)) >
                   generator.initial_sequence(HOST_TO_PEER, PORTS, At(17179869)));
    }
} // namespace
