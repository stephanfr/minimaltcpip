// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "stable_address.h"

#include <stddef.h>
#include <stdint.h>

namespace
{
    using namespace minimaltcpip;

    const ipv6_address LINK(0xFE80, 0, 0, 0, 0, 0, 0, 0);
    const ipv6_address NETWORK(0x2001, 0xDB8, 1, 0, 0, 0, 0, 0);
    const mac_address MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x01);

    //  1, 2, 3 ... 32.

    stack_key::bytes_type Secret()
    {
        stack_key::bytes_type secret{};

        for (size_t i = 0; i < secret.size(); i++)
        {
            secret[i] = static_cast<uint8_t>(i + 1);
        }

        return secret;
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(StableAddressTests)
    {};
#pragma GCC diagnostic pop

    //  As another program works them out, whose ChaCha20 gives RFC 8439's answers.

    TEST(StableAddressTests, MatchesAnotherImplementation)
    {
        CHECK_TRUE(stable_address_for(Secret(), {.network_ = LINK, .hardware_ = MAC}) == ipv6_address(0xFE80, 0, 0, 0, 0x7458, 0x4362, 0x2BC6, 0x099C));
        CHECK_TRUE(stable_address_for(Secret(), {.network_ = NETWORK, .hardware_ = MAC}) == ipv6_address(0x2001, 0xDB8, 1, 0, 0x9F76, 0x20C8, 0xDD99, 0x5A7D));
        CHECK_TRUE(stable_address_for(Secret(), {.network_ = NETWORK, .hardware_ = MAC, .conflicts_ = 1}) == ipv6_address(0x2001, 0xDB8, 1, 0, 0x980C, 0x370D, 0xB306, 0x04E4));
    }

    TEST(StableAddressTests, OnlyTheFirst64BitsOfTheNetworkCount)
    {
        const ipv6_address within(0x2001, 0xDB8, 1, 0, 9, 9, 9, 9);

        CHECK_TRUE(stable_address_for(Secret(), {.network_ = within, .hardware_ = MAC}) == stable_address_for(Secret(), {.network_ = NETWORK, .hardware_ = MAC}));
    }

    TEST(StableAddressTests, AnotherInterfaceOrSecretGivesAnotherIdentifier)
    {
        const ipv6_address ours = stable_address_for(Secret(), {.network_ = NETWORK, .hardware_ = MAC});
        stack_key::bytes_type other_secret = Secret();

        other_secret[31] ^= 1;

        const ipv6_address by_hardware = stable_address_for(Secret(), {.network_ = NETWORK, .hardware_ = mac_address(0x02, 0x54, 0x4E, 0x00, 0x00, 0x02)});
        const ipv6_address by_secret = stable_address_for(other_secret, {.network_ = NETWORK, .hardware_ = MAC});

        CHECK_TRUE(by_hardware.in_prefix(NETWORK, 64) && by_secret.in_prefix(NETWORK, 64));
        CHECK_FALSE((by_hardware == ours) || (by_secret == ours) || (by_hardware == by_secret));
    }
} // namespace
