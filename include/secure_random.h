// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>

#include "chacha20.h"
#include "mac_address.h"
#include "stack_key.h"

namespace minimaltcpip
{
    //  Random numbers that can't be predicted from any others it gave, or from another generator's.  Single-threaded.
    //
    //      Each ChaCha20 block gives the next key as well as the numbers, and each number is erased as it is given, so
    //      what is in memory doesn't show the numbers given before.  The same key and calls give the same numbers.

    class secure_random
    {
    public:
        //  Generators of one key with different purposes are unrelated.

        enum class purpose : uint32_t
        {
            DNS = 1,
            LOCAL_NETWORK,          //  DHCP and address checks, whose numbers everyone on the network sees
            TCP,                    //  the key of initial sequence numbers
        };

        secure_random( const stack_key &key, purpose use ) noexcept;

        //  An unrelated generator, another each time.  With a different 'hardware', it differs even from that of a
        //      device that has the same key.

        secure_random fork( const mac_address &hardware ) noexcept;

        uint64_t operator()() noexcept;

        //  Made of the next numbers.

        stack_key::bytes_type next_key() noexcept;

    private:
        static constexpr size_t NUMBERS = 4;        //  what is left of a block after the next key

        explicit secure_random( const chacha20_input &input ) noexcept;

        void refill() noexcept;

        chacha20_input                              input_;
        minstd::array<uint64_t, NUMBERS>            numbers_{};
        size_t                                      next_ = 0;
    };
} // namespace minimaltcpip
