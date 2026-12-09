// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "secure_random.h"

namespace minimaltcpip
{
    secure_random::secure_random(const stack_key &key, purpose use) noexcept
        : secure_random(chacha20_input{.key_ = key.bytes(), .nonce_ = {static_cast<uint8_t>(use)}})
    {
    }

    secure_random::secure_random(const chacha20_input &input) noexcept
        : input_(input)
    {
        refill();
    }

    secure_random secure_random::fork(const mac_address &hardware) noexcept
    {
        chacha20_input input;

        for (size_t i = 0; i < input.key_.size(); i += sizeof(uint64_t))
        {
            const uint64_t number = operator()();

            for (size_t byte = 0; byte < sizeof(uint64_t); byte++)
            {
                input.key_[i + byte] = static_cast<uint8_t>(number >> (8 * byte));
            }
        }

        for (size_t i = 0; i < mac_address::LENGTH; i++)
        {
            input.nonce_[i] = hardware[i];
        }

        return secure_random(input);
    }

    uint64_t secure_random::operator()() noexcept
    {
        if (next_ == NUMBERS)
        {
            refill();
        }

        const uint64_t number = numbers_[next_];

        numbers_[next_++] = 0;

        return number;
    }

    void secure_random::refill() noexcept
    {
        const chacha20_output block = chacha20_block(input_);

        static_assert(chacha20_output().size() == stack_key::LENGTH + NUMBERS * sizeof(uint64_t));

        for (size_t i = 0; i < input_.key_.size(); i++)
        {
            input_.key_[i] = block[i];
        }

        for (size_t i = 0; i < NUMBERS; i++)
        {
            uint64_t number = 0;

            for (size_t byte = 0; byte < sizeof(uint64_t); byte++)
            {
                number |= static_cast<uint64_t>(block[input_.key_.size() + i * sizeof(uint64_t) + byte]) << (8 * byte);
            }

            numbers_[i] = number;
        }

        next_ = 0;
    }
} // namespace minimaltcpip
