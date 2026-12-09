// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "tcp_isn_generator.h"

#include "chacha20.h"
#include "net_bytes.h"
#include "secure_random.h"

namespace minimaltcpip
{
    tcp_isn_generator::tcp_isn_generator(const stack_key &key) noexcept
    {
        secure_random random(key, secure_random::purpose::TCP);

        for (size_t i = 0; i < key_.size(); i += sizeof(uint64_t))
        {
            const uint64_t number = random();

            for (size_t byte = 0; byte < sizeof(uint64_t); byte++)
            {
                key_[i + byte] = static_cast<uint8_t>(number >> (8 * byte));
            }
        }
    }

    tcp_sequence tcp_isn_generator::initial_sequence(const ipv4_endpoints &addresses, const tcp_ports &ports, stack_time now) const noexcept
    {
        chacha20_input input{.key_ = key_};
        byte_buffer<sizeof(input.nonce_)> tuple;

        tuple.append_be32(addresses.source_.value());
        tuple.append_be32(addresses.destination_.value());
        tuple.append_be16(ports.source_.value());
        tuple.append_be16(ports.destination_.value());

        for (size_t i = 0; i < input.nonce_.size(); i++)
        {
            input.nonce_[i] = tuple.view()[i];
        }

        const chacha20_output block = chacha20_block(input);
        const uint32_t hash = static_cast<uint32_t>(block[0]) | (static_cast<uint32_t>(block[1]) << 8) |
                              (static_cast<uint32_t>(block[2]) << 16) | (static_cast<uint32_t>(block[3]) << 24);
        const uint64_t milliseconds_now = static_cast<uint64_t>(now.time_since_epoch().count());

        return tcp_sequence(hash) + static_cast<uint32_t>(milliseconds_now * TICKS_PER_MILLISECOND);
    }
} // namespace minimaltcpip
