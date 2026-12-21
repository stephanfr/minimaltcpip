// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "tcp_isn_generator.h"

#include <optional>

#include "chacha20.h"
#include "net_bytes.h"
#include "secure_random.h"

namespace minimaltcpip
{
    namespace
    {
        stack_key::bytes_type next_key(const chacha20_output &block) noexcept
        {
            stack_key::bytes_type key;

            for (size_t i = 0; i < key.size(); i++)
            {
                key[i] = block[i];
            }

            return key;
        }

        uint32_t ipv4_hash(const stack_key::bytes_type &key, const ipv4_endpoints &addresses, const tcp_ports &ports) noexcept
        {
            chacha20_data tuple;

            tuple.append_be32(0);
            tuple.append_be32(addresses.source_.value());
            tuple.append_be32(addresses.destination_.value());
            tuple.append_be16(ports.source_.value());
            tuple.append_be16(ports.destination_.value());

            return byte_view(chacha20_block(key, tuple)).le32(0);
        }

        uint32_t ipv6_hash(const stack_key::bytes_type &key, const ip_endpoints &addresses, const tcp_ports &ports) noexcept
        {
            const ipv6_address source = addresses.source_.as_ipv6().value_or(ipv6_address());
            const ipv6_address destination = addresses.destination_.as_ipv6().value_or(ipv6_address());
            chacha20_data first;
            chacha20_data second;
            chacha20_data last;

            first.append(source.bytes());
            second.append(destination.bytes());
            last.append_be16(ports.source_.value());        //  a read past the ports gives zeros
            last.append_be16(ports.destination_.value());

            const stack_key::bytes_type second_key = next_key(chacha20_block(key, first));
            const stack_key::bytes_type last_key = next_key(chacha20_block(second_key, second));

            return byte_view(chacha20_block(last_key, last)).le32(0);
        }
    } // namespace

    tcp_isn_generator::tcp_isn_generator(const stack_key &key) noexcept
    {
        secure_random random(key, secure_random::purpose::TCP);

        ipv4_key_ = random.next_key();
        ipv6_key_ = random.next_key();
    }

    tcp_sequence tcp_isn_generator::initial_sequence(const ip_endpoints &addresses, const tcp_ports &ports, stack_time now) const noexcept
    {
        const minstd::optional<ipv4_endpoints> ipv4 = addresses.as_ipv4();
        const uint32_t hash = ipv4 ? ipv4_hash(ipv4_key_, *ipv4, ports) : ipv6_hash(ipv6_key_, addresses, ports);
        const uint64_t milliseconds_now = static_cast<uint64_t>(now.time_since_epoch().count());

        return tcp_sequence(hash) + static_cast<uint32_t>(milliseconds_now * TICKS_PER_MILLISECOND);
    }
} // namespace minimaltcpip
