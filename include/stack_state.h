// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <algorithm>
#include <array>
#include <inplace_vector>
#include <optional>
#include <result>
#include <type_traits>

#include "ip_address.h"
#include "mac_address.h"
#include "net_bytes.h"
#include "port_number.h"
#include "stack_time.h"

//  A stack's state on its way to another, as network_stack::save() writes it and network_stack::restore() reads it.
//
//      What has state says once what it is, for both directions, in a transfer(), given a state_writer and itself const or a
//      state_reader and itself:
//
//      template <typename Archive, typename Self>
//      static void transfer(Archive &archive, Self &self)
//      {
//          archive(self.length_, self.deadline_);
//          archive.enumeration(self.state_, client_state::LAST);
//          archive.require(self.length_ <= MAX_LENGTH);
//      }
//
//      What is read is not trusted: once a value makes no sense, the reader has failed, and gives zeros from then on.

namespace minimaltcpip
{
    //  Where the bytes go, in order.

    class state_sink
    {
    public:
        virtual void write(byte_view bytes) = 0;

    protected:
        ~state_sink() = default;
    };

    //  Gives them back in the same order.

    class state_source
    {
    public:
        //  All of 'bytes', or a failure when there are fewer.

        virtual minstd::simple_result read(byte_region bytes) = 0;

    protected:
        ~state_source() = default;
    };

    class state_writer
    {
    public:
        explicit state_writer(state_sink &sink) noexcept
            : sink_(sink)
        {
        }

        template <typename... Values>
        void operator()(const Values &...values)
        {
            (put(values), ...);
        }

        template <typename Enum>
        void enumeration(Enum value, Enum)
        {
            put(static_cast<uint64_t>(value));
        }

        void bytes(byte_view bytes)
        {
            sink_.write(bytes);
        }

        void require(bool) noexcept
        {
        }

    private:
        state_sink &sink_;

        template <typename T>
        void put(const T &value)
        {
            if constexpr (minstd::is_integral_v<T>)
            {
                byte_buffer<sizeof(uint64_t)> encoded;

                encoded.append_be32(static_cast<uint32_t>(static_cast<uint64_t>(value) >> 32));
                encoded.append_be32(static_cast<uint32_t>(value));
                sink_.write(encoded.view());
            }
            else
            {
                T::transfer(*this, value);
            }
        }

        void put(milliseconds value)
        {
            put(static_cast<uint64_t>(value.count()));
        }

        void put(stack_time value)
        {
            put(value.time_since_epoch());
        }

        void put(const ipv4_address &value)
        {
            put(value.value());
        }

        void put(const ipv6_address &value)
        {
            bytes(value.bytes());
        }

        void put(const ip_address &value)
        {
            put(value.is_ipv6());
            put(value.as_ipv6().value_or(ipv6_address()));
            put(value.as_ipv4().value_or(ipv4_address()));
        }

        void put(const mac_address &value)
        {
            bytes(value.bytes());
        }

        template <uint8_t PROTOCOL>
        void put(const port_number<PROTOCOL> &value)
        {
            put(value.value());
        }

        template <typename T>
        void put(const minstd::optional<T> &value)
        {
            put(value.has_value());

            if (value)
            {
                put(*value);
            }
        }

        template <size_t LENGTH>
        void put(const minstd::array<uint8_t, LENGTH> &value)
        {
            bytes(byte_view(value));
        }

        template <typename T, size_t LENGTH>
        void put(const minstd::array<T, LENGTH> &values)
        {
            for (const T &value : values)
            {
                put(value);
            }
        }

        template <size_t CAPACITY>
        void put(const byte_buffer<CAPACITY> &value)
        {
            put(value.length());
            bytes(value.view());
        }

        template <typename T, size_t CAPACITY>
        void put(const minstd::inplace_vector<T, CAPACITY> &values)
        {
            put(values.size());

            for (const T &value : values)
            {
                put(value);
            }
        }
    };

    class state_reader
    {
    private:
        //  Far more than any clock reaches, and few enough that a sum of two can't overflow.

        static constexpr uint64_t MOST_MILLISECONDS = uint64_t{1} << 48;

    public:
        explicit state_reader(state_source &source) noexcept
            : source_(source)
        {
        }

        bool ok() const noexcept
        {
            return ok_;
        }

        template <typename... Values>
        void operator()(Values &...values)
        {
            (take(values), ...);
        }

        //  One from 0 to 'last'.

        template <typename Enum>
        void enumeration(Enum &value, Enum last)
        {
            const uint64_t number = next();

            require(number <= static_cast<uint64_t>(last));
            value = ok_ ? static_cast<Enum>(number) : Enum{};
        }

        void bytes(byte_region bytes)
        {
            require(ok_ && source_.read(bytes));

            if (!ok_)
            {
                bytes.clear();
            }
        }

        void require(bool holds) noexcept
        {
            ok_ = ok_ && holds;
        }

    private:
        state_source &source_;
        bool ok_ = true;

        uint64_t next()
        {
            minstd::array<uint8_t, sizeof(uint64_t)> encoded;

            bytes(byte_region(encoded));

            return byte_view(encoded).be64(0);
        }

        template <typename T>
        void take(T &value)
        {
            if constexpr (minstd::is_integral_v<T>)
            {
                const uint64_t number = next();

                value = static_cast<T>(number);
                require(static_cast<uint64_t>(value) == number);
            }
            else
            {
                T::transfer(*this, value);
            }
        }

        void take(milliseconds &value)
        {
            const uint64_t number = next();

            require(number <= MOST_MILLISECONDS);
            value = milliseconds(ok_ ? static_cast<int64_t>(number) : 0);
        }

        void take(stack_time &value)
        {
            const uint64_t number = next();
            const bool never = (number == static_cast<uint64_t>(NO_DEADLINE.time_since_epoch().count()));

            require(never || (number <= MOST_MILLISECONDS));
            value = never ? NO_DEADLINE : stack_time(milliseconds(ok_ ? static_cast<int64_t>(number) : 0));
        }

        void take(ipv4_address &value)
        {
            uint32_t number = 0;

            take(number);
            value = ipv4_address(number);
        }

        void take(ipv6_address &value)
        {
            minstd::array<uint8_t, ipv6_address::LENGTH> wire;

            take(wire);
            value = ipv6_address(byte_view(wire));
        }

        void take(ip_address &value)
        {
            bool is_ipv6 = false;
            ipv6_address ipv6;
            ipv4_address ipv4;

            (*this)(is_ipv6, ipv6, ipv4);
            value = is_ipv6 ? ip_address(ipv6) : ip_address(ipv4);
        }

        void take(mac_address &value)
        {
            minstd::array<uint8_t, mac_address::LENGTH> wire;

            take(wire);
            value = mac_address(wire);
        }

        template <uint8_t PROTOCOL>
        void take(port_number<PROTOCOL> &value)
        {
            uint16_t number = 0;

            take(number);
            value = port_number<PROTOCOL>(number);
        }

        template <typename T>
        void take(minstd::optional<T> &value)
        {
            bool has_value = false;

            take(has_value);
            value.reset();

            if (has_value)
            {
                T held{};

                take(held);
                value.emplace(held);
            }
        }

        template <size_t LENGTH>
        void take(minstd::array<uint8_t, LENGTH> &value)
        {
            bytes(byte_region(value));
        }

        template <typename T, size_t LENGTH>
        void take(minstd::array<T, LENGTH> &values)
        {
            for (T &value : values)
            {
                take(value);
            }
        }

        template <size_t CAPACITY>
        void take(byte_buffer<CAPACITY> &value)
        {
            minstd::array<uint8_t, CAPACITY> held;
            const byte_region used = byte_region(held).subregion(0, count_of(CAPACITY));

            bytes(used);
            value = byte_buffer<CAPACITY>(used.view());
        }

        template <typename T, size_t CAPACITY>
        void take(minstd::inplace_vector<T, CAPACITY> &values)
        {
            const size_t count = count_of(CAPACITY);

            values.clear();

            for (size_t i = 0; i < count; i++)
            {
                T value{};

                take(value);
                values.push_back(value);
            }
        }

        size_t count_of(size_t capacity)
        {
            const uint64_t count = next();

            require(count <= capacity);

            return ok_ ? static_cast<size_t>(count) : 0;
        }
    };
} // namespace minimaltcpip
