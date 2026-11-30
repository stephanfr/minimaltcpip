// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

enum class control_block_kind : uint8_t
{
    NONE = 0,                   //  a reserved key, or a send nobody waits on
    ECHO,
    LOOKUP,
    UDP_SOCKET,
    BINDING,                    //  an interface's address: its DHCP client and address claim
};

struct control_block_id
{
    control_block_kind       kind_ = control_block_kind::NONE;
    uint32_t                 slot_ = 0;
    uint32_t                 generation_ = 0;           //  0: never issued

    bool operator==( const control_block_id & ) const noexcept = default;
};

enum class completion_event : uint32_t
{
    SETTLED = 0,                //  an echo or lookup reached a final state
    RECEIVED,                   //  a socket's queue went from empty to not empty
    ERROR_REPORTED,
    ADDRESS_CHANGED,            //  a binding's address came into or went out of use
};

struct completion
{
    control_block_id         which_;
    completion_event         event_ = completion_event::SETTLED;

    bool operator==( const completion & ) const noexcept = default;
};
