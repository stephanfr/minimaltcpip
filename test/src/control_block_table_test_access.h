// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include "control_block_table.h"

namespace minimaltcpip
{
    class control_block_table_test_access
    {
    public:
        template <typename TABLE>
        static void set_generation(TABLE &table, uint32_t slot, uint32_t generation)
        {
            table.slots_[slot].generation_ = generation;
        }
    };
} // namespace minimaltcpip
