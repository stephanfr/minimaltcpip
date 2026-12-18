// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//  A cache with no entries doesn't compile.

#include "expiring_entries.h"

namespace
{
    struct cached
    {
        minimaltcpip::stack_time expires_;
    };
}

void make_caches()
{
    (void)minimaltcpip::expiring_entries<cached, 1>();

#if CASE == 1   //  expect: ENTRIES >= 1
    (void)minimaltcpip::expiring_entries<cached, 0>();
#endif
}
