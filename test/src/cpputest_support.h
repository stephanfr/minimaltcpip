// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <CppUTest/TestHarness.h>

//  A parse that fails, and with which error.  A macro, so a failure reports the caller's line.

#define CHECK_PARSE_ERROR(expected, result)                                                   \
    do                                                                                        \
    {                                                                                         \
        const auto parsed_ = (result);                                                        \
                                                                                              \
        CHECK_FALSE(parsed_.has_value());                                                     \
                                                                                              \
        if (!parsed_.has_value())                                                             \
        {                                                                                     \
            CHECK_EQUAL(static_cast<int>(expected), static_cast<int>(parsed_.error()));       \
        }                                                                                     \
    } while (0)
