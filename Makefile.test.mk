# Copyright 2026 Stephan Friedl. All rights reserved.
# Use of this source code is governed by a BSD-style
# license that can be found in the LICENSE file.

include Makefile.toolchain.native.mk

ifneq ($(wildcard /opt/cpputest/include/CppUTest/TestHarness.h),)
CPPUTEST_PATH := /opt/cpputest
endif

MINIMALCLIB_DIR ?= ../minimalclib
MINIMALSTDIO_DIR ?= ../minimalstdio
MINIMALSTDLIB_DIR ?= ../minimalstdlib

SRC_ROOT := src
CPP_TEST_SRC_ROOT := test/src
TEST_BUILD_ROOT := test/build
TEST_OBJ_DIR := $(TEST_BUILD_ROOT)

CPP_SRC := $(wildcard $(SRC_ROOT)/*.cpp)
CPP_TEST_SRC := $(wildcard $(CPP_TEST_SRC_ROOT)/*.cpp)

OBJ := $(patsubst $(SRC_ROOT)/%.cpp,$(TEST_BUILD_ROOT)/src/%.o,$(CPP_SRC))
TEST_OBJ := $(patsubst $(CPP_TEST_SRC_ROOT)/%.cpp,$(TEST_BUILD_ROOT)/%.o,$(CPP_TEST_SRC))

TEST_BUILD_DIRS := $(sort $(dir $(OBJ)) $(dir $(TEST_OBJ)))

TEST_EXE := $(TEST_OBJ_DIR)/cpputest_main.exe

INCLUDE_DIRS := -Iinclude -I$(MINIMALSTDIO_DIR)/include -I$(MINIMALCLIB_DIR)/include -I$(MINIMALSTDLIB_DIR)/include $(INCLUDE_DIRS) -I$(CPPUTEST_PATH)/include
LDFLAGS += -L$(MINIMALCLIB_DIR)/lib/$(NATIVE_BUILD_DIR) -L$(MINIMALSTDIO_DIR)/lib/$(NATIVE_BUILD_DIR) -L$(MINIMALSTDLIB_DIR)/lib/$(NATIVE_BUILD_DIR) -L$(CPPUTEST_PATH)/lib
LDLIBS = -lCppUTest -lCppUTestExt -lminimalstdio -lminimalclib -lminimalstdlib

.PRECIOUS: $(TEST_EXE)

test: clean checkdirs $(TEST_EXE) compile-checks readme-check

#  Code that must not compile, checked with minimalstdlib's script.  An owner or a result left unused is an error there.

COMPILE_CHECKS := $(wildcard test/compile_checks/*.cpp)

.PHONY: compile-checks

compile-checks:
	@for file in $(COMPILE_CHECKS); do \
		$(MINIMALSTDLIB_DIR)/test/compile_checks/run_compile_checks.sh $$file $(CC) $(INCLUDE_DIRS) $(CPP_FLAGS) -Werror=unused-result || exit 1; \
	done

#  The README's TCP examples, which must be the code its tests run.

.PHONY: readme-check

readme-check:
	@python3 tools/check_readme.py README.md test/src/network_stack_tcp_test.cpp

$(TEST_EXE): $(TEST_OBJ) $(OBJ)
	$(LD) $(OBJ) $(TEST_OBJ) $(LDFLAGS) $(LDLIBS) -o $(TEST_EXE)
	./$(TEST_EXE)

$(TEST_BUILD_ROOT)/src/%.o: $(SRC_ROOT)/%.cpp
	@mkdir -p $(dir $@)
	$(CC) $(INCLUDE_DIRS) $(CPP_FLAGS) $(TEST_CPP_FLAGS) $(TEST_OPTIMIZATION_FLAGS) -c $< -o $@

$(TEST_BUILD_ROOT)/%.o: $(CPP_TEST_SRC_ROOT)/%.cpp
	@mkdir -p $(dir $@)
	$(CC) $(INCLUDE_DIRS) $(CPP_FLAGS) $(TEST_CPP_FLAGS) $(TEST_OPTIMIZATION_FLAGS) -c $< -o $@

checkdirs: $(TEST_BUILD_DIRS)

$(TEST_BUILD_DIRS):
	@mkdir -p $@

clean:
	@rm -rf $(TEST_BUILD_ROOT)

#  Coverage and sanitizer builds.  Target-specific variables propagate to prerequisites, so every object and the link
#      pick them up.  Use '=' (deferred), not ':='.

.PHONY: coverage asan

coverage: TEST_CPP_FLAGS = $(COVERAGE_CPP_FLAGS)
coverage: TEST_OPTIMIZATION_FLAGS = $(COVERAGE_OPTIMIZATION_FLAGS)
coverage: LDFLAGS += --coverage
coverage: test
	gcov -r -n -o $(TEST_BUILD_ROOT)/src $(SRC_ROOT)/*.cpp | grep -A1 "^File '$(SRC_ROOT)/"

asan: TEST_CPP_FLAGS += -fsanitize=address,undefined -fno-omit-frame-pointer
asan: TEST_OPTIMIZATION_FLAGS = -O1
asan: LDFLAGS += -fsanitize=address,undefined
asan: test
