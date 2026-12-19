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

test: clean checkdirs $(TEST_EXE) configs compile-checks readme-check

#  Code that must not compile, checked with minimalstdlib's script.  An owner or a result left unused is an error there.

COMPILE_CHECKS := $(wildcard test/compile_checks/*.cpp)

.PHONY: compile-checks

compile-checks:
	@for file in $(COMPILE_CHECKS); do \
		$(MINIMALSTDLIB_DIR)/test/compile_checks/run_compile_checks.sh $$file $(CC) $(INCLUDE_DIRS) $(CPP_FLAGS) -Werror=unused-result || exit 1; \
	done

#  The README's examples, which must be the code its tests run.

.PHONY: readme-check

readme-check:
	@python3 tools/check_readme.py README.md \
		--examples test/src/readme_examples_test.cpp "Starting a stack" "Completions" "Interface groups" "Lookups, sockets and echoes" \
		--examples test/src/network_stack_tcp_test.cpp "TCP"

#  The library again, built with each test/<config>/minimaltcpip_config.h, and the tests that check what its limits do.

CONFIGS := small_config long_link_config

.PHONY: configs $(CONFIGS)

configs: $(CONFIGS)

define CONFIG_RULES
$(1)_ROOT := $$(TEST_BUILD_ROOT)/$(1)
$(1)_OBJ := $$(patsubst $$(SRC_ROOT)/%.cpp,$$($(1)_ROOT)/src/%.o,$$(CPP_SRC)) \
	$$(patsubst test/$(1)/%.cpp,$$($(1)_ROOT)/%.o,$$(wildcard test/$(1)/*.cpp)) $$($(1)_ROOT)/cpputest_main.o
$(1)_COMPILE = @mkdir -p $$(dir $$@) && $$(CC) -Itest/$(1) -I$$(CPP_TEST_SRC_ROOT) $$(INCLUDE_DIRS) $$(CPP_FLAGS) $$(TEST_CPP_FLAGS) \
	$$(TEST_OPTIMIZATION_FLAGS) -c $$< -o $$@

$(1): $$($(1)_ROOT)/$(1).exe

$$($(1)_ROOT)/$(1).exe: $$($(1)_OBJ)
	$$(LD) $$($(1)_OBJ) $$(LDFLAGS) $$(LDLIBS) -o $$@
	$$(TEST_RUNNER) ./$$@

$$($(1)_ROOT)/src/%.o: $$(SRC_ROOT)/%.cpp
	$$($(1)_COMPILE)

$$($(1)_ROOT)/%.o: test/$(1)/%.cpp
	$$($(1)_COMPILE)

$$($(1)_ROOT)/cpputest_main.o: $$(CPP_TEST_SRC_ROOT)/cpputest_main.cpp
	$$($(1)_COMPILE)
endef

$(foreach config,$(CONFIGS),$(eval $(call CONFIG_RULES,$(config))))

$(TEST_EXE): $(TEST_OBJ) $(OBJ)
	$(LD) $(OBJ) $(TEST_OBJ) $(LDFLAGS) $(LDLIBS) -o $(TEST_EXE)
	$(TEST_RUNNER) ./$(TEST_EXE)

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

.PHONY: coverage asan tsan

coverage: TEST_CPP_FLAGS = $(COVERAGE_CPP_FLAGS)
coverage: TEST_OPTIMIZATION_FLAGS = $(COVERAGE_OPTIMIZATION_FLAGS)
coverage: LDFLAGS += --coverage
coverage: test
	gcov -r -n -o $(TEST_BUILD_ROOT)/src $(SRC_ROOT)/*.cpp | grep -A1 "^File '$(SRC_ROOT)/"

asan: TEST_CPP_FLAGS += -fsanitize=address,undefined -fno-omit-frame-pointer
asan: TEST_OPTIMIZATION_FLAGS = -O1
asan: LDFLAGS += -fsanitize=address,undefined
asan: test

#  The whole suite under ThreadSanitizer, the threaded stress tests included.  -no-pie and setarch -R keep the program
#      out of TSan's shadow memory on hosts that randomise mmap with 32 bits.  The other deps' libraries aren't
#      instrumented, so what they touch goes unchecked.

tsan: TEST_CPP_FLAGS += -fsanitize=thread -fno-omit-frame-pointer
tsan: TEST_OPTIMIZATION_FLAGS = -O1
tsan: LDFLAGS += -fsanitize=thread -no-pie
tsan: TEST_RUNNER = TSAN_OPTIONS="halt_on_error=1 second_deadlock_stack=1" setarch $$(uname -m) -R
tsan: test
