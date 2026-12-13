# Copyright 2026 Stephan Friedl. All rights reserved.
# Use of this source code is governed by a BSD-style
# license that can be found in the LICENSE file.

include Makefile.toolchain.native.mk

MINIMALCLIB_DIR ?= ../minimalclib
MINIMALSTDIO_DIR ?= ../minimalstdio
MINIMALSTDLIB_DIR ?= ../minimalstdlib

CPP_SRC_DIR := src

OBJ_DIR := build/$(NATIVE_BUILD_DIR)
LIB_DIR := lib/$(NATIVE_BUILD_DIR)

LIB := $(LIB_DIR)/libminimaltcpip.a
CPP_SRC := $(wildcard $(CPP_SRC_DIR)/*.cpp)
CPP_OBJ := $(CPP_SRC:$(CPP_SRC_DIR)/%.cpp=$(OBJ_DIR)/%.o)
CPP_DEP := $(CPP_OBJ:.o=.d)
DEPFLAGS := -MMD -MP

#  CONFIG_DIR holds a minimaltcpip_config.h, if the limits are to differ from the defaults.

INCLUDE_DIRS := $(if $(CONFIG_DIR),-I$(CONFIG_DIR)) -Iinclude -I$(MINIMALCLIB_DIR)/include -I$(MINIMALSTDIO_DIR)/include -I$(MINIMALSTDLIB_DIR)/include $(INCLUDE_DIRS)

#  Made afresh, so the object of a source that was renamed or removed doesn't stay in it

$(LIB): $(CPP_OBJ)
	/bin/rm -f $(LIB)
	$(AR) rcs $(LIB) $(CPP_OBJ)

#  Remembers CONFIG_DIR, so every object is built again when another is given: one library never mixes two configs.

CONFIG_STAMP := $(OBJ_DIR)/config_dir

.PHONY: FORCE
FORCE:

$(CONFIG_STAMP): FORCE
	@/bin/mkdir -p $(OBJ_DIR)
	@echo '$(CONFIG_DIR)' | cmp -s - $@ || echo '$(CONFIG_DIR)' > $@

$(OBJ_DIR)/%.o: $(CPP_SRC_DIR)/%.cpp $(CONFIG_STAMP)
	@/bin/mkdir -p $(OBJ_DIR) $(LIB_DIR)
	$(CC) $(INCLUDE_DIRS) $(CPP_FLAGS) $(TEST_OPTIMIZATION_FLAGS) $(DEPFLAGS) -c $< -o $@

-include $(CPP_DEP)

lib: $(LIB)

native: lib

clean:
	/bin/rm $(LIB_DIR)/*.* $(OBJ_DIR)/*.o $(OBJ_DIR)/*.d > /dev/null 2> /dev/null || true
	/bin/mkdir -p $(OBJ_DIR) > /dev/null 2> /dev/null || true
	/bin/mkdir -p $(LIB_DIR) > /dev/null 2> /dev/null || true
