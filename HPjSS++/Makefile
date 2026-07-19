CXX ?= g++
AR ?= ar
DOXYGEN ?= doxygen

# Parallel by default; override with `make -j1`
MAKEFLAGS += -j$(shell nproc 2>/dev/null || echo 2)

BUILD ?= debug
BUILD_DIR := build/$(BUILD)
OBJ_DIR := $(BUILD_DIR)/obj
APP_OBJ_DIR := $(BUILD_DIR)/apps/obj

CPPFLAGS := -I. -Iinclude -Isrc -I$(BUILD_DIR) \
	-DUSE_SSE2 -DDONT_GENERATE_SHORT_HEADERS -DSESSION_TIMER
COMMON_FLAGS := -std=gnu++98 -fno-rtti -msse2 -msse3 -Wall -Wextra \
	-Wno-unused-parameter -Wno-unused-variable -Wno-unused-but-set-variable \
	-Wno-switch -Wno-implicit-fallthrough -Wno-delete-non-virtual-dtor
debug_FLAGS := -g -O1 -DDEBUG -DSIP_TRACING
optimize_FLAGS := -O3 -DNDEBUG -DUSE_SSE -DSET_THREAD_PRIORITY \
	-ffast-math -fomit-frame-pointer
CXXFLAGS := $(COMMON_FLAGS) $($(BUILD)_FLAGS)
LDLIBS := -pthread -latomic

LIB_SOURCES := $(shell find src -type f -name '*.cpp' | sort)
LIB_OBJECTS := $(patsubst src/%.cpp,$(OBJ_DIR)/%.o,$(LIB_SOURCES))
LIBRARY := $(BUILD_DIR)/libHPjSS++.a

UAC_OBJECTS := $(APP_OBJ_DIR)/UAC/UAC.o
UAS_OBJECTS := $(APP_OBJ_DIR)/UAS/UAS.o
PROXY_OBJECTS := $(patsubst apps/StatefulProxy/%.cpp,$(APP_OBJ_DIR)/StatefulProxy/%.o,\
	$(filter-out apps/StatefulProxy/stdafx.cpp,$(wildcard apps/StatefulProxy/*.cpp)))
BINARIES := $(BUILD_DIR)/apps/UAC $(BUILD_DIR)/apps/UAS \
	$(BUILD_DIR)/apps/StatefulProxy

# Directories created via order-only deps for parallel-safe builds
OBJ_DIRS := $(sort $(dir $(LIB_OBJECTS) $(UAC_OBJECTS) $(UAS_OBJECTS) \
	$(PROXY_OBJECTS) $(LIBRARY) $(BINARIES)))

.PHONY: all debug optimize doxygen clean

all: debug optimize

debug:
	$(MAKE) BUILD=debug $(BINARIES:build/$(BUILD)/%=build/debug/%)

optimize:
	$(MAKE) BUILD=optimize $(BINARIES:build/$(BUILD)/%=build/optimize/%)

doxygen:
	$(DOXYGEN) doxyfile

$(OBJ_DIRS):
	@mkdir -p $@

$(LIBRARY): $(LIB_OBJECTS) | $(dir $(LIBRARY))
	$(AR) rcs $@ $^

$(OBJ_DIR)/%.o: src/%.cpp | $(OBJ_DIRS)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c $< -o $@

$(APP_OBJ_DIR)/%.o: apps/%.cpp | $(OBJ_DIRS)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c $< -o $@

$(BUILD_DIR)/apps/UAC: $(UAC_OBJECTS) $(LIBRARY) | $(dir $(BUILD_DIR)/apps/UAC)
	$(CXX) $^ $(LDLIBS) -o $@

$(BUILD_DIR)/apps/UAS: $(UAS_OBJECTS) $(LIBRARY) | $(dir $(BUILD_DIR)/apps/UAS)
	$(CXX) $^ $(LDLIBS) -o $@

$(BUILD_DIR)/apps/StatefulProxy: $(PROXY_OBJECTS) $(LIBRARY) | $(dir $(BUILD_DIR)/apps/StatefulProxy)
	$(CXX) $^ $(LDLIBS) -o $@

clean:
	rm -rf build
