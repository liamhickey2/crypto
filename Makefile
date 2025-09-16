# Compiler and flags
CC = gcc
# CFLAGS for enabling warnings, optimization for size, and creating position-independent code for the library
CFLAGS = -Wall -Wextra -std=c99 -Os -fPIC
ifeq ($(DEBUG),1)
override CFLAGS += -g
endif
# LDFLAGS for linking
LDFLAGS = -L. -lcrypt -Wl,-rpath,'$$ORIGIN'

# Directories
LIB_DIR = lib
APP_DIR = cli
TEST_DIR = test
UNITY_DIR = external/unity
INCLUDE_DIR = $(LIB_DIR)/include
BUILD_DIR = build

CFLAGS += -I$(UNITY_DIR)/src

# Source files
LIB_SRC = $(LIB_DIR)/crypt.c
APP_SRC = $(APP_DIR)/cli.c
UNITY_SRC = $(UNITY_DIR)/src/unity.c
TEST_RUNNER_SRC = $(TEST_DIR)/test_crypt.c

# Object files
LIB_OBJ = $(BUILD_DIR)/crypt.o
APP_OBJ = $(BUILD_DIR)/cli.o
UNITY_OBJ = $(BUILD_DIR)/unity.o
TEST_RUNNER_OBJ = $(BUILD_DIR)/test_crypt.o

# Target names
LIB_TARGET = libcrypt.so
APP_TARGET = crypt
TEST_TARGET = test_crypt


.PHONY: all clean test run check


all: $(LIB_TARGET) $(APP_TARGET)

# Rule to build the shared library
# -fvisibility=hidden
$(LIB_TARGET): $(LIB_OBJ)
	@echo "Linking shared library $@"
	$(CC) $(CFLAGS) -shared  -o $@ $^
	
# Rule to build the command-line application
$(APP_TARGET): $(APP_OBJ) $(LIB_TARGET)
	@echo "Linking application $@"
	$(CC) $(CFLAGS) $(APP_OBJ) -o $@ $(LDFLAGS)

# Rule to build the test runner
$(TEST_TARGET): $(TEST_RUNNER_OBJ) $(UNITY_OBJ) $(LIB_TARGET)
	@echo "Linking test runner $@"
	$(CC) $(CFLAGS) $(TEST_RUNNER_OBJ) $(UNITY_OBJ) -o $@ $(LDFLAGS)

# Rules for compiling source files into object files
$(BUILD_DIR)/%.o: $(LIB_DIR)/%.c
	@mkdir -p $(BUILD_DIR)
	@echo "Compiling $< -> $@"
	$(CC) $(CFLAGS) -I$(INCLUDE_DIR) -c $< -o $@

$(BUILD_DIR)/%.o: $(APP_DIR)/%.c
	@mkdir -p $(BUILD_DIR)
	@echo "Compiling $< -> $@"
	$(CC) $(CFLAGS) -I$(INCLUDE_DIR) -c $< -o $@

# Rule for compiling the test runner source
$(BUILD_DIR)/test_crypt.o: $(TEST_DIR)/test_crypt.c
	@mkdir -p $(BUILD_DIR)
	@echo "Compiling $< -> $@"
	$(CC) $(CFLAGS) -I$(INCLUDE_DIR) -I$(UNITY_DIR) -c $< -o $@

# Rule for compiling Unity source
$(BUILD_DIR)/unity.o: $(UNITY_SRC)
	@mkdir -p $(BUILD_DIR)
	@echo "Compiling submodule $< -> $@"
	$(CC) $(CFLAGS) -I$(UNITY_DIR) -c $< -o $@

# Automatic verification target
test: $(TEST_TARGET)
	@echo "Running tests..."
	@LD_LIBRARY_PATH=. ./$(TEST_TARGET)

# 'check' target: run unit tests and CLI integration tests
check: test $(LIB_TARGET) $(APP_TARGET)
	@echo "Running CLI integration tests..."
	@bash ./test_cli.sh
	@echo "All tests (unit + CLI) completed."

# Clean up build artifacts
clean:
	@echo "Cleaning up..."
	rm -f $(LIB_TARGET) $(APP_TARGET) $(TEST_TARGET)
	rm -rf $(BUILD_DIR)