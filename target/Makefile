CC ?= gcc
CFLAGS_COMMON := -std=c11 -Wall -Wextra -O1 -g
ASAN_FLAGS := -fsanitize=address -fno-omit-frame-pointer

TARGET_SRC ?= mini_http_parser.c
BIN_NORMAL := parser_normal
BIN_ASAN := parser_asan

.PHONY: all clean

all: $(BIN_NORMAL) $(BIN_ASAN)

$(BIN_NORMAL): $(TARGET_SRC)
	$(CC) $(CFLAGS_COMMON) $< -o $@

$(BIN_ASAN): $(TARGET_SRC)
	$(CC) $(CFLAGS_COMMON) $(ASAN_FLAGS) $< -o $@

clean:
	rm -f $(BIN_NORMAL) $(BIN_ASAN)