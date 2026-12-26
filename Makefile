CC ?= cc
CFLAGS ?= -std=c11 -Wall -Wextra -Werror -O2
SRC := $(wildcard src/*.c)
BIN := shellforge

TESTS := testsuite

check: $(BIN) $(TESTS)
	./$(TESTS)

$(TESTS): $(SRC) $(wildcard tests/*.c)
	$(CC) $(CFLAGS) -Isrc -o $(TESTS) $(wildcard tests/*.c) $(filter-out src/main.c,$(SRC))

$(BIN): $(SRC)
	$(CC) $(CFLAGS) -o $(BIN) $(SRC)

clean:
	rm -f $(BIN) $(TESTS)

.PHONY: check clean
