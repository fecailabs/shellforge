CC ?= cc
CFLAGS ?= -std=c11 -Wall -Wextra -Werror -O2
SRC := $(wildcard src/*.c)
BIN := shellforge

check: $(BIN) tests
	./tests

tests: $(SRC) $(wildcard tests/*.c)
	$(CC) $(CFLAGS) -o tests $(wildcard tests/*.c) $(filter-out src/main.c,$(SRC))

$(BIN): $(SRC)
	$(CC) $(CFLAGS) -o $(BIN) $(SRC)

clean:
	rm -f $(BIN) tests

.PHONY: check clean
