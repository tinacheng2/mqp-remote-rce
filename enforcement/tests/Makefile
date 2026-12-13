CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra
UAPI ?= ../kernel/uapi
CPPFLAGS += -I$(UAPI)
TESTS := test-state test-enforcement test-invalid test-threads test-fork
.PHONY: all clean
all: $(TESTS)
test-threads: CFLAGS += -pthread
test-threads: LDLIBS += -pthread
$(TESTS): %: %.c $(UAPI)/secex_uapi.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $< $(LDLIBS) -o $@
clean:
	rm -f $(TESTS)
