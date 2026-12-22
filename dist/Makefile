# Builds ceesshd from the generated C: `make CC=... LDFLAGS=-static`.
CFLAGS ?= -O2
SOURCES := $(sort $(shell find src -name '*.c'))
OBJECTS := $(SOURCES:.c=.o)

ceesshd: $(OBJECTS)
	$(CC) $(CFLAGS) $(LDFLAGS) -Wl,--gc-sections -o $@ $(OBJECTS) $(LIBS)

%.o: %.c
	$(CC) -std=c11 -D_GNU_SOURCE $(CFLAGS) -w -ffunction-sections -fdata-sections -Isrc -Iinclude -c -o $@ $<

clean:
	rm -f ceesshd $(OBJECTS)
