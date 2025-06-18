CC = gcc
CFLAGS = -Wall -pthread
LDFLAGS = -lmta_rand -lmta_crypt

SRC := $(wildcard *.c)

TARGET := $(basename $(SRC))

all: $(TARGET)

%: %.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

clean:
	rm -f $(TARGET)
