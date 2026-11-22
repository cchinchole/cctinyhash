CC      = gcc
AR      = ar
OBJDIR  = build
SRCS    = $(wildcard *.c)
OBJS    = $(patsubst %.c,$(OBJDIR)/%.o,$(SRCS))
CFLAGS	= -O2 -Wall -Wextra -Wpedantic -std=c11

PREFIX  ?= /usr/local
LIBDIR  = $(PREFIX)/lib
INCLUDEDIR = $(PREFIX)/include

TEST_BINARY = $(OBJDIR)/test

.PHONY: all build install uninstall clean test

all build: libccth.a

libccth.a: $(OBJS)
	$(AR) rcs $@ $^

$(OBJDIR)/%.o: %.c
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -c $< -o $@

install: libccth.a
	install -d $(DESTDIR)$(LIBDIR)
	install -d $(DESTDIR)$(INCLUDEDIR)
	install -m 644 libccth.a $(DESTDIR)$(LIBDIR)/
	install -m 644 ccth.h $(DESTDIR)$(INCLUDEDIR)/
uninstall:
	rm -f $(DESTDIR)$(LIBDIR)/libccth.a
	rm -f $(DESTDIR)$(INCLUDEDIR)/ccth.h

test: $(TEST_BINARY)
	./$(TEST_BINARY)

$(TEST_BINARY): test.c ccth.h libccth.a
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -I. test.c -L. libccth.a -o $@

clean:
	rm -rf $(OBJDIR) libccth.a 
