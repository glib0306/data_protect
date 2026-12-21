# DPLS C SDK for Linux, macOS and other POSIX systems (Windows: use build.cmd).
#   make                  build/dpls-c (command-line tool) and build/libdpls.a, then run the self-test
#   make shared           build/libdpls.so (or .dylib)
#   make CC=clang         any C99 compiler
#   make SQLITE3MC=DIR    with SQLite3 Multiple Ciphers (DIR holds its amalgamation sqlite3.c and sqlite3.h): adds
#                         dpls_open_protected_sqlite and the "query" command for SQLCipher products
CC ?= cc
CFLAGS ?= -std=c99 -O2 -Wall -Wextra
SRC = src/dpls.c src/cbor.c src/crypto.c src/platform.c
OBJ = $(SRC:src/%.c=build/%.o)
SHARED_EXT = $(if $(filter Darwin,$(shell uname -s)),dylib,so)
ifdef SQLITE3MC
SQLDEF = -DDPLS_WITH_SQLITE -I$(SQLITE3MC)
OBJ += build/sqlite3mc.o
LDLIBS += -lpthread -lm
endif
# SQLite3 Multiple Ciphers uses AES-NI when the CPU has it (checked at run time); GCC needs these flags on x86.
SQLARCH = $(if $(filter x86_64 i386 i686 amd64,$(shell uname -m)),-maes -msse4.2,)
# SQLITE_TEMP_STORE=3: temporary tables and sort spills stay in memory (only the database file is encrypted).
SQLFLAGS = -DSQLITE_DQS=0 -DSQLITE_DEFAULT_MEMSTATUS=0 -DSQLITE_OMIT_DEPRECATED -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_THREADSAFE=1 -DSQLITE_TEMP_STORE=3 -DSQLITE_USER_AUTHENTICATION=0 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_JSON1 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_GEOPOLY -DSQLITE_ENABLE_MATH_FUNCTIONS $(SQLARCH)

all: build/dpls-c build/libdpls.a
	./build/dpls-c selftest

build/%.o: src/%.c src/*.h include/dpls.h | build
	$(CC) $(CFLAGS) -D_POSIX_C_SOURCE=200809L -fPIC $(SQLDEF) -Iinclude -Isrc -c $< -o $@

# Rebuilt when the flags or the amalgamation folder change, not only when sqlite3.c is newer.
build/sqlite3mc.flags: FORCE | build
	@echo '$(SQLFLAGS) $(SQLITE3MC)' | cmp -s - $@ || echo '$(SQLFLAGS) $(SQLITE3MC)' > $@

build/sqlite3mc.o: $(SQLITE3MC)/sqlite3.c build/sqlite3mc.flags | build
	$(CC) -O2 -fPIC -c $(SQLFLAGS) -I$(SQLITE3MC) $< -o $@

build/libdpls.a: $(OBJ)
	$(AR) rcs $@ $^

build/dpls-c: src/main.c build/libdpls.a
	$(CC) $(CFLAGS) -D_POSIX_C_SOURCE=200809L $(SQLDEF) -Iinclude -Isrc -o $@ src/main.c build/libdpls.a $(LDLIBS)

shared: $(OBJ)
	$(CC) -shared -o build/libdpls.$(SHARED_EXT) $^ $(LDLIBS)

build:
	mkdir -p build

clean:
	rm -rf build

.PHONY: all shared clean FORCE
