# Optional native library behind com.dpls.sdk.ProtectedDatabase, for Linux and macOS (Windows: build.cmd).
#   make JAVA_HOME=/path/to/jdk SQLITE3MC=/path/to/amalgamation   ->  ../build/libdpls_jni.so (or .dylib)
# SQLITE3MC defaults to the copy in ../../node_modules/better-sqlite3-multiple-ciphers.
CC ?= cc
SQLITE3MC ?= ../../node_modules/better-sqlite3-multiple-ciphers/deps/sqlite3
OS := $(shell uname -s)
EXT = $(if $(filter Darwin,$(OS)),dylib,so)
JNI_OS = $(if $(filter Darwin,$(OS)),darwin,linux)
# SQLite3 Multiple Ciphers uses AES-NI when the CPU has it (checked at run time); GCC needs these flags on x86.
SQLARCH = $(if $(filter x86_64 i386 i686 amd64,$(shell uname -m)),-maes -msse4.2,)
# SQLITE_TEMP_STORE=3: temporary tables and sort spills stay in memory (only the database file is encrypted).
SQLFLAGS = -DSQLITE_DQS=0 -DSQLITE_DEFAULT_MEMSTATUS=0 -DSQLITE_OMIT_DEPRECATED -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_THREADSAFE=1 -DSQLITE_TEMP_STORE=3 -DSQLITE_USER_AUTHENTICATION=0 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_JSON1 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_GEOPOLY -DSQLITE_ENABLE_MATH_FUNCTIONS $(SQLARCH)

../build/libdpls_jni.$(EXT): dpls_jni.c ../../sdk-c/src/sqlite_ro.h ../build/sqlite3mc.o
	$(CC) -std=c99 -O2 -Wall -Wextra -fPIC -shared -I$(JAVA_HOME)/include -I$(JAVA_HOME)/include/$(JNI_OS) -I$(SQLITE3MC) -I../../sdk-c/src -o $@ dpls_jni.c ../build/sqlite3mc.o -lpthread -lm

../build/sqlite3mc.flags: FORCE
	mkdir -p ../build
	@echo '$(SQLFLAGS) $(SQLITE3MC)' | cmp -s - $@ || echo '$(SQLFLAGS) $(SQLITE3MC)' > $@

../build/sqlite3mc.o: $(SQLITE3MC)/sqlite3.c ../build/sqlite3mc.flags
	mkdir -p ../build
	$(CC) -O2 -fPIC -c $(SQLFLAGS) -I$(SQLITE3MC) $< -o $@

.PHONY: FORCE
