# SPDX-License-Identifier: BSD-2-Clause
#
# make                                          this machine
# make STATIC=1                                 one file, no shared libraries
# make CROSS=arm-linux-gnueabi- STATIC=1        any cross GCC
# make TARGET=rlx5281 CROSS=mips-linux-uclibc- STATIC=1
# make TARGET=windows CROSS=x86_64-w64-mingw32-
#
# ASM=0 uses the C checksum. The program is build/<CROSS><TARGET>[-static]/mturoute

CROSS  ?=
TARGET ?= $(if $(CROSS),generic,native)
STATIC ?= 0
ASM    ?= 1
PREFIX ?= /usr/local

ifeq ($(origin CC),default)
CC = $(CROSS)gcc
endif

OPT    ?= -Os
CFLAGS ?= $(OPT) -Wall -Wextra
LDFLAGS ?= -s
GCFLAGS := -std=gnu99 -ffunction-sections -fdata-sections
UNAME  := $(shell uname -s)
EXE    :=
LIBS   :=
NET    := src/net_posix.c
GC     := -Wl,--gc-sections

ifeq ($(TARGET),rlx5281)
# Lexra core of Realtek RTL960x / RTL8xxx: big-endian, no FPU, and only parts of
# MIPS II and up. No branch-likely and no teq: they trap or do the wrong thing.
ARCH := -march=mips2 -mno-branch-likely -mdivide-breaks -mabi=32 -EB -msoft-float
endif
ifeq ($(TARGET),windows)
NET  := src/net_win.c
LIBS := -liphlpapi -lws2_32
EXE  := .exe
ASM  := 0
else ifeq ($(UNAME)$(CROSS),Darwin)
GC   := -Wl,-dead_strip
endif
ifneq ($(ASM),1)
GCFLAGS += -DMTR_NO_ASM
endif
ifeq ($(STATIC),1)
LINK := -static
endif

O    ?= build/$(CROSS)$(TARGET)$(if $(filter 1,$(STATIC)),-static)
SRC  := src/mturoute.c $(NET) src/cksum.c $(if $(filter 1,$(ASM)),src/cksum.S)
BIN  := $(O)/mturoute$(EXE)
ALL   = $(CC) $(ARCH) $(GCFLAGS) $(CFLAGS) $(CPPFLAGS)

$(BIN): $(SRC) src/net.h src/cksum.h Makefile
	@mkdir -p $(O)
	$(ALL) $(SRC) -o $@ $(LINK) $(GC) $(LDFLAGS) $(LIBS) $(LDLIBS)

# The C and the assembler checksum against a simple reference.
# RUN is the emulator for a cross build, e.g. RUN=qemu-mips-static
$(O)/cksum_test: tests/cksum_test.c src/cksum.c src/cksum.S src/cksum.h Makefile
	@mkdir -p $(O)
	$(ALL) -Isrc tests/cksum_test.c src/cksum.c $(if $(filter 1,$(ASM)),src/cksum.S) -o $@ $(LINK) $(LDFLAGS)

check: $(O)/cksum_test
	$(RUN) $(O)/cksum_test

# In network namespaces with a small MTU in the path; Linux, no root necessary.
check-net: $(BIN)
	RUN="$(RUN)" sh tests/netns.sh $(BIN)

install: $(BIN)
	install -D -m 755 $(BIN) $(DESTDIR)$(PREFIX)/bin/mturoute$(EXE)

clean:
	rm -rf build

.PHONY: check check-net install clean
.DEFAULT_GOAL := $(BIN)
