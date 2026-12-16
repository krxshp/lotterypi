CC ?= aarch64-linux-gnu-gcc
ifeq ($(origin CC),default)
CC = aarch64-linux-gnu-gcc
endif

CFLAGS ?= -O3 -std=c11 -Wall -Wextra -fPIC
CC_MACHINE := $(shell $(CC) -dumpmachine)
ifeq ($(OS),Windows_NT)
HOST_MACHINE := windows
else
HOST_MACHINE := $(shell uname -m)
endif

OBJECTS := sha256d.o
ifneq ($(filter aarch64% arm64%,$(CC_MACHINE)),)
TUNE_FLAGS ?= -mtune=cortex-a76
OBJECTS += sha256d_neon.o sha256d_aarch64.o sha256d_crypto.o sha256d_crypto_aarch64.o
sha256d.o: ARCH_FLAGS := -march=armv8-a -mgeneral-regs-only $(TUNE_FLAGS) -fno-plt -fno-semantic-interposition -fomit-frame-pointer -falign-functions=64
test_sha256d.o bench_sha256d.o: ARCH_FLAGS := -march=armv8-a $(TUNE_FLAGS)
sha256d_neon.o: ARCH_FLAGS := -march=armv8-a+simd $(TUNE_FLAGS) -fno-plt -fno-semantic-interposition -fomit-frame-pointer -falign-functions=64
sha256d_aarch64.o: ARCH_FLAGS := -march=armv8-a+simd $(TUNE_FLAGS)
sha256d_crypto.o: ARCH_FLAGS := -mcpu=cortex-a76+crypto -fno-plt -fno-semantic-interposition -fomit-frame-pointer -falign-functions=64 -falign-loops=64
sha256d_crypto_aarch64.o: ARCH_FLAGS := -mcpu=cortex-a76+crypto

ifeq ($(filter aarch64 arm64,$(HOST_MACHINE)),)
QEMU ?= qemu-aarch64
QEMU_LD_PREFIX ?= $(if $(wildcard /usr/$(CC_MACHINE)/lib/ld-linux-aarch64.so.1),/usr/$(CC_MACHINE),$(shell $(CC) -print-sysroot 2>/dev/null))
RUNNER ?= SHA256D_QEMU=1 $(QEMU) $(if $(strip $(QEMU_LD_PREFIX)),-L "$(QEMU_LD_PREFIX)")
endif
endif

IS_MINGW := $(filter %mingw32 %mingw64,$(CC_MACHINE))
ifneq ($(IS_MINGW),)
CFLAGS := $(filter-out -fPIC,$(CFLAGS))
PTHREAD_FLAGS :=
RPATH_FLAGS :=
LINK_LIB := $(OBJECTS)
else
PTHREAD_FLAGS := -pthread
RPATH_FLAGS := -L. -lsha256d -Wl,-rpath,'$$ORIGIN'
LINK_LIB := libsha256d.so
endif

.PHONY: all test bench clean
all: libsha256d.so test_sha256d bench_sha256d

libsha256d.so: $(OBJECTS)
	$(CC) $(LDFLAGS) -shared -o $@ $^ $(PTHREAD_FLAGS) $(LDLIBS)

test_sha256d: test_sha256d.o $(LINK_LIB)
	$(CC) $(LDFLAGS) -o $@ $< $(if $(IS_MINGW),$(OBJECTS),$(RPATH_FLAGS)) $(PTHREAD_FLAGS) $(LDLIBS)

bench_sha256d: bench_sha256d.o $(LINK_LIB)
	$(CC) $(LDFLAGS) -o $@ $< $(if $(IS_MINGW),$(OBJECTS),$(RPATH_FLAGS)) $(PTHREAD_FLAGS) $(LDLIBS)

%.o: %.c sha256d.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(ARCH_FLAGS) $(PTHREAD_FLAGS) -c -o $@ $<

%.o: %.S
	$(CC) $(CPPFLAGS) $(ARCH_FLAGS) -c -o $@ $<

$(OBJECTS) test_sha256d.o: sha256d_internal.h
sha256d.o: sha256d_pi4_tables.inc

test: test_sha256d
	$(RUNNER) ./test_sha256d

# For manually launched qemu, set SHA256D_QEMU=1 or QEMU_LD_PREFIX in the environment.
bench: bench_sha256d
	$(RUNNER) ./bench_sha256d $(BENCH_COUNT)

clean:
	$(RM) sha256d.o sha256d_neon.o sha256d_aarch64.o sha256d_crypto.o sha256d_crypto_aarch64.o test_sha256d.o bench_sha256d.o \
		libsha256d.so libsha256d.dll test_sha256d test_sha256d.exe \
		bench_sha256d bench_sha256d.exe
