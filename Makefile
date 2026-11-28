ifndef KP_DIR
    KP_DIR = /Users/karrynguyen/.gemini/antigravity/brain/058c08ed-15bb-46e8-ad4e-6993a4a235b4/scratch/KPatch-Next
endif

CC := /Users/karrynguyen/Library/Android/sdk/ndk/23.1.7779620/toolchains/llvm/prebuilt/darwin-x86_64/bin/aarch64-linux-android31-clang

INCLUDE_DIRS := . include patch/include linux/include linux/arch/arm64/include linux/tools/arch/arm64/include
INCLUDE_FLAGS := $(foreach dir,$(INCLUDE_DIRS),-I$(KP_DIR)/kernel/$(dir))

# -mno-outline-atomics: a KPM has no libgcc/compiler-rt to resolve __aarch64_* helpers.
CFLAGS := -Wall -O2 -fno-PIC -fno-common -ffreestanding -nostdinc -mgeneral-regs-only -mno-outline-atomics $(INCLUDE_FLAGS)

all: redbull_duck_hide.kpm

redbull_duck_hide.kpm: redbull_duck_hide.o
	$(CC) -nostdlib -r -o $@ $^

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

.PHONY: clean
clean:
	rm -f *.o *.kpm
