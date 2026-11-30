# AGENTS.md

This file provides guidance to Antigravity and other AI coding agents when working with code in this repository.

## Overview

`redbull_duck_hide.kpm` is a KPatch-Next kernel patch module (a freestanding ARM64 ELF relocatable) for the Pixel 5 (`redfin`) and other ARM64 Android kernels. It hides root and mount traces from app UIDs (`uid >= 10000`) so Duck Detector and similar checks don't see them. It can also stand in for the NoMount / Hybrid Mount VFS backends on kernels that lack them. It is one component of the stack in `../pixel5-root-suite/`. The whole implementation is in `redbull_duck_hide.c`.

## Build

```bash
make                      # → redbull_duck_hide.kpm
make KP_DIR=/path/to/KPatch-Next
make clean
```

- `KP_DIR` must point to a KPatch-Next checkout. Headers come from `$KP_DIR/kernel/{include,patch/include,linux/...}`. The default in the `Makefile` is a hardcoded scratch path, so override it when building elsewhere.
- `CC` is hardcoded to NDK `23.1.7779620` `aarch64-linux-android31-clang` (darwin-x86_64). Flags: `-ffreestanding -nostdinc -fno-PIC -mgeneral-regs-only`. That means no libc and no FP/SIMD registers in kernel context.
- The built `redbull_duck_hide.kpm` is **committed to git**. Rebuild it and commit it with any source change.
- Install by copying to `/data/adb/kp-next/kpm/` or loading through KPatch-Next Manager. There are no tests. Verify on a device with `dmesg | grep redbull-duck-hide`: init prints `event= err= vfs_native= add_key= getname= mount=`, and `KPM_CTL0` prints counters.

## Architecture

- **No kernel headers for internals.** The file declares its own minimal ABI structs (`kpm_filename`, `kpm_path`, `kpm_seq_file`, `kpm_new_utsname`, and the NoMount/HM payload headers). It resolves kernel functions at init time with `kallsyms_lookup_name` (`__arch_copy_from_user`, `getname_flags`, `getname_kernel`, `kern_path`, `vmalloc`, `show_mountinfo`, `show_vfsmnt`, etc.). Struct layouts must match the 4.19 target kernel. Check every resolved pointer for null before use. Do not hardcode `gfp_t` values: they differ between kernel versions.
- **Syscall hooks** go through `fp_hook_syscalln`: `faccessat`, `faccessat2`, `openat`, and `newfstatat` return `-ENOENT` for `/data/adb*`, `su`, and `superuser.rc`, and `-EACCES` for `/proc/kallsyms` and `/proc/modules`. A `uname` after-hook strips the kernel suffixes (`-redbullNEXT`, `-dirty`).
- **Inline hooks** go through `hook_wrap2`/`hook_wrap3`. `show_mountinfo` and `show_vfsmnt` drop suspicious mount lines (overlay, KSU, magisk, `/dev/block/loop`, …) from `/proc/*/mount*`.
- **Fallback VFS backend.** Active only on kernels with neither driver built in: `vfs_fallback_init` bails out if any of `native_vfs_symbols` is in kallsyms. **Never `register_key_type()` here.** An embedded KPM loads at `pre-kernel-init`, ahead of the built-in drivers, and would take their names (that bug broke both drivers up to v1.2.0). Instead an `add_key` syscall after-hook answers calls the kernel returned `-ENODEV` for. `vfs_select` picks one backend per boot from the installed KernelSU module and must mirror `../306kernels-redbull/fs/vfs_provider.c`. Payloads are parsed by `handle_vfs_payload` into a fixed table of `MAX_VFS_RULES` entries and applied in a `getname_flags` after-hook. Rule paths carry a length and no NUL; a redirect replaces the whole `struct filename`, never its `name` pointer. **The payload formats must stay byte-compatible with the userspace `nm` / `hybrid-mount` CLIs and the in-kernel implementations** in `../306kernels-redbull/fs/{nomount,hybridmount}`.
- **Lifecycle.** `KPM_INIT` installs the hooks. `KPM_CTL0` takes `enable` or `disable` and logs counters. `KPM_EXIT` must undo exactly what init succeeded at: the `mount_hooked` bitmask and the `getname_hooked` / `add_key_hooked` flags. Any new hook needs a matching flag and teardown.

When bumping the version, update `KPM_VERSION` in the source and the version in `README.md`. The suite README in `../pixel5-root-suite` may also quote it.
