# redbull_duck_hide_kpm

KPatch-Next Kernel Patch Module (`redbull_duck_hide.kpm`, `v1.3.0`) for **Google Pixel 5 (`redfin`)** and ARM64 Android kernels.

## Features

- **Duck Detector & Root Stealth (`uid >= 10000`)**:
  - Hooks `openat`, `faccessat`, `faccessat2`, and `newfstatat` (`__NR3264_fstatat`) via `fp_hook_syscalln`: returns `-ENOENT` for `/data/adb`, `/data/adb/*`, `su` binaries, and `superuser.rc`, and `-EACCES` for `/proc/kallsyms` and `/proc/modules`.
  - Hooks `uname` (`__NR_uname`) to strip custom kernel suffixes (`-redbullNEXT`, `-dirty`) from `utsname.release`.
- **Hybrid Mount / OverlayFS / Magic Mount Stealth (`uid >= 10000`)**:
  - Inline-hooks `show_mountinfo` and `show_vfsmnt` to strip suspicious mount lines (`/data/adb`, `overlay`, `KSU`, `hybrid`, `magisk`, `apatch`, `/dev/block/loop`, `debug_ramdisk`) from `/proc/mounts` and `/proc/*/mountinfo`.
- **Fallback NoMount / Hybrid Mount VFS Backend** (only for kernels with neither driver built in):
  - Stays off when `kallsyms` shows a built-in driver, such as on `306kernels-redbull`.
  - Registers no `key_type`. It answers only the `add_key()` calls the kernel rejected with `-ENODEV`, so it is harmless even when embedded in `boot.img` (`pre-kernel-init`).
  - Serves one backend per boot, `"nomount"` (`v23`) or `"hybridmount"` (`hm1`), chosen on first use by the installed KernelSU module (`nomount` / `hybrid_mount`, including a pending install in `modules_update`). With neither installed, or the module disabled, it does nothing. If both are present, only the one linked at `/data/adb/metamodule` counts.
  - Handles `GET_VERSION`, `ADD_RULE`, `DEL_RULE`, `ADD_UID`, `DEL_UID`, `CLEAR_*` and `BLOCK_ISOLATED`, and applies redirects and per-UID whiteouts in a `getname_flags()` hook. Rule and UID listing (`GET_LIST`, `GET_UIDS`) are not implemented.
- **Runtime Control (`KPM_CTL0`)**:
  - Supports `enable` / `disable` and prints `blocked`, `uname`, `mount_hide`, `vfs_native`, `vfs_fallback` and `vfs_redir` to `dmesg`.

> **Upgrading from `v1.2.0` or older:** remove an embedded copy from `boot.img` first. Those versions took the `nomount` / `hybridmount` key types before the kernel could register them, which broke both drivers.

## Build

```bash
make
```

Outputs `redbull_duck_hide.kpm` (ARM64 ELF relocatable). Copy to `/data/adb/kp-next/kpm/redbull_duck_hide.kpm` or load via KPatch-Next Manager.
