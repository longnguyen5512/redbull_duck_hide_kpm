# redbull_duck_hide_kpm

KPatch-Next Kernel Patch Module (`redbull_duck_hide.kpm`, `v1.2.0`) for **Google Pixel 5 (`redfin`)** and ARM64 Android kernels.

## Features

- **Duck Detector & Root Stealth (`uid >= 10000`)**:
  - Hooks `openat`, `faccessat`, `faccessat2`, and `newfstatat` (`__NR3264_fstatat`) via `fp_hook_syscalln`: returns `-ENOENT` for `/data/adb`, `/data/adb/*`, `su` binaries, and `superuser.rc`, and `-EACCES` for `/proc/kallsyms` and `/proc/modules`.
  - Hooks `uname` (`__NR_uname`) to strip custom kernel suffixes (`-redbullNEXT`, `-dirty`) from `utsname.release`.
- **Hybrid Mount / OverlayFS / Magic Mount Stealth (`uid >= 10000`)**:
  - Inline-hooks `show_mountinfo` and `show_vfsmnt` to strip suspicious mount lines (`/data/adb`, `overlay`, `KSU`, `hybrid`, `magisk`, `apatch`, `/dev/block/loop`, `debug_ramdisk`) from `/proc/mounts` and `/proc/*/mountinfo`.
- **Fallback NoMount & Hybrid Mount VFS Backends**:
  - Probes `register_key_type()` for `"nomount"` (wire protocol `v23`, `NM_MAGIC_SIG`) and `"hybridmount"` (`hm1`, `HM_MAGIC_SIG`) during `KPM_INIT`.
  - If the running kernel already provides them (`-EEXIST`, such as `306kernels-redbull`), skips registration without hook conflicts.
  - If missing (e.g. stock/unpatched GKI kernels), handles userspace `key_type` payloads (`GET_VERSION`, `ADD_RULE`, `DEL_RULE`, `ADD_UID`, `DEL_UID`, `CLEAR_*`, `BLOCK_ISOLATED`) and hooks `getname_flags()` for VFS path redirection and per-UID whiteouts.
- **Runtime Control (`KPM_CTL0`)**:
  - Supports `enable` / `disable` and prints `blocked`, `uname`, `nm_fb`, `hm_fb`, and `vfs_redir` counters to `dmesg`.

## Build

```bash
make
```

Outputs `redbull_duck_hide.kpm` (ARM64 ELF relocatable). Copy to `/data/adb/kp-next/kpm/redbull_duck_hide.kpm` or load via KPatch-Next Manager.
