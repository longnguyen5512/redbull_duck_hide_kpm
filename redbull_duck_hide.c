/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * redbull_duck_hide.c - KPatch-Next KPM for Pixel 5 (redfin, 4.19) & GKI
 *
 * 1. Duck Detector & root stealth for app UIDs (>= 10000):
 *    - Blocks root/su/KSU paths in openat, faccessat, faccessat2, newfstatat.
 *    - Blocks unprivileged app reads of /proc/kallsyms and /proc/modules.
 *    - Sanitizes custom kernel suffixes (-redbullNEXT, -dirty) in uname().
 *
 * 2. Fallback NoMount ("nomount", v23) / Hybrid Mount VFS ("hybridmount", hm1)
 *    backend, only for kernels that have neither driver built in:
 *    - Stays off when kallsyms shows a built-in driver.
 *    - Answers add_key() calls the kernel rejected with -ENODEV. It registers no
 *      key_type, so it can never take a name away from a real driver, even when
 *      it is embedded in the boot image and loads before the kernel's initcalls.
 *    - Serves one backend per boot, and only if the matching KernelSU module is
 *      installed. With neither module installed it does nothing.
 *    - Redirects and whiteouts paths in a getname_flags() hook.
 */

#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <uapi/asm-generic/unistd.h>
#include <uapi/asm-generic/errno.h>
#include <syscall.h>
#include <hook.h>
#include <kputils.h>
#include <kallsyms.h>

KPM_NAME("redbull-duck-hide");
KPM_VERSION("1.3.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("nyx");
KPM_DESCRIPTION("Duck Detector stealth, mountinfo hiding & fallback NoMount/HybridMount VFS KPM");

#define APP_UID_MIN 10000u
#define UTS_FIELD_LEN 65

/* --- Minimal kernel ABI structs --- */
struct kpm_filename {
    const char *name;
    const char __user *uptr;
    int refcnt;
    void *aname;
    const char iname[];
};

struct kpm_path {
    void *mnt;
    void *dentry;
};
#define KPM_LOOKUP_FOLLOW 0x0001

struct kpm_seq_file {
    char *buf;
    size_t size;
    size_t from;
    size_t count;
};

struct kpm_new_utsname {
    char sysname[UTS_FIELD_LEN];
    char nodename[UTS_FIELD_LEN];
    char release[UTS_FIELD_LEN];
    char version[UTS_FIELD_LEN];
    char machine[UTS_FIELD_LEN];
    char domainname[UTS_FIELD_LEN];
};

/* --- Wire protocol shared by NoMount & Hybrid Mount VFS --- */
#define NM_MAGIC_SIG 0x4E4F4D4F554E54ULL
#define HM_MAGIC_SIG 0x4859425249444D4FULL
#define VFS_FLAG_WHITEOUT (1u << 2)

enum {
    VFS_CMD_GET_VERSION = 0,
    VFS_CMD_ADD_RULE = 1,
    VFS_CMD_DEL_RULE = 2,
    VFS_CMD_ADD_UID = 3,
    VFS_CMD_DEL_UID = 4,
    VFS_CMD_CLEAR_ALL = 5,
    VFS_CMD_CLEAR_RULES = 6,
    VFS_CMD_CLEAR_UIDS = 7,
    VFS_CMD_GET_LIST = 8,
    VFS_CMD_GET_UIDS = 9,
    VFS_CMD_BLOCK_ISOLATED = 10,
    VFS_CMD_GET_ISOLATED = 11,
};

struct vfs_payload {
    uint64_t magic;
    uint32_t cmd;
    uint32_t target_uid;
    int32_t status;
    uint32_t arg1;
    uint32_t data_size;
    char buffer[4068];
} __attribute__((packed));

struct nm_rule_hdr {
    uint32_t flags;
    uint32_t uid;
    uint32_t uid_end;
    uint32_t deny_start;
    uint32_t deny_end;
    uint16_t v_len;
    uint16_t r_len;
} __attribute__((packed));

struct nm_del_hdr {
    uint32_t uid;
    uint32_t uid_end;
    uint32_t deny_start;
    uint32_t deny_end;
    uint16_t v_len;
} __attribute__((packed));

struct hm_rule_hdr {
    uint32_t flags;
    uint32_t uid;
    uint16_t v_len;
    uint16_t r_len;
} __attribute__((packed));

struct hm_del_hdr {
    uint32_t uid;
    uint16_t v_len;
} __attribute__((packed));

#define MAX_VFS_RULES 256
#define MAX_ISO_UIDS 64
#define MAX_PATH_BUF 256

struct vfs_rule_entry {
    int active;
    int is_hm;
    uint32_t flags;
    uint32_t uid;
    uint32_t uid_end;
    uint32_t deny_start;
    uint32_t deny_end;
    char v_path[MAX_PATH_BUF];
    char r_path[MAX_PATH_BUF];
};

static struct vfs_rule_entry vfs_rules[MAX_VFS_RULES];
static uint32_t isolated_uids[MAX_ISO_UIDS];
static int isolated_count = 0;
static int block_isolated_uids = 0;

enum {
    VFS_NONE = -1,
    VFS_NOMOUNT = 0,
    VFS_HYBRIDMOUNT = 1,
};

static const struct {
    const char *key_type;
    const char *module_id;
} vfs_backends[] = {
    [VFS_NOMOUNT] = { "nomount", "nomount" },
    [VFS_HYBRIDMOUNT] = { "hybridmount", "hybrid_mount" },
};

/* Chosen on first use, then fixed until reboot. */
static int vfs_active = VFS_NONE;

/* Symbols that exist only when the kernel carries a driver of its own. */
static const char *native_vfs_symbols[] = {
    "vfs_provider_prepare",
    "nomount_activate",
    "nomount_init",
    "nm_key_preparse",
    "hybridmount_activate",
    "hybridmount_init",
    "hm_key_preparse",
};

/* --- Resolved kernel symbols --- */
static unsigned long (*fn_arch_copy_from_user)(void *to, const void __user *from, unsigned long n) = 0;
static void *fn_getname_flags = 0;
static void (*fn_putname)(struct kpm_filename *name) = 0;
static struct kpm_filename *(*fn_getname_kernel)(const char *name) = 0;
static int (*fn_kern_path)(const char *name, unsigned int flags, struct kpm_path *path) = 0;
static void (*fn_path_put)(const struct kpm_path *path) = 0;
static void *(*fn_vmalloc)(unsigned long size) = 0;
static void (*fn_vfree)(const void *ptr) = 0;
static void *fn_show_mountinfo = 0;
static void *fn_show_vfsmnt = 0;

static int native_vfs = 0;
static int add_key_hooked = 0;
static int getname_hooked = 0;
static int mount_hooked = 0;

static int enabled = 1;
static unsigned long blocked_path_count = 0;
static unsigned long sanitized_uname_count = 0;
static unsigned long vfs_redirect_count = 0;
static unsigned long hidden_mount_count = 0;

static inline int is_app_uid(void)
{
    return enabled && current_uid() >= APP_UID_MIN;
}

static int str_starts_with(const char *s, const char *prefix)
{
    while (*prefix) {
        if (*s++ != *prefix++) return 0;
    }
    return 1;
}

static const char *blocked_exact_paths[] = {
    "/data/adb",
    "/sbin/su",
    "/system/bin/su",
    "/system/xbin/su",
    "/vendor/bin/su",
    "/su/bin/su",
    "/data/local/su",
    "/data/local/xbin/su",
    "/data/local/tmp/su",
    "/dev/socket/su",
    "/dev/com.koushikdutta.superuser.daemon",
    "/system/etc/init/superuser.rc",
    "/vendor/etc/init/superuser.rc",
};

static int is_hidden_root_path(const char *path)
{
    if (!path || path[0] != '/') return 0;
    if (str_starts_with(path, "/data/adb/")) return 1;
    if (str_starts_with(path, "/su/bin/")) return 1;
    for (unsigned long i = 0; i < sizeof(blocked_exact_paths) / sizeof(blocked_exact_paths[0]); i++) {
        if (!strcmp(path, blocked_exact_paths[i])) return 1;
    }
    return 0;
}

static int is_restricted_proc_path(const char *path)
{
    if (!path || path[0] != '/') return 0;
    return !strcmp(path, "/proc/kallsyms") || !strcmp(path, "/proc/modules");
}

static void check_user_path(hook_fargs4_t *args, const char __user *filename)
{
    char buf[MAX_PATH_BUF];
    if (!filename || !is_app_uid()) return;

    long len = compat_strncpy_from_user(buf, filename, sizeof(buf));
    if (len <= 0) return;
    buf[sizeof(buf) - 1] = '\0';

    if (is_hidden_root_path(buf)) {
        blocked_path_count++;
        args->ret = (uint64_t)(-ENOENT);
        args->skip_origin = 1;
    } else if (is_restricted_proc_path(buf)) {
        blocked_path_count++;
        args->ret = (uint64_t)(-EACCES);
        args->skip_origin = 1;
    }
}

static void before_faccessat(hook_fargs4_t *args, void *udata)
{
    check_user_path(args, (const char __user *)syscall_argn(args, 1));
}

static void before_openat(hook_fargs4_t *args, void *udata)
{
    check_user_path(args, (const char __user *)syscall_argn(args, 1));
}

static void before_newfstatat(hook_fargs4_t *args, void *udata)
{
    check_user_path(args, (const char __user *)syscall_argn(args, 1));
}

static void strip_suffix(char *s, const char *needle)
{
    char *p = strstr(s, needle);
    if (p) *p = '\0';
}

static void after_uname(hook_fargs1_t *args, void *udata)
{
    if ((long)args->ret != 0 || !is_app_uid()) return;

    struct kpm_new_utsname __user *u_uts = (struct kpm_new_utsname __user *)syscall_argn(args, 0);
    if (!u_uts) return;

    char rel[UTS_FIELD_LEN];
    if (compat_strncpy_from_user(rel, u_uts->release, sizeof(rel)) <= 0) return;
    rel[UTS_FIELD_LEN - 1] = '\0';

    if (strstr(rel, "-redbullNEXT") || strstr(rel, "-dirty")) {
        strip_suffix(rel, "-redbullNEXT");
        strip_suffix(rel, "-dirty");
        if (compat_copy_to_user(u_uts->release, rel, sizeof(rel)) == 0) {
            sanitized_uname_count++;
        }
    }
}

/* --- Hybrid Mount / OverlayFS / Magic Mount stealth in /proc/mounts & mountinfo --- */
static int buf_contains(const char *haystack, size_t hlen, const char *needle)
{
    size_t nlen = strlen(needle);
    if (!nlen || hlen < nlen) return 0;
    for (size_t i = 0; i <= hlen - nlen; i++) {
        if (haystack[i] == needle[0] && !memcmp(haystack + i, needle, nlen)) return 1;
    }
    return 0;
}

static const char *suspicious_mount_markers[] = {
    "/data/adb",
    "overlay",
    "KSU",
    "hybrid",
    "magisk",
    "apatch",
    "/dev/block/loop",
    "debug_ramdisk",
};

static void before_show_mount(hook_fargs2_t *args, void *udata)
{
    struct kpm_seq_file *m = (struct kpm_seq_file *)args->arg0;
    args->local.data0 = m ? (uint64_t)m->count : 0;
}

static void after_show_mount(hook_fargs2_t *args, void *udata)
{
    if ((long)args->ret != 0 || !is_app_uid()) return;
    struct kpm_seq_file *m = (struct kpm_seq_file *)args->arg0;
    if (!m || !m->buf) return;

    size_t old_count = (size_t)args->local.data0;
    if (m->count <= old_count || m->count > m->size) return;

    /* Roll back seq_file->count to drop the just-formatted mount line without touching root/init views */
    const char *line = m->buf + old_count;
    size_t len = m->count - old_count;
    for (unsigned long i = 0; i < sizeof(suspicious_mount_markers) / sizeof(suspicious_mount_markers[0]); i++) {
        if (buf_contains(line, len, suspicious_mount_markers[i])) {
            m->count = old_count;
            hidden_mount_count++;
            return;
        }
    }
}

/* --- Fallback NoMount / HybridMount VFS backend --- */
static int uid_is_isolated(uint32_t uid)
{
    for (int i = 0; i < isolated_count; i++) {
        if (isolated_uids[i] == uid) return 1;
    }
    return 0;
}

static int rule_matches_uid(const struct vfs_rule_entry *r, uint32_t uid)
{
    if (r->uid == 0 && r->uid_end == 0) return 1;
    if (uid < r->uid || uid > r->uid_end) return 0;
    if (r->deny_end >= r->deny_start && r->deny_end > 0) {
        if (uid >= r->deny_start && uid <= r->deny_end) return 0;
    }
    return 1;
}

static int is_error_ptr(const void *ptr)
{
    return (unsigned long)ptr >= (unsigned long)(-4095L);
}

static void after_getname_flags(hook_fargs3_t *args, void *udata)
{
    if (vfs_active == VFS_NONE) return;

    struct kpm_filename *res = (struct kpm_filename *)args->ret;
    if (!res || is_error_ptr(res) || !res->name) return;

    uint32_t uid = current_uid();
    if (uid_is_isolated(uid)) return;

    const char *path = res->name;
    for (int i = 0; i < MAX_VFS_RULES; i++) {
        struct vfs_rule_entry *r = &vfs_rules[i];
        if (!__atomic_load_n(&r->active, __ATOMIC_ACQUIRE)) continue;
        if (!rule_matches_uid(r, uid)) continue;
        if (strcmp(path, r->v_path) != 0) continue;

        if (r->flags & VFS_FLAG_WHITEOUT) {
            /* Release the original filename struct before returning -ENOENT */
            fn_putname(res);
            args->ret = (uint64_t)(long)(-ENOENT);
            vfs_redirect_count++;
        } else if (r->r_path[0]) {
            /* putname() owns the layout of struct filename, so swap the whole
             * object rather than the name pointer inside it. */
            struct kpm_filename *redirected = fn_getname_kernel(r->r_path);
            if (!redirected || is_error_ptr(redirected)) return;
            fn_putname(res);
            args->ret = (uint64_t)redirected;
            vfs_redirect_count++;
        }
        return;
    }
}

/* Paths in a payload carry a length and no NUL terminator. */
static int rule_path_equals(const char *stored, const char *path, uint16_t len)
{
    return len < MAX_PATH_BUF && strlen(stored) == len && !memcmp(stored, path, len);
}

static int vfs_add_rule(int is_hm, uint32_t flags, uint32_t uid, uint32_t uid_end,
                        uint32_t deny_start, uint32_t deny_end,
                        const char *vp, uint16_t v_len, const char *rp, uint16_t r_len)
{
    int whiteout = flags & VFS_FLAG_WHITEOUT;

    if (!v_len || v_len >= MAX_PATH_BUF) return -EINVAL;
    if (!whiteout && (!r_len || r_len >= MAX_PATH_BUF)) return -EINVAL;

    int free_idx = -1;
    for (int i = 0; i < MAX_VFS_RULES; i++) {
        if (vfs_rules[i].active) {
            if (vfs_rules[i].is_hm == is_hm &&
                vfs_rules[i].uid == uid &&
                vfs_rules[i].uid_end == uid_end &&
                rule_path_equals(vfs_rules[i].v_path, vp, v_len)) {
                free_idx = i;
                break;
            }
        } else if (free_idx < 0) {
            free_idx = i;
        }
    }
    if (free_idx < 0) return -ENOSPC;

    struct vfs_rule_entry *e = &vfs_rules[free_idx];
    __atomic_store_n(&e->active, 0, __ATOMIC_RELEASE);
    e->is_hm = is_hm;
    e->flags = flags;
    e->uid = uid;
    e->uid_end = uid_end;
    e->deny_start = deny_start;
    e->deny_end = deny_end;
    memcpy(e->v_path, vp, v_len);
    e->v_path[v_len] = '\0';
    if (!whiteout) {
        memcpy(e->r_path, rp, r_len);
        e->r_path[r_len] = '\0';
    } else {
        e->r_path[0] = '\0';
    }
    /* Publish only once the entry is complete: getname readers take no lock. */
    __atomic_store_n(&e->active, 1, __ATOMIC_RELEASE);
    return 0;
}

static int vfs_del_rule(int is_hm, uint32_t uid, uint32_t uid_end, const char *vp, uint16_t v_len)
{
    for (int i = 0; i < MAX_VFS_RULES; i++) {
        if (vfs_rules[i].active && vfs_rules[i].is_hm == is_hm &&
            vfs_rules[i].uid == uid && vfs_rules[i].uid_end == uid_end &&
            rule_path_equals(vfs_rules[i].v_path, vp, v_len)) {
            __atomic_store_n(&vfs_rules[i].active, 0, __ATOMIC_RELEASE);
            return 0;
        }
    }
    return -ENOENT;
}

static int handle_vfs_payload(unsigned long user_addr, int is_hm)
{
    /* vmalloc needs no gfp flags, whose values differ between kernel versions. */
    struct vfs_payload *p = (struct vfs_payload *)fn_vmalloc(sizeof(*p));
    if (!p) return -ENOMEM;

    if (fn_arch_copy_from_user(p, (const void __user *)user_addr, sizeof(*p)) != 0) {
        fn_vfree(p);
        return -EFAULT;
    }

    uint64_t expected_magic = is_hm ? HM_MAGIC_SIG : NM_MAGIC_SIG;
    if (p->magic != expected_magic) {
        fn_vfree(p);
        return -EFAULT;
    }

    p->status = 0;
    switch (p->cmd) {
    case VFS_CMD_GET_VERSION: {
        const char *ver = is_hm ? "hm1" : "23";
        size_t len = strlen(ver);
        memcpy(p->buffer, ver, len);
        p->data_size = (uint32_t)len;
        break;
    }
    case VFS_CMD_ADD_RULE: {
        uint32_t off = p->arg1, end = p->data_size;
        if (end > sizeof(p->buffer) || off > end) { p->status = -EINVAL; break; }
        char *cur = p->buffer + off;
        char *lim = p->buffer + end;
        while (cur < lim) {
            if (is_hm) {
                struct hm_rule_hdr h;
                if ((size_t)(lim - cur) < sizeof(h)) { p->status = -EINVAL; break; }
                memcpy(&h, cur, sizeof(h));
                cur += sizeof(h);
                if (!h.v_len || h.v_len + h.r_len > (size_t)(lim - cur)) { p->status = -EINVAL; break; }
                int rc = vfs_add_rule(1, h.flags, h.uid, h.uid, 0, 0,
                                      cur, h.v_len, cur + h.v_len, h.r_len);
                if (!p->status) p->status = rc;
                cur += h.v_len + h.r_len;
            } else {
                struct nm_rule_hdr h;
                if ((size_t)(lim - cur) < sizeof(h)) { p->status = -EINVAL; break; }
                memcpy(&h, cur, sizeof(h));
                cur += sizeof(h);
                if (!h.v_len || h.v_len + h.r_len > (size_t)(lim - cur)) { p->status = -EINVAL; break; }
                int rc = vfs_add_rule(0, h.flags, h.uid, h.uid_end, h.deny_start, h.deny_end,
                                      cur, h.v_len, cur + h.v_len, h.r_len);
                if (!p->status) p->status = rc;
                cur += h.v_len + h.r_len;
            }
        }
        p->arg1 = (uint32_t)(cur - p->buffer);
        break;
    }
    case VFS_CMD_DEL_RULE: {
        uint32_t off = p->arg1, end = p->data_size;
        if (end > sizeof(p->buffer) || off > end) { p->status = -EINVAL; break; }
        char *cur = p->buffer + off;
        char *lim = p->buffer + end;
        while (cur < lim) {
            if (is_hm) {
                struct hm_del_hdr h;
                if ((size_t)(lim - cur) < sizeof(h)) { p->status = -EINVAL; break; }
                memcpy(&h, cur, sizeof(h));
                cur += sizeof(h);
                if (!h.v_len || h.v_len > (size_t)(lim - cur)) { p->status = -EINVAL; break; }
                int rc = vfs_del_rule(1, h.uid, h.uid, cur, h.v_len);
                if (!p->status) p->status = rc;
                cur += h.v_len;
            } else {
                struct nm_del_hdr h;
                if ((size_t)(lim - cur) < sizeof(h)) { p->status = -EINVAL; break; }
                memcpy(&h, cur, sizeof(h));
                cur += sizeof(h);
                if (!h.v_len || h.v_len > (size_t)(lim - cur)) { p->status = -EINVAL; break; }
                int rc = vfs_del_rule(0, h.uid, h.uid_end, cur, h.v_len);
                if (!p->status) p->status = rc;
                cur += h.v_len;
            }
        }
        p->arg1 = (uint32_t)(cur - p->buffer);
        break;
    }
    case VFS_CMD_ADD_UID:
        if (!uid_is_isolated(p->target_uid) && isolated_count < MAX_ISO_UIDS) {
            isolated_uids[isolated_count++] = p->target_uid;
        }
        break;
    case VFS_CMD_DEL_UID:
        for (int i = 0; i < isolated_count; i++) {
            if (isolated_uids[i] == p->target_uid) {
                isolated_uids[i] = isolated_uids[--isolated_count];
                break;
            }
        }
        break;
    case VFS_CMD_CLEAR_RULES:
        for (int i = 0; i < MAX_VFS_RULES; i++) {
            if (vfs_rules[i].is_hm == is_hm) vfs_rules[i].active = 0;
        }
        break;
    case VFS_CMD_CLEAR_UIDS:
        isolated_count = 0;
        break;
    case VFS_CMD_CLEAR_ALL:
        for (int i = 0; i < MAX_VFS_RULES; i++) {
            if (vfs_rules[i].is_hm == is_hm) vfs_rules[i].active = 0;
        }
        isolated_count = 0;
        break;
    case VFS_CMD_BLOCK_ISOLATED:
        block_isolated_uids = p->arg1 ? 1 : 0;
        break;
    case VFS_CMD_GET_ISOLATED:
        p->buffer[0] = block_isolated_uids ? '1' : '0';
        p->buffer[1] = '\n';
        p->data_size = 2;
        break;
    default:
        p->status = -ENOSYS;
        break;
    }

    (void)compat_copy_to_user((void __user *)user_addr, p, sizeof(*p));
    fn_vfree(p);
    return 0;
}

/* --- Backend selection, mirroring fs/vfs_provider.c in 306kernels-redbull --- */
static void str_append(char *dst, size_t size, const char *src)
{
    size_t len = strlen(dst);
    while (*src && len + 1 < size) dst[len++] = *src++;
    dst[len] = '\0';
}

static void adb_path(char *buf, size_t size, const char *dir, const char *id, const char *file)
{
    buf[0] = '\0';
    str_append(buf, size, "/data/adb/");
    str_append(buf, size, dir);
    str_append(buf, size, "/");
    str_append(buf, size, id);
    str_append(buf, size, file);
}

static int adb_exists(const char *dir, const char *id, const char *file)
{
    char name[128];
    struct kpm_path path;

    adb_path(name, sizeof(name), dir, id, file);
    if (fn_kern_path(name, KPM_LOOKUP_FOLLOW, &path)) return 0;
    fn_path_put(&path);
    return 1;
}

static int module_installed(const char *id)
{
    /* A pending install or update: ksud runs customize.sh from here. */
    if (adb_exists("modules_update", id, "")) return 1;

    return adb_exists("modules", id, "/module.prop") &&
           !adb_exists("modules", id, "/disable") &&
           !adb_exists("modules", id, "/remove");
}

/* ksud allows a single metamodule and links it at /data/adb/metamodule. */
static int is_linked_metamodule(const char *id)
{
    char name[128];
    struct kpm_path link, dir;
    int same = 0;

    if (fn_kern_path("/data/adb/metamodule", KPM_LOOKUP_FOLLOW, &link)) return 0;
    adb_path(name, sizeof(name), "modules", id, "");
    if (!fn_kern_path(name, KPM_LOOKUP_FOLLOW, &dir)) {
        same = link.dentry == dir.dentry;
        fn_path_put(&dir);
    }
    fn_path_put(&link);
    return same;
}

static int vfs_select(int id)
{
    int active = __atomic_load_n(&vfs_active, __ATOMIC_ACQUIRE);
    if (active != VFS_NONE) return active == id;

    if (!module_installed(vfs_backends[id].module_id)) return 0;
    /* Should both ever be present, only the linked metamodule counts. */
    if (module_installed(vfs_backends[!id].module_id) &&
        !is_linked_metamodule(vfs_backends[id].module_id)) return 0;

    if (__atomic_compare_exchange_n(&vfs_active, &active, id, 0,
                                    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        pr_info("redbull-duck-hide: %s fallback selected until reboot\n", vfs_backends[id].key_type);
        return 1;
    }
    return active == id;
}

/* add_key(type, description, payload, plen, keyring) */
static void after_add_key(hook_fargs5_t *args, void *udata)
{
    /* -ENODEV means no driver in the kernel owns this key type. */
    if ((long)args->ret != -ENODEV || current_uid() != 0) return;

    char type[16];
    const char __user *u_type = (const char __user *)syscall_argn(args, 0);
    if (compat_strncpy_from_user(type, u_type, sizeof(type)) <= 0) return;
    type[sizeof(type) - 1] = '\0';

    int id;
    if (!strcmp(type, vfs_backends[VFS_NOMOUNT].key_type)) id = VFS_NOMOUNT;
    else if (!strcmp(type, vfs_backends[VFS_HYBRIDMOUNT].key_type)) id = VFS_HYBRIDMOUNT;
    else return;

    if (!vfs_select(id)) return;

    /* The payload is the userspace address of the request page. */
    const void __user *u_payload = (const void __user *)syscall_argn(args, 2);
    size_t plen = (size_t)syscall_argn(args, 3);
    uint64_t user_addr = 0;
    if (plen != 8 && plen != 4) {
        args->ret = (uint64_t)(long)(-EINVAL);
        return;
    }
    if (fn_arch_copy_from_user(&user_addr, u_payload, plen) != 0) {
        args->ret = (uint64_t)(long)(-EFAULT);
        return;
    }
    if (user_addr) (void)handle_vfs_payload((unsigned long)user_addr, id == VFS_HYBRIDMOUNT);
    args->ret = (uint64_t)(long)(-ECANCELED);
}

static void vfs_fallback_init(void)
{
    for (unsigned long i = 0; i < sizeof(native_vfs_symbols) / sizeof(native_vfs_symbols[0]); i++) {
        if (kallsyms_lookup_name(native_vfs_symbols[i])) {
            native_vfs = 1;
            return;
        }
    }

    fn_arch_copy_from_user = (typeof(fn_arch_copy_from_user))kallsyms_lookup_name("__arch_copy_from_user");
    fn_getname_flags = (void *)kallsyms_lookup_name("getname_flags");
    fn_putname = (typeof(fn_putname))kallsyms_lookup_name("putname");
    fn_getname_kernel = (typeof(fn_getname_kernel))kallsyms_lookup_name("getname_kernel");
    fn_kern_path = (typeof(fn_kern_path))kallsyms_lookup_name("kern_path");
    fn_path_put = (typeof(fn_path_put))kallsyms_lookup_name("path_put");
    fn_vmalloc = (typeof(fn_vmalloc))kallsyms_lookup_name("vmalloc");
    fn_vfree = (typeof(fn_vfree))kallsyms_lookup_name("vfree");

    if (!fn_arch_copy_from_user || !fn_getname_flags || !fn_putname || !fn_getname_kernel ||
        !fn_kern_path || !fn_path_put || !fn_vmalloc || !fn_vfree) return;

    if (hook_wrap3(fn_getname_flags, 0, after_getname_flags, 0) != HOOK_NO_ERR) return;
    getname_hooked = 1;

    if (fp_hook_syscalln(__NR_add_key, 5, 0, after_add_key, 0) == HOOK_NO_ERR) {
        add_key_hooked = 1;
    }
}

static long redbull_duck_hide_init(const char *args, const char *event, void *__user reserved)
{
    hook_err_t err = HOOK_NO_ERR;

    err |= fp_hook_syscalln(__NR_faccessat, 3, before_faccessat, 0, 0);
    err |= fp_hook_syscalln(__NR_faccessat2, 4, before_faccessat, 0, 0);
    err |= fp_hook_syscalln(__NR_openat, 4, before_openat, 0, 0);
    err |= fp_hook_syscalln(__NR3264_fstatat, 4, before_newfstatat, 0, 0);
    err |= fp_hook_syscalln(__NR_uname, 1, 0, after_uname, 0);

    vfs_fallback_init();

    fn_show_mountinfo = (void *)kallsyms_lookup_name("show_mountinfo");
    fn_show_vfsmnt = (void *)kallsyms_lookup_name("show_vfsmnt");
    if (fn_show_mountinfo && hook_wrap2(fn_show_mountinfo, before_show_mount, after_show_mount, 0) == HOOK_NO_ERR) {
        mount_hooked |= 1;
    }
    if (fn_show_vfsmnt && hook_wrap2(fn_show_vfsmnt, before_show_mount, after_show_mount, 0) == HOOK_NO_ERR) {
        mount_hooked |= 2;
    }

    pr_info("redbull-duck-hide: init event=%s err=%d vfs_native=%d add_key=%d getname=%d mount=%d\n",
            event ? event : "?", err, native_vfs, add_key_hooked, getname_hooked, mount_hooked);
    return 0;
}

static long redbull_duck_hide_ctl0(const char *args, char *__user out_msg, int outlen)
{
    if (args) {
        if (!strcmp(args, "enable")) enabled = 1;
        else if (!strcmp(args, "disable")) enabled = 0;
    }
    pr_info("redbull-duck-hide: enabled=%d blocked=%lu uname=%lu mount_hide=%lu vfs_native=%d vfs_fallback=%s vfs_redir=%lu\n",
            enabled, blocked_path_count, sanitized_uname_count, hidden_mount_count, native_vfs,
            vfs_active == VFS_NONE ? "off" : vfs_backends[vfs_active].key_type, vfs_redirect_count);
    return 0;
}

static long redbull_duck_hide_exit(void *__user reserved)
{
    fp_unhook_syscalln(__NR_faccessat, before_faccessat, 0);
    fp_unhook_syscalln(__NR_faccessat2, before_faccessat, 0);
    fp_unhook_syscalln(__NR_openat, before_openat, 0);
    fp_unhook_syscalln(__NR3264_fstatat, before_newfstatat, 0);
    fp_unhook_syscalln(__NR_uname, 0, after_uname);

    if ((mount_hooked & 1) && fn_show_mountinfo) unhook(fn_show_mountinfo);
    if ((mount_hooked & 2) && fn_show_vfsmnt) unhook(fn_show_vfsmnt);
    if (add_key_hooked) fp_unhook_syscalln(__NR_add_key, 0, after_add_key);
    if (getname_hooked) unhook(fn_getname_flags);

    pr_info("redbull-duck-hide: exit\n");
    return 0;
}

KPM_INIT(redbull_duck_hide_init);
KPM_CTL0(redbull_duck_hide_ctl0);
KPM_EXIT(redbull_duck_hide_exit);
