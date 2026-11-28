/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * redbull_duck_hide.c - KPatch-Next KPM for Pixel 5 (redfin, 4.19) & GKI
 *
 * 1. Duck Detector & root stealth for app UIDs (>= 10000):
 *    - Blocks root/su/KSU paths in openat, faccessat, faccessat2, newfstatat.
 *    - Blocks unprivileged app reads of /proc/kallsyms and /proc/modules.
 *    - Sanitizes custom kernel suffixes (-redbullNEXT, -dirty) in uname().
 *
 * 2. Fallback NoMount ("nomount", v23) & Hybrid Mount VFS ("hybridmount", hm1)
 *    kernel backends when the running kernel does not already provide them:
 *    - Probes register_key_type(); if -EEXIST, skips without hook conflict.
 *    - If missing, handles userspace key_type payloads and hooks getname_flags()
 *      for VFS path redirection and per-UID whiteouts.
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
KPM_VERSION("1.2.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("nyx");
KPM_DESCRIPTION("Duck Detector stealth, mountinfo hiding & fallback NoMount/HybridMount VFS KPM");

#define APP_UID_MIN 10000u
#define UTS_FIELD_LEN 65
#define GFP_KERNEL_VAL 0xcc0u

/* --- Minimal kernel ABI structs for key_type & filename --- */
struct key;
struct key_preparsed_payload {
    char *description;
    void *type_data[2];
    const void *data;
    size_t datalen;
    size_t quotalen;
    uint64_t expiry;
};

struct kpm_key_type {
    const char *name;
    size_t def_datalen;
    int (*vet_description)(const char *description);
    int (*preparse)(struct key_preparsed_payload *prep);
    void (*free_preparse)(struct key_preparsed_payload *prep);
    int (*instantiate)(struct key *key, struct key_preparsed_payload *prep);
    uint64_t reserved[16];
};

struct kpm_filename {
    const char *name;
    const char __user *uptr;
    int refcnt;
    void *aname;
    const char iname[];
};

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

/* --- Resolved kernel symbols --- */
static int (*fn_register_key_type)(struct kpm_key_type *) = 0;
static void (*fn_unregister_key_type)(struct kpm_key_type *) = 0;
static unsigned long (*fn_arch_copy_from_user)(void *to, const void __user *from, unsigned long n) = 0;
static int (*fn_capable)(int cap) = 0;
static void *fn_getname_flags = 0;
static void (*fn_putname)(struct kpm_filename *name) = 0;
static char *(*fn_kstrdup)(const char *s, unsigned int gfp) = 0;
static void *(*fn_kmalloc)(size_t size, unsigned int gfp) = 0;
static void (*fn_kfree)(const void *ptr) = 0;
static void *fn_show_mountinfo = 0;
static void *fn_show_vfsmnt = 0;

static int nm_registered = 0;
static int hm_registered = 0;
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

static void after_getname_flags(hook_fargs3_t *args, void *udata)
{
    struct kpm_filename *res = (struct kpm_filename *)args->ret;
    if (!res || (unsigned long)res >= (unsigned long)(-4095L) || !res->name) return;

    uint32_t uid = current_uid();
    if (uid_is_isolated(uid)) return;

    const char *path = res->name;
    for (int i = 0; i < MAX_VFS_RULES; i++) {
        struct vfs_rule_entry *r = &vfs_rules[i];
        if (!r->active) continue;
        if (!rule_matches_uid(r, uid)) continue;
        if (strcmp(path, r->v_path) != 0) continue;

        if (r->flags & VFS_FLAG_WHITEOUT) {
            /* Release the original filename struct before returning -ENOENT */
            if (fn_putname) fn_putname(res);
            args->ret = (uint64_t)(long)(-ENOENT);
            vfs_redirect_count++;
            return;
        }
        if (r->r_path[0] && fn_kstrdup) {
            /* putname() kfree()s res->name when res->name != res->iname, so kstrdup() avoids leaks */
            char *dup = fn_kstrdup(r->r_path, GFP_KERNEL_VAL);
            if (dup) {
                res->name = dup;
                vfs_redirect_count++;
            }
            return;
        }
    }
}

static int vfs_add_rule(int is_hm, uint32_t flags, uint32_t uid, uint32_t uid_end,
                        uint32_t deny_start, uint32_t deny_end, const char *vp, const char *rp)
{
    if (!vp || !vp[0] || strlen(vp) >= MAX_PATH_BUF) return -EINVAL;
    if (!(flags & VFS_FLAG_WHITEOUT) && (!rp || strlen(rp) >= MAX_PATH_BUF)) return -EINVAL;

    int free_idx = -1;
    for (int i = 0; i < MAX_VFS_RULES; i++) {
        if (vfs_rules[i].active) {
            if (vfs_rules[i].is_hm == is_hm &&
                vfs_rules[i].uid == uid &&
                vfs_rules[i].uid_end == uid_end &&
                !strcmp(vfs_rules[i].v_path, vp)) {
                free_idx = i;
                break;
            }
        } else if (free_idx < 0) {
            free_idx = i;
        }
    }
    if (free_idx < 0) return -ENOSPC;

    struct vfs_rule_entry *e = &vfs_rules[free_idx];
    e->active = 1;
    e->is_hm = is_hm;
    e->flags = flags;
    e->uid = uid;
    e->uid_end = uid_end;
    e->deny_start = deny_start;
    e->deny_end = deny_end;
    strncpy(e->v_path, vp, MAX_PATH_BUF - 1);
    e->v_path[MAX_PATH_BUF - 1] = '\0';
    if (rp && !(flags & VFS_FLAG_WHITEOUT)) {
        strncpy(e->r_path, rp, MAX_PATH_BUF - 1);
        e->r_path[MAX_PATH_BUF - 1] = '\0';
    } else {
        e->r_path[0] = '\0';
    }
    return 0;
}

static int vfs_del_rule(int is_hm, uint32_t uid, uint32_t uid_end, const char *vp)
{
    if (!vp) return -EINVAL;
    for (int i = 0; i < MAX_VFS_RULES; i++) {
        if (vfs_rules[i].active && vfs_rules[i].is_hm == is_hm &&
            vfs_rules[i].uid == uid && vfs_rules[i].uid_end == uid_end &&
            !strcmp(vfs_rules[i].v_path, vp)) {
            vfs_rules[i].active = 0;
            return 0;
        }
    }
    return -ENOENT;
}

static int handle_vfs_payload(unsigned long user_addr, int is_hm)
{
    if (!fn_arch_copy_from_user || !fn_kmalloc || !fn_kfree) return -EFAULT;
    struct vfs_payload *p = (struct vfs_payload *)fn_kmalloc(sizeof(*p), GFP_KERNEL_VAL);
    if (!p) return -ENOMEM;

    if (fn_arch_copy_from_user(p, (const void __user *)user_addr, sizeof(*p)) != 0) {
        fn_kfree(p);
        return -EFAULT;
    }

    uint64_t expected_magic = is_hm ? HM_MAGIC_SIG : NM_MAGIC_SIG;
    if (p->magic != expected_magic) {
        fn_kfree(p);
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
                p->status = vfs_add_rule(1, h.flags, h.uid, h.uid, 0, 0, cur, cur + h.v_len);
                cur += h.v_len + h.r_len;
            } else {
                struct nm_rule_hdr h;
                if ((size_t)(lim - cur) < sizeof(h)) { p->status = -EINVAL; break; }
                memcpy(&h, cur, sizeof(h));
                cur += sizeof(h);
                if (!h.v_len || h.v_len + h.r_len > (size_t)(lim - cur)) { p->status = -EINVAL; break; }
                p->status = vfs_add_rule(0, h.flags, h.uid, h.uid_end, h.deny_start, h.deny_end, cur, cur + h.v_len);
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
                p->status = vfs_del_rule(1, h.uid, h.uid, cur);
                cur += h.v_len;
            } else {
                struct nm_del_hdr h;
                if ((size_t)(lim - cur) < sizeof(h)) { p->status = -EINVAL; break; }
                memcpy(&h, cur, sizeof(h));
                cur += sizeof(h);
                if (!h.v_len || h.v_len > (size_t)(lim - cur)) { p->status = -EINVAL; break; }
                p->status = vfs_del_rule(0, h.uid, h.uid_end, cur);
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
    fn_kfree(p);
    return 0;
}

static int common_key_preparse(struct key_preparsed_payload *prep, int is_hm)
{
    unsigned long user_addr = 0;
    if (fn_capable && !fn_capable(21 /* CAP_SYS_ADMIN */)) return -EPERM;
    if (prep->datalen == 8) user_addr = (unsigned long)(*(const uint64_t *)prep->data);
    else if (prep->datalen == 4) user_addr = (unsigned long)(*(const uint32_t *)prep->data);
    else return -EINVAL;
    if (user_addr) (void)handle_vfs_payload(user_addr, is_hm);
    return -ECANCELED;
}

static int nm_key_preparse(struct key_preparsed_payload *prep) { return common_key_preparse(prep, 0); }
static int hm_key_preparse(struct key_preparsed_payload *prep) { return common_key_preparse(prep, 1); }
static int dummy_instantiate(struct key *key, struct key_preparsed_payload *prep) { return -EINVAL; }
static void dummy_free_preparse(struct key_preparsed_payload *prep) {}

static struct kpm_key_type nm_fallback_key_type = {
    .name = "nomount",
    .preparse = nm_key_preparse,
    .free_preparse = dummy_free_preparse,
    .instantiate = dummy_instantiate,
};

static struct kpm_key_type hm_fallback_key_type = {
    .name = "hybridmount",
    .preparse = hm_key_preparse,
    .free_preparse = dummy_free_preparse,
    .instantiate = dummy_instantiate,
};

static long redbull_duck_hide_init(const char *args, const char *event, void *__user reserved)
{
    hook_err_t err = HOOK_NO_ERR;

    err |= fp_hook_syscalln(__NR_faccessat, 3, before_faccessat, 0, 0);
    err |= fp_hook_syscalln(__NR_faccessat2, 4, before_faccessat, 0, 0);
    err |= fp_hook_syscalln(__NR_openat, 4, before_openat, 0, 0);
    err |= fp_hook_syscalln(__NR3264_fstatat, 4, before_newfstatat, 0, 0);
    err |= fp_hook_syscalln(__NR_uname, 1, 0, after_uname, 0);

    fn_register_key_type = (typeof(fn_register_key_type))kallsyms_lookup_name("register_key_type");
    fn_unregister_key_type = (typeof(fn_unregister_key_type))kallsyms_lookup_name("unregister_key_type");
    fn_arch_copy_from_user = (typeof(fn_arch_copy_from_user))kallsyms_lookup_name("__arch_copy_from_user");
    fn_capable = (typeof(fn_capable))kallsyms_lookup_name("capable");
    fn_getname_flags = (void *)kallsyms_lookup_name("getname_flags");
    fn_putname = (typeof(fn_putname))kallsyms_lookup_name("putname");
    fn_kstrdup = (typeof(fn_kstrdup))kallsyms_lookup_name("kstrdup");
    fn_kmalloc = (typeof(fn_kmalloc))kallsyms_lookup_name("__kmalloc");
    fn_kfree = (typeof(fn_kfree))kallsyms_lookup_name("kfree");

    if (fn_register_key_type && fn_arch_copy_from_user && fn_getname_flags && fn_kstrdup) {
        /* Only register fallback key_types if the kernel doesn't already provide them (-EEXIST) */
        if (fn_register_key_type(&nm_fallback_key_type) == 0) nm_registered = 1;
        if (fn_register_key_type(&hm_fallback_key_type) == 0) hm_registered = 1;
        if (nm_registered || hm_registered) {
            if (hook_wrap3(fn_getname_flags, 0, after_getname_flags, 0) == HOOK_NO_ERR) {
                getname_hooked = 1;
            }
        }
    }

    fn_show_mountinfo = (void *)kallsyms_lookup_name("show_mountinfo");
    fn_show_vfsmnt = (void *)kallsyms_lookup_name("show_vfsmnt");
    if (fn_show_mountinfo && hook_wrap2(fn_show_mountinfo, before_show_mount, after_show_mount, 0) == HOOK_NO_ERR) {
        mount_hooked |= 1;
    }
    if (fn_show_vfsmnt && hook_wrap2(fn_show_vfsmnt, before_show_mount, after_show_mount, 0) == HOOK_NO_ERR) {
        mount_hooked |= 2;
    }

    pr_info("redbull-duck-hide: init err=%d nm_fb=%d hm_fb=%d getname=%d mount=%d\n",
            err, nm_registered, hm_registered, getname_hooked, mount_hooked);
    return 0;
}

static long redbull_duck_hide_ctl0(const char *args, char *__user out_msg, int outlen)
{
    if (args) {
        if (!strcmp(args, "enable")) enabled = 1;
        else if (!strcmp(args, "disable")) enabled = 0;
    }
    pr_info("redbull-duck-hide: enabled=%d blocked=%lu uname=%lu mount_hide=%lu nm_fb=%d hm_fb=%d vfs_redir=%lu\n",
            enabled, blocked_path_count, sanitized_uname_count, hidden_mount_count,
            nm_registered, hm_registered, vfs_redirect_count);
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
    if (getname_hooked && fn_getname_flags) unhook(fn_getname_flags);
    if (nm_registered && fn_unregister_key_type) fn_unregister_key_type(&nm_fallback_key_type);
    if (hm_registered && fn_unregister_key_type) fn_unregister_key_type(&hm_fallback_key_type);

    pr_info("redbull-duck-hide: exit\n");
    return 0;
}

KPM_INIT(redbull_duck_hide_init);
KPM_CTL0(redbull_duck_hide_ctl0);
KPM_EXIT(redbull_duck_hide_exit);
