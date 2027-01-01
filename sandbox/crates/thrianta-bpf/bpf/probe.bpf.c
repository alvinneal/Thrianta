/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/*
 * Feasibility probe for `doctor --probe-bpf`. It answers which hooks exist,
 * which can sleep, where bpf_d_path is accepted (BPF-16), and what privileges
 * loading needs (DOC-04).
 *
 * No program here changes any decision: LSM programs return 0 (no objection),
 * cgroup programs return 1 (allow).
 *
 * Program names, after thr_: b_ basic, s_ sleepable, d_ calls bpf_d_path, x_ sleepable and
 * calls bpf_d_path. '?' means "not loaded unless selected".
 */
#include "kernel_types.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} thr_events SEC(".maps");

/* Set by user space; only that process is counted. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, __u64);
} thr_probe SEC(".maps");

/* Counts file opens by the probing process: proof that LSM hooks run. */
static __always_inline void count_own_open(void)
{
	__u32 pid_key = 0, hit_key = 1;
	__u64 *pid = bpf_map_lookup_elem(&thr_probe, &pid_key);
	__u64 *hits = bpf_map_lookup_elem(&thr_probe, &hit_key);

	if (!pid || !hits)
		return;
	if (*pid && bpf_get_current_pid_tgid() >> 32 == *pid)
		__sync_fetch_and_add(hits, 1);
}

#define BASIC(hook)                                                            \
	SEC("?lsm/" #hook) int thr_b_##hook(__u64 *ctx) { return 0; }              \
	SEC("?lsm.s/" #hook) int thr_s_##hook(__u64 *ctx) { return 0; }

#define D_PATH_BODY(expr)                                                      \
	{                                                                      \
		char buf[128];                                                 \
		struct path *p = (expr);                                       \
		if (!p)                                                        \
			return 0;                                              \
		long n = bpf_d_path(p, buf, sizeof(buf));                      \
		if (n < 0)                                                     \
			return 0;                                              \
		return 0;                                                      \
	}

#define WITH_PATH(hook, expr)                                                  \
	BASIC(hook)                                                            \
	SEC("?lsm/" #hook) int thr_d_##hook(__u64 *ctx) D_PATH_BODY(expr)          \
	SEC("?lsm.s/" #hook) int thr_x_##hook(__u64 *ctx) D_PATH_BODY(expr)

#define ARG(type, n) ((type *)ctx[n])

static __always_inline struct path *file_path(struct file *f)
{
	return f ? &f->f_path : 0;
}

/* Hooks named in spec section 5.3. */
SEC("?lsm/file_open") int thr_b_file_open(__u64 *ctx)
{
	count_own_open();
	return 0;
}
SEC("?lsm.s/file_open") int thr_s_file_open(__u64 *ctx) { return 0; }
SEC("?lsm/file_open") int thr_d_file_open(__u64 *ctx) D_PATH_BODY(file_path(ARG(struct file, 0)))
SEC("?lsm.s/file_open") int thr_x_file_open(__u64 *ctx) D_PATH_BODY(file_path(ARG(struct file, 0)))

BASIC(inode_create)
BASIC(inode_mkdir)
BASIC(inode_link)
BASIC(inode_symlink)
BASIC(inode_unlink)
BASIC(inode_rmdir)
BASIC(inode_rename)
BASIC(inode_setattr)
WITH_PATH(bprm_check_security, file_path(ARG(struct linux_binprm, 0)->file))
BASIC(bprm_committing_creds)
BASIC(task_alloc)
BASIC(socket_connect)
BASIC(socket_create)
WITH_PATH(sb_mount, ARG(struct path, 1))
WITH_PATH(move_mount, ARG(struct path, 1))
WITH_PATH(sb_pivotroot, ARG(struct path, 1))
BASIC(ptrace_access_check)
BASIC(ptrace_traceme)
WITH_PATH(mmap_file, file_path(ARG(struct file, 0)))
WITH_PATH(file_mprotect, file_path(ARG(struct vm_area_struct, 0)->vm_file))
BASIC(bpf)
BASIC(perf_event_open)
BASIC(kernel_module_request)

/* Same operations with a full path argument (needs CONFIG_SECURITY_PATH). */
WITH_PATH(path_mknod, ARG(struct path, 0))
WITH_PATH(path_mkdir, ARG(struct path, 0))
WITH_PATH(path_link, ARG(struct path, 1))
WITH_PATH(path_symlink, ARG(struct path, 0))
WITH_PATH(path_unlink, ARG(struct path, 0))
WITH_PATH(path_rmdir, ARG(struct path, 0))
WITH_PATH(path_rename, ARG(struct path, 0))
WITH_PATH(path_truncate, ARG(struct path, 0))
WITH_PATH(path_chmod, ARG(struct path, 0))
WITH_PATH(path_chown, ARG(struct path, 0))

/* Hooks that close gaps found while reviewing section 5.3. */
BASIC(inode_mknod)
BASIC(inode_setxattr)
BASIC(inode_removexattr)
WITH_PATH(file_truncate, file_path(ARG(struct file, 0)))
BASIC(unix_stream_connect)
BASIC(unix_may_send)
WITH_PATH(unix_find, ARG(struct path, 0))
BASIC(userns_create)

/* BPF-10 and BPF-15. */
SEC("?cgroup/connect4") int thr_c_connect4(void *ctx) { return 1; }
SEC("?cgroup/connect6") int thr_c_connect6(void *ctx) { return 1; }
SEC("?cgroup/sendmsg4") int thr_c_sendmsg4(void *ctx) { return 1; }
SEC("?cgroup/sendmsg6") int thr_c_sendmsg6(void *ctx) { return 1; }
SEC("?tp/sched/sched_process_exec") int thr_t_exec(void *ctx) { return 0; }
SEC("?tp/sched/sched_process_exit") int thr_t_exit(void *ctx) { return 0; }
SEC("?tp_btf/sched_process_exec") int thr_r_exec(__u64 *ctx) { return 0; }
SEC("?tp_btf/sched_process_exit") int thr_r_exit(__u64 *ctx) { return 0; }
