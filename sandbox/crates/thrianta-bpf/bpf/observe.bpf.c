/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/*
 * Reports what happens in a sandbox, and refuses what the grant does not allow.
 * An LSM program returns 0 for "no objection", a cgroup program 1. Enforced so far:
 * files (rules.h), and that nothing runs before the rules are there. The programs
 * for connections, mounts and the rest only report.
 *
 * What is decided never depends on whether it can be reported (BPF-04).
 */
#include "kernel_types.h"
#include "events.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#define MAX_SANDBOXES 256
#include "rules.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* /sys/fs/cgroup/thrianta.slice/sbx-<id> is always at this depth. */
#define SANDBOX_LEVEL 2
/* SEC-19: one sandbox cannot fill the shared buffer faster than this. */
#define MAX_EVENTS_PER_S 100000
#define SECOND 1000000000ull

/* BPF_RB_NO_WAKEUP: the daemon looks at the buffer on a timer. */
#define NO_WAKEUP 1

#define FMODE_WRITE 2u
#define O_TRUNC 01000u
#define O_TMPFILE_BIT 020000000u
#define MNT_NS_INTERNAL ((unsigned long)-22)
#define VM_WRITE 2ul
#define PROT_WRITE 2ul
#define PROT_EXEC 4ul
#define AF_UNIX 1
#define AF_INET 2
#define AF_INET6 10
#define EPERM 1

/* sandbox.flags. Not set for `run --no-isolate`, where nothing is blocked. */
#define ISOLATED 1

struct sandbox {
	__u64 emitted;
	__u64 dropped;
	__u64 window;
	__u64 in_window;
	__u64 lsm_ran;	/* set by file_open: proof that LSM programs run */
	__u64 flags;	/* set by the daemon, never changed */
};

/* Key: cgroup id of the sandbox. Written only by the daemon. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_SANDBOXES);
	__type(key, __u64);
	__type(value, struct sandbox);
} thr_sandboxes SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 16 * 1024 * 1024);
} thr_events SEC(".maps");

struct seen {
	__u64 sandbox;
	__u64 a;
	__u64 b;
	__u64 c;
	__u32 op;
	__u32 d;
};

/* SEC-18: LRU, so a flood evicts old entries (more events, never fewer). */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct seen);
	__type(value, __u8);
} thr_seen SEC(".maps");

/* BPF-01: NULL for every process outside a sandbox. */
static __always_inline struct sandbox *current_sandbox(__u64 *id)
{
	*id = bpf_get_current_ancestor_cgroup_id(SANDBOX_LEVEL);
	if (!*id)
		return 0;
	return bpf_map_lookup_elem(&thr_sandboxes, id);
}

static __always_inline int over_rate(struct sandbox *s)
{
	__u64 now = bpf_ktime_get_ns() / SECOND;

	if (s->window != now) {
		s->window = now;
		s->in_window = 0;
	}
	return __sync_fetch_and_add(&s->in_window, 1) >= MAX_EVENTS_PER_S;
}

/* BPF-04: a record, or 0. The caller has to look at that once and call `lost`:
 * Linux 6.1 does not remember that a record was there when it is asked twice. */
#define RESERVE(s, type) \
	(over_rate(s) ? (type *)0 : (type *)bpf_ringbuf_reserve(&thr_events, sizeof(type), 0))

static __always_inline void lost(struct sandbox *s)
{
	__sync_fetch_and_add(&s->dropped, 1);
}

static __always_inline void submit(struct sandbox *s, void *rec)
{
	__sync_fetch_and_add(&s->emitted, 1);
	bpf_ringbuf_submit(rec, NO_WAKEUP);
}

/* The answer of an LSM program that says no. A compiler turns `x ? -EPERM : 0`
 * into arithmetic that Linux 6.12 cannot follow, and then the kernel does not
 * load the program. It cannot do that with a value it does not know. */
static __always_inline int refuse(void)
{
	int no;

	asm volatile("%0 = %1" : "=r"(no) : "i"(-EPERM));
	return no;
}

/* An ask is a refusal until somebody has answered (DMN-13). */
#define REFUSED(decided) (((decided) >> 16 & 0xff) >= V_ASK)
#define ANSWER(decided) (REFUSED(decided) ? refuse() : 0)
/* For an operation on two files, the stricter answer counts. */
#define STRICTER(a, b) (((a) >> 16 & 0xff) >= ((b) >> 16 & 0xff) ? (a) : (b))

/* Not while the sandbox is being set up, and never with `run --no-isolate`. */
static __always_inline int has_rules(__u64 *id)
{
	return !!bpf_map_lookup_elem(&thr_rules, id);
}

/* `decide` takes a number. What a hook gets is a pointer that the kernel keeps track
 * of, and does not let pass for one. Read from memory, it is only a number. */
static __always_inline __u32 judged(__u64 id, struct dentry *dentry, __u32 action, __u32 more)
{
	__u64 file = 0;

	bpf_probe_read_kernel(&file, sizeof(file), &dentry);
	return decide(id, file, action, more);
}

/* Whether this is a file of the project, and there are rules for it. */
static __always_inline int ruled(__u64 *id, struct super_block *sb)
{
	return has_rules(id) && in_project(id, sb);
}

static __always_inline void fill(struct thr_hdr *h, __u8 kind, __u8 op, __u64 sandbox)
{
	struct task_struct *t = (void *)bpf_get_current_task();
	__u64 id = bpf_get_current_pid_tgid();

	h->abi = THR_ABI;
	h->kind = kind;
	h->op = op;
	h->flags = 0;
	h->ts = bpf_ktime_get_ns();
	h->sandbox = sandbox;
	h->cgroup = bpf_get_current_cgroup_id();
	h->start_time = BPF_CORE_READ(t, group_leader, start_boottime);
	h->pid = (__u32)id;
	h->tgid = id >> 32;
	h->ppid = BPF_CORE_READ(t, real_parent, tgid);
	h->uid = (__u32)bpf_get_current_uid_gid();
}

/* Returns 1 if this was reported before. */
static __always_inline int seen_before(struct seen *key)
{
	__u8 one = 1;

	if (bpf_map_lookup_elem(&thr_seen, key))
		return 1;
	bpf_map_update_elem(&thr_seen, key, &one, 0);
	return 0;
}

struct walk {
	struct dentry *dentry;
	struct vfsmount *mnt;
	struct dentry *root;
	struct vfsmount *root_mnt;
	char *buf;
	__u32 off;
	__u32 complete;
	__u32 project;	/* `root` is the top of the project's file system */
};

/* One step up. The masks repeat what the checks above them guarantee, because
 * verifiers before 6.7 look at only one pass of the loop. */
static long walk_step(__u32 i, void *data)
{
	struct walk *w = data;
	struct dentry *dentry = w->dentry, *parent;
	struct vfsmount *mnt = w->mnt;
	const unsigned char *name;
	__u32 len, off = w->off;

	if (!dentry || !mnt)
		return 1;
	if (dentry == w->root && mnt == w->root_mnt) {
		w->complete = 1;
		return 1;
	}
	parent = BPF_CORE_READ(dentry, d_parent);
	if (w->project && dentry == parent)
		return 1;
	if (!w->project && (dentry == BPF_CORE_READ(mnt, mnt_root) || dentry == parent)) {
		struct mount *m = (void *)mnt - bpf_core_field_offset(struct mount, mnt);
		struct mount *up = BPF_CORE_READ(m, mnt_parent);

		if (!up || up == m)
			return 1;
		w->dentry = BPF_CORE_READ(m, mnt_mountpoint);
		w->mnt = (void *)up + bpf_core_field_offset(struct mount, mnt);
		return 0;
	}
	len = BPF_CORE_READ(dentry, d_name.len);
	name = BPF_CORE_READ(dentry, d_name.name);
	if (!len || len >= NAME_ROOM || len + 1 > off)
		return 1;
	off = (off - len - 1) & (PATH_MAX_LEN - 1);
	w->buf[off] = '/';
	if (bpf_probe_read_kernel(&w->buf[off + 1], len & (NAME_ROOM - 1), name))
		return 1;
	w->off = off;
	w->dentry = parent;
	return 0;
}

#define PROJECT "/workspace"
#define PROJECT_LEN (sizeof(PROJECT) - 1)

/*
 * Writes the path of (mnt, dentry) to the end of out->buf. In the project that is
 * its place there, which the rules are about. Elsewhere it is the path as seen from
 * the process's root. On overflow, excessive depth or a mount that is not reachable
 * from the root, the path is unknown (BPF-17).
 *
 * The buffer is the ring buffer record itself. A per-CPU scratch buffer could
 * be overwritten by another task that preempts this one.
 */
static __noinline void walk(struct thr_path *out, __u32 *flags, struct vfsmount *mnt,
			    struct dentry *dentry, int project)
{
	struct task_struct *t = (void *)bpf_get_current_task();
	struct walk w = {
		.dentry = dentry,
		.mnt = mnt,
		.root = BPF_CORE_READ(t, fs, root.dentry),
		.root_mnt = BPF_CORE_READ(t, fs, root.mnt),
		.buf = out->buf,
		.off = PATH_MAX_LEN,
	};
	struct super_block *sb = BPF_CORE_READ(dentry, d_sb);
	__u32 off;

	if (project) {
		w.project = 1;
		w.root = BPF_CORE_READ(sb, s_root);
		w.root_mnt = mnt;
	}
	out->off = 0;
	out->len = 0;
	bpf_loop(MAX_DEPTH + 1, walk_step, &w, 0);
	off = w.off;
	if (w.project && w.complete && off >= PROJECT_LEN && off <= PATH_MAX_LEN) {
		off = (off - PROJECT_LEN) & (PATH_MAX_LEN - 1);
		__builtin_memcpy(&out->buf[off], PROJECT, PROJECT_LEN);
	} else if (w.project) {
		w.complete = 0;
	}
	if (!w.complete || off > PATH_MAX_LEN) {
		*flags |= F_TRUNCATED_PATH;
		return;
	}
	if (off == PATH_MAX_LEN) {
		off = PATH_MAX_LEN - 1;
		out->buf[off] = '/';
	}
	out->off = off;
	out->len = PATH_MAX_LEN - off;
}

static __always_inline void inode_facts(struct thr_file *e, struct inode *inode)
{
	e->ino = inode ? BPF_CORE_READ(inode, i_ino) : 0;
	e->dev = inode ? BPF_CORE_READ(inode, i_sb, s_dev) : 0;
	e->mode = inode ? BPF_CORE_READ(inode, i_mode) : 0;
}

/* Reports one operation on (dir->mnt, dentry), and what was decided about it. */
static __always_inline void report(struct sandbox *s, __u64 id, __u8 op, struct path *dir,
				   struct dentry *dentry, __u32 mode, __u32 decided)
{
	struct thr_file *e = RESERVE(s, struct thr_file);

	if (!e) {
		lost(s);
		return;
	}
	fill(&e->h, THR_FILE, op, id);
	e->h.flags |= decided;
	inode_facts(e, BPF_CORE_READ(dentry, d_inode));
	if (!e->dev)	/* does not exist yet */
		e->dev = BPF_CORE_READ(dentry, d_sb, s_dev);
	if (mode)
		e->mode = mode;
	walk(&e->path, &e->h.flags, BPF_CORE_READ(dir, mnt), dentry,
	     ruled(&id, BPF_CORE_READ(dentry, d_sb)));
	submit(s, e);
}

/* Decides about one operation, and reports it. */
static __always_inline int one_file(__u8 op, struct path *dir, struct dentry *dentry, __u32 mode,
				    __u32 action, __u32 more)
{
	__u64 id;
	struct sandbox *s = current_sandbox(&id);
	__u32 decided;

	if (!s)
		return 0;
	if (mode & (S_ISUID | S_ISGID))
		more |= SETID;
	decided = judged(id, dentry, action, more);
	report(s, id, op, dir, dentry, mode, decided);
	return ANSWER(decided);
}

/* BPF-16a. Internal opens are the kernel's own; nothing else may match. */
static __always_inline int overlay_internal(struct file *f)
{
	struct dentry *d = BPF_CORE_READ(f, f_path.dentry);
	struct vfsmount *mnt = BPF_CORE_READ(f, f_path.mnt);
	struct mount *m = (void *)mnt - bpf_core_field_offset(struct mount, mnt);

	if (BPF_CORE_READ(f, f_inode) != BPF_CORE_READ(d, d_inode))
		return 1;
	return (unsigned long)BPF_CORE_READ(m, mnt_ns) == MNT_NS_INTERNAL &&
	       !(BPF_CORE_READ(d, d_sb, s_flags) & SB_KERNMOUNT);
}

static __always_inline void d_path(struct thr_path *out, __u32 *flags, struct path *p)
{
	long n = bpf_d_path(p, out->buf, PATH_MAX_LEN);

	out->off = 0;
	out->len = 0;
	if (n > 1 && n <= PATH_MAX_LEN)
		out->len = n - 1;	/* without the terminator */
	else
		*flags |= F_TRUNCATED_PATH;
}

/* BPF-05, BPF-16a: `file_open` for one open. */
static __always_inline __u32 decide_open(__u64 id, struct file *f, int internal, int write)
{
	struct dentry *dentry = BPF_CORE_READ(f, f_path.dentry);
	struct inode *inode = BPF_CORE_READ(f, f_inode);
	__u32 action = write ? WRITE : READ, more = 0;

	/* The kernel opens a file of the project for another file system, which lies
	 * on top of it. Who opened what there is not known here. */
	if (internal)
		return ruled(&id, BPF_CORE_READ(inode, i_sb)) ? DECIDED(V_DENY, WHY_STACKED) : 0;
	/* A file without a name can get one later, with the mode it has now. */
	if (BPF_CORE_READ(f, f_flags) & O_TMPFILE_BIT) {
		action = CREATE;
		if (BPF_CORE_READ(inode, i_mode) & (S_ISUID | S_ISGID))
			more = SETID;
	}
	return judged(id, dentry, action, more);
}

SEC("lsm/file_open") int thr_file_open(__u64 *ctx)
{
	struct file *f = (void *)ctx[0];
	__u64 id;
	struct sandbox *s = current_sandbox(&id);
	struct thr_file *e;
	struct inode *inode;
	int write, internal;
	__u32 decided;

	if (!s)
		return 0;
	if (!s->lsm_ran)
		s->lsm_ran = 1;
	inode = BPF_CORE_READ(f, f_inode);
	/* O_RDONLY | O_TRUNC changes the file too. */
	write = BPF_CORE_READ(f, f_mode) & FMODE_WRITE || BPF_CORE_READ(f, f_flags) & O_TRUNC;
	internal = overlay_internal(f);
	decided = decide_open(id, f, internal, write);
	if (internal && !REFUSED(decided))
		return 0;
	if (!write && !REFUSED(decided)) {
		/* Inode numbers can repeat within an overlay, addresses can be
		 * reused over time; together they identify the file. */
		struct seen key = { .sandbox = id, .a = (__u64)inode,
				    .b = BPF_CORE_READ(inode, i_ino), .op = OP_OPEN_READ };
		if (seen_before(&key))
			return 0;
	}
	e = RESERVE(s, struct thr_file);
	if (!e) {
		lost(s);
		return ANSWER(decided);
	}
	fill(&e->h, THR_FILE, write ? OP_OPEN_WRITE : OP_OPEN_READ, id);
	e->h.flags |= decided;
	if (!write && !REFUSED(decided))
		e->h.flags |= F_DEDUPED;
	inode_facts(e, inode);
	if (!internal && ruled(&id, BPF_CORE_READ(inode, i_sb)))
		walk(&e->path, &e->h.flags, BPF_CORE_READ(f, f_path.mnt), BPF_CORE_READ(f, f_path.dentry), 1);
	else
		d_path(&e->path, &e->h.flags, &f->f_path);
	submit(s, e);
	return ANSWER(decided);
}

#define P(n) ((struct path *)ctx[n])
#define D(n) ((struct dentry *)ctx[n])

/* BPF-06 to BPF-08 */
SEC("lsm/path_mknod") int thr_path_mknod(__u64 *ctx) { return one_file(OP_CREATE, P(0), D(1), ctx[2] & 0xffff, CREATE, 0); }
SEC("lsm/path_mkdir") int thr_path_mkdir(__u64 *ctx) { return one_file(OP_MKDIR, P(0), D(1), ctx[2] & 0xffff, CREATE, DIRECTORY); }
SEC("lsm/path_unlink") int thr_path_unlink(__u64 *ctx) { return one_file(OP_UNLINK, P(0), D(1), 0, DELETE, 0); }
SEC("lsm/path_rmdir") int thr_path_rmdir(__u64 *ctx) { return one_file(OP_RMDIR, P(0), D(1), 0, DELETE, DIRECTORY); }
SEC("lsm/path_chmod") int thr_path_chmod(__u64 *ctx)
{
	return one_file(OP_SETATTR, P(0), BPF_CORE_READ(P(0), dentry), ctx[1] & 0xffff, CHMOD, 0);
}
SEC("lsm/path_chown") int thr_path_chown(__u64 *ctx)
{
	return one_file(OP_SETATTR, P(0), BPF_CORE_READ(P(0), dentry), 0, CHMOD, 0);
}
SEC("lsm/path_truncate") int thr_path_truncate(__u64 *ctx)
{
	return one_file(OP_OPEN_WRITE, P(0), BPF_CORE_READ(P(0), dentry), 0, WRITE, 0);
}

/* Reports an operation with two paths. `text` replaces the second one for symlinks. */
static __always_inline void report2(struct sandbox *s, __u64 id, __u8 op, struct path *dir,
				    struct dentry *dentry, struct path *dir2,
				    struct dentry *dentry2, const char *text, __u32 decided)
{
	struct thr_file2 *e = RESERVE(s, struct thr_file2);
	int project = ruled(&id, BPF_CORE_READ(dentry, d_sb));

	if (!e) {
		lost(s);
		return;
	}
	fill(&e->f.h, THR_FILE2, op, id);
	e->f.h.flags |= decided;
	inode_facts(&e->f, BPF_CORE_READ(dentry, d_inode));
	if (!e->f.dev)
		e->f.dev = BPF_CORE_READ(dentry, d_sb, s_dev);
	walk(&e->f.path, &e->f.h.flags, BPF_CORE_READ(dir, mnt), dentry, project);
	if (text) {
		long n = bpf_probe_read_kernel_str(e->other.buf, PATH_MAX_LEN, text);

		e->other.off = 0;
		e->other.len = n > 0 ? n - 1 : 0;
		if (n <= 0 || n == PATH_MAX_LEN)
			e->f.h.flags |= F_TRUNCATED_PATH;
	} else {
		walk(&e->other, &e->f.h.flags, BPF_CORE_READ(dir2, mnt), dentry2, project);
	}
	submit(s, e);
}

static __always_inline int is_directory(struct dentry *dentry)
{
	struct inode *inode = BPF_CORE_READ(dentry, d_inode);

	return inode && (BPF_CORE_READ(inode, i_mode) & S_IFMT) == S_IFDIR;
}

/* BPF-07: both ends, each with the strictest rule for anything in it. Two names can
 * also be exchanged, so what is at the new one matters as much. */
SEC("lsm/path_rename") int thr_path_rename(__u64 *ctx)
{
	__u64 id;
	struct sandbox *s = current_sandbox(&id);
	__u32 from, to, more;

	if (!s)
		return 0;
	more = is_directory(D(1)) || is_directory(D(3)) ? DIRECTORY : 0;
	from = judged(id, D(1), RENAME, more);
	to = judged(id, D(3), RENAME, more);
	from = STRICTER(from, to);
	report2(s, id, OP_RENAME, P(0), D(1), P(2), D(3), 0, from);
	return ANSWER(from);
}

/* BPF-06: a second name for a file is a second way to write to it, so the file
 * itself must be one that may be written. A hard link never crosses mounts, so the
 * new parent's mount fits both. */
SEC("lsm/path_link") int thr_path_link(__u64 *ctx)
{
	__u64 id;
	struct sandbox *s = current_sandbox(&id);
	__u32 file, name;

	if (!s)
		return 0;
	file = judged(id, D(0), WRITE, 0);
	name = judged(id, D(2), CREATE, 0);
	file = STRICTER(file, name);
	report2(s, id, OP_LINK, P(1), D(2), P(1), D(0), 0, file);
	return ANSWER(file);
}

SEC("lsm/path_symlink") int thr_path_symlink(__u64 *ctx)
{
	__u64 id;
	struct sandbox *s = current_sandbox(&id);
	__u32 decided;

	if (!s)
		return 0;
	decided = judged(id, D(1), CREATE, 0);
	report2(s, id, OP_SYMLINK, P(0), D(1), 0, 0, (const char *)ctx[2], decided);
	return ANSWER(decided);
}

/*
 * BPF-08a. An access control list can do what chmod does, so this is decided like
 * one, but only in the project: the overlay calls these hooks again for its layers,
 * which are other file systems.
 *
 * The hooks get no mount. Outside of the project the path is looked for below the
 * mounts of the working directory and of the root. If it is found, it does lead to
 * this file. If not, the device and inode numbers still identify the file.
 */
static __always_inline int one_xattr(struct dentry *dentry, const char *name)
{
	struct task_struct *t = (void *)bpf_get_current_task();
	struct super_block *sb = BPF_CORE_READ(dentry, d_sb);
	struct vfsmount *mnt;
	__u64 id;
	struct sandbox *s = current_sandbox(&id);
	struct thr_file2 *e;
	__u32 decided = 0;
	int project;
	long n;

	if (!s)
		return 0;
	project = ruled(&id, sb);
	if (project)
		decided = judged(id, dentry, CHMOD, 0);
	e = RESERVE(s, struct thr_file2);
	if (!e) {
		lost(s);
		return ANSWER(decided);
	}
	fill(&e->f.h, THR_FILE2, OP_XATTR, id);
	e->f.h.flags |= decided;
	inode_facts(&e->f, BPF_CORE_READ(dentry, d_inode));
	mnt = BPF_CORE_READ(t, fs, pwd.mnt);
	if (BPF_CORE_READ(mnt, mnt_sb) != sb)
		mnt = BPF_CORE_READ(t, fs, root.mnt);
	e->f.path.off = 0;
	e->f.path.len = 0;
	if (project || BPF_CORE_READ(mnt, mnt_sb) == sb)
		walk(&e->f.path, &e->f.h.flags, mnt, dentry, project);
	else
		e->f.h.flags |= F_TRUNCATED_PATH;
	n = bpf_probe_read_kernel_str(e->other.buf, PATH_MAX_LEN, name);
	e->other.off = 0;
	e->other.len = n > 0 ? n - 1 : 0;
	submit(s, e);
	return ANSWER(decided);
}
SEC("lsm/inode_setxattr") int thr_setxattr(__u64 *ctx) { return one_xattr(D(1), (const char *)ctx[2]); }
SEC("lsm/inode_removexattr") int thr_removexattr(__u64 *ctx) { return one_xattr(D(1), (const char *)ctx[2]); }
/* Since 6.2 ACLs have their own hooks. Loaded only where they exist. */
SEC("?lsm/inode_set_acl") int thr_set_acl(__u64 *ctx) { return one_xattr(D(1), (const char *)ctx[2]); }
SEC("?lsm/inode_remove_acl") int thr_remove_acl(__u64 *ctx) { return one_xattr(D(1), (const char *)ctx[2]); }

/* BPF-09: the check before an exec. Also runs for each script interpreter. */
SEC("lsm/bprm_check_security") int thr_bprm_check(__u64 *ctx)
{
	struct linux_binprm *bprm = (void *)ctx[0];
	__u64 id;
	struct sandbox *s = current_sandbox(&id);
	struct thr_file *e;
	struct file *f;
	__u32 decided = 0;

	if (!s)
		return 0;
	f = bprm->file;
	if (!f)
		return 0;
	/* Whatever goes wrong while a sandbox is set up, no agent starts without
	 * rules. */
	if (s->flags & ISOLATED && !has_rules(&id))
		decided = DECIDED(V_DENY, WHY_EARLY);
	e = RESERVE(s, struct thr_file);
	if (!e) {
		lost(s);
		return ANSWER(decided);
	}
	fill(&e->h, THR_FILE, OP_EXEC, id);
	e->h.flags |= F_EXEC_CHECK | decided;
	inode_facts(e, BPF_CORE_READ(f, f_inode));
	d_path(&e->path, &e->h.flags, &f->f_path);
	submit(s, e);
	return ANSWER(decided);
}

/* BPF-15: an exec that happened, with its arguments. */
SEC("tp_btf/sched_process_exec") int thr_exec(__u64 *ctx)
{
	struct task_struct *t = (void *)ctx[0];
	struct linux_binprm *bprm = (void *)ctx[2];
	__u64 id;
	struct sandbox *s = current_sandbox(&id);
	struct thr_exec *e;
	struct file *f;
	unsigned long start, len;

	if (!s)
		return 0;
	e = RESERVE(s, struct thr_exec);
	if (!e) {
		lost(s);
		return 0;
	}
	fill(&e->f.h, THR_EXEC, OP_EXEC, id);
	f = BPF_CORE_READ(bprm, file);
	inode_facts(&e->f, BPF_CORE_READ(f, f_inode));
	walk(&e->f.path, &e->f.h.flags, BPF_CORE_READ(f, f_path.mnt), BPF_CORE_READ(f, f_path.dentry), 0);
	start = BPF_CORE_READ(t, mm, arg_start);
	len = BPF_CORE_READ(t, mm, arg_end) - start;
	if (len >= ARGV_MAX) {
		len = ARGV_MAX - 1;
		e->f.h.flags |= F_TRUNCATED_ARGV;
	}
	len &= ARGV_MAX - 1;
	if (bpf_probe_read_user(e->argv, len, (void *)start)) {
		len = 0;
		e->f.h.flags |= F_TRUNCATED_ARGV;
	}
	e->argv_len = len;
	submit(s, e);
	return 0;
}

/* Reports an operation that has no path. */
static __always_inline int report_misc(__u8 op, __u64 a, __u64 b, const char *text, __u32 decided)
{
	__u64 id;
	struct sandbox *s = current_sandbox(&id);
	struct thr_misc *e;

	if (!s)
		return 0;
	e = RESERVE(s, struct thr_misc);
	if (!e) {
		lost(s);
		return 0;
	}
	fill(&e->h, THR_MISC, op, id);
	e->h.flags |= decided;
	e->a = a;
	e->b = b;
	if (!text || bpf_probe_read_kernel_str(e->text, sizeof(e->text), text) < 0)
		e->text[0] = 0;
	submit(s, e);
	return 0;
}

/* BPF-15: runs in the parent, before the child does anything. Without it, a
 * process whose parent never caused an event would have no known program. */
SEC("tp_btf/sched_process_fork") int thr_fork(__u64 *ctx)
{
	struct task_struct *child = (void *)ctx[1];
	int tgid = BPF_CORE_READ(child, tgid);

	if (BPF_CORE_READ(child, pid) != tgid)
		return 0;	/* a thread */
	return report_misc(OP_FORK, tgid, BPF_CORE_READ(child, start_boottime), 0, 0);
}

SEC("tp_btf/sched_process_exit") int thr_exit(__u64 *ctx)
{
	struct task_struct *t = (void *)ctx[0];

	if (BPF_CORE_READ(t, pid) != BPF_CORE_READ(t, tgid))
		return 0;
	return report_misc(OP_EXIT, BPF_CORE_READ(t, exit_code), 0, 0, 0);
}

/* BPF-12: only attempts on a process outside the caller's sandbox. */
SEC("lsm/ptrace_access_check") int thr_ptrace(__u64 *ctx)
{
	struct task_struct *child = (void *)ctx[0];
	struct cgroup *cg;
	__u64 id, other = 0;

	if (!current_sandbox(&id))
		return 0;
	cg = BPF_CORE_READ(child, cgroups, dfl_cgrp);
	if (BPF_CORE_READ(cg, level) >= SANDBOX_LEVEL)
		other = BPF_CORE_READ(cg, ancestors[SANDBOX_LEVEL], kn, id);
	if (other == id)
		return 0;
	return report_misc(OP_PTRACE, BPF_CORE_READ(child, tgid), ctx[1] & 0xffffffff, 0, 0);
}

/* BPF-13: memory that is or was writable becomes executable. Once per
 * process: JIT compilers do this all the time. */
SEC("lsm/file_mprotect") int thr_mprotect(__u64 *ctx)
{
	struct vm_area_struct *vma = (void *)ctx[0];
	__u64 prot = ctx[2], id;

	if (!(prot & PROT_EXEC) || !((prot & PROT_WRITE) || (BPF_CORE_READ(vma, vm_flags) & VM_WRITE)))
		return 0;
	if (!current_sandbox(&id))
		return 0;
	struct task_struct *t = (void *)bpf_get_current_task();
	struct seen key = { .sandbox = id, .a = bpf_get_current_pid_tgid() >> 32,
			    .b = BPF_CORE_READ(t, group_leader, start_boottime), .op = OP_WX };
	if (seen_before(&key))
		return 0;
	return report_misc(OP_WX, prot, 0, 0, 0);
}

/* BPF-11 */
static __always_inline int report_mount(struct path *p)
{
	__u64 id;
	struct sandbox *s = current_sandbox(&id);

	if (s)
		report(s, id, OP_MOUNT, p, BPF_CORE_READ(p, dentry), 0, 0);
	return 0;
}
SEC("lsm/sb_mount") int thr_sb_mount(__u64 *ctx) { return report_mount(P(1)); }
SEC("lsm/move_mount") int thr_move_mount(__u64 *ctx) { return report_mount(P(1)); }
SEC("lsm/sb_pivotroot") int thr_pivotroot(__u64 *ctx) { return report_mount(P(1)); }

/*
 * BPF-21: an overlay on top of another one, which is what the project is. The kernel
 * then reads and changes files of the project by itself, and none of the hooks above
 * hears of the names that the agent used. Called for every new mount, when the file
 * system is there and nothing can use it yet.
 */
SEC("lsm/sb_set_mnt_opts") int thr_stacked(__u64 *ctx)
{
	struct super_block *sb = (void *)ctx[0];
	__u64 id;

	if (!current_sandbox(&id) || !has_rules(&id) || BPF_CORE_READ(sb, s_stack_depth) < 2)
		return 0;
	report_misc(OP_MOUNT, 0, 0, 0, DECIDED(V_DENY, WHY_STACKED));
	return refuse();
}

/* BPF-14 */
SEC("lsm/bpf") int thr_bpf(__u64 *ctx) { return report_misc(OP_BPF, ctx[0] & 0xffffffff, 0, 0, 0); }
SEC("lsm/perf_event_open") int thr_perf(__u64 *ctx) { return report_misc(OP_PERF, 0, 0, 0, 0); }
SEC("lsm/kernel_module_request") int thr_module(__u64 *ctx) { return report_misc(OP_MODULE, 0, 0, (const char *)ctx[0], 0); }

/* BPF-10: first connect per destination. */
static __always_inline int report_net(__u16 family, __u16 port, __u16 protocol,
				      const void *addr, const char *unix_path, __u32 unix_len)
{
	__u64 id;
	struct sandbox *s = current_sandbox(&id);
	struct thr_net *e;

	if (!s)
		return 0;
	if (addr) {
		struct seen key = { .sandbox = id, .op = OP_CONNECT, .c = family,
				    .d = (__u32)port << 16 | protocol };
		__builtin_memcpy(&key.a, addr, 16);
		if (seen_before(&key))
			return 0;
	}
	e = RESERVE(s, struct thr_net);
	if (!e) {
		lost(s);
		return 0;
	}
	fill(&e->h, THR_NET, OP_CONNECT, id);
	if (addr)
		e->h.flags |= F_DEDUPED;
	e->family = family;
	e->port = port;
	e->protocol = protocol;
	e->path_len = 0;
	e->pad = 0;
	if (addr)
		__builtin_memcpy(e->addr, addr, 16);
	else
		__builtin_memset(e->addr, 0, 16);
	if (unix_path && unix_len <= sizeof(e->path)) {
		/* Hides the value from the compiler, which would otherwise drop the
		 * mask that the verifier needs. */
		barrier_var(unix_len);
		unix_len &= 127;
		if (unix_len && unix_len <= sizeof(e->path) &&
		    !bpf_probe_read_kernel(e->path, unix_len, unix_path))
			e->path_len = unix_len;
	}
	submit(s, e);
	return 0;
}

SEC("lsm/socket_connect") int thr_connect(__u64 *ctx)
{
	struct socket *sock = (void *)ctx[0];
	const char *sa = (void *)ctx[1];
	__u32 salen = (__u32)ctx[2];
	__u16 family = 0, port = 0, protocol = BPF_CORE_READ(sock, sk, sk_protocol);
	__u32 addr[4] = {};

	if (salen < 2 || bpf_probe_read_kernel(&family, 2, sa))
		return 0;
	if (family == AF_INET && salen >= 8) {
		bpf_probe_read_kernel(&port, 2, sa + 2);
		bpf_probe_read_kernel(addr, 4, sa + 4);
	} else if (family == AF_INET6 && salen >= 24) {
		bpf_probe_read_kernel(&port, 2, sa + 2);
		bpf_probe_read_kernel(addr, 16, sa + 8);
	} else if (family == AF_UNIX) {
		return report_net(family, 0, protocol, 0, sa + 2, salen - 2);
	}
	return report_net(family, bpf_ntohs(port), protocol, addr, 0, 0);
}

/* LCH-17: when a process crashes and core_pattern names a socket, the kernel
 * connects to the service there, in the name of that process and whatever its
 * limits are. That is the only Unix socket the kernel makes for a process, so
 * without it the host never hears of the crash. */
SEC("lsm/socket_create") int thr_crash_socket(__u64 *ctx)
{
	int family = (int)ctx[0], by_kernel = (int)ctx[3];
	struct sandbox *s;
	__u64 id;

	if (family != AF_UNIX || !by_kernel)
		return 0;
	s = current_sandbox(&id);
	if (s && s->flags & ISOLATED)
		return refuse();
	return 0;
}

/* BPF-10: a datagram to a Unix socket, which needs no connect. Once per
 * receiver: inode numbers can repeat, addresses in memory can be reused. */
SEC("lsm/unix_may_send") int thr_unix_send(__u64 *ctx)
{
	struct socket *other = (void *)ctx[1];
	struct sock *sk = BPF_CORE_READ(other, sk);
	struct unix_address *addr;
	__u64 id;
	__u32 len;

	if (!current_sandbox(&id))
		return 0;
	addr = BPF_CORE_READ((struct unix_sock *)sk, addr);
	struct seen key = { .sandbox = id, .a = (__u64)sk, .b = (__u64)addr, .op = OP_CONNECT, .c = AF_UNIX };
	if (seen_before(&key))
		return 0;
	len = addr ? BPF_CORE_READ(addr, len) : 0;
	return report_net(AF_UNIX, 0, 0, 0, addr ? (const char *)addr->name + 2 : 0, len > 2 ? len - 2 : 0);
}

/*
 * TCP fast open connects without lsm/socket_connect, so connect4 and connect6
 * report too; the shared dedup map keeps a normal connect to one event.
 */
static __always_inline int sock_addr(struct bpf_sock_addr *ctx, __u16 family)
{
	__u32 addr[4] = {};

	if (family == AF_INET) {
		addr[0] = ctx->user_ip4;
	} else {
		addr[0] = ctx->user_ip6[0];
		addr[1] = ctx->user_ip6[1];
		addr[2] = ctx->user_ip6[2];
		addr[3] = ctx->user_ip6[3];
	}
	report_net(family, bpf_ntohs((__u16)ctx->user_port), ctx->protocol, addr, 0, 0);
	return 1;
}
SEC("cgroup/connect4") int thr_connect4(struct bpf_sock_addr *ctx) { return sock_addr(ctx, AF_INET); }
SEC("cgroup/connect6") int thr_connect6(struct bpf_sock_addr *ctx) { return sock_addr(ctx, AF_INET6); }
SEC("cgroup/sendmsg4") int thr_sendmsg4(struct bpf_sock_addr *ctx) { return sock_addr(ctx, AF_INET); }
SEC("cgroup/sendmsg6") int thr_sendmsg6(struct bpf_sock_addr *ctx) { return sock_addr(ctx, AF_INET6); }
