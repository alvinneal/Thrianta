/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/*
 * Records passed from the kernel to thriantad. Decoded byte by byte in
 * thrianta-common/src/kernel.rs; change both together and raise THR_ABI.
 * Fields are ordered so that padding exists only at the end of a struct.
 */
#ifndef THRIANTA_EVENTS_H
#define THRIANTA_EVENTS_H

#define THR_ABI 6

enum thr_kind { THR_FILE = 1, THR_FILE2, THR_EXEC, THR_NET, THR_MISC };

enum thr_op {
	OP_OPEN_READ = 1, OP_OPEN_WRITE, OP_CREATE, OP_MKDIR, OP_LINK, OP_SYMLINK,
	OP_UNLINK, OP_RMDIR, OP_RENAME, OP_SETATTR, OP_EXEC, OP_EXIT, OP_PTRACE,
	OP_WX, OP_CONNECT, OP_MOUNT, OP_BPF, OP_PERF, OP_MODULE, OP_XATTR,
	OP_FORK,	/* for the daemon only; not an event of its own */
	OP_MAP,
};

/* The lower half has the same bits as Event.flags (spec section 6). Above them are
 * what was decided, and why. */
#define DECIDED(verdict, why) ((__u32)(verdict) << 16 | (__u32)(why) << 24)
enum thr_verdict { V_NOT_DECIDED, V_ALLOW, V_ASK, V_DENY };	/* strictest last */
enum thr_why {
	WHY_NONE, WHY_DENY, WHY_READ_ONLY, WHY_SETID, WHY_ABOVE, WHY_ASK, WHY_ABOVE_ASK,
	WHY_WRITE, WHY_TEMPORARY, WHY_READ, WHY_SHOWN, WHY_NOTHING, WHY_UNKNOWN, WHY_HOST,
	WHY_EARLY, WHY_STACKED, WHY_ANY_PROGRAM, WHY_PROGRAM, WHY_WRITABLE, WHY_LOOPBACK,
	WHY_OWN_SOCKET, WHY_FOREIGN_SOCKET, WHY_NESTED, WHY_MOUNT, WHY_OUTSIDE, WHY_KERNEL,
	WHY_JIT, WHY_ADDED_ASK, WHY_APPROVED,
};

#define F_TRUNCATED_PATH (1u << 0)
#define F_TRUNCATED_ARGV (1u << 1)
#define F_DEDUPED        (1u << 4)
#define F_EXEC_CHECK     (1u << 5)

#define PATH_MAX_LEN 512
#define NAME_ROOM    256	/* lets the verifier see that a name fits */
#define ARGV_MAX     4096

struct thr_hdr {
	__u16 abi;
	__u8 kind;
	__u8 op;
	__u32 flags;
	__u64 ts;
	__u64 sandbox;		/* cgroup id of the sandbox */
	__u64 cgroup;		/* cgroup id of the process (itself or tc-N) */
	__u64 start_time;	/* of the process, since boot */
	__u32 pid;
	__u32 tgid;
	__u32 ppid;
	__u32 uid;
};

/* The path is path[off .. off + len]. len 0 means unknown (BPF-17). */
struct thr_path {
	__u16 off;
	__u16 len;
	char buf[PATH_MAX_LEN + NAME_ROOM];
};

struct thr_file {
	struct thr_hdr h;
	__u64 ino;
	__u32 dev;
	__u32 mode;
	struct thr_path path;
};

struct thr_file2 {
	struct thr_file f;
	struct thr_path other;
};

struct thr_exec {
	struct thr_file f;
	__u32 argv_len;
	char argv[ARGV_MAX];
};

struct thr_net {
	struct thr_hdr h;
	__u16 family;
	__u16 port;		/* host order */
	__u16 protocol;
	__u16 path_len;
	__u8 addr[16];
	char path[108];		/* AF_UNIX */
	__u32 pad;
};

struct thr_misc {
	struct thr_hdr h;
	__u64 a;
	__u64 b;
	char text[64];
};

/* The same numbers are asserted in kernel.rs. */
_Static_assert(sizeof(struct thr_hdr) == 56, "thr_hdr");
_Static_assert(sizeof(struct thr_file) == 848, "thr_file");
_Static_assert(sizeof(struct thr_file2) == 1624, "thr_file2");
_Static_assert(sizeof(struct thr_exec) == 4952, "thr_exec");
_Static_assert(sizeof(struct thr_net) == 192, "thr_net");
_Static_assert(sizeof(struct thr_misc) == 136, "thr_misc");

#endif
