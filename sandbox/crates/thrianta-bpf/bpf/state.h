/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/*
 * What outlives the programs: all maps, and what is in them. When another version of
 * the daemon takes over, its programs work with the maps that are there, and for a
 * moment both versions use them (DMN-03). So whoever changes what something in this
 * file means also changes LAYOUT. Then a version that would misunderstand the rules
 * of a running sandbox does not take over. A test compares this file with a checksum.
 */
#ifndef THRIANTA_STATE_H
#define THRIANTA_STATE_H

#define LAYOUT 2
#define MAX_SANDBOXES 256
#define BPF_F_NO_PREALLOC 1

/* Its size is the number, so there is no moment in which it has none. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, LAYOUT);
	__type(key, __u32);
	__type(value, __u32);
} thr_layout SEC(".maps");

/* The only one that each version has for itself: whether one of its programs was ever
 * called. To be attached proves nothing (DOC-02), and that others were called neither. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} thr_ran SEC(".maps");

/* sandbox.flags. Not set for `run --no-isolate`, where nothing is blocked. */
#define ISOLATED 1

struct sandbox {
	__u64 emitted;
	__u64 dropped;
	__u64 window;
	__u64 in_window;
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

/*
 * BPF-24: what a task runs, as decided when it started that: from the file that was
 * executed, and not from what the process says about itself later. The kernel keeps
 * this with the task, and only `thr_runs` and `thr_task` write to it. Only where
 * the grant is strict. A task without it may do less, never more.
 */
struct running {
	__u64 sandbox;
	__u64 ino;	/* of the program */
	__u64 jit;	/* it is in `exec.jit` */
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct running);
} thr_running SEC(".maps");

/* No name in a rule is longer, so a longer one is in no rule. */
#define RULE_NAME_ROOM 128
/* That name only, or with everything in it. */
#define M_READ (1u << 0)
#define M_READ_ALL (1u << 1)
#define M_WRITE (1u << 2)
#define M_WRITE_ALL (1u << 3)
/* Always with everything in it. */
#define M_ASK (1u << 4)
#define M_READ_ONLY (1u << 5)
#define M_DENY (1u << 6)
/* Something below has an `ask` rule, or one that refuses. */
#define M_ABOVE_ASK (1u << 7)
#define M_ABOVE_REFUSAL (1u << 8)
/* On the top only: everything may be read. */
#define M_OPEN (1u << 9)
/* POL-08: added while the sandbox runs. With everything in it. What the grant allows
 * to change is asked about, and nothing else becomes possible. */
#define M_ADDED_ASK (1u << 10)
/* DMN-13: the yes is for moving a directory, with all that is in it. */
#define M_APPROVED_TREE (1u << 11)
/* From here up, the number of the user's yes to changes of this very name. It is not for
 * what is in it. */
#define M_APPROVAL_SHIFT 16
#define M_INHERITED (M_READ_ALL | M_WRITE_ALL | M_ASK | M_READ_ONLY | M_DENY | M_ADDED_ASK)

/* Which programs may be started. In the same map, so that they change together with
 * the rules for files: in the directory PROGRAMS, which the tree does not have, a
 * program's name is its device and inode number. The marks under the empty name: */
#define PROGRAMS (~0u)
#define M_ANY_PROGRAM (1u << 0)		/* all of them */
#define M_WRITABLE_PROGRAMS (1u << 1)	/* also where the agent can write */
/* The marks of a program: */
#define M_JIT (1u << 0)			/* may make code in memory */

/* `in` is the number of the directory, 0 for the top. The marks of the top itself
 * are under the empty name. */
struct rule_key {
	__u32 in;
	char name[RULE_NAME_ROOM];
};

struct rule {
	__u32 number;
	__u32 marks;
};

/* The rules of one sandbox. Never changed: new rules are a new map (BPF-03). Only
 * sizes, no types: Linux 6.1 takes no map without types in the place of one with. */
struct rules {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__uint(key_size, sizeof(struct rule_key));
	__uint(value_size, sizeof(struct rule));
};

/* Key: cgroup id of the sandbox. Only the daemon writes here, and one update puts
 * all new rules in force at once. Without an entry, the sandbox is still being set
 * up, and no program can be started in it. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH_OF_MAPS);
	__uint(max_entries, MAX_SANDBOXES);
	__type(key, __u64);
	__array(values, struct rules);
} thr_rules SEC(".maps");

/* Until when a yes counts, on the clock of bpf_ktime_get_ns. The rules only have its
 * number, so new rules do not give it any more time. Only the daemon puts something in
 * here, and a program can only make it end sooner. */
struct approval {
	__u64 sandbox;
	__u64 number;
};
#define FOR_THE_TASK (~0ull)
/* A yes for once is over this long after it was used. One change of a file is more than
 * one call: to open it, to cut it off, to set its mode. */
#define ONCE_NS (10ull * 1000000000)

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_SANDBOXES * 64);
	__type(key, struct approval);
	__type(value, __u64);
} thr_approvals SEC(".maps");

/* The device number of each sandbox's project. Written once, before the rules. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_SANDBOXES);
	__type(key, __u64);
	__type(value, __u32);
} thr_projects SEC(".maps");

_Static_assert(sizeof(struct rule_key) == 132, "rule_key");
_Static_assert(sizeof(struct rule) == 8, "rule");

#endif
