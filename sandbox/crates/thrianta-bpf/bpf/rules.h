/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/*
 * The rules for files: a tree of names, from the top of the project's file system
 * down. Filled in by the daemon from thrianta-common/src/rules.rs; change both
 * together.
 *
 * A rule names a place in the project's own file system, which is not what a
 * process sees: it can bind a directory somewhere else, or call chroot. So the way
 * to a file is taken from the file system itself, and mounts do not matter (D8).
 */
#ifndef THRIANTA_RULES_H
#define THRIANTA_RULES_H

/* No name in a rule is longer, so a longer one is in no rule. */
#define RULE_NAME_ROOM 128
#define MAX_RULE_DEPTH 32
#define MAX_DEPTH 64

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
#define M_INHERITED (M_READ_ALL | M_WRITE_ALL | M_ASK | M_READ_ONLY | M_DENY)

/* Which programs may be started. In the same map, so that they change together with
 * the rules for files: in the directory PROGRAMS, which the tree does not have, a
 * program's name is its device and inode number. The marks under the empty name: */
#define PROGRAMS (~0u)
#define M_ANY_PROGRAM (1u << 0)		/* all of them */
#define M_WRITABLE_PROGRAMS (1u << 1)	/* also where the agent can write */
#define WHY_PROJECT_PROGRAM 255		/* never leaves the kernel */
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

/* The device number of each sandbox's project. Written once, before the rules. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_SANDBOXES);
	__type(key, __u64);
	__type(value, __u32);
} thr_projects SEC(".maps");

_Static_assert(sizeof(struct rule_key) == 132, "rule_key");
_Static_assert(sizeof(struct rule) == 8, "rule");

enum action { READ, WRITE, CREATE, DELETE, RENAME, CHMOD };
/* What else there is to know about it. */
#define DIRECTORY 1u
#define SETID 2u

#define S_IFMT 0170000
#define S_IFDIR 0040000
#define S_IFREG 0100000
#define S_ISUID 0004000
#define S_ISGID 0002000
#define S_CASEFOLD (1u << 15)
#define SB_KERNMOUNT (1ul << 22)
#define SB_RDONLY 1ul
#define MNT_READONLY 0x40

struct climb {
	struct dentry *at;
	struct dentry *top;
};

static long climb_step(__u32 i, void *data)
{
	struct climb *c = data;
	struct dentry *at = c->at;

	if (at == c->top)
		return 1;
	c->at = BPF_CORE_READ(at, d_parent);
	return 0;
}

struct search {
	struct rule_key key;	/* the next one to look for */
	__u32 marks;
	__u32 unknown;
	__u32 depth;		/* of the file */
	struct dentry *file;
	struct dentry *parent;
	void *rules;
};

/* One name down. */
static long search_step(__u32 i, void *data)
{
	struct search *s = data;
	struct climb c = { .at = s->file };
	struct dentry *at, *parent = s->parent;
	struct rule *rule;
	const unsigned char *name;
	__u32 len;

	if (i >= s->depth)
		return 1;	/* the last one was the file */
	s->marks &= M_INHERITED;
	bpf_loop((s->depth - i - 1) & (MAX_DEPTH - 1), climb_step, &c, 0);
	at = c.at;
	s->unknown = 1;
	if (BPF_CORE_READ(at, d_parent) != parent)
		return 1;
	len = BPF_CORE_READ(at, d_name.len);
	name = BPF_CORE_READ(at, d_name.name);
	s->unknown = !len;
	if (!len || len >= RULE_NAME_ROOM)
		return 1;
	__builtin_memset(s->key.name, 0, RULE_NAME_ROOM);
	if (bpf_probe_read_kernel(s->key.name, len & (RULE_NAME_ROOM - 1), name)) {
		s->unknown = 1;
		return 1;
	}
	rule = bpf_map_lookup_elem(s->rules, &s->key);
	if (!rule)
		return 1;	/* no rule is about anything in here */
	s->marks |= rule->marks;
	s->key.in = rule->number;
	s->parent = at;
	return 0;
}

/* The same as `judge` in thrianta-policy/src/kernel.rs, line by line. */
static __always_inline __u32 judge(__u32 marks, __u32 action, __u32 more)
{
	int above = !!(marks & (M_ABOVE_ASK | M_ABOVE_REFUSAL));
	int harmless = action == CHMOD || (action == CREATE && more & DIRECTORY);

	if (marks & M_DENY)
		return DECIDED(V_DENY, WHY_DENY);
	if (action == READ) {
		if (marks & (M_READ | M_READ_ALL | M_WRITE | M_WRITE_ALL | M_ASK | M_READ_ONLY))
			return DECIDED(V_ALLOW, WHY_READ);
		return DECIDED(V_DENY, WHY_NOTHING);
	}
	if (marks & M_READ_ONLY)
		return DECIDED(V_DENY, WHY_READ_ONLY);
	if (above && !harmless && (action != RENAME || marks & M_ABOVE_REFUSAL))
		return DECIDED(V_DENY, WHY_ABOVE);
	if (marks & M_ASK)
		return DECIDED(V_ASK, WHY_ASK);
	if (!(marks & M_WRITE_ALL) &&
	    !(marks & M_WRITE && !(action == RENAME && more & DIRECTORY)))
		return DECIDED(V_DENY, WHY_NOTHING);
	if (above && action == RENAME)
		return DECIDED(V_ASK, WHY_ABOVE_ASK);
	return DECIDED(V_ALLOW, WHY_WRITE);
}

/*
 * Whatever is not in the project. File systems that were made in the sandbox, by us
 * or by the agent, end with it. One of the host's is only mounted read-only, so this
 * is a second lock: who owns a file system cannot be changed. Devices, pipes and the
 * kernel's own file systems hold no files.
 */
static __always_inline __u32 judge_elsewhere(struct super_block *sb, struct inode *inode,
					     __u32 action)
{
	__u32 kind = inode ? BPF_CORE_READ(inode, i_mode) & S_IFMT : 0;

	if (action == READ)
		return DECIDED(V_ALLOW, WHY_SHOWN);
	if (BPF_CORE_READ(sb, s_user_ns, level) || BPF_CORE_READ(sb, s_flags) & SB_KERNMOUNT)
		return DECIDED(V_ALLOW, WHY_TEMPORARY);
	if (action == WRITE && kind && kind != S_IFREG && kind != S_IFDIR)
		return DECIDED(V_ALLOW, WHY_TEMPORARY);
	return DECIDED(V_DENY, WHY_HOST);
}

static __always_inline int in_project(__u64 *sandbox, struct super_block *sb)
{
	__u32 *project = bpf_map_lookup_elem(&thr_projects, sandbox);

	/* Without it, everything is the project, and nothing is allowed. */
	return !project || BPF_CORE_READ(sb, s_dev) == *project;
}

/*
 * BPF-16: decides about one file. 0 if there are no rules yet, or never will be.
 *
 * First up to the top, to see how deep the file is. Then once for each name that can
 * matter, from the top down, which ends where the rules do: mostly after one or two.
 *
 * Somebody else can rename a directory meanwhile. That cannot take a file away from
 * its rule: every directory above a rule, and every one that may not be written, has
 * to stay where it is (BPF-07). Should the way not fit together, it is unknown, and
 * that is a refusal (BPF-17).
 *
 * Not static, so that the kernel checks it once and not again for every caller.
 */
__noinline __u32 decide(__u64 sandbox, __u64 file, __u32 action, __u32 more)
{
	struct dentry *dentry = (void *)file;
	struct super_block *sb = BPF_CORE_READ(dentry, d_sb);
	struct dentry *top = BPF_CORE_READ(sb, s_root);
	struct climb c = { .at = dentry, .top = top };
	struct search s = { .file = dentry, .parent = top };
	void *rules = bpf_map_lookup_elem(&thr_rules, &sandbox);
	struct rule *rule;
	long depth;

	if (!rules)
		return 0;
	if (more & SETID && (action == CREATE || action == CHMOD))
		return DECIDED(V_DENY, WHY_SETID);
	if (!in_project(&sandbox, sb))
		return judge_elsewhere(sb, BPF_CORE_READ(dentry, d_inode), action);
	s.rules = rules;
	rule = bpf_map_lookup_elem(rules, &s.key);
	if (!rule)
		return DECIDED(V_DENY, WHY_UNKNOWN);
	if (action == READ && rule->marks & M_OPEN)
		return DECIDED(V_ALLOW, WHY_READ);
	s.marks = rule->marks;
	/* Where "Hooks" is "hooks", names cannot be compared like this. */
	if (BPF_CORE_READ(top, d_inode, i_flags) & S_CASEFOLD)
		return DECIDED(V_DENY, WHY_UNKNOWN);
	depth = bpf_loop(MAX_DEPTH + 1, climb_step, &c, 0) - 1;
	if (c.at != top || depth < 0 || depth >= MAX_DEPTH)
		return DECIDED(V_DENY, WHY_UNKNOWN);
	s.depth = depth;
	/* One more than the deepest rule: what is below that is not the rule's name. */
	bpf_loop(MAX_RULE_DEPTH + 1, search_step, &s, 0);
	if (s.unknown)
		return DECIDED(V_DENY, WHY_UNKNOWN);
	return judge(s.marks, action, more);
}

/* Whether the agent can write to this place. */
static __always_inline int writable(__u64 *sandbox, struct vfsmount *mnt, struct super_block *sb)
{
	unsigned long flags = BPF_CORE_READ(sb, s_flags);

	if (in_project(sandbox, sb) || flags & SB_KERNMOUNT)
		return 1;
	return BPF_CORE_READ(sb, s_user_ns, level) && !(flags & SB_RDONLY) &&
	       !(BPF_CORE_READ(mnt, mnt_flags) & MNT_READONLY);
}

/* Whether the agent never could: a file system of the host, or one that the launcher
 * made read-only. This is not the opposite of `writable`. With `nested_userns`, an
 * agent can mount /tmp again, read-only, or write to a file system of its own and then
 * make that read-only. So mounts say nothing here, and what it mounts itself belongs to
 * a user namespace below that of the sandbox (level 1). */
static __always_inline int never_writable(__u64 *sandbox, struct super_block *sb)
{
	unsigned long flags = BPF_CORE_READ(sb, s_flags);
	__u32 level = BPF_CORE_READ(sb, s_user_ns, level);

	if (in_project(sandbox, sb) || flags & SB_KERNMOUNT)
		return 0;
	return !level || (level == 1 && flags & SB_RDONLY);
}

static __always_inline struct rule *listed(void *rules, struct super_block *sb,
					   struct inode *inode)
{
	struct rule_key key = { .in = PROGRAMS };
	__u32 dev = BPF_CORE_READ(sb, s_dev);
	__u64 ino = BPF_CORE_READ(inode, i_ino);

	__builtin_memcpy(key.name, &dev, sizeof(dev));
	__builtin_memcpy(key.name + sizeof(dev), &ino, sizeof(ino));
	return bpf_map_lookup_elem(rules, &key);
}

/*
 * BPF-09: whether a program may be started. It was opened before this, so the rules
 * for files are already obeyed. What counts is the file, whatever its name: a copy
 * of an allowed program is another file, and so is what has taken its place.
 *
 * Not static, as above. `file` is a struct file. The answer WHY_PROJECT_PROGRAM
 * still needs the check in `judged_program`, for which there is no stack left here.
 */
__noinline __u32 may_run(__u64 sandbox, __u64 file)
{
	struct file *f = (void *)file;
	struct inode *inode = BPF_CORE_READ(f, f_inode);
	struct super_block *sb = BPF_CORE_READ(inode, i_sb);
	void *rules = bpf_map_lookup_elem(&thr_rules, &sandbox);
	struct rule_key key = { .in = PROGRAMS };
	struct rule *all;
	__u32 marks;

	/* Whatever goes wrong while a sandbox is set up, no agent starts without
	 * rules. */
	if (!rules)
		return DECIDED(V_DENY, WHY_EARLY);
	all = bpf_map_lookup_elem(rules, &key);
	if (!all)
		return DECIDED(V_DENY, WHY_UNKNOWN);
	marks = all->marks;
	if (marks & M_ANY_PROGRAM)
		return DECIDED(V_ALLOW, WHY_ANY_PROGRAM);
	if (marks & M_WRITABLE_PROGRAMS && writable(&sandbox, BPF_CORE_READ(f, f_path.mnt), sb))
		return DECIDED(V_ALLOW, WHY_WRITABLE);
	if (!listed(rules, sb, inode))
		return DECIDED(V_DENY, WHY_NOTHING);
	return DECIDED(V_ALLOW, in_project(&sandbox, sb) ? WHY_PROJECT_PROGRAM : WHY_PROGRAM);
}

/*
 * BPF-23: whether a file may be mapped as code, which is how a program loads a library.
 * It runs with everything that the program may do, so where the grant lists programs, a
 * library that the agent could have written is one more program. One in the project can
 * be listed as well. `file` is a struct dentry; the rest is as above.
 */
__noinline __u32 may_map(__u64 sandbox, __u64 file)
{
	struct dentry *dentry = (void *)file;
	struct super_block *sb = BPF_CORE_READ(dentry, d_sb);
	void *rules = bpf_map_lookup_elem(&thr_rules, &sandbox);
	struct rule_key key = { .in = PROGRAMS };
	struct rule *all;

	/* Only the launcher runs before there are rules. */
	if (!rules)
		return 0;
	all = bpf_map_lookup_elem(rules, &key);
	if (!all)
		return DECIDED(V_DENY, WHY_UNKNOWN);
	if (all->marks & M_ANY_PROGRAM)
		return DECIDED(V_ALLOW, WHY_ANY_PROGRAM);
	if (all->marks & M_WRITABLE_PROGRAMS)
		return DECIDED(V_ALLOW, WHY_WRITABLE);
	/* What cannot be read is 0, and an owner at level 0 is the host. */
	if (!dentry || !sb || !BPF_CORE_READ(sb, s_user_ns))
		return DECIDED(V_DENY, WHY_UNKNOWN);
	if (never_writable(&sandbox, sb))
		return DECIDED(V_ALLOW, WHY_SHOWN);
	if (in_project(&sandbox, sb) && listed(rules, sb, BPF_CORE_READ(dentry, d_inode)))
		return DECIDED(V_ALLOW, WHY_PROJECT_PROGRAM);
	return DECIDED(V_DENY, WHY_WRITABLE);
}

/* Whether only the listed programs count, and nothing that the agent makes. Not before
 * there are rules, when only the launcher runs. */
static __always_inline int strict(void *rules)
{
	struct rule_key key = { .in = PROGRAMS };
	struct rule *all = rules ? bpf_map_lookup_elem(rules, &key) : 0;

	return rules && !(all && all->marks & (M_ANY_PROGRAM | M_WRITABLE_PROGRAMS));
}

/*
 * BPF-24: whether a process may make code in memory, which belongs to no file that
 * could be judged. Compilers at run time have to, and so does a library that was made
 * to get past `may_map`. Only the grant can tell them apart. Where the agent may start
 * its own programs, it needs no such way, and there is nothing to decide.
 * `jit` is what was decided when the process started its program.
 */
__noinline __u32 may_make_code(__u64 sandbox, __u32 jit)
{
	if (!strict(bpf_map_lookup_elem(&thr_rules, &sandbox)))
		return 0;
	return jit ? DECIDED(V_ALLOW, WHY_JIT) : DECIDED(V_DENY, WHY_JIT);
}

/*
 * BPF-24: whether a process may write to code, its own or that of another, as debuggers
 * do: with `ptrace`, or in /proc/PID/mem. `exec.jit` does not allow this. An interpreter
 * needs nothing but to open that file to put any code in the place of its own.
 */
__noinline __u32 may_change_code(__u64 sandbox)
{
	if (!strict(bpf_map_lookup_elem(&thr_rules, &sandbox)))
		return 0;
	return DECIDED(V_DENY, WHY_WRITABLE);
}

#endif
