/* SPDX-License-Identifier: GPL-2.0 */
/*
 * secex module internals.
 *
 * The control interface is in ../uapi/secex_uapi.h. The hook into seccomp is
 * <linux/secex.h>, which the series in ../patches adds to the kernel.
 */
#ifndef _SECEX_H
#define _SECEX_H

#include <linux/atomic.h>
#include <linux/bitops.h>
#include <linux/secex.h>
#include <linux/types.h>

#include "../uapi/secex_uapi.h"

#ifndef CONFIG_SECEX
#error "secex needs a kernel built with CONFIG_SECEX, see kernel/patches"
#endif

/* One state of the automaton: the syscalls a task may make while in it. */
struct secex_profile {
	DECLARE_BITMAP(allow, SECEX_NR_SYSCALLS);
};

/*
 * The installed policy, built from what the loader passed in.
 * Once installed it does not change at runtime; tasks only move
 * between its profiles.
 *
 * Each profile is associated with a DFA identifier and state number
 * through @keys.
 *
 * @missed records syscalls that a profile did not list.
 */
struct secex_set {
    u32 mode;        /* enum secex_mode */
    u16 nr_profiles;
    struct secex_state_key *keys;
    struct secex_profile *profiles;
    unsigned long *missed;    /* see secex_set_missed() */
};
/*
 * The syscalls @profile missed: a bitmap of SECEX_NR_SYSCALLS bits, of which
 * bit nr is set once a task in @profile made syscall nr and the profile does
 * not list it. Bits are set by secex_check() and never cleared. The bitmaps
 * of all profiles are back to back, in the layout of the profile table.
 */
static inline unsigned long *secex_set_missed(const struct secex_set *set,
					      u16 profile)
{
	return set->missed +
	       (size_t)profile * BITS_TO_LONGS(SECEX_NR_SYSCALLS);
}

/* secex_main.c: the one installed set, and the counters */
extern atomic_t secex_tagged;
extern atomic64_t secex_misses;

struct secex_set *secex_active(void);
int secex_install(const void *bundle, size_t size);

/* secex_profile.c: the frozen set */
struct secex_set *secex_set_parse(const void *bundle, size_t size);

int secex_set_own(const struct secex_set *set,
                  const char *dfa_id, u32 state);

void secex_set_free(struct secex_set *set);

/* secex_stack.c: per-task policy management */
int secex_task_tag(struct secex_set *set, u16 profile);
int secex_task_update(struct secex_set *set, u16 profile);

/* secex_filter.c: the seccomp side */
int secex_filter_register(void);
void secex_filter_unregister(void);

/* secex_ioctl.c: /dev/secex */
int secex_ioctl_init(void);
void secex_ioctl_exit(void);

#endif /* _SECEX_H */
