// SPDX-License-Identifier: GPL-2.0
/*
 * secex: per-thread runtime policy enforcement.
 *
 * Each Linux task maintains its active syscall profile in
 * its seccomp enforcement context.
 *
 * The userspace tracer tracks DFA transitions, nested callbacks,
 * and context entry and exit events.
 *
 * Policies are selected from the installed, immutable policy set.
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/bitops.h>
#include <linux/module.h>
#include <linux/printk.h>
#include <linux/sched.h>

#include "secex.h"

/*
 * Tag current and start it in @profile. The tag lasts until the task exits.
 *
 * The task also gets no_new_privs, as a task must have before it may give
 * itself a seccomp filter, and for the same reason: a program that execve
 * would hand more privileges than its caller, a setuid one, must not be run
 * under a filter its caller is behind, where a refused syscall can make it
 * misbehave with those privileges. The flag is inherited on fork and stays
 * on across execve, like the tag.
 */
int secex_task_tag(struct secex_set *set, u16 profile)
{
	if (current->seccomp.secex.set)
		return -EBUSY;
	if (!set || profile >= set->nr_profiles)
        return -EINVAL;
	if (!try_module_get(THIS_MODULE))
		return -ENODEV;

	atomic_inc(&secex_tagged);
	task_set_no_new_privs(current);
	secex_tag_current(set, profile);
	return 0;
}

/*
 * Update the active policy of the current thread.
 *
 * The caller must validate the state request and authorize
 * the policy change before invoking this function.
 */
int secex_task_update(struct secex_set *set, u16 profile)
{
    struct secex_task *st = &current->seccomp.secex;

    /* Validate the requested profile. */
    if (!set || profile >= set->nr_profiles)
        return -EINVAL;

    /* Initialize enforcement if the thread is not tagged. */
    if (!st->set)
        return secex_task_tag(set, profile);

    /* Ensure the thread uses the same installed policy set. */
    if (st->set != set)
        return -EINVAL;

    /* Update the active syscall profile. */
    st->cur = profile;

    return 0;
}