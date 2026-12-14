// SPDX-License-Identifier: GPL-2.0

/*
 * secex: contextual syscall filtering.
 *
 * The loader installs a policy through /dev/secex. A policy contains
 * syscall profile bitmaps and their corresponding DFA state keys.
 *
 * The userspace tracer tracks DFA state transitions and reports the
 * current DFA state and task identity through /dev/secex.
 *
 * On each syscall a tagged thread makes, seccomp asks the module
 * whether the thread's current profile allows it (secex_filter.c).
 *
 * Lifetime: the module takes one policy per load; to change the policy,
 * unload the module and load it again. Each tagged task and each open
 * /dev/secex holds a reference on the module, so the module, and with it
 * the policy, stays loaded as long as any task uses the policy.
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/err.h>
#include <linux/module.h>
#include <linux/mutex.h>

#include "secex.h"

static DEFINE_MUTEX(secex_install_mutex);
static struct secex_set *secex_installed;

atomic_t secex_tagged = ATOMIC_INIT(0);
atomic64_t secex_misses = ATOMIC64_INIT(0);

/* The installed set, or NULL. Once not NULL it stays until module exit. */
struct secex_set *secex_active(void)
{
	/* Pairs with smp_store_release() in secex_install(). */
	return smp_load_acquire(&secex_installed);
}

/* Install the policy. A second install fails with -EBUSY. */
int secex_install(const void *bundle, size_t size)
{
	struct secex_set *set;
	int ret = -EBUSY;

	mutex_lock(&secex_install_mutex);
	if (secex_installed)
		goto out;

	set = secex_set_parse(bundle, size);
	if (IS_ERR(set)) {
		ret = PTR_ERR(set);
		goto out;
	}

	/* Pairs with smp_load_acquire() in secex_active(). */
	smp_store_release(&secex_installed, set);
	pr_info("installed %u profiles, mode %u\n",
        set->nr_profiles, set->mode);
	ret = 0;
	out:
		mutex_unlock(&secex_install_mutex);
		return ret;
}

static int __init secex_init(void)
{
	int ret;

	ret = secex_filter_register();
	if (ret)
		return ret;

	ret = secex_ioctl_init();
	if (ret)
		secex_filter_unregister();

	return ret;
}

static void __exit secex_exit(void)
{
	/* Reaching here means no task is tagged and /dev/secex is not open. */
	secex_ioctl_exit();
	secex_filter_unregister();
	secex_set_free(secex_installed);
}

module_init(secex_init);
module_exit(secex_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Contextual syscall filtering");
