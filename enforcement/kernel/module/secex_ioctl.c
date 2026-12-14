// SPDX-License-Identifier: GPL-2.0
/*
 * secex: the control device, /dev/secex, for root only.
 *
 * The loader installs the DFA state policies through it once.
 * The tracer reports DFA state changes and their associated
 * task identities during runtime.
 */
#include <linux/capability.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>

#include "secex.h"

/*
 * Receive the policy bundle from the userspace loader.
 *
 * Validate the request and copy the bundle into kernel memory before
 * passing it to secex_install(). The temporary bundle is freed after
 * installation because secex_set_parse() creates its own copy.
 */
static long secex_ioc_install(void __user *uarg)
{
    struct secex_install_request req;
    void *bundle;
    size_t max_size;
    int ret;

    /* Copy the installation request from userspace. */
    if (copy_from_user(&req, uarg, sizeof(req)))
        return -EFAULT;

    /* Calculate the maximum permitted bundle size. */
    max_size = sizeof(struct secex_bundle_hdr) +
               (size_t)SECEX_MAX_PROFILES *
               (SECEX_PROFILE_BYTES +
                sizeof(struct secex_state_key));

    /* Validate the installation request. */
    if (req.pad || !req.buf ||
        req.size < sizeof(struct secex_bundle_hdr) ||
        req.size > max_size)
        return -EINVAL;

    /* Allocate memory for the policy bundle. */
    bundle = kvmalloc(req.size, GFP_KERNEL);
    if (!bundle)
        return -ENOMEM;

    /* Copy the policy bundle from userspace. */
    if (copy_from_user(bundle, u64_to_user_ptr(req.buf), req.size)) {
        kvfree(bundle);
        return -EFAULT;
    }

    /* Validate and install the policy. */
    ret = secex_install(bundle, req.size);

    /* Free the temporary policy bundle. */
    kvfree(bundle);

    return ret;
}

static long secex_ioc_status(void __user *uarg)
{
	const struct secex_set *set = secex_active();
	struct secex_status st = {
		.abi_version	= SECEX_ABI_VERSION,
		.tagged_tasks	= atomic_read(&secex_tagged),
		.misses		= atomic64_read(&secex_misses),
	};

	if (set) {
		st.mode = set->mode;
		st.nr_profiles = set->nr_profiles;
	}

	return copy_to_user(uarg, &st, sizeof(st)) ? -EFAULT : 0;
}

/*
 * Copy out what the profiles missed so far. Tasks may set bits meanwhile; a
 * bit is only ever set, so the copy is never wrong, only a moment old.
 */
static long secex_ioc_misses(void __user *uarg)
{
	const struct secex_set *set = secex_active();
	struct secex_misses req;

	if (copy_from_user(&req, uarg, sizeof(req)))
		return -EFAULT;
	if (!set)
		return -ENOENT;
	if (req.pad || req.nr_profiles != set->nr_profiles)
		return -EINVAL;

	if (copy_to_user(u64_to_user_ptr(req.buf), set->missed,
			 (size_t)set->nr_profiles * SECEX_PROFILE_BYTES))
		return -EFAULT;
	return 0;
}

/*
 * Receive a DFA state request from the tracer and activate
 * the corresponding syscall policy for the calling thread.
 *
 * The tracer must issue the request from the thread whose
 * execution context is changing.
 *
 * Returns 0 only when the requested policy has been activated.
 */
static long secex_ioc_set_state(void __user *uarg)
{
    struct secex_state_request req;
    struct secex_set *set;
    int profile;

    /* Copy the state request from userspace. */
    if (copy_from_user(&req, uarg, sizeof(req)))
        return -EFAULT;

    /* Validate the DFA identifier. */
    if (!memchr(req.dfa_id, '\0', sizeof(req.dfa_id)))
        return -EINVAL;

    if (!req.dfa_id[0])
        return -EINVAL;

    /* Validate the process and thread identifiers. */
    if (!req.pid || !req.tid)
        return -EINVAL;

    /* Only allow requests for the calling thread. */
    if (req.pid != task_tgid_vnr(current) ||
        req.tid != task_pid_vnr(current))
        return -EPERM;

    /* Retrieve the installed policy set. */
    set = secex_active();
    if (!set)
        return -ENOENT;

    /* Locate the profile associated with the DFA state. */
    profile = secex_set_own(set, req.dfa_id, req.state);
    if (profile < 0)
        return profile;

    /* Validate the resolved profile index. */
    if (profile >= set->nr_profiles)
        return -EINVAL;

    /*
     * Activate the requested profile.
     *
     * For initial integration, the privileged tracer is
     * trusted to report the correct DFA state.
     */
    return secex_task_update(set, (u16)profile);
}

static long secex_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *uarg = (void __user *)arg;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;

	switch (cmd) {
	case SECEX_IOC_INSTALL:
    	return secex_ioc_install(uarg);
	case SECEX_IOC_STATUS:
		return secex_ioc_status(uarg);
	case SECEX_IOC_MISSES:
		return secex_ioc_misses(uarg);
	case SECEX_IOC_SET_STATE:
    	return secex_ioc_set_state(uarg);
	default:
		return -ENOTTY;
	}
}

static const struct file_operations secex_fops = {
	.owner		= THIS_MODULE,
	.unlocked_ioctl	= secex_ioctl,
	.compat_ioctl	= compat_ptr_ioctl,
	.llseek		= noop_llseek,
};

static struct miscdevice secex_misc = {
	.minor	= MISC_DYNAMIC_MINOR,
	.name	= "secex",
	.fops	= &secex_fops,
	.mode	= 0600,
};

int secex_ioctl_init(void)
{
	return misc_register(&secex_misc);
}

void secex_ioctl_exit(void)
{
	misc_deregister(&secex_misc);
}
