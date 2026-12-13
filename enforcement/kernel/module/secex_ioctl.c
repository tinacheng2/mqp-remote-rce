// SPDX-License-Identifier: GPL-2.0
/*
 * secex: the control device, /dev/secex, for root only. The loader installs
 * the DFA state policies through it once and exits; nothing has to keep
 * the device open afterwards.
 */
#include <linux/capability.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "secex.h"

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
 * Receive a DFA state request from the tracer. For now, validate the
 * request and log its contents to verify communication with userspace.
 *
 * Returning 0 currently confirms receipt of the request, not successful
 * activation of the corresponding syscall policy.
 */
static long secex_ioc_set_state(void __user *uarg)
{
    struct secex_state_request req;

    if (copy_from_user(&req, uarg, sizeof(req)))
        return -EFAULT;

    if (!memchr(req.dfa_id, '\0', sizeof(req.dfa_id)))
        return -EINVAL;

    if (!req.dfa_id[0])
        return -EINVAL;

    if (!req.pid || !req.tid)
        return -EINVAL;

    pr_info("secex: received dfa=%s state=%u pid=%u tid=%u\n",
            req.dfa_id, req.state, req.pid, req.tid);

    /*
     * Still need to:
     * - Validate the DFA identifier format.
     * - Verify that the target thread exists.
     * - Verify that the thread belongs to the specified process.
     * - Verify authorization to manage the target thread.
     * - Locate and validate the corresponding syscall bitmap.
     * - Activate the authorized policy for the target thread.
     * - Preserve existing restrictions if activation fails.
     * - Confirm successful policy activation to the tracer.
     */

    /*
     * Temporary confirmation for communication testing between the kernel
     * and tracer only. Does not confirm policy activation.
     */
    return 0;
}

static long secex_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *uarg = (void __user *)arg;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;

	switch (cmd) {
	case SECEX_IOC_STATUS:
		return secex_ioc_status(uarg);
	case SECEX_IOC_MISSES:
		return secex_ioc_misses(uarg);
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
