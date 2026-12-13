// SPDX-License-Identifier: MIT
/*
 * secex-load: install a policy into the secex module, once, and exit.
 *
 *   secex-load POLICY      build and install the policy bundle
 *   secex-load -n POLICY   build and display the bundle without installing
 *   secex-load -s          print the module's status
 *   secex-load -m POLICY   print the syscalls missed by installed profiles
 *
 * The policy file is described in policy.c and the bundle format
 * in ../kernel/uapi/secex_uapi.h.
 *
 * Installing, -s and -m require privileged device access.
 * The -n option does not communicate with the kernel module.
 *
 * Runtime policy selection is handled separately by the tracer.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <stdint.h>

#include "loader.h"

void die(const char *fmt, ...)
{
	va_list ap;

	fputs("secex-load: ", stderr);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	exit(1);
}

static void usage(void)
{
    fputs("usage: secex-load [-n] POLICY   install POLICY (-n: only show it)\n"
          "       secex-load -s            print the module's status\n"
          "       secex-load -m POLICY     print missed syscalls\n",
          stderr);

    exit(2);
}

static int open_device(void)
{
	int fd = open("/dev/secex", O_RDWR);

	if (fd < 0)
		die("/dev/secex: %s%s", strerror(errno),
		    errno == ENOENT ? " (is secex.ko loaded?)" : "");
	return fd;
}

static void print_status(int fd)
{
    struct secex_status st = { 0 };

    if (ioctl(fd, SECEX_IOC_STATUS, &st))
        die("status: %s", strerror(errno));

    printf("abi_version %u\n", st.abi_version);

    if (st.abi_version != SECEX_ABI_VERSION)
        die("incompatible kernel ABI version");

    printf("installed %u\n", st.nr_profiles != 0);

    if (st.nr_profiles) {
        printf("mode %s\n",
               st.mode <= SECEX_MODE_KILL ?
               mode_names[st.mode] : "?");

        printf("profiles %u\n", st.nr_profiles);
    }

    printf("tagged_tasks %u\n", st.tagged_tasks);

    printf("misses %llu\n",
           (unsigned long long)st.misses);
}

static unsigned int count_bits(const __u8 *bytes, size_t len)
{
	unsigned int n = 0;
	size_t i;

	for (i = 0; i < len; i++)
		n += __builtin_popcount(bytes[i]);
	return n;
}

/*
 * Print the syscalls missed by the installed profiles.
 *
 * Each output line identifies the DFA and state associated
 * with a profile, followed by the missed syscalls.
 *
 * The supplied policy must match the installed policy.
 * Matching profile counts alone cannot guarantee identity.
 */
static void print_misses(int fd, const struct policy *p, const char *path)
{
	struct secex_misses req = { .nr_profiles = p->nr_profiles };
	struct secex_status st;
	unsigned int nr;
	const char *name;
	__u8 *buf, *missed;
	size_t i;

	if (ioctl(fd, SECEX_IOC_STATUS, &st))
		die("status: %s", strerror(errno));
	if (st.abi_version != SECEX_ABI_VERSION)
        die("incompatible kernel ABI version");
    if (!st.nr_profiles)
        die("no policy is installed");
    if (st.nr_profiles != p->nr_profiles)
        die("%s has %zu profiles and the installed policy %u: it is another policy",
            path, p->nr_profiles, st.nr_profiles);

	buf = calloc(p->nr_profiles, SECEX_PROFILE_BYTES);
	if (!buf)
		die("out of memory");
	req.buf = (__u64)(uintptr_t)buf;
	if (ioctl(fd, SECEX_IOC_MISSES, &req))
		die("misses: %s", strerror(errno));

	printf("# What the profiles of %s missed, in mode %s (%llu misses).\n",
	       path, st.mode <= SECEX_MODE_KILL ? mode_names[st.mode] : "?",
	       (unsigned long long)st.misses);

	for (i = 0; i < p->nr_profiles; i++) {
		missed = buf + i * SECEX_PROFILE_BYTES;
		if (!count_bits(missed, SECEX_PROFILE_BYTES))
			continue;

		printf("profile %s %u",
           p->profiles[i].key.dfa_id,
           p->profiles[i].key.state);
		for (nr = 0; nr < SECEX_NR_SYSCALLS; nr++) {
			/* The bundle's bit order: bit nr % 8 of byte nr / 8. */
			if (!(missed[nr / 8] & 1u << (nr % 8)))
				continue;
			name = syscall_name(nr);
			if (name)
				printf(" %s", name);
			else
				printf(" %u", nr);
		}
		putchar('\n');
	}
	free(buf);
}

/*
 * Lay the policy out as the bundle accepted by the kernel.
 *
 * The header is followed by the syscall bitmap table and
 * the DFA state key table, in that order.
 */
static __u32 build_bundle(const struct policy *p,
                          void **bundle, int show)
{
    struct secex_bundle_hdr *hdr;
    size_t size, i;
    __u8 *pos;

    /* Validate the number of profiles. */
    if (!p->nr_profiles ||
        p->nr_profiles > SECEX_MAX_PROFILES)
        die("invalid number of profiles");

    /* Calculate the total bundle size. */
    size = sizeof(*hdr) +
           p->nr_profiles * SECEX_PROFILE_BYTES +
           p->nr_profiles * sizeof(struct secex_state_key);

    if (size > UINT32_MAX)
        die("bundle exceeds maximum size");

    /* Allocate and zero the entire bundle. */
    hdr = calloc(1, size);

    if (!hdr)
        die("out of memory");

    /* Populate the bundle header. */
    hdr->magic = SECEX_BUNDLE_MAGIC;
    hdr->version = SECEX_ABI_VERSION;
    hdr->size = (__u32)size;
    hdr->mode = p->mode;
    hdr->nr_profiles = (__u32)p->nr_profiles;

    if (show)
        printf("mode %s, %zu profiles\n",
               mode_names[p->mode],
               p->nr_profiles);

    /* Begin writing immediately after the header. */
    pos = (__u8 *)(hdr + 1);

    /* Write the syscall bitmap table. */
    for (i = 0; i < p->nr_profiles; i++) {
        memcpy(pos, p->profiles[i].allow,
               SECEX_PROFILE_BYTES);

        pos += SECEX_PROFILE_BYTES;

        if (show)
            printf("  profile %zu %s state %u: %u syscalls\n",
                   i,
                   p->profiles[i].key.dfa_id,
                   p->profiles[i].key.state,
                   count_bits(p->profiles[i].allow,
                              SECEX_PROFILE_BYTES));
    }

    /* Write the DFA state key table. */
    for (i = 0; i < p->nr_profiles; i++) {
        memcpy(pos, &p->profiles[i].key,
               sizeof(struct secex_state_key));

        pos += sizeof(struct secex_state_key);
    }

    *bundle = hdr;

    return (__u32)size;
}

int main(int argc, char **argv)
{
    struct secex_install_request req = { 0 };

    int dry_run = 0;
    int status = 0;
    int misses = 0;
    int opt, fd;

    struct policy policy;
    void *bundle;

    /* Parse command-line options. */
    while ((opt = getopt(argc, argv, "nsm")) != -1) {
        switch (opt) {
        case 'n':
            dry_run = 1;
            break;

        case 's':
            status = 1;
            break;

        case 'm':
            misses = 1;
            break;

        default:
            usage();
        }
    }

    /* Validate the selected operation and arguments. */
    if (dry_run + status + misses > 1 ||
        argc - optind != !status)
        usage();

    /* Display the kernel module's current status. */
    if (status) {
        fd = open_device();

        print_status(fd);

        close(fd);
        return 0;
    }

    /* Read the supplied policy file. */
    policy_read(argv[optind], &policy);

    /* Display missed syscalls. */
    if (misses) {
        fd = open_device();

        print_misses(fd, &policy, argv[optind]);

        close(fd);
        free(policy.profiles);

        return 0;
    }

    /* Construct the kernel policy bundle. */
    req.size = build_bundle(&policy, &bundle, dry_run);
    req.buf = (__u64)(uintptr_t)bundle;

    /* Dry run: display the bundle without installing it. */
    if (dry_run) {
        printf("bundle of %u bytes, not installed\n",
               req.size);

        free(bundle);
        free(policy.profiles);

        return 0;
    }

    /* Install the bundle into the kernel. */
    fd = open_device();

    if (ioctl(fd, SECEX_IOC_INSTALL, &req))
        die("install: %s%s", strerror(errno),
            errno == EBUSY ?
            " (a policy is already installed)" :
            "; check the kernel log");

    /* Display the resulting module status. */
    print_status(fd);

    /* Release userspace resources. */
    close(fd);
    free(bundle);
    free(policy.profiles);

    return 0;
}
