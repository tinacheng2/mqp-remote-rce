/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * secex control interface: ioctls on /dev/secex.
 *
 * Shared by the module, the tracer and the tests. The device is root-only.
 * The tracer tracks DFA states and reports state changes to the module.
 * The module is responsible for loading the corresponding syscall policy
 * bitmap and enforcing it for the specified task.
 */
#ifndef _SECEX_UAPI_H
#define _SECEX_UAPI_H

#include <linux/ioctl.h>
#include <linux/types.h>

/*
 * Version 4: reserved for the Node.js DFA adaptation.
 */
#define SECEX_ABI_VERSION   4
#define SECEX_MAX_PROFILES   65535
#define SECEX_BUNDLE_MAGIC   0x53454358

/*
 * A profile is a bitmap over native x86-64 syscall numbers: syscall n is bit
 * n % 8 of byte n / 8, and a set bit allows it.
 */
#define SECEX_NR_SYSCALLS   512
#define SECEX_PROFILE_BYTES (SECEX_NR_SYSCALLS / 8)

#define SECEX_DFA_ID_LEN 128

/*
 * What happens to a syscall the current profile does not list: a miss.
 * The enforcement mode determines whether the syscall is allowed, denied
 * with EPERM or causes the process to be killed.
 */
enum secex_mode {
    SECEX_MODE_LOG = 0,       /* let it run */
    SECEX_MODE_ERRNO = 1,     /* fail it with EPERM */
    SECEX_MODE_KILL = 2,      /* kill the process */
};

/*
 * Each higher-level function identifies a DFA.
 * Each DFA contains states with individual syscall policy bitmaps.
 *
 * A policy is identified by its DFA name and state number.
 * State numbers are local to their corresponding DFA.
 *
 * Example policy files:
 *   automata/output/functionA/q1.bin
 *   automata/output/functionA/q2.bin
 *   automata/output/functionB/q1.bin
 *
 * The tracer is responsible for tracking DFA transitions. The module
 * receives the current state and its associated task identity.
 */
struct secex_state_request {
    char dfa_id[SECEX_DFA_ID_LEN];
    __u32 state;
    __u32 pid;
    __u32 tid;
};

/*
 * Install a policy bundle containing syscall bitmaps and DFA state keys.
 *
 * @buf: userspace pointer to the policy bundle.
 * @size: total size of the policy bundle in bytes.
 * @pad: reserved, must be zero.
 */
struct secex_install_request {
    __u64 buf;
    __u32 size;
    __u32 pad;
};

/*
 * Global enforcement status. Reports the interface version, enforcement
 * mode, number of loaded profiles, number of tagged tasks and total
 * syscall misses.
 *
 * This status does not indicate whether a particular state request
 * has been applied to a task.
 */
struct secex_status {
    __u32 abi_version;
    __u32 mode;
    __u32 nr_profiles;
    __u32 tagged_tasks;
    __u64 misses;     /* syscalls not in the current profile */
};

/*
 * What each profile missed: the syscalls that tasks made while in the
 * profile and that it does not list.
 *
 * The missed bitmaps follow the same ordering as the installed
 * syscall profiles and their corresponding DFA state keys.
 */
struct secex_misses {
    __u64 buf;    /* user pointer to the table */
    __u32 nr_profiles;
    __u32 pad;
};

/*
 * Header of the policy bundle passed in by the loader.
 *
 * The header is followed by two tables:
 *   1. Syscall profile bitmaps.
 *   2. DFA state identifiers.
 *
 * Both tables contain nr_profiles entries.
 */
struct secex_bundle_hdr {
    __u32 magic;
    __u32 version;
    __u32 size;
    __u32 mode;
    __u32 nr_profiles;
    __u32 pad[3];
};

/* Identifies a state within a DFA. */
struct secex_state_key {
    char dfa_id[SECEX_DFA_ID_LEN];
    __u32 state;
};

#define SECEX_IOC_MAGIC    0x17

/*
 * Retrieve the current global enforcement status.
 */
#define SECEX_IOC_STATUS    _IOR(SECEX_IOC_MAGIC, 2, struct secex_status)
/*
 * Retrieve the recorded syscall misses for loaded profiles.
 */
#define SECEX_IOC_MISSES    _IOW(SECEX_IOC_MAGIC, 4, struct secex_misses)
/*
 * Report the current DFA state and associated task to the module.
 * State tracking is performed by the tracer rather than the module.
 */
#define SECEX_IOC_SET_STATE _IOW(SECEX_IOC_MAGIC, 6, struct secex_state_request)

/*
 * Install the DFA policy bundle into the kernel.
 * Only one policy bundle may be installed per module load.
 */
#define SECEX_IOC_INSTALL \
    _IOW(SECEX_IOC_MAGIC, 1, struct secex_install_request)

#endif /* _SECEX_UAPI_H */
