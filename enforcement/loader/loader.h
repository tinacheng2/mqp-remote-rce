/* SPDX-License-Identifier: MIT */
/*
 * secex-load internals.
 *
 * The loader reads DFA state policies, constructs a policy
 * bundle and installs it through /dev/secex.
 *
 * Runtime state selection is handled separately by the tracer.
 */
#ifndef SECEX_LOADER_H
#define SECEX_LOADER_H

#include <stddef.h>

#include "secex_uapi.h"

/* Print an error message and exit with status 1. */
void die(const char *fmt, ...)
    __attribute__((noreturn, format(printf, 1, 2)));

/*
 * A syscall policy associated with one state of a DFA.
 */
struct policy_profile {
    struct secex_state_key key;
    __u8 allow[SECEX_PROFILE_BYTES];
};

/*
 * All DFA state policies to be installed in the kernel.
 */
struct policy {
    __u32 mode;

    struct policy_profile *profiles;
    size_t nr_profiles;
};

/* Read a policy file. */
void policy_read(const char *path, struct policy *p);

/* Resolve a syscall number to its name. */
const char *syscall_name(unsigned int nr);

/* Enforcement mode names. */
extern const char *const mode_names[];

#endif /* SECEX_LOADER_H */