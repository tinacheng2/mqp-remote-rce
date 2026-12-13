// SPDX-License-Identifier: GPL-2.0

/*
 * secex: reading in the policy, and looking things up in it.
 *
 * At install, secex_set_parse() checks the policy the loader passed in and
 * builds the module's copy of it. After that the policy is only read.
 *
 * The lookups at the end of this file find a DFA state's own profile.
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/bsearch.h>
#include <linux/build_bug.h>
#include <linux/err.h>
#include <linux/printk.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "secex.h"

/*
 * Every check of the policy is in this file and runs once, at install, so
 * that the syscall path never has to validate the policy format. A policy
 * that fails one check is refused as a whole, and the kernel log names the
 * check.
 */
#define secex_refuse(fmt, ...) \
    ({ pr_info("bundle refused: " fmt "\n", ##__VA_ARGS__); -EINVAL; })



/* The header is consistent and the two tables end where the policy does. */
static int secex_hdr_check(const struct secex_bundle_hdr *hdr,
                           size_t size)
{
    u64 want;

    if (size < sizeof(*hdr))
        return secex_refuse("%zu bytes is less than a header", size);

    if (hdr->magic != SECEX_BUNDLE_MAGIC)
        return secex_refuse("magic is %#x", hdr->magic);

    if (hdr->version != SECEX_ABI_VERSION)
        return secex_refuse("ABI version %u, this module has %u",
                            hdr->version, SECEX_ABI_VERSION);

    if (hdr->size != size)
        return secex_refuse("header says %u bytes, the ioctl %zu",
                            hdr->size, size);

    if (hdr->mode > SECEX_MODE_KILL)
        return secex_refuse("unknown mode %u", hdr->mode);

    if (!hdr->nr_profiles || hdr->nr_profiles > SECEX_MAX_PROFILES)
        return secex_refuse("%u profiles, need 1 to %u",
                            hdr->nr_profiles, SECEX_MAX_PROFILES);

    if (memchr_inv(hdr->pad, 0, sizeof(hdr->pad)))
        return secex_refuse("header pad is not zero");

    want = sizeof(*hdr) +
       (u64)hdr->nr_profiles * SECEX_PROFILE_BYTES +
       (u64)hdr->nr_profiles * sizeof(struct secex_state_key);

    if (want != size)
        return secex_refuse("the tables take %llu bytes of %zu",
                            want, size);

    return 0;
}

/*
 * In the policy the loader passes in, syscall n is bit n % 8 of byte n / 8
 * of its profile. A kernel bitmap has the same layout in memory on
 * little-endian x86-64, so the profiles are copied as they are.
 */
static int secex_parse_profiles(struct secex_set *set,
                                const void *tab)
{
    static_assert(sizeof(struct secex_profile) == SECEX_PROFILE_BYTES);

#ifdef __BIG_ENDIAN
#error "profiles are copied as little-endian bitmaps"
#endif

    set->profiles = kvmemdup(
        tab,
        (size_t)set->nr_profiles * SECEX_PROFILE_BYTES,
        GFP_KERNEL
    );

    if (!set->profiles)
        return -ENOMEM;

    /*
     * What each profile missed: the same table again, empty. It has the
     * same layout, so SECEX_IOC_MISSES copies it out as it is.
     */
    set->missed = kvcalloc(
        set->nr_profiles,
        SECEX_PROFILE_BYTES,
        GFP_KERNEL
    );

    if (!set->missed)
        return -ENOMEM;

    return 0;
}

/*
 * Read the keys that associate DFA states with syscall profiles.
 *
 * Keys must be sorted by DFA identifier and state number so that
 * they can be located using binary search.
 *
 * Each key corresponds to the profile at the same array index.
 */
static int secex_parse_keys(struct secex_set *set,
                               const struct secex_state_key *tab)
{
    u32 i;

    set->keys = kvmalloc_array(
        set->nr_profiles,
        sizeof(*set->keys),
        GFP_KERNEL
    );

    if (!set->keys)
        return -ENOMEM;

    for (i = 0; i < set->nr_profiles; i++) {
        const struct secex_state_key *d = &tab[i];

        /* Validate the DFA identifier. */
        if (!d->dfa_id[0] ||
            !memchr(d->dfa_id, '\0', sizeof(d->dfa_id)))
            return secex_refuse(
                "key %u: invalid DFA identifier", i
            );
        
        /* Check ordering and reject duplicate DFA states. */
        if (i) {
            const struct secex_state_key *prev = &tab[i - 1];
            int cmp = strcmp(d->dfa_id, prev->dfa_id);

            if (cmp < 0 ||
                (cmp == 0 && d->state <= prev->state))
                return secex_refuse(
                    "key %u: unsorted or duplicate DFA state", i
                );
        }

        /* Copy the validated key. */
        set->keys[i] = *d;
    }

    return 0;
}

/*
 * The tables follow the header back to back:
 *
 * 1. Syscall profile bitmaps.
 * 2. DFA state keys.
 *
 * Each key corresponds to the bitmap at the same array index.
 */
struct secex_set *secex_set_parse(const void *bundle, size_t size)
{
    const struct secex_bundle_hdr *hdr = bundle;
    struct secex_set *set;
    const void *tab;
    int ret;

    ret = secex_hdr_check(hdr, size);

    if (ret)
        return ERR_PTR(ret);

    set = kzalloc(sizeof(*set), GFP_KERNEL);

    if (!set)
        return ERR_PTR(-ENOMEM);

    set->mode = hdr->mode;
    set->nr_profiles = hdr->nr_profiles;

    tab = hdr + 1;

    ret = secex_parse_profiles(set, tab);

    if (ret)
        goto err;

    tab += (size_t)hdr->nr_profiles * SECEX_PROFILE_BYTES;

    ret = secex_parse_keys(set, tab);

    if (ret)
        goto err;

    return set;

    err:
        secex_set_free(set);
        return ERR_PTR(ret);
}

/*
 * Free the policy and all memory allocated while parsing it.
 */
void secex_set_free(struct secex_set *set)
{
    if (!set)
        return;

    kvfree(set->keys);
    kvfree(set->missed);
    kvfree(set->profiles);

    kfree(set);
}

/*
 * Compare two DFA state keys for binary search.
 *
 * Keys are ordered by DFA identifier and then by state number.
 */
static int secex_entry_cmp(const void *key, const void *elt)
{
    const struct secex_state_key *k = key;
    const struct secex_state_key *e = elt;
    int cmp;

    cmp = strcmp(k->dfa_id, e->dfa_id);

    if (cmp)
        return cmp;

    if (k->state != e->state)
        return k->state < e->state ? -1 : 1;

    return 0;
}

/*
 * Find the profile associated with a DFA identifier and state number.
 *
 * Returns:
 *   >= 0: Index of the corresponding syscall profile.
 *   -ENOENT: The requested DFA state does not exist.
 *   -EINVAL: The DFA identifier is invalid.
 *
 * The index of the matching key corresponds to the index of its
 * syscall bitmap in the profile table.
 */
int secex_set_own(const struct secex_set *set,
                  const char *dfa_id, u32 state)
{
    struct secex_state_key key = {
        .state = state
    };

    const struct secex_state_key *e;

    /* Validate and copy the DFA identifier. */
    if (!dfa_id || !dfa_id[0])
        return -EINVAL;

    if (strscpy(key.dfa_id, dfa_id, sizeof(key.dfa_id)) < 0)
        return -EINVAL;

    e = bsearch(
        &key,
        set->keys,
        set->nr_profiles,
        sizeof(*e),
        secex_entry_cmp
    );

    return e ? (int)(e - set->keys) : -ENOENT;
}