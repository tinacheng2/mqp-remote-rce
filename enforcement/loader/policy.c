// SPDX-License-Identifier: MIT
/*
 * secex-load: the policy file.
 *
 * One statement per line, words separated by blanks,
 * '#' starts a comment:
 *
 *   mode log|errno|kill
 *   profile DFA_ID STATE [SYSCALL...]
 *   profile DFA_ID STATE bitmap FILE
 *   base SYSCALL...
 *
 * Each DFA state has an associated syscall bitmap.
 *
 * SYSCALL is a name or number, "*" for every syscall,
 * or "-NAME" to remove a syscall from the profile.
 *
 * Bitmap files must contain exactly SECEX_PROFILE_BYTES bytes.
 * Relative paths are resolved from the loader's working directory.
 *
 * Base syscalls are added to every declared profile after
 * the entire policy file has been read.
 *
 * Profiles are sorted by DFA identifier and then state number
 * before being installed in the kernel.
 */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "loader.h"
#include "syscalls.h"

const char *const mode_names[] = {
	[SECEX_MODE_LOG]	= "log",
	[SECEX_MODE_ERRNO]	= "errno",
	[SECEX_MODE_KILL]	= "kill",
};


#define NR_MODES	(sizeof(mode_names) / sizeof(mode_names[0]))

static const char *file;
static unsigned int line;
static char *rest;		/* what strtok_r() has left of the line */

static void bad(const char *fmt, ...)
	__attribute__((noreturn, format(printf, 1, 2)));

static void bad(const char *fmt, ...)
{
	va_list ap;

	fprintf(stderr, "secex-load: %s:%u: ", file, line);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	exit(1);
}

static void *grow(void *array, size_t nr, size_t size)
{
    if (!size || nr >= SIZE_MAX / size)
        die("allocation size overflow");

    array = realloc(array, (nr + 1) * size);

    if (!array)
        die("out of memory");

    return array;
}

static char *word(void)
{
	return strtok_r(NULL, " \t\r\n", &rest);
}

static char *need(const char *what)
{
	char *w = word();

	if (!w)
		bad("%s is missing", what);
	return w;
}

static void end_of_line(void)
{
	char *w = word();

	if (w)
		bad("unexpected \"%s\"", w);
}

static int lookup(const char *const names[], size_t nr, const char *name)
{
	size_t i;

	for (i = 0; i < nr; i++)
		if (!strcmp(names[i], name))
			return i;
	return -1;
}

static int profile_id(const struct policy *p,
                      const char *dfa_id, __u32 state)
{
    size_t i;

    for (i = 0; i < p->nr_profiles; i++) {
        if (!strcmp(p->profiles[i].key.dfa_id, dfa_id) &&
            p->profiles[i].key.state == state)
            return (int)i;
    }

    return -1;
}

/* Parse an unsigned 32-bit DFA state number. */
static __u32 state_number(const char *s)
{
    unsigned long long value;
    char *end;

    errno = 0;
    value = strtoull(s, &end, 10);

    if (errno || end == s || *end ||
        s[0] == '-' || value > UINT32_MAX)
        bad("invalid DFA state \"%s\"", s);

    return (__u32)value;
}

/* The number of a syscall given by name or by number, or -1. */
static int syscall_nr(const char *s)
{
    unsigned long nr;
    char *end;
    size_t i;

    for (i = 0; i < sizeof(syscalls) / sizeof(syscalls[0]); i++) {
        if (!strcmp(syscalls[i].name, s)) {
            if (syscalls[i].nr >= SECEX_NR_SYSCALLS)
                return -1;

            return syscalls[i].nr;
        }
    }

    errno = 0;
    nr = strtoul(s, &end, 0);

    if (errno || end == s || *end ||
        s[0] == '-' || nr >= SECEX_NR_SYSCALLS)
        return -1;

    return (int)nr;
}

/* The name a policy can use for syscall @nr, or NULL when it has none. */
const char *syscall_name(unsigned int nr)
{
	size_t i;

	for (i = 0; i < sizeof(syscalls) / sizeof(syscalls[0]); i++)
		if (syscalls[i].nr == nr)
			return syscalls[i].name;
	return NULL;
}

/*
 * "profile DFA_ID STATE [SYSCALL...]"
 * "profile DFA_ID STATE bitmap FILE"
 */
static void profile_line(struct policy *p)
{
    const char *dfa_id = need("a DFA identifier");
    __u32 state = state_number(need("a DFA state"));
    struct policy_profile *pr;
    int id, nr;
    char *w;

    if (!dfa_id[0] ||
        strlen(dfa_id) >= SECEX_DFA_ID_LEN)
        bad("invalid DFA identifier \"%s\"", dfa_id);

    id = profile_id(p, dfa_id, state);

    if (id < 0) {
        if (p->nr_profiles >= SECEX_MAX_PROFILES)
            bad("more than %u profiles",
                SECEX_MAX_PROFILES);

        p->profiles = grow(p->profiles,
                           p->nr_profiles,
                           sizeof(*pr));

        id = (int)p->nr_profiles++;

        memset(&p->profiles[id], 0, sizeof(*pr));

        memcpy(p->profiles[id].key.dfa_id,
               dfa_id, strlen(dfa_id) + 1);

        p->profiles[id].key.state = state;
    }

    pr = &p->profiles[id];

    /* Read a precompiled DFA state bitmap. */
    w = word();

    if (w && !strcmp(w, "bitmap")) {
        const char *path = need("a bitmap file");
        FILE *fp;

        end_of_line();

        fp = fopen(path, "rb");
        if (!fp)
            bad("cannot open bitmap \"%s\": %s",
                path, strerror(errno));

        if (fread(pr->allow, 1, sizeof(pr->allow), fp)
            != sizeof(pr->allow)) {
            fclose(fp);
            bad("bitmap \"%s\" must contain exactly %u bytes",
                path, SECEX_PROFILE_BYTES);
        }

        if (fgetc(fp) != EOF || ferror(fp)) {
            fclose(fp);
            bad("invalid bitmap \"%s\"", path);
        }

        fclose(fp);
        return;
    }

    /* Original syscall-list support. */
    for (; w; w = word()) {
        if (!strcmp(w, "*")) {
            memset(pr->allow, 0xff, sizeof(pr->allow));
            continue;
        }
        nr = syscall_nr(w[0] == '-' ? w + 1 : w);
        if (nr < 0)
            bad("unknown syscall \"%s\"", w);
        /* The bundle's bit order: bit nr % 8 of byte nr / 8. */
        if (w[0] == '-')
            pr->allow[nr / 8] &= ~(1u << (nr % 8));
        else
            pr->allow[nr / 8] |= 1u << (nr % 8);
    }
}

/* "base SYSCALL..." */
static void base_line(__u8 *base)
{
	char *w = need("a syscall");
	int nr;

	do {
		nr = syscall_nr(w);
		if (nr < 0)
			bad("unknown syscall \"%s\"", w);
		base[nr / 8] |= 1u << (nr % 8);
	} while ((w = word()));
}

/*
 * Compare profiles by DFA identifier and then state number.
 *
 * The ordering must match the kernel's state key comparator
 * in secex_profile.c.
 */
static int profile_cmp(const void *a, const void *b)
{
    const struct policy_profile *x = a;
    const struct policy_profile *y = b;
    int cmp;

    /* Compare DFA identifiers first. */
    cmp = strcmp(x->key.dfa_id, y->key.dfa_id);

    if (cmp)
        return cmp;

    /* Compare state numbers within the same DFA. */
    if (x->key.state < y->key.state)
        return -1;

    if (x->key.state > y->key.state)
        return 1;

    return 0;
}

void policy_read(const char *path, struct policy *p)
{
    __u8 base[SECEX_PROFILE_BYTES] = { 0 };
    int have_mode = 0, mode;
    char *buf = NULL, *hash, *kw;
    size_t cap = 0, i, b;
    FILE *f;

    /* Initialize the policy structure. */
    memset(p, 0, sizeof(*p));

    file = path;
    line = 0;

    /* Open the policy file. */
    f = fopen(path, "r");

    if (!f)
        die("%s: %s", path, strerror(errno));

    /* Read each line of the policy file. */
    while (getline(&buf, &cap, f) != -1) {
        line++;

        /* Remove comments. */
        hash = strchr(buf, '#');

        if (hash)
            *hash = '\0';

        /* Read the statement keyword. */
        kw = strtok_r(buf, " \t\r\n", &rest);

        if (!kw)
            continue;

        if (!strcmp(kw, "mode")) {

            if (have_mode)
                bad("a second \"mode\"");

            mode = lookup(mode_names, NR_MODES,
                          need("a mode"));

            if (mode < 0)
                bad("the mode is log, errno or kill");

            p->mode = (__u32)mode;
            have_mode = 1;

            end_of_line();

        } else if (!strcmp(kw, "profile")) {

            profile_line(p);

        } else if (!strcmp(kw, "base")) {

            base_line(base);

        } else {

            bad("unknown statement \"%s\"", kw);
        }
    }

    /* Verify that the entire file was read successfully. */
    if (ferror(f) || !feof(f))
        die("%s: error reading policy file", path);

    fclose(f);
    free(buf);

    /* Validate the complete policy. */
    line = 0;

    if (!have_mode)
        die("%s: no \"mode\"", path);

    if (!p->nr_profiles)
        die("%s: no profiles", path);

    /* Apply base syscalls to every declared profile. */
    for (i = 0; i < p->nr_profiles; i++) {
        for (b = 0; b < SECEX_PROFILE_BYTES; b++)
            p->profiles[i].allow[b] |= base[b];
    }

    /*
     * Sort the DFA state keys and their associated
     * syscall bitmaps together.
     */
    qsort(p->profiles,
          p->nr_profiles,
          sizeof(*p->profiles),
          profile_cmp);

    /* Ensure that every DFA state key is unique. */
    for (i = 1; i < p->nr_profiles; i++) {
        if (!profile_cmp(&p->profiles[i - 1],
                         &p->profiles[i]))
            die("%s: duplicate DFA state \"%s\" %u",
                path,
                p->profiles[i].key.dfa_id,
                p->profiles[i].key.state);
    }
}