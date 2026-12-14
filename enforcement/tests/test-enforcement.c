/*
 * Test syscall enforcement as a thread moves between DFA states.
 *
 * Run with enforcement.policy. A syscall absent from the active
 * profile must fail with EPERM, while a listed syscall must succeed.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>

#include "secex_uapi.h"

/* Invoke the syscall directly and check both its result and errno. */
static int test_syscall(long nr, const char *name, int allowed)
{
	errno = 0;
	long result = syscall(nr);
	int err = errno;
	int ok;

    if (allowed) {
        ok = result > 0;
    } else {
        ok = (result == -1 && err == EPERM);
    }

	printf("  %s: %s (result=%ld, errno=%d)\n",
	       name, result == -1 ? "DENIED" : "ALLOWED", result, err);
	return ok;
}

int main(void)
{
	struct secex_state_request req = {0};
	int passed = 1;

	/* Avoid allocating a stdout buffer after tagging the task. */
	setvbuf(stdout, NULL, _IONBF, 0);
	int fd = open("/dev/secex", O_RDWR);
	if (fd < 0) {
		perror("open");
		return 1;
	}

	strcpy(req.dfa_id, "test_dfa");
	req.pid = getpid();
	req.tid = gettid();

	for (unsigned int state = 0; state < 3; state++) {
		req.state = state;
		if (ioctl(fd, SECEX_IOC_SET_STATE, &req) < 0) {
			perror("SECEX_IOC_SET_STATE");
			close(fd);
			return 1;
		}
		printf("State %u\n", state);
		passed &= test_syscall(SYS_getpid, "getpid", state != 1);
		passed &= test_syscall(SYS_getppid, "getppid", state != 0);
	}

	if (passed) {
        printf("Enforcement test: PASSED\n");
    } else {
        printf("Enforcement test: FAILED\n");
    }
	close(fd);
	return !passed;
}
