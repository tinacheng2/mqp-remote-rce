/*
 * Test validation of state requests and preservation of the active profile.
 *
 * Run with enforcement.policy. A failed request must not change state 0.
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

/* Check that a malformed request fails with the expected error. */
static int test_request(int fd, struct secex_state_request *req,
                        const char *name, int expected)
{
	errno = 0;
	int ret = ioctl(fd, SECEX_IOC_SET_STATE, req);
	int err = errno;

	if (ret == 0) {
        printf("%s: ACCEPTED (errno=%d)\n", name, err);
    } else {
        printf("%s: REJECTED (errno=%d)\n", name, err);
    }
	return ret == -1 && err == expected;
}

int main(void)
{
	struct secex_state_request req = {0}, invalid;
	int passed = 1;

	setvbuf(stdout, NULL, _IONBF, 0);
	int fd = open("/dev/secex", O_RDWR);
	if (fd < 0) {
		perror("open");
		return 1;
	}
	strcpy(req.dfa_id, "test_dfa");
	req.pid = getpid();
	req.tid = gettid();
	req.state = 0;
	if (ioctl(fd, SECEX_IOC_SET_STATE, &req) < 0) {
		perror("Initial state");
		close(fd);
		return 1;
	}
	printf("Initial state: 0\n");

	/* Change one field at a time so each validation check is isolated. */
	invalid = req;
	invalid.state = 999;
	passed &= test_request(fd, &invalid, "Invalid state", ENOENT);
	invalid = req;
	strcpy(invalid.dfa_id, "unknown_dfa");
	passed &= test_request(fd, &invalid, "Invalid DFA", ENOENT);
	invalid = req;
	invalid.pid = 0;
	passed &= test_request(fd, &invalid, "Invalid PID", EINVAL);
	invalid = req;
	invalid.tid = 0;
	passed &= test_request(fd, &invalid, "Invalid TID", EINVAL);
	invalid = req;
	invalid.tid++;
	passed &= test_request(fd, &invalid, "Mismatched TID", EPERM);
	invalid = req;
	memset(invalid.dfa_id, 'A', sizeof(invalid.dfa_id));
	passed &= test_request(fd, &invalid, "Unterminated DFA ID", EINVAL);

	/* The original profile must still allow getpid and deny getppid. */
	long pid_result = syscall(SYS_getpid);
	errno = 0;
	long ppid_result = syscall(SYS_getppid);
	int ppid_error = errno;
	passed &= pid_result > 0 && ppid_result == -1 && ppid_error == EPERM;
	printf("\nPolicy after invalid requests:\n");
	if (pid_result == -1) {
        printf("getpid: DENIED\n");
    } else {
        printf("getpid: ALLOWED\n");
    }

    if (ppid_result == -1) {
        printf("getppid: DENIED\n");
    } else {
        printf("getppid: ALLOWED\n");
    }

    if (passed) {
        printf("Invalid request test: PASSED\n");
    } else {
        printf("Invalid request test: FAILED\n");
    }
	close(fd);
	return !passed;
}
