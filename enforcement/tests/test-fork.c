/*
 * Test profile inheritance across fork and independent child state changes.
 *
 * Run with inheritance.policy. The child inherits state 0, changes to
 * state 1, and exits. The parent must remain in state 0 throughout.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include "secex_uapi.h"

/* Check the allowed and denied syscalls of the current profile. */
static int check_policy(const char *label, int allow_pid, int allow_ppid)
{
	errno = 0;
	long pid = syscall(SYS_getpid);
	int pid_error = errno;
	errno = 0;
	long ppid = syscall(SYS_getppid);
	int ppid_error = errno;

	printf("%s\n", label);
	if (pid == -1) {
        printf("  getpid:  DENIED (errno=%d)\n", pid_error);
    } else {
        printf("  getpid:  ALLOWED (errno=%d)\n", pid_error);
    }

    if (ppid == -1) {
        printf("  getppid: DENIED (errno=%d)\n", ppid_error);
    } else {
        printf("  getppid: ALLOWED (errno=%d)\n", ppid_error);
    }
	int pid_ok;
    int ppid_ok;

    if (allow_pid) {
        pid_ok = pid > 0;
    } else {
        pid_ok = pid == -1 && pid_error == EPERM;
    }

    if (allow_ppid) {
        ppid_ok = ppid > 0;
    } else {
        ppid_ok = ppid == -1 && ppid_error == EPERM;
    }
	return pid_ok && ppid_ok;
}

int main(void)
{
	struct secex_state_request req = {0};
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
		return 1;
	}
	if (!check_policy("Parent before fork", 1, 0))
		return 1;

	/* Use the raw syscall to avoid unrelated libc fork preparation. */
	long child = syscall(SYS_fork);
	if (child < 0) {
		perror("fork");
		return 1;
	}
	if (child == 0) {
		/* Verify inheritance before issuing any state request in the child. */
		if (!check_policy("Child inherited state 0", 1, 0))
			_exit(1);

		/* The child has one thread, so its PID and TID are equal. */
		req.pid = syscall(SYS_getpid);
		req.tid = req.pid;
		req.state = 1;
		if (ioctl(fd, SECEX_IOC_SET_STATE, &req) < 0) {
			perror("Child state change");
			_exit(1);
		}
		int passed = check_policy("Child switched to state 1", 0, 1);
		close(fd);
		_exit(passed ? 0 : 1);
	}

	/* Reap the child and check that its state change left ours intact. */
	int status = 0;
	if (waitpid((pid_t)child, &status, 0) < 0) {
		perror("waitpid");
		return 1;
	}
	int parent_ok = check_policy("Parent after child exits", 1, 0);
	int child_ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
	int passed = parent_ok && child_ok;
	if (passed) {
        printf("\nInheritance test: PASSED\n");
    } else {
        printf("\nInheritance test: FAILED\n");
    }
	close(fd);
	return !passed;
}
