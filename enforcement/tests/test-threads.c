/*
 * Test independent syscall profiles in two threads of the same process.
 *
 * Run with enforcement.policy. Both threads select a profile before
 * either tests a syscall, so a process-wide profile would fail the test.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>

#include "secex_uapi.h"

struct thread_args {
	unsigned int state;
	long tid;
	long pid_result, ppid_result;
	int pid_errno, ppid_errno, ioctl_error;
};

static atomic_int ready = 0;
static atomic_int finished = 0;

static void *worker(void *arg)
{
	struct thread_args *a = arg;
	struct secex_state_request req = {0};
	int fd = open("/dev/secex", O_RDWR);

	if (fd < 0) {
		a->ioctl_error = errno;
	} else {
		strcpy(req.dfa_id, "test_dfa");
		req.pid = getpid();
		req.tid = gettid();
		req.state = a->state;
		a->tid = req.tid;
		if (ioctl(fd, SECEX_IOC_SET_STATE, &req) < 0)
			a->ioctl_error = errno;
	}

	/* Wait for both state requests without requiring futex in the policy. */
	atomic_fetch_add(&ready, 1);
	while (atomic_load(&ready) < 2) {
	}

	if (!a->ioctl_error) {
		errno = 0;
		a->pid_result = syscall(SYS_getpid);
		a->pid_errno = errno;
		errno = 0;
		a->ppid_result = syscall(SYS_getppid);
		a->ppid_errno = errno;
	}

	/* Keep both profiles active until both threads have tested them. */
	atomic_fetch_add(&finished, 1);
	while (atomic_load(&finished) < 2) {
	}
	if (fd >= 0)
		close(fd);

	/* Exit only this task, avoiding libc thread cleanup syscalls. */
	syscall(SYS_exit, 0);
	return NULL;
}

int main(void)
{
	pthread_t threads[2];
	struct thread_args args[2] = {{.state = 0}, {.state = 1}};
	int failed = 0;

	for (int i = 0; i < 2; i++) {
		int ret = pthread_create(&threads[i], NULL, worker, &args[i]);
		if (ret) {
			fprintf(stderr, "pthread_create: %s\n", strerror(ret));
			_exit(1);
		}
	}

	for (int i = 0; i < 2; i++) {
		int ret = pthread_join(threads[i], NULL);
		if (ret) {
			fprintf(stderr, "pthread_join: %s\n", strerror(ret));
			return 1;
		}
	}

	/* The untagged main thread checks the results of both workers. */
	for (int i = 0; i < 2; i++) {
		struct thread_args *a = &args[i];
		printf("Thread %ld, State %u\n", a->tid, a->state);
		if (a->ioctl_error) {
			printf("  IOCTL failed: %d\n", a->ioctl_error);
			failed = 1;
			continue;
		}
		if (failed) {
            printf("\nIsolation test: FAILED\n");
        } else {
            printf("\nIsolation test: PASSED\n");
        }
		if (a->state == 0) {
			if (a->pid_result <= 0 || a->ppid_result != -1 ||
			    a->ppid_errno != EPERM)
				failed = 1;
		} else {
			if (a->ppid_result <= 0 || a->pid_result != -1 ||
			    a->pid_errno != EPERM)
				failed = 1;
		}
	}
	printf("\nIsolation test: %s\n", failed ? "FAILED" : "PASSED");
	return failed;
}
