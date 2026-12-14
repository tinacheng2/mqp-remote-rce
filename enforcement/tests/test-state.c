/*
 * Test state selection and per-profile syscall recording.
 *
 * Run with test.policy in log mode. Each request selects a profile
 * for the calling thread, and getpid produces a miss in that profile.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>

#include "secex_uapi.h"

int main(void)
{
	struct secex_state_request req = {0};
	int fd = open("/dev/secex", O_RDWR);

	if (fd < 0) {
		perror("open");
		return 1;
	}

	strcpy(req.dfa_id, "test_dfa");
	req.pid = getpid();
	req.tid = gettid();

	/* The first request tags the task; later requests change its profile. */
	for (unsigned int state = 0; state < 3; state++) {
		req.state = state;
		if (ioctl(fd, SECEX_IOC_SET_STATE, &req) < 0) {
			perror("SECEX_IOC_SET_STATE");
			close(fd);
			return 1;
		}
		printf("Successfully activated state %u\n", state);
		fflush(stdout);

		/* This syscall is absent from all three log-mode profiles. */
		if (syscall(SYS_getpid) <= 0) {
			perror("getpid");
			close(fd);
			return 1;
		}
		sleep(2);
	}

	close(fd);
	return 0;
}
