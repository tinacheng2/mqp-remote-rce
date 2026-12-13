# SECEX tests

Tests for the SECEX kernel module independent of the Node.js runtime.

## Build

Run from `enforcement/tests/` on the patched Linux kernel with the module and loader built.

```sh
make
sudo insmod ../kernel/module/secex.ko
```

Skip `insmod` if the module is already loaded. Start with no policy installed.

## Run

### State switching and logging

```sh
sudo ../loader/secex-load test.policy
sudo ./test-state
sudo ../loader/secex-load -m test.policy
```

All three states should activate, and `getpid` should be recorded in each state.

### Enforcement, invalid requests and thread isolation

```sh
sudo rmmod secex && sudo insmod ../kernel/module/secex.ko && sudo ../loader/secex-load enforcement.policy
sudo ./test-enforcement
sudo ./test-invalid
sudo timeout 10s ./test-threads
```

These tests check syscall denial, rejection of invalid state requests and independent thread policies.

### Fork inheritance

```sh
sudo rmmod secex && sudo insmod ../kernel/module/secex.ko && sudo ../loader/secex-load inheritance.policy
sudo timeout 10s ./test-fork
```

The child should inherit the parent's policy and be able to change its own state without affecting the parent.

## Cleanup

```sh
sudo ../loader/secex-load -s
sudo rmmod secex
make clean
```

`tagged_tasks` should return to zero after each test. Reload the module only when no tasks or open device descriptors are using it. Do not force module removal.

