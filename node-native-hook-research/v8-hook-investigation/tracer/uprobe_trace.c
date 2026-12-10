/*
Attach a uprobe with perf_event_open and record one row per hit:
thread id, timestamp, probed address, value of rdi at the probe

Build:
    gcc -O1 -o uprobe_trace uprobe_trace.c
*/
#define _GNU_SOURCE
#include <errno.h>
#include <linux/perf_event.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

// ring buffer data pages per event
#define DATA_PAGES 256
// registers to sample (rcx=2, rdx=3, rsi=4, rdi=5, r8=16)
#define REGS_MASK ((1ull<<2)|(1ull<<3)|(1ull<<4)|(1ull<<5)|(1ull<<16))

enum event_kind {
    EVENT_ENTRY, 
    EVENT_EXIT
};

struct event {
    uint64_t time, ip, rdi, rsi, rdx, rcx, r8;
    uint32_t pid, tid;
    enum event_kind kind; 
};

static struct event* events;
static size_t num_events, events_cap;
static uint64_t lost_total;
static long page_size;

struct channel {
    int fd;
    void* base;
    size_t data_size;
    struct perf_event_mmap_page* meta;
    enum event_kind kind; 
};

/*
Asks the kernel to monitor a location in an executable file

Params:
    path -> path to executable
    offset -? file offset of hook's entry point
    pid -> process or thread to monitor
    cpu -> cpu to monitor
    on_exec -> whether to wait until child executes the command before enabling the probe
*/
static int open_uprobe(const char* path, uint64_t offset, pid_t pid, int cpu, int on_exec) {
    // find uprobe PMU
    int type = -1;
    FILE* f = fopen("/sys/bus/event_source/devices/uprobe/type", "r");
    if (!f || fscanf(f, "%d", &type) != 1) {
        fprintf(stderr, "cannot read the probe PMU type\n");
        return -1;
    }
    fclose(f);

    // what we want to monitor
    struct perf_event_attr a;
    memset(&a, 0, sizeof a);
    a.size = sizeof a;
    a.type = type;
    a.config1 = (uint64_t)(uintptr_t)path;
    a.config2 = offset;
    // one sample for every occurance of probe
    a.sample_period = 1;
    a.sample_type =
        PERF_SAMPLE_IP | // instruction pointer
        PERF_SAMPLE_TID | // pid and tid
        PERF_SAMPLE_TIME | // timestamp
        PERF_SAMPLE_REGS_USER; // selected cpu register vals
    // collect only rdi
    a.sample_regs_user = REGS_MASK;
    // notify prog when at least one event avail
    a.wakeup_events = 1;
    a.disabled = on_exec ? 1 : 0;
    a.enable_on_exec = on_exec ? 1 : 0;

    // ask kernel to create monitoring event
    int fd = (int)syscall(SYS_perf_event_open, &a, pid, cpu, -1, 0);
    if (fd < 0) {
        perror("perf_event_open");
    }

    return fd;
}

/*
Accesses the kernel's event buffer

Params:
    c -> channel through which the program receives events from the kernel
    fd -> the file descriptor
*/
static int map_channel(struct channel* c, int fd) {
    c->fd = fd;
    c->data_size = (size_t)DATA_PAGES * page_size;

    // map performance event buffer shared with the kernel
    void* m = mmap(NULL, c->data_size + page_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED) {
        perror("mmap");
        return -1;
    }

    // points to beginning of mapped region
    c->base = m;
    // metadata
    c->meta = (struct perf_event_mmap_page*)m;
    return 0;
}

/*
Reads data from ring buffer

Params:
    data -> the data to copy
    mask -> handles the wrap around
    pos -> position in the ring buffer
    dst -> where to copy the data to
    n -> the size of the ring buffer
*/
static void copy_out(const uint8_t* data, uint64_t mask, uint64_t pos, void* dst, size_t n) {
    uint8_t* d = dst;
    for (size_t i = 0; i < n; i++) {
        d[i] = data[(pos + i) & mask];
    }
}

/*
Saves a collected event

Params:
    e -> event being added to the tracer's event array
*/
static void add_event(struct event e) {
    if (num_events == events_cap) {
        // 4096 initially, doubles if filled
        events_cap = events_cap ? events_cap * 2 : 4096;
        events = realloc(events, events_cap * sizeof *events);
        if (!events) {
            perror("realloc");
            exit(1);
        }
    }
    events[num_events++] = e;
}

/*
Retrieves events from the kernel

Params:
    c -> the channel to receive from
    only_pid -> the pid to receive
*/
static void drain(struct channel* c, pid_t only_pid, enum event_kind kind) {
    struct perf_event_mmap_page* m = c->meta;
    // how far kernel has written
    uint64_t head = __atomic_load_n(&m->data_head, __ATOMIC_ACQUIRE);
    // how far program has read
    uint64_t tail = m->data_tail;
    // find event data
    const uint8_t* data = (const uint8_t*)c->base + page_size;
    // for handling circular buffer positions
    uint64_t mask = c->data_size - 1;

    // process each available event
    while (tail < head) {
        struct perf_event_header h;
        copy_out(data, mask, tail, &h, sizeof h);

        // check that record has usable size
        uint8_t buf[256];
        if (h.size == 0 || h.size > sizeof buf) {
            tail += h.size ? h.size : 8;
            continue;
        }
        copy_out(data, mask, tail, buf, h.size);

        if (h.type == PERF_RECORD_SAMPLE) {
            const uint8_t* p = buf + sizeof h;
            struct event e;
            uint64_t abi;

            // read instruction pointer
            memcpy(&e.ip, p, 8);
            p += 8;
            // read process and thread id
            memcpy(&e.pid, p, 4);
            memcpy(&e.tid, p + 4, 4);
            p += 8;
            // read timestamp
            memcpy(&e.time, p, 8);
            p += 8;
            // read register abi indicator
            memcpy(&abi, p, 8);
            p += 8;
            e.rdi = e.rsi = e.rdx = e.rcx = e.r8 = 0;

            // register info available
            if (abi != 0) {
                // copy into registers
                memcpy(&e.rcx, p, 8);
                memcpy(&e.rdx, p + 8, 8);
                memcpy(&e.rsi, p + 16, 8);
                memcpy(&e.rdi, p + 24, 8);
                memcpy(&e.r8, p + 32, 8);
            }

            // filter events by process id
            if (only_pid <= 0 || (pid_t)e.pid == only_pid) {
                e.kind = kind; 
                add_event(e);
            }
        } else if (h.type == PERF_RECORD_LOST) { // handle lost events
            uint64_t lost;
            memcpy(&lost, buf + sizeof h + 8, 8);
            lost_total += lost;
        }
        tail += h.size;
    }
    __atomic_store_n(&m->data_tail, tail, __ATOMIC_RELEASE);
}

/*
Sort events by timestamp

Params:
    x -> first event
    y -> second event

Returns:
    1 if event a happened later
    -1 if event a happened earlier
    0 if their timestamps are equal
*/
static int cmp_time(const void* x, const void* y) {
    const struct event *a = x, *b = y;
    return (a->time > b->time) - (a->time < b->time);
}

int main(int argc, char** argv) {
    int all = 0, i = 1;
    // all-CPU mode
    if (i < argc && strcmp(argv[i], "-a") == 0) {
        all = 1;
        i++;
    }

    
    if (argc - i < 4) {
        fprintf(stderr,
            "usage: %s [-a] BINARY ENTRY-OFFSET "
            "[EXIT-OFFSET] -- COMMAND [ARGS...]\n",
            argv[0]);
        return 2;
    }
    
    const char* path = argv[i];
    
    uint64_t entry_offset = strtoull(argv[i + 1], NULL, 0);
    uint64_t exit_offset = 0;
    int has_exit_probe = 0;
    
    char** cmd;
    
    if (strcmp(argv[i + 2], "--") == 0) {
        // Legacy mode: entry probe only
        cmd = &argv[i + 3];
    } else if (argc - i >= 5 &&
               strcmp(argv[i + 3], "--") == 0) {
        // New mode: entry and exit probes
        exit_offset = strtoull(argv[i + 2], NULL, 0);
        has_exit_probe = 1;
        cmd = &argv[i + 4];
    } else {
        fprintf(stderr, "Invalid probe arguments\n");
        return 2;
    }

    page_size = sysconf(_SC_PAGESIZE);

    // pipe
    int pfd[2];
    if (pipe(pfd) != 0) {
        perror("pipe");
        return 1;
    }

    // child runs the executable, original process runs tracer
    pid_t child = fork();
    if (child == 0) {
        char c;
        close(pfd[1]);
        // wait until child receives 1 char through pipe
        if (read(pfd[0], &c, 1) != 1) {
            _exit(126);
        }
        // replace child process with target program
        execvp(cmd[0], cmd);
        perror("execvp");
        _exit(127);
    }


    struct channel chans[2048];
    int num_channels = 0;

<<<<<<< HEAD
    if (!all) {
        // Entry probe
        int fd = open_uprobe(path, entry_offset, child, -1, 1);
        if (fd < 0 || map_channel(&chans[num_channels], fd) != 0) {
            kill(child, SIGKILL);
            return 1;
        }
        chans[num_channels++].kind = EVENT_ENTRY;

        // Optional exit probe
        if (has_exit_probe) {
            fd = open_uprobe(path, exit_offset, child, -1, 1);
            if (fd < 0 || map_channel(&chans[num_channels], fd) != 0) {
                kill(child, SIGKILL);
                return 1;
            }
            chans[num_channels++].kind = EVENT_EXIT;
        }

    } else {
        long num_cpu = sysconf(_SC_NPROCESSORS_CONF);
        if (num_cpu > 1024) {
            num_cpu = 1024;
        }

        for (long cpu = 0; cpu < num_cpu; cpu++) {
            int fd = open_uprobe(path, entry_offset, -1, (int)cpu, 0);
=======
    if (!all) { // default mode -> monitor main thread
        for (int o = 0; o < num_offsets; o++) {
            int fd = open_uprobe(path, offsets[o], child, -1, 1);
>>>>>>> origin/main
            if (fd < 0 || map_channel(&chans[num_channels], fd) != 0) {
                kill(child, SIGKILL);
                return 1;
            }
            chans[num_channels++].kind = EVENT_ENTRY;

            if (has_exit_probe) {
                fd = open_uprobe(path, exit_offset, -1, (int)cpu, 0);
                if (fd < 0 || map_channel(&chans[num_channels], fd) != 0) {
                    kill(child, SIGKILL);
                    return 1;
                }
                chans[num_channels++].kind = EVENT_EXIT;
            }
        }
    } else { // -a mode -> monitor all cpus
        long num_cpu = sysconf(_SC_NPROCESSORS_CONF);
        if (num_cpu * num_offsets > 1024) {
            fprintf(stderr, "Too many CPUs x probes (max 1024 events)\n");
            kill(child, SIGKILL);
            return 1;
        }

        // create 1 event channel per cpu
        for (long cpu = 0; cpu < num_cpu; cpu++) {
            for (int o = 0; o < num_offsets; o++) {
                int fd = open_uprobe(path, offsets[o], -1, (int)cpu, 0);
                if (fd < 0 || map_channel(&chans[num_channels], fd) != 0) {
                    kill(child, SIGKILL);
                    return 1;
                }
                num_channels++;
            }
        }
    }


    // write character to pipe
    if (write(pfd[1], "x", 1) != 1) {
        perror("write");
    }
    close(pfd[1]);

    // wait for new performace events
    struct pollfd pf[2048];
    for (int k = 0; k < num_channels; k++) {
        pf[k].fd = chans[k].fd;
        pf[k].events = POLLIN;
    }
    int alive = 1;

    while (alive) {
        // wait for new events
        poll(pf, num_channels, 50);
        // read events from every channel
        for (int k = 0; k < num_channels; k++) {
            drain(&chans[k], all ? child : 0, chans[k].kind);
        }
        // check if child done
        int status;
        if (waitpid(child, &status, WNOHANG) == child) {
            alive = 0;
        }
    }

    // final drain
    for (int k = 0; k < num_channels; k++) {
        drain(&chans[k], all ? child : 0, chans[k].kind);
    }

    qsort(events, num_events, sizeof *events, cmp_time);
    printf("# time_ns\tevent\tpid\ttid\tip\trdi\trsi\trdx\trcx\tr8\n");
    uint64_t t0 = num_events ? events[0].time : 0;

    for (size_t k = 0; k < num_events; k++) {
<<<<<<< HEAD
        printf("%llu\t%s\t%u\t%u\t0x%llx\t0x%llx\t0x%llu\t0x%llu\t0x%llu\t0x%llu\n",
            (unsigned long long)(events[k].time - t0),
            events[k].kind == EVENT_ENTRY ? "ENTRY" : "EXIT",
=======
        printf("%llu\t%u\t%u\t0x%llx\t0x%llx\t%llu\t%llu\t%llu\t%llu\n",
            (unsigned long long)(events[k].time - t0),
>>>>>>> origin/main
            events[k].pid,
            events[k].tid,
            (unsigned long long)events[k].ip,
            (unsigned long long)events[k].rdi,
            (unsigned long long)events[k].rsi,
            (unsigned long long)events[k].rdx,
            (unsigned long long)events[k].rcx,
            (unsigned long long)events[k].r8
        );

    }

    uint32_t seen[64];
    int num_seen = 0;
    for (size_t k = 0; k < num_events; k++) {
        int found = 0;
        for (int s = 0; s < num_seen; s++) {
            if (seen[s] == events[k].tid) found = 1;
        }
        if (!found && num_seen < 64) {
            seen[num_seen++] = events[k].tid;
        }
    }

    fprintf(stderr, "events = %zu, lost = %llu, distinct tids = %d\n",
        num_events,
        (unsigned long long)lost_total,
        num_seen
    );

    return 0;
}