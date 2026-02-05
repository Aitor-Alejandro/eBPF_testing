from bcc import BPF

bpf_text = """
#include <uapi/linux/ptrace.h>

struct data_t {
    u32 uid;
    u32 mode;
    char fname[256];
};

BPF_PERF_OUTPUT(events);

// Tracepoints have a predefined 'args' structure
TRACEPOINT_PROBE(syscalls, sys_enter_fchmodat) {
    struct data_t data = {};

    data.uid = bpf_get_current_uid_gid();
    
    // In tracepoints, you access arguments via the 'args' pointer
    // No need to worry about registers!
    data.mode = args->mode & 07777;
    
    // filename is already a pointer provided by the tracepoint
    bpf_probe_read_user_str(&data.fname, sizeof(data.fname), args->filename);

    events.perf_submit(args, &data, sizeof(data));
    return 0;
}
"""

b = BPF(text=bpf_text)

print(f"{'USER ID':<10} {'MODE':<10} {'FILE'}")

def print_event(cpu, data, size):
    event = b["events"].event(data)
    # oct() will show the leading 0o prefix
    print(f"{event.uid:<10} {oct(event.mode):<10} {event.fname.decode('utf-8', 'replace')}")

b["events"].open_perf_buffer(print_event)
while True:
    try:
        b.perf_buffer_poll()
    except KeyboardInterrupt:
        exit()
