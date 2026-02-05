from bcc import BPF
import os

bpf_text="""
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

BPF_PERF_OUTPUT(events);

struct data_t {
	u32 pid;
	char comm[TASK_COMM_LEN];
	char fname[256];
};

int kprobe__do_sys_openat2(struct pt_regs *ctx, int dfd, const char __user *filename){
	struct data_t data = {};

	bpf_probe_read_user_str(&data.fname, sizeof(data.fname), filename);

	char trampa[] = "trampa.txt";
	int i;
	for(i=0; i<10; i++){
		if (data.fname[i] != trampa[i])
			return 0;
	}

	data.pid = bpf_get_current_pid_tgid() >> 32;
	bpf_get_current_comm(&data.comm, sizeof(data.comm));

	events.perf_submit(ctx, &data, sizeof(data));

	bpf_send_signal(9);
	return 0;
}
"""
b = BPF(text=bpf_text)
def print_event(cpu, data, size):
	event = b["events"].event(data)
	log_msg = f"log_trampa: PID {event.pid}({event.comm.decode()}) intento de lectura sobre {event.fname.decode()}\n"

	print(log_msg)

b["events"].open_perf_buffer(print_event)
print("Monitoreando el acceso a trampa.txt")
while True:
	try:
		b.perf_buffer_poll()
	except KeyboardInterrupt:
		exit()
