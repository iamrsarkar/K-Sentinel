CLANG ?= clang
BPFTOOL ?= /usr/local/sbin/bpftool
ARCH := $(shell uname -m | sed 's/x86_64/x86/')

TARGET := sandbox.bpf.o

all: $(TARGET)

# This generates the header file you asked about
vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

$(TARGET): sandbox.bpf.c vmlinux.h
	$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) \
		-I. \
		-I$(HOME)/kernel-build/linux-6.8.9/tools/lib/bpf/include \
		-c sandbox.bpf.c -o $@


clean:
	rm -f $(TARGET) vmlinux.h

load: $(TARGET)
	sudo $(BPFTOOL) prog load $(TARGET) /sys/fs/bpf/mysandbox type lsm autoattach

unload:
	sudo rm -f /sys/fs/bpf/mysandbox
