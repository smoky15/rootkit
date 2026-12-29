# Makefile — backend legacy_4x (kbuild multi-file)
# Berada SEFOLDER dengan sumber (kernel/) sesuai konvensi kbuild.
obj-m += rkit4x.o
# file protect: default protect_418 (4.17-4.19 pt_regs / RHEL8 4.18).
# kernel <4.17 (argumen individual): make PROTECT=protect
PROTECT ?= protect_418
rkit4x-y := core.o syscall_hook.o hooks.o hook_seq.o module_hide.o backdoor.o $(PROTECT).o

KVER ?= $(shell uname -r)
KDIR := /lib/modules/$(KVER)/build

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
