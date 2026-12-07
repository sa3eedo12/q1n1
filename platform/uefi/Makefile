# SPDX-License-Identifier: MIT
# Invoke from the repository root: make -f platform/uefi/Makefile
LLVM ?= /opt/homebrew/opt/llvm/bin
CC := $(if $(wildcard $(LLVM)/clang),$(LLVM)/clang,clang)
LD := lld-link
OUT ?= build/uefi
# -MMD -MP is not a nicety here. These objects share structs that live in shared
# memory across a chainload, so when a header changes and only some objects are
# rebuilt, the survivors disagree about where the fields are -- and the failure
# is silent: counters read as pointers, a stage adopts a block it cannot parse,
# and the corruption looks like a driver bug. That cost two separate debugging
# sessions before anyone suspected the build.
CFLAGS := --target=aarch64-pc-windows-msvc -O2 -ffreestanding -fno-builtin \
          -fno-stack-protector -fshort-wchar -mgeneral-regs-only -mno-outline-atomics \
          -Wall -Wextra -Werror -Iplatform/uefi -MMD -MP

LLD := $(if $(wildcard $(LLVM)/lld),$(LLVM)/lld -flavor gnu,ld.lld)
OBJCOPY := $(if $(wildcard $(LLVM)/llvm-objcopy),$(LLVM)/llvm-objcopy,llvm-objcopy)
# A chainloaded stage is a flat ELF-linked binary, not a PE image: no firmware
# loads it, the running payload uploads it over the proxy and jumps to it.
STAGE_CFLAGS := --target=aarch64-unknown-none-elf -O2 -ffreestanding -fno-builtin \
    -fno-stack-protector -mgeneral-regs-only -mno-outline-atomics -fno-pic -mcmodel=small \
    -Wall -Wextra -Werror -Iplatform/uefi -DQ1N1_STAGE -MMD -MP
STAGE_OBJS := $(addprefix $(OUT)/stage/,main.obj entry.obj q1n1-proxy.obj proxy-asm.obj \
    qcom-dwc3.obj usb-ports.obj gicv3.obj console.obj sysinfo.obj fbcon.obj xhci.obj ncm.obj ncm-proxy.obj preload.obj sha256.obj \
    battery.obj smem.obj glink-smem.obj pmic-router.obj live-battery.obj gpu-el2.obj call-service.obj)

# Surface Pro 11 build (default off): SP11=1 SP11_USB_TABLE_C=<file written by Snapintosh tools/sp11_usb_ports.py
# emit-c>. The table is build input generated from the board descriptor; nothing here supplies a default for it.
# Without SP11=1 none of this is read and every command line above is unchanged.
#
# SP11_STAGE_TABLE_C=<C file defining q1n1_sp11_stage_table_get()> (platform/uefi/sp11-stage-table.h): the
# board-config-supplied chainload candidate list (docs/SP11-Q1N1-BOOT-STUDY.md section 9.1). No generator tool
# exists yet for this one (section 12 item 3 is still an open question this patch's REPORT.md records); a real build
# needs this file from whatever carrier is eventually chosen, same fail-closed posture as SP11_USB_TABLE_C --
# tools/testdata/sp11-stage-table-fixture.c is a test-only example, not a default.
SP11 ?= 0
SP11_OBJS :=
ifeq ($(SP11),1)
ifeq ($(strip $(SP11_USB_TABLE_C)),)
$(error SP11=1 needs SP11_USB_TABLE_C=<C file from sp11_usb_ports.py emit-c>)
endif
ifeq ($(strip $(SP11_STAGE_TABLE_C)),)
$(error SP11=1 needs SP11_STAGE_TABLE_C=<C file defining q1n1_sp11_stage_table_get(), see sp11-stage-table.h>)
endif
CFLAGS += -DSNAP_PLATFORM_SP11=1
STAGE_CFLAGS += -DSNAP_PLATFORM_SP11=1
# SP11_BUILD_STAMP is drawn on the post-ExitBootServices page so a photograph says which commit ran. The page font
# has capital letters, digits and '-' only, so the stamp is folded to those. `git describe --dirty` marks a tree
# whose tracked files differ from the commit and `--exclude='*'` keeps tags out of it (the bare commit is what a
# photograph needs); outside a git checkout it falls back to UNSTAMPED. Override with
# SP11_BUILD_STAMP=... for a build that is not from a checkout. Inside this SP11 block, so the default build's
# command lines are unchanged.
SP11_BUILD_STAMP ?= $(or $(shell git describe --always --dirty --abbrev=12 --exclude='*' 2>/dev/null | tr 'a-z' 'A-Z' | tr -c 'A-Z0-9\n-' '-'),UNSTAMPED)
CFLAGS += -DSP11_BUILD_STAMP=\"$(SP11_BUILD_STAMP)\"
SP11_OBJS := $(OUT)/sp11-usb-ports.obj $(OUT)/sp11-usb-table.obj $(OUT)/sp11-fbgop.obj \
    $(OUT)/sp11-stage-table.obj $(OUT)/sp11-stage-candidates.obj
STAGE_OBJS += $(OUT)/stage/sp11-usb-ports.obj $(OUT)/stage/sp11-usb-table.obj

$(OUT)/sp11-usb-ports.obj: platform/uefi/sp11-usb-ports.c platform/uefi/sp11-usb-ports.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/sp11-usb-table.obj: $(SP11_USB_TABLE_C) platform/uefi/sp11-usb-ports.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -Iplatform/uefi -c $< -o $@

$(OUT)/stage/sp11-usb-table.obj: $(SP11_USB_TABLE_C) platform/uefi/sp11-usb-ports.h
	@mkdir -p $(OUT)/stage
	$(CC) $(STAGE_CFLAGS) -c $< -o $@

# EFI-image-only (docs/SP11-Q1N1-BOOT-STUDY.md sections 8/9.1): the GOP two-tier selection and the
# chainload candidate table are both pre-EBS logic inside main.c's own #ifndef Q1N1_STAGE block, and
# neither is needed by a chainloaded stage (F15: a stage inherits bootinfo; it does not itself pick
# where to load), so unlike the USB port driver above, these are not added to STAGE_OBJS.
$(OUT)/sp11-fbgop.obj: platform/uefi/sp11-fbgop.c platform/uefi/sp11-fbgop.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/sp11-stage-table.obj: platform/uefi/sp11-stage-table.c platform/uefi/sp11-stage-table.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/sp11-stage-candidates.obj: $(SP11_STAGE_TABLE_C) platform/uefi/sp11-stage-table.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -Iplatform/uefi -c $< -o $@
endif

# Surface Pro 11 stick-log survey (default off), stage S0 of docs/SP11-STICK-LOG.md in the Snapintosh
# repository: a read-only look at the USB controller the boot stick sits on, printed as STK lines. It is a second
# image, $(OUT)/q1n1-stk.efi (Q1N1-STK.EFI on the stick, beside the normal Q1N1.EFI), run with the same --el2
# argument, built from its own main-stk.obj and sp11-stk-*.obj with -DQ1N1_SP11_STK_SURVEY=1. Nothing else is
# compiled with that define, so q1n1.efi, the stages and every object they use are the ones a build without
# STK_SURVEY makes, byte for byte. It needs SP11=1: the survey reads the Surface Pro 11's windows. Build it with
#   make -f platform/uefi/Makefile SP11=1 STK_SURVEY=1 SP11_USB_TABLE_C=... SP11_STAGE_TABLE_C=... stk-survey
STK_SURVEY ?= 0
ifeq ($(STK_SURVEY),1)
ifneq ($(SP11),1)
$(error STK_SURVEY=1 needs SP11=1 (with SP11_USB_TABLE_C and SP11_STAGE_TABLE_C): the survey reads the Surface Pro 11's windows)
endif
endif

# Surface Pro 11 stick payload runner (default off), docs/SP11-PAYLOAD.md: loads a reviewed EL2 payload from the
# volume the image was loaded from before ExitBootServices, declares it to the paired slbounce's scoped sweep
# and calls it at EL2 afterwards. A second image, $(OUT)/q1n1-payload.efi (Q1N1-PAYLOAD.EFI on the stick), run
# with the same --el2 argument, built from its own main-payload.obj and sp11-payload-*.obj with
# -DQ1N1_SP11_PAYLOAD=1. Nothing else is compiled with that define, so q1n1.efi, the stages, the survey image
# and every object they use are what a build without PAYLOAD makes, byte for byte. It needs SP11=1 (it declares
# ranges to the SP11 slbounce and loads from the SP11 stick) and cannot be built with STK_SURVEY=1: the two are
# separate images. Build it with
#   make -f platform/uefi/Makefile SP11=1 PAYLOAD=1 SP11_USB_TABLE_C=... SP11_STAGE_TABLE_C=... payload-runner payloads
PAYLOAD ?= 0
ifeq ($(PAYLOAD),1)
ifneq ($(SP11),1)
$(error PAYLOAD=1 needs SP11=1 (with SP11_USB_TABLE_C and SP11_STAGE_TABLE_C): the runner loads from the Surface Pro 11's stick)
endif
ifeq ($(STK_SURVEY),1)
$(error PAYLOAD=1 cannot be combined with STK_SURVEY=1: the payload runner and the survey are separate images)
endif
endif

# The runner's one page-table write (default off), docs/SP11-PAYLOAD-SMMUMAP.md: before the chain, one level-3 descriptor
# that maps the PCIe SMMU's register page so that the unchanged smmuprobe can read it. A step of the runner: it needs
# PAYLOAD=1, and with SMMUMAP at 0 no recipe, prerequisite or object below changes, so the runner is the pinned one byte
# for byte. Build it with
#   make -f platform/uefi/Makefile SP11=1 PAYLOAD=1 SMMUMAP=1 SP11_USB_TABLE_C=... SP11_STAGE_TABLE_C=... payload-runner
SMMUMAP ?= 0
ifeq ($(SMMUMAP),1)
ifneq ($(PAYLOAD),1)
$(error SMMUMAP=1 needs PAYLOAD=1: the mapping is a step of the payload runner)
endif
endif

# Files of up to 2 GiB (default off), docs/SP11-PAYLOAD-BIGFILE.md: the runner declares its ranges with a chunk cap of BIGFILE_CHUNK_KIB KiB (a power of two, 64 to 8192;
# 8192 = 8 MiB when not given) instead of 1 MiB, accepts a file of up to 256 such chunks, and allocates data files with AllocateMaxAddress, at or below the top of RAM. A property of the runner: it needs PAYLOAD=1, and with
# BIGFILE at 0 no recipe, prerequisite or object below changes, so the runner is the pinned one byte for byte. Build it with
#   make -f platform/uefi/Makefile SP11=1 PAYLOAD=1 BIGFILE=1 SP11_USB_TABLE_C=... SP11_STAGE_TABLE_C=... payload-runner
BIGFILE ?= 0
BIGFILE_CHUNK_KIB ?= 8192
ifeq ($(BIGFILE),1)
ifneq ($(PAYLOAD),1)
$(error BIGFILE=1 needs PAYLOAD=1: the larger files are a property of the payload runner's loader)
endif
endif

# The write table (default off), docs/SP11-PAYLOAD-WTAB.md: the one way a payload may change a device word (a guarded, journaled, undone-on-failure store of a table row).
# A property of the runner: it needs PAYLOAD=1, and with WTAB at 0 no recipe, prerequisite or object below changes, so the runner is the pinned one byte for byte. Build it with
#   make -f platform/uefi/Makefile SP11=1 PAYLOAD=1 WTAB=1 SP11_USB_TABLE_C=... SP11_STAGE_TABLE_C=... payload-runner
WTAB ?= 0
ifeq ($(WTAB),1)
ifneq ($(PAYLOAD),1)
$(error WTAB=1 needs PAYLOAD=1: the write table is a service of the payload runner)
endif
endif

# Surface Pro 11 direct USB-C DWC3 CDC-ACM EL2 proxy (default off): builds $(OUT)/q1n1-cdc.efi from
# dedicated *-cdc.obj objects with -DQ1N1_SP11_CDC_PROXY=1 so all existing targets stay byte-identical.
CDC_PROXY ?= 0
ifeq ($(CDC_PROXY),1)
ifneq ($(SP11),1)
$(error CDC_PROXY=1 needs SP11=1 (with SP11_USB_TABLE_C and SP11_STAGE_TABLE_C))
endif
ifeq ($(STK_SURVEY),1)
$(error CDC_PROXY=1 cannot be combined with STK_SURVEY=1)
endif
ifeq ($(PAYLOAD),1)
$(error CDC_PROXY=1 cannot be combined with PAYLOAD=1)
endif
endif

.PHONY: all clean usb-probe usb-role-probe usb-role-fixture usb-role-change usb-serial usb-typec-probe usb-ucsi-probe
all: $(OUT)/q1n1.efi stage
stage: $(OUT)/q1n1-stage.bin $(OUT)/q1n1-stage-alt.bin $(OUT)/q1n1-stage-qemu.bin $(OUT)/q1n1-stage-qemu-alt.bin
.PHONY: stage
usb-probe: $(OUT)/q1n1-usb-probe.efi
usb-role-probe: $(OUT)/q1n1-usb-role-probe.efi
usb-role-fixture: $(OUT)/usb-role-fixture.efi
usb-role-change: $(OUT)/q1n1-usb-role-change.efi
usb-controller-probe: $(OUT)/q1n1-usb-controller-probe.efi
.PHONY: usb-controller-probe
usb-serial: $(OUT)/q1n1-usb-serial.efi
usb-serial-v3: $(OUT)/q1n1-usb-serial-v3.efi
.PHONY: usb-serial-v3
usb-ebs-prep: $(OUT)/q1n1-usb-ebs-prep.efi
usb-ebs: $(OUT)/q1n1-usb-ebs.efi
.PHONY: usb-ebs-prep usb-ebs
usb-typec-probe: $(OUT)/q1n1-usb-typec-probe.efi
usb-ucsi-probe: $(OUT)/q1n1-usb-ucsi-probe.efi
usb-usbc-probe: $(OUT)/q1n1-usb-usbc-probe.efi
.PHONY: usb-usbc-probe
usb-ucsi-reg-probe: $(OUT)/q1n1-usb-ucsi-reg-probe.efi
.PHONY: usb-ucsi-reg-probe
usb-ucsi-status: $(OUT)/q1n1-usb-ucsi-status.efi
.PHONY: usb-ucsi-status
usb-ucsi-status-v2: $(OUT)/q1n1-usb-ucsi-status-v2.efi
.PHONY: usb-ucsi-status-v2
usb-ucsi-device0: $(OUT)/q1n1-usb-ucsi-device0.efi
.PHONY: usb-ucsi-device0

$(OUT)/usb-ucsi-device0.obj: platform/uefi/usb-ucsi-device0.c platform/uefi/usb-ucsi-status-v2.c platform/uefi/usb-ucsi-status.c platform/uefi/usb-ucsi-reg-probe.c platform/uefi/efi.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/q1n1-usb-ucsi-device0.efi: $(OUT)/usb-ucsi-device0.obj
	$(LD) /subsystem:efi_application /entry:efi_main /nodefaultlib /machine:arm64 \
	    /dynamicbase /out:$@ $^

$(OUT)/usb-ucsi-status-v2.obj: platform/uefi/usb-ucsi-status-v2.c platform/uefi/usb-ucsi-status.c platform/uefi/usb-ucsi-reg-probe.c platform/uefi/efi.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/q1n1-usb-ucsi-status-v2.efi: $(OUT)/usb-ucsi-status-v2.obj
	$(LD) /subsystem:efi_application /entry:efi_main /nodefaultlib /machine:arm64 \
	    /dynamicbase /out:$@ $^

$(OUT)/usb-ucsi-status.obj: platform/uefi/usb-ucsi-status.c platform/uefi/usb-ucsi-reg-probe.c platform/uefi/efi.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/q1n1-usb-ucsi-status.efi: $(OUT)/usb-ucsi-status.obj
	$(LD) /subsystem:efi_application /entry:efi_main /nodefaultlib /machine:arm64 \
	    /dynamicbase /out:$@ $^

$(OUT)/usb-ucsi-reg-probe.obj: platform/uefi/usb-ucsi-reg-probe.c platform/uefi/efi.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/q1n1-usb-ucsi-reg-probe.efi: $(OUT)/usb-ucsi-reg-probe.obj
	$(LD) /subsystem:efi_application /entry:efi_main /nodefaultlib /machine:arm64 \
	    /dynamicbase /out:$@ $^

$(OUT)/usb-usbc-probe.obj: platform/uefi/usb-usbc-probe.c platform/uefi/usb-ucsi-probe.c platform/uefi/efi.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/q1n1-usb-usbc-probe.efi: $(OUT)/usb-usbc-probe.obj
	$(LD) /subsystem:efi_application /entry:efi_main /nodefaultlib /machine:arm64 \
	    /dynamicbase /out:$@ $^

$(OUT)/usb-ucsi-probe.obj: platform/uefi/usb-ucsi-probe.c platform/uefi/efi.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/q1n1-usb-ucsi-probe.efi: $(OUT)/usb-ucsi-probe.obj
	$(LD) /subsystem:efi_application /entry:efi_main /nodefaultlib /machine:arm64 \
	    /dynamicbase /out:$@ $^

$(OUT)/usb-typec-probe.obj: platform/uefi/usb-typec-probe.c platform/uefi/efi.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/q1n1-usb-typec-probe.efi: $(OUT)/usb-typec-probe.obj
	$(LD) /subsystem:efi_application /entry:efi_main /nodefaultlib /machine:arm64 \
	    /dynamicbase /out:$@ $^

$(OUT)/usb-ebs-prep.obj: platform/uefi/usb-ebs-prep.c platform/uefi/usb-ebs.h platform/uefi/qcom-dwc3.h platform/uefi/usb-serial.c platform/uefi/usb-role-change.c platform/uefi/usbfn.h platform/uefi/efi.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/q1n1-usb-ebs-prep.efi: $(OUT)/usb-ebs-prep.obj
	$(LD) /subsystem:efi_application /entry:efi_main /nodefaultlib /machine:arm64 \
	    /dynamicbase /out:$@ $^

# QEMU-only fixture (fake controller in RAM). Never include in a hardware kit.
usb-ebs-fixture: $(OUT)/usb-ebs-fixture.efi
.PHONY: usb-ebs-fixture
$(OUT)/usb-ebs-fixture.obj: platform/uefi/usb-ebs.c platform/uefi/usb-ebs.h platform/uefi/qcom-dwc3.h platform/uefi/fbcon.h platform/uefi/efi.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -DUSB_EBS_QEMU_FIXTURE -c $< -o $@

$(OUT)/usb-ebs-fixture.efi: $(OUT)/usb-ebs-fixture.obj $(OUT)/qcom-dwc3.obj $(OUT)/fbcon.obj $(OUT)/entry.obj
	$(LD) /subsystem:efi_application /entry:efi_main /nodefaultlib /machine:arm64 \
	    /dynamicbase /out:$@ $^

$(OUT)/usb-ebs.obj: platform/uefi/usb-ebs.c platform/uefi/usb-ebs.h platform/uefi/qcom-dwc3.h platform/uefi/fbcon.h platform/uefi/efi.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/qcom-dwc3.obj: platform/uefi/qcom-dwc3.c platform/uefi/qcom-dwc3.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/sysinfo.obj: platform/uefi/sysinfo.c platform/uefi/sysinfo.h platform/uefi/console.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/console.obj: platform/uefi/console.c platform/uefi/console.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/fbcon.obj: platform/uefi/fbcon.c platform/uefi/fbcon.h platform/uefi/efi.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/q1n1-usb-ebs.efi: $(OUT)/usb-ebs.obj $(OUT)/qcom-dwc3.obj $(OUT)/fbcon.obj $(OUT)/entry.obj
	$(LD) /subsystem:efi_application /entry:efi_main /nodefaultlib /machine:arm64 \
	    /dynamicbase /out:$@ $^

$(OUT)/usb-serial-v3.obj: platform/uefi/usb-serial-v3.c platform/uefi/usb-serial.c platform/uefi/usb-role-change.c platform/uefi/usbfn.h platform/uefi/efi.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/q1n1-usb-serial-v3.efi: $(OUT)/usb-serial-v3.obj
	$(LD) /subsystem:efi_application /entry:efi_main /nodefaultlib /machine:arm64 \
	    /dynamicbase /out:$@ $^

$(OUT)/usb-serial.obj: platform/uefi/usb-serial.c platform/uefi/usb-role-change.c platform/uefi/usbfn.h platform/uefi/efi.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/q1n1-usb-serial.efi: $(OUT)/usb-serial.obj
	$(LD) /subsystem:efi_application /entry:efi_main /nodefaultlib /machine:arm64 \
	    /dynamicbase /out:$@ $^

$(OUT)/usb-controller-probe.obj: platform/uefi/usb-controller-probe.c platform/uefi/usb-role-change.c platform/uefi/efi.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/q1n1-usb-controller-probe.efi: $(OUT)/usb-controller-probe.obj
	$(LD) /subsystem:efi_application /entry:efi_main /nodefaultlib /machine:arm64 \
	    /dynamicbase /out:$@ $^

$(OUT)/usb-role-change.obj: platform/uefi/usb-role-change.c platform/uefi/efi.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/q1n1-usb-role-change.efi: $(OUT)/usb-role-change.obj
	$(LD) /subsystem:efi_application /entry:efi_main /nodefaultlib /machine:arm64 \
	    /dynamicbase /out:$@ $^

$(OUT)/usb-role-probe.obj: platform/uefi/usb-probe.c platform/uefi/efi.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -DA16_USB_ROLE_PROBE=1 -c $< -o $@

$(OUT)/q1n1-usb-role-probe.efi: $(OUT)/usb-role-probe.obj
	$(LD) /subsystem:efi_application /entry:efi_main /nodefaultlib /machine:arm64 \
	    /dynamicbase /out:$@ $^

# Synthetic protocol data for QEMU tests only. Never include in a hardware kit.
$(OUT)/usb-role-fixture.obj: tools/uefi-usb-role-fixture.c platform/uefi/efi.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/usb-role-fixture.efi: $(OUT)/usb-role-fixture.obj
	$(LD) /subsystem:efi_boot_service_driver /entry:efi_main /nodefaultlib /machine:arm64 \
	    /dynamicbase /out:$@ $^

$(OUT)/usb-probe.obj: platform/uefi/usb-probe.c platform/uefi/efi.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/q1n1-usb-probe.efi: $(OUT)/usb-probe.obj
	$(LD) /subsystem:efi_application /entry:efi_main /nodefaultlib /machine:arm64 \
	    /dynamicbase /out:$@ $^

$(OUT)/main.obj: platform/uefi/main.c platform/uefi/efi.h platform/uefi/fbcon.h platform/uefi/boot-window.h \
    platform/uefi/usb-ebs.h platform/uefi/qcom-dwc3.h platform/uefi/q1n1-proxy.h platform/uefi/gicv3.h \
    platform/uefi/q1n1-bootinfo.h platform/uefi/live-battery.h platform/uefi/glink-smem.h \
    platform/uefi/pmic-router.h platform/uefi/smem.h platform/uefi/battery.h platform/uefi/gpu-el2.h \
    platform/uefi/call-service.h platform/uefi/ncm-proxy.h platform/uefi/usb-ports.h \
    platform/uefi/sp11-ebs-ranges.h platform/uefi/sp11-fbgop.h platform/uefi/sp11-stage-table.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/entry.obj: platform/uefi/entry.S data/bootlogo_256.bin data/asahi_bootlogo_256.bin font/font_retina.bin
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

# q1n1.efi uses recoverable exception vectors; the older test apps keep entry.obj.
$(OUT)/entry-frame.obj: platform/uefi/entry.S data/bootlogo_256.bin data/asahi_bootlogo_256.bin font/font_retina.bin
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -DQ1N1_EXCEPTION_FRAME -c $< -o $@

# The boot window reuses the serial-v3 firmware USB code; its echo helpers stay unused.
$(OUT)/boot-window.obj: platform/uefi/boot-window.c platform/uefi/boot-window.h platform/uefi/usb-ebs.h \
    platform/uefi/qcom-dwc3.h platform/uefi/usb-serial.c platform/uefi/usb-role-change.c platform/uefi/usbfn.h \
    platform/uefi/ucsi-console.h platform/uefi/battery.h platform/uefi/efi.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -Wno-unused-function -c $< -o $@

$(OUT)/battery.obj: platform/uefi/battery.c platform/uefi/battery.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

# The live battery path: SMEM parser, GLINK-over-SMEM client, PMIC router and
# the P_CALL entry. Their structs cross a chainload (bootinfo battery_session).
$(OUT)/smem.obj: platform/uefi/smem.c platform/uefi/smem.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/glink-smem.obj: platform/uefi/glink-smem.c platform/uefi/glink-smem.h platform/uefi/smem.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/pmic-router.obj: platform/uefi/pmic-router.c platform/uefi/pmic-router.h platform/uefi/glink-smem.h \
    platform/uefi/smem.h platform/uefi/battery.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/live-battery.obj: platform/uefi/live-battery.c platform/uefi/live-battery.h platform/uefi/pmic-router.h \
    platform/uefi/glink-smem.h platform/uefi/smem.h platform/uefi/battery.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

# Adreno Stage 3: the GPU arena and the allow-listed SMC (bootinfo gpu_call).
$(OUT)/gpu-el2.obj: platform/uefi/gpu-el2.c platform/uefi/gpu-el2.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

# The UCSI console reuses the tested PmicGlink transport; its one-shot helpers stay unused.
$(OUT)/ucsi-console.obj: platform/uefi/ucsi-console.c platform/uefi/ucsi-console.h platform/uefi/usb-ucsi-status.c \
    platform/uefi/usb-ucsi-reg-probe.c platform/uefi/battery.h platform/uefi/efi.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -Wno-unused-function -c $< -o $@

$(OUT)/gicv3.obj: platform/uefi/gicv3.c platform/uefi/gicv3.h platform/uefi/efi.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/xhci.obj: platform/uefi/xhci.c platform/uefi/xhci.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/ncm.obj: platform/uefi/ncm.c platform/uefi/ncm.h platform/uefi/xhci.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/ncm-proxy.obj: platform/uefi/ncm-proxy.c platform/uefi/ncm-proxy.h platform/uefi/ncm.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/call-service.obj: platform/uefi/call-service.c platform/uefi/call-service.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/usb1-device.obj: platform/uefi/usb1-device.c platform/uefi/usb1-device.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/usb-ports.obj: platform/uefi/usb-ports.c platform/uefi/usb-ports.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/q1n1-proxy.obj: platform/uefi/q1n1-proxy.c platform/uefi/q1n1-proxy.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/proxy-asm.obj: platform/uefi/proxy-asm.S
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/preload.obj: platform/uefi/preload.c platform/uefi/preload.h platform/uefi/sha256.h platform/uefi/efi.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/gpt-survey.obj: platform/uefi/gpt-survey.c platform/uefi/gpt-survey.h platform/uefi/efi.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/sha256.obj: platform/uefi/sha256.c platform/uefi/sha256.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

Q1N1_IMAGE_OBJS := $(OUT)/entry-frame.obj $(OUT)/boot-window.obj $(OUT)/ucsi-console.obj $(OUT)/battery.obj \
    $(OUT)/q1n1-proxy.obj $(OUT)/proxy-asm.obj $(OUT)/qcom-dwc3.obj $(OUT)/usb-ports.obj $(OUT)/gicv3.obj \
    $(OUT)/console.obj $(OUT)/sysinfo.obj $(OUT)/fbcon.obj $(OUT)/xhci.obj $(OUT)/ncm.obj $(OUT)/ncm-proxy.obj \
    $(OUT)/preload.obj $(OUT)/gpt-survey.obj $(OUT)/sha256.obj $(OUT)/smem.obj $(OUT)/glink-smem.obj $(OUT)/pmic-router.obj \
    $(OUT)/live-battery.obj $(OUT)/gpu-el2.obj $(OUT)/call-service.obj
$(OUT)/q1n1.efi: $(OUT)/main.obj $(Q1N1_IMAGE_OBJS) $(SP11_OBJS)
	$(LD) /subsystem:efi_application /entry:efi_main /nodefaultlib /machine:arm64 \
	    /dynamicbase /out:$@ $^

ifeq ($(STK_SURVEY),1)
STK_OBJS := $(addprefix $(OUT)/,sp11-stk-text.obj sp11-stk-path.obj sp11-stk-rules.obj sp11-stk-p2fmt.obj \
    sp11-stk-el2.obj sp11-stk-p2.obj)
STK_HEADERS := platform/uefi/sp11-stk-survey.h platform/uefi/sp11-stk-efi.h platform/uefi/sp11-fbgop.h \
    platform/uefi/efi.h

$(STK_OBJS): $(OUT)/%.obj: platform/uefi/%.c $(STK_HEADERS)
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -DQ1N1_SP11_STK_SURVEY=1 -c $< -o $@

$(OUT)/main-stk.obj: platform/uefi/main.c $(STK_HEADERS) platform/uefi/fbcon.h platform/uefi/boot-window.h \
    platform/uefi/usb-ebs.h platform/uefi/qcom-dwc3.h platform/uefi/q1n1-proxy.h platform/uefi/gicv3.h \
    platform/uefi/q1n1-bootinfo.h platform/uefi/live-battery.h platform/uefi/gpu-el2.h platform/uefi/call-service.h \
    platform/uefi/ncm-proxy.h platform/uefi/usb-ports.h platform/uefi/sp11-ebs-ranges.h platform/uefi/sp11-stage-table.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -DQ1N1_SP11_STK_SURVEY=1 -c $< -o $@

$(OUT)/q1n1-stk.efi: $(OUT)/main-stk.obj $(Q1N1_IMAGE_OBJS) $(SP11_OBJS) $(STK_OBJS)
	$(LD) /subsystem:efi_application /entry:efi_main /nodefaultlib /machine:arm64 \
	    /dynamicbase /out:$@ $^

.PHONY: stk-survey
stk-survey: $(OUT)/q1n1-stk.efi
all: $(OUT)/q1n1-stk.efi
endif

# The payload runner image and the payloads themselves (see the PAYLOAD block above). The payloads are
# bare-metal ELF files linked at 0 and flattened; they do not need SP11 and are built by `payloads` whatever
# PAYLOAD is. `make PAYLOAD=1 all` builds the normal artefacts beside both.
# The ladder payload (payloads/llink*.c) has its own target below and is not one of the payloads of this list.
PAYLOAD_SRCS := $(filter-out payloads/llink%.c,$(sort $(wildcard payloads/*.c)))
# The xHCI S1 payload (docs/SP11-PAYLOAD-XHCI.md) is several sources, the parts payloads/xhci*.c, linked once per controller so that the
# manifest names the controller by file name: xhci0.bin for usb_1_ss0 and xhci1.bin for usb_1_ss1. There is no xhci.bin and no xhci-io.bin.
# Like every other payload it is found by wildcard: the two binaries are planned only where payloads/xhci.c is, so that a tree without the
# sources plans and builds the other payloads exactly as it did before.
XHCI_S1_PARTS := xhci xhci-io xhci-text xhci-map xhci-ctl xhci-smmu xhci-watch
XHCI_S1_HEADERS := payloads/xhci-priv.h payloads/xhci-regs.h platform/uefi/sp11-payload-abi.h payloads/payload-util.h
XHCI_S1_OBJS0 := $(addprefix $(OUT)/payloads/xhci0/,$(addsuffix .o,$(XHCI_S1_PARTS)))
XHCI_S1_OBJS1 := $(addprefix $(OUT)/payloads/xhci1/,$(addsuffix .o,$(XHCI_S1_PARTS)))
XHCI_S1_BINS := $(if $(wildcard payloads/xhci.c),$(OUT)/payloads/xhci0.bin $(OUT)/payloads/xhci1.bin)
PAYLOAD_BINS := $(patsubst payloads/%.c,$(OUT)/payloads/%.bin,$(filter-out payloads/xhci%.c,$(PAYLOAD_SRCS))) $(XHCI_S1_BINS)
READELF := $(if $(wildcard $(LLVM)/llvm-readelf),$(LLVM)/llvm-readelf,llvm-readelf)
PYTHON ?= python3
# -fno-pic with the small code model addresses data with ADRP and ADD, which are PC-relative; the link keeps
# its relocations (--emit-relocs) so that tools/sp11_payload_elfcheck.py can refuse any that is not.
PAYLOAD_CFLAGS := --target=aarch64-unknown-none-elf -march=armv8-a -O2 -ffreestanding -fno-builtin \
    -fno-stack-protector -mgeneral-regs-only -mno-outline-atomics -fno-pic -fno-pie -mcmodel=small \
    -fno-jump-tables -fno-asynchronous-unwind-tables -fno-unwind-tables -ffunction-sections \
    -mbranch-protection=none -Wall -Wextra -Werror -Iplatform/uefi -MMD -MP
PAYLOAD_LDFLAGS := -static -nostdlib -z norelro --build-id=none --emit-relocs

.PHONY: payloads
payloads: $(PAYLOAD_BINS)

$(OUT)/payloads/%.o: payloads/%.c platform/uefi/sp11-payload-abi.h payloads/payload-util.h
	@mkdir -p $(OUT)/payloads
	$(CC) $(PAYLOAD_CFLAGS) -c $< -o $@

$(OUT)/payloads/xhci0/%.o: payloads/%.c $(XHCI_S1_HEADERS)
	@mkdir -p $(@D)
	$(CC) $(PAYLOAD_CFLAGS) -DXHCI_S1_CONTROLLER=0 -c $< -o $@

$(OUT)/payloads/xhci1/%.o: payloads/%.c $(XHCI_S1_HEADERS)
	@mkdir -p $(@D)
	$(CC) $(PAYLOAD_CFLAGS) -DXHCI_S1_CONTROLLER=1 -c $< -o $@

$(OUT)/payloads/xhci0.elf: $(OUT)/payloads/start.o $(XHCI_S1_OBJS0) payloads/payload.ld
	$(LLD) $(PAYLOAD_LDFLAGS) -T payloads/payload.ld -o $@ $(OUT)/payloads/start.o $(XHCI_S1_OBJS0)
	$(PYTHON) -B tools/sp11_payload_elfcheck.py --readelf $(READELF) $@

$(OUT)/payloads/xhci1.elf: $(OUT)/payloads/start.o $(XHCI_S1_OBJS1) payloads/payload.ld
	$(LLD) $(PAYLOAD_LDFLAGS) -T payloads/payload.ld -o $@ $(OUT)/payloads/start.o $(XHCI_S1_OBJS1)
	$(PYTHON) -B tools/sp11_payload_elfcheck.py --readelf $(READELF) $@

$(OUT)/payloads/start.o: payloads/start.S
	@mkdir -p $(OUT)/payloads
	$(CC) $(PAYLOAD_CFLAGS) -c $< -o $@

# The live-link ladder (docs/SP11-PAYLOAD-LLINK.md): payloads/llink.c is one translation unit that includes the parts of the xhci payload and payloads/llink-xhc.c,
# built once per controller (llink0.bin: usb_1_ss0, llink1.bin: usb_1_ss1) for the write-table runner. It has its own target and is not part of `payloads`, so that the images of
# `make payloads` and its plan are what they were without it.
LLINK_HEADERS := $(XHCI_S1_HEADERS) payloads/llink-priv.h payloads/llink-xhc.c payloads/llink0-table.h payloads/llink1-table.h platform/uefi/sp11-payload-wtab-abi.h \
    payloads/payload-wtab.h $(addprefix payloads/,$(addsuffix .c,xhci-io xhci-text xhci-map xhci-smmu xhci-ctl))
LLINK_BINS := $(if $(wildcard payloads/llink.c),$(OUT)/payloads/llink0.bin $(OUT)/payloads/llink1.bin)

.PHONY: llink-payloads
llink-payloads: $(LLINK_BINS)

$(OUT)/payloads/llink0.o: payloads/llink.c $(LLINK_HEADERS)
	@mkdir -p $(@D)
	$(CC) $(PAYLOAD_CFLAGS) -DXHCI_S1_CONTROLLER=0 -c $< -o $@

$(OUT)/payloads/llink1.o: payloads/llink.c $(LLINK_HEADERS)
	@mkdir -p $(@D)
	$(CC) $(PAYLOAD_CFLAGS) -DXHCI_S1_CONTROLLER=1 -c $< -o $@

$(OUT)/payloads/%.elf: $(OUT)/payloads/start.o $(OUT)/payloads/%.o payloads/payload.ld
	$(LLD) $(PAYLOAD_LDFLAGS) -T payloads/payload.ld -o $@ $(OUT)/payloads/start.o $(OUT)/payloads/$*.o
	$(PYTHON) -B tools/sp11_payload_elfcheck.py --readelf $(READELF) $@

$(OUT)/payloads/%.bin: $(OUT)/payloads/%.elf
	$(OBJCOPY) -O binary $< $@

.PRECIOUS: $(OUT)/payloads/%.o $(OUT)/payloads/%.elf

ifeq ($(PAYLOAD),1)
PAYLOAD_OBJS := $(addprefix $(OUT)/,sp11-payload-text.obj sp11-payload-plan.obj sp11-payload-load.obj \
    sp11-payload-run.obj sp11-payload-call.obj)
PAYLOAD_HEADERS := platform/uefi/sp11-payload.h platform/uefi/sp11-payload-abi.h platform/uefi/sp11-ebs-ranges.h \
    platform/uefi/sp11-fbgop.h platform/uefi/preload.h platform/uefi/efi.h

# Empty with SMMUMAP at 0: the recipes below are then what they were.
SMMUMAP_DEFINE :=
BIGFILE_DEFINE :=
ifeq ($(BIGFILE),1)
BIGFILE_DEFINE := -DQ1N1_SP11_BIGFILE=1 -DQ1N1_SP11_BIGFILE_CHUNK_KIB=$(BIGFILE_CHUNK_KIB)u
endif
SMMUMAP_OBJS :=
SMMUMAP_HEADERS :=
ifeq ($(SMMUMAP),1)
SMMUMAP_DEFINE := -DQ1N1_SP11_SMMUMAP=1
SMMUMAP_OBJS := $(addprefix $(OUT)/,sp11-smmumap.obj sp11-smmumap-el2.obj)
SMMUMAP_HEADERS := platform/uefi/sp11-smmumap.h

$(OUT)/sp11-smmumap.obj: platform/uefi/sp11-smmumap.c $(PAYLOAD_HEADERS) $(SMMUMAP_HEADERS)
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -DQ1N1_SP11_PAYLOAD=1 $(SMMUMAP_DEFINE) $(BIGFILE_DEFINE) -c $< -o $@

$(OUT)/sp11-smmumap-el2.obj: platform/uefi/sp11-smmumap-el2.c $(PAYLOAD_HEADERS) $(SMMUMAP_HEADERS)
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -DQ1N1_SP11_PAYLOAD=1 $(SMMUMAP_DEFINE) $(BIGFILE_DEFINE) -c $< -o $@
endif

# The write table rides in the three variables the recipes already carry (its define, its object and its headers), so that with WTAB at 0 not one
# recipe, prerequisite or object changes.
ifeq ($(WTAB),1)
BIGFILE_DEFINE += -DQ1N1_SP11_WTAB=1
SMMUMAP_OBJS += $(OUT)/sp11-payload-wtab.obj
SMMUMAP_HEADERS += platform/uefi/sp11-payload-wtab.h platform/uefi/sp11-payload-wtab-abi.h
endif

$(OUT)/sp11-payload-%.obj: platform/uefi/sp11-payload-%.c $(PAYLOAD_HEADERS) $(SMMUMAP_HEADERS)
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -DQ1N1_SP11_PAYLOAD=1 $(SMMUMAP_DEFINE) $(BIGFILE_DEFINE) -c $< -o $@

$(OUT)/sp11-payload-call.obj: platform/uefi/sp11-payload-call.S
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -DQ1N1_SP11_PAYLOAD=1 $(SMMUMAP_DEFINE) $(BIGFILE_DEFINE) -c $< -o $@

$(OUT)/main-payload.obj: platform/uefi/main.c $(PAYLOAD_HEADERS) $(SMMUMAP_HEADERS) platform/uefi/fbcon.h platform/uefi/boot-window.h \
    platform/uefi/usb-ebs.h platform/uefi/qcom-dwc3.h platform/uefi/q1n1-proxy.h platform/uefi/gicv3.h \
    platform/uefi/q1n1-bootinfo.h platform/uefi/live-battery.h platform/uefi/gpu-el2.h platform/uefi/call-service.h \
    platform/uefi/ncm-proxy.h platform/uefi/usb-ports.h platform/uefi/sp11-stage-table.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -DQ1N1_SP11_PAYLOAD=1 $(SMMUMAP_DEFINE) $(BIGFILE_DEFINE) -c $< -o $@

$(OUT)/q1n1-payload.efi: $(OUT)/main-payload.obj $(Q1N1_IMAGE_OBJS) $(SP11_OBJS) $(PAYLOAD_OBJS) $(SMMUMAP_OBJS)
	$(LD) /subsystem:efi_application /entry:efi_main /nodefaultlib /machine:arm64 \
	    /dynamicbase /out:$@ $^

.PHONY: payload-runner
payload-runner: $(OUT)/q1n1-payload.efi
all: $(OUT)/q1n1-payload.efi $(PAYLOAD_BINS)
endif

ifeq ($(CDC_PROXY),1)
CDC_HEADERS := platform/uefi/sp11-cdc-proxy.h platform/uefi/qcom-dwc3.h platform/uefi/q1n1-proxy.h \
    platform/uefi/sp11-payload-abi.h
CDC_IMAGE_OBJS := $(filter-out $(OUT)/qcom-dwc3.obj,$(Q1N1_IMAGE_OBJS)) $(OUT)/qcom-dwc3-cdc.obj \
    $(OUT)/sp11-cdc-proxy.obj $(OUT)/sp11-cdc-call.obj

$(OUT)/qcom-dwc3-cdc.obj: platform/uefi/qcom-dwc3.c platform/uefi/qcom-dwc3.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -DQ1N1_SP11_CDC_PROXY=1 -c $< -o $@

$(OUT)/sp11-cdc-proxy.obj: platform/uefi/sp11-cdc-proxy.c $(CDC_HEADERS)
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -DQ1N1_SP11_CDC_PROXY=1 -c $< -o $@

$(OUT)/sp11-cdc-call.obj: platform/uefi/sp11-cdc-call.S
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -DQ1N1_SP11_CDC_PROXY=1 -c $< -o $@

$(OUT)/main-cdc.obj: platform/uefi/main.c $(CDC_HEADERS) platform/uefi/fbcon.h platform/uefi/boot-window.h \
    platform/uefi/usb-ebs.h platform/uefi/gicv3.h platform/uefi/q1n1-bootinfo.h platform/uefi/live-battery.h \
    platform/uefi/gpu-el2.h platform/uefi/call-service.h platform/uefi/ncm-proxy.h platform/uefi/usb-ports.h \
    platform/uefi/sp11-ebs-ranges.h platform/uefi/sp11-fbgop.h platform/uefi/sp11-stage-table.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -DQ1N1_SP11_CDC_PROXY=1 -c $< -o $@

$(OUT)/q1n1-cdc.efi: $(OUT)/main-cdc.obj $(CDC_IMAGE_OBJS) $(SP11_OBJS)
	$(LD) /subsystem:efi_application /entry:efi_main /nodefaultlib /machine:arm64 \
	    /dynamicbase /out:$@ $^

.PHONY: cdc-proxy
cdc-proxy: $(OUT)/q1n1-cdc.efi
all: $(OUT)/q1n1-cdc.efi
endif

$(OUT)/stage/%.obj: platform/uefi/%.c
	@mkdir -p $(OUT)/stage
	$(CC) $(STAGE_CFLAGS) -c $< -o $@

$(OUT)/stage/%.obj: platform/uefi/%.S data/bootlogo_256.bin data/asahi_bootlogo_256.bin font/font_retina.bin
	@mkdir -p $(OUT)/stage
	$(CC) $(STAGE_CFLAGS) -DQ1N1_EXCEPTION_FRAME -c $< -o $@

# Two link addresses: the A16 reserves 0xb0000000, QEMU's virt machine has RAM
# at 0x40000000, so the payload reserves whichever it can and reports it.
$(OUT)/q1n1-stage.bin: $(STAGE_OBJS) platform/uefi/stage.ld
	$(LLD) -T platform/uefi/stage.ld --defsym=STAGE_BASE=0xb0000000 -o $(OUT)/stage/hardware.elf $(STAGE_OBJS)
	$(OBJCOPY) -O binary $(OUT)/stage/hardware.elf $@

$(OUT)/q1n1-stage-qemu.bin: $(STAGE_OBJS) platform/uefi/stage.ld
	$(LLD) -T platform/uefi/stage.ld --defsym=STAGE_BASE=0x4c000000 -o $(OUT)/stage/qemu.elf $(STAGE_OBJS)
	$(OBJCOPY) -O binary $(OUT)/stage/qemu.elf $@

# A second slot in the same reserved region: a running stage cannot be replaced
# in place, so successive chainloads alternate between the two.
$(OUT)/q1n1-stage-alt.bin: $(STAGE_OBJS) platform/uefi/stage.ld
	$(LLD) -T platform/uefi/stage.ld --defsym=STAGE_BASE=0xb0800000 -o $(OUT)/stage/hardware-alt.elf $(STAGE_OBJS)
	$(OBJCOPY) -O binary $(OUT)/stage/hardware-alt.elf $@

$(OUT)/q1n1-stage-qemu-alt.bin: $(STAGE_OBJS) platform/uefi/stage.ld
	$(LLD) -T platform/uefi/stage.ld --defsym=STAGE_BASE=0x4c800000 -o $(OUT)/stage/qemu-alt.elf $(STAGE_OBJS)
	$(OBJCOPY) -O binary $(OUT)/stage/qemu-alt.elf $@

# Every object's header list, as the compiler saw it. Missing on a first build,
# which is what the leading dash is for.
-include $(wildcard $(OUT)/*.d) $(wildcard $(OUT)/stage/*.d) $(wildcard $(OUT)/payloads/*.d)

clean:
	rm -f $(OUT)/*.d $(OUT)/stage/*.d $(OUT)/stage/*.obj $(OUT)/stage/*.elf \
	    $(OUT)/q1n1-stage.bin $(OUT)/q1n1-stage-alt.bin \
	    $(OUT)/q1n1-stage-qemu.bin $(OUT)/q1n1-stage-qemu-alt.bin
	rm -f $(OUT)/payloads/*.d $(OUT)/payloads/*.o $(OUT)/payloads/*.elf $(OUT)/payloads/*.bin
	rm -rf $(OUT)/payloads/xhci0 $(OUT)/payloads/xhci1
	rm -f $(OUT)/*.obj $(OUT)/q1n1.efi $(OUT)/q1n1-stk.efi $(OUT)/q1n1-payload.efi $(OUT)/q1n1-cdc.efi $(OUT)/q1n1-usb-probe.efi \
	    $(OUT)/q1n1-usb-role-probe.efi $(OUT)/usb-role-fixture.efi \
	    $(OUT)/q1n1-usb-role-change.efi $(OUT)/q1n1-usb-serial.efi $(OUT)/q1n1-usb-typec-probe.efi \
	    $(OUT)/q1n1-usb-ucsi-probe.efi $(OUT)/q1n1-usb-usbc-probe.efi $(OUT)/q1n1-usb-ucsi-reg-probe.efi \
	    $(OUT)/q1n1-usb-ucsi-status.efi $(OUT)/q1n1-usb-ucsi-status-v2.efi $(OUT)/q1n1-usb-ucsi-device0.efi \
	    $(OUT)/q1n1-usb-controller-probe.efi $(OUT)/q1n1-usb-serial-v3.efi \
	    $(OUT)/q1n1-usb-ebs-prep.efi $(OUT)/q1n1-usb-ebs.efi $(OUT)/usb-ebs-fixture.efi
