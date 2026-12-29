MYKPM_VERSION := 1.0.0-beta.1

ifndef KP_DIR
    KP_DIR = ../KernelPatch
endif

include ../kpm_toolchain.mk

.DEFAULT_GOAL := all

OUT_DIR ?= .
LAYOUT_DIR ?= $(OUT_DIR)
PYTHON ?= python3

CFLAGS = -Wall -O2 -fno-PIC -fno-asynchronous-unwind-tables -fno-stack-protector -fno-common -mgeneral-regs-only -mno-outline-atomics -ffixed-x18 -fno-builtin -DMYKPM_VERSION=\"$(MYKPM_VERSION)\"

INCLUDE_DIRS := . include patch/include linux/include linux/arch/arm64/include linux/tools/arch/arm64/include

INCLUDE_FLAGS := $(foreach dir,$(INCLUDE_DIRS),-I$(KP_DIR)/kernel/$(dir))

objs := cgroupv2_freeze.c ../kpm_runtime.c cfv2_uid_mount.c
headers := cgroupv2_freeze.h cfv2_utils.h cfv2_offsets.c ../kpm_utils.h

kpm := $(OUT_DIR)/cgroupv2_freeze_$(MYKPM_VERSION)
layout := $(LAYOUT_DIR)/$(notdir $(kpm))_baselines.kpm.json
layout_asm := $(OUT_DIR)/out/kpm-layout.S

.PHONY: cezanne
cezanne: $(OUT_DIR)/cezanne-freezer-kpm-v$(MYKPM_VERSION).kpm

$(OUT_DIR)/cezanne-freezer-kpm-v$(MYKPM_VERSION).kpm: $(objs) $(headers) cezanne.h cezanne_events.h Makefile $(KPM_TOOLCHAIN_MK)
	@mkdir -p "$(OUT_DIR)"
	# KP 0.13.3 rejected PREL32 in .eh_frame on this handset. GCC can emit
	# synchronous tables even with -fno-asynchronous-unwind-tables.
	$(CC) $(CFLAGS) -fno-unwind-tables -DMODULE_CEZ_VERSION=\"$(MYKPM_VERSION)\" -DCONFIG_KPM_BASELINES -DCONFIG_CFV2_CEZANNE -Werror $(CFLAG) $(INCLUDE_FLAGS) $(filter-out cfv2_uid_mount.c,$(objs)) -r -o "$@"
	@report=$$(LC_ALL=C $(GCC_PREFIX)readelf -SWr "$@") || exit 1; \
	if printf '%s\n' "$$report" | grep -Eq '[.]eh_frame|R_AARCH64_PREL32'; then \
	    echo 'cezanne: unsupported unwind table or PREL32 relocation' >&2; exit 1; \
	fi

.DELETE_ON_ERROR:

all: dynamic static
ci: all
	@set -- "$(OUT_DIR)"/*_baselines.kpm; \
	  test "$$#" -eq 1 && test "$$1" = "$(kpm)_baselines.kpm" && \
	  test -f "$(kpm).kpm" && test -f "$$1" && test -f "$(layout)"

base: dynamic
baselines: static
dynamic: $(kpm).kpm
static: $(kpm)_baselines.kpm $(layout)

$(kpm).kpm: $(objs) $(headers) Makefile $(KPM_TOOLCHAIN_MK)
	@mkdir -p "$(OUT_DIR)"
	$(CC) $(CFLAGS) $(CFLAG) $(INCLUDE_FLAGS) $(objs) -r -o "$@"

$(layout_asm): cfv2_utils.h ../patch_offsets.py
	@mkdir -p "$(dir $@)"
	$(PYTHON) ../patch_offsets.py layout-asm --source "$<" > "$@.tmp" && mv "$@.tmp" "$@"

$(kpm)_baselines.kpm: $(objs) $(headers) $(layout_asm) Makefile $(KPM_TOOLCHAIN_MK)
	@mkdir -p "$(OUT_DIR)"
	@test ! -e "$@"
	$(CC) $(CFLAGS) -DCONFIG_KPM_BASELINES $(CFLAG) $(INCLUDE_FLAGS) $(objs) "$(layout_asm)" -r -o "$@"

$(layout): $(kpm)_baselines.kpm ../patch_offsets.py cfv2_utils.h
	@mkdir -p "$(LAYOUT_DIR)"
	$(PYTHON) ../patch_offsets.py baseline "$<" --output "$@"

.PHONY: all ci base baselines dynamic static clean
clean:
	rm -f *.kpm *.kpm.json
	find . -name "*.o" | xargs rm -f
