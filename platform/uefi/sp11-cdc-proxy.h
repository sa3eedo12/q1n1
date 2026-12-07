/* SPDX-License-Identifier: MIT */
/* Surface Pro 11 (X1E80100 Hamoa) EL2 DWC3 CDC-ACM proxy bring-up on usb_1_ss0.
 *
 * Opt-in gated by Q1N1_SP11_CDC_PROXY=1 (requires SNAP_PLATFORM_SP11=1).
 * Scope: strictly usb_1_ss0 (0x0a600000, qscratch 0x0a6f8800, apps_smmu stream
 * 0x1420 at SMR[3]/S2CR[3]). Refuses usb_1_ss1 (0x0a800000, boot stick) and any
 * unexpected SMMU/DWC3/xHCI state before writing any register.
 *
 * Hardware provenance (all OBSERVED on this Surface Pro 11 unit + VERIFIED in
 * Linux 7475ea8b hamoa.dtsi / dwc3-qcom.c / arm-smmu.h):
 *   - usb_1_ss0: 0x0a600000, GSNPSID=0x33313130, CAPLENGTH=0x20, HCIVER=0x0110,
 *     2 ports, GHWPARAMS0 MODE=DRD (2), GCTL=0x101005 (PRTCAPDIR=1 host),
 *     qscratch 0x0a6f8800 (HS_PHY_CTRL +0x10, SS_PHY_CTRL +0x30) [S0, B38, B39].
 *   - apps_smmu: 0x15000000, SMR[3] (+0x80c) = 0x80001420, S2CR[3] (+0xc0c) =
 *     0x00000003 (TRANS CB=3) -> 0x00010003 (BYPASS, proven in Boot 39 NOOP_OK).
 */
#pragma once
#include <stddef.h>
#include <stdint.h>

#ifndef SNAP_PLATFORM_SP11
#define SNAP_PLATFORM_SP11 0
#endif
#ifndef Q1N1_SP11_CDC_PROXY
#define Q1N1_SP11_CDC_PROXY 0
#endif

#if Q1N1_SP11_CDC_PROXY
#if !SNAP_PLATFORM_SP11
#error "Q1N1_SP11_CDC_PROXY=1 requires SNAP_PLATFORM_SP11=1"
#endif
#ifdef Q1N1_STAGE
#error "Q1N1_SP11_CDC_PROXY=1 is for the EFI image, not a chainloaded stage"
#endif

#include "qcom-dwc3.h"
#include "q1n1-proxy.h"

#define SP11_CDC_DWC3_BASE UINT64_C(0x0a600000)
#define SP11_CDC_QSCRATCH_BASE UINT64_C(0x0a6f8800)
#define SP11_CDC_SMMU_BASE UINT64_C(0x15000000)
#define SP11_CDC_SMR3_OFF 0x080cu
#define SP11_CDC_S2CR3_OFF 0x0c0cu

#define SP11_CDC_EXPECT_GSNPSID 0x33313130u
#define SP11_CDC_EXPECT_CAPLEN 0x20u
#define SP11_CDC_EXPECT_HCIVER 0x0110u
#define SP11_CDC_EXPECT_PORTS 2u
#define SP11_CDC_EXPECT_SMR3 0x80001420u
#define SP11_CDC_EXPECT_S2CR3 0x00000003u
#define SP11_CDC_BYPASS_S2CR3 0x00010003u

/* Safety watchdog defaults: reset via PSCI if host never sends a proxy frame
 * within 120 s, or stays idle for 600 s after the last proxy request. */
#define SP11_CDC_CONNECT_TIMEOUT_S 120u
#define SP11_CDC_IDLE_TIMEOUT_S 600u

enum {
    SP11_CDC_OK = 0,
    SP11_CDC_ERR_ARG = -1,
    SP11_CDC_ERR_BAD_BASE = -2,
    SP11_CDC_ERR_ARENA = -3,
    SP11_CDC_ERR_ATTR = -4,
    SP11_CDC_ERR_FAULT = -5,
    SP11_CDC_ERR_IDENTITY = -6,
    SP11_CDC_ERR_MODE = -7,
    SP11_CDC_ERR_HALT = -8,
    SP11_CDC_ERR_SMR = -9,
    SP11_CDC_ERR_S2CR = -10,
    SP11_CDC_ERR_SMMU_VERIFY = -11,
    SP11_CDC_ERR_TAKEOVER = -12,
};

struct sp11_cdc;

struct sp11_cdc_ops {
    void *ctx;
    int (*rd32)(void *ctx, uint64_t addr, uint32_t *out);
    int (*wr32)(void *ctx, uint64_t addr, uint32_t val);
    int (*is_device_mapped)(void *ctx, uint64_t addr);
    uint64_t (*now_ticks)(void *ctx);
    uint64_t (*hz)(void *ctx);
    void (*delay_us)(void *ctx, uint64_t us);
    void (*log)(void *ctx, const char *line);
    void (*on_status)(void *ctx, const struct sp11_cdc *cdc);
};

struct sp11_cdc {
    struct qdwc3 dev;
    struct qdwc3_saved saved;
    struct q1n1_io io;
    struct sp11_cdc_ops ops;
    uintptr_t dwc3_base, qscratch_base, smmu_base;
    uint32_t saved_qs_hs, saved_qs_ss, saved_s2cr3;
    uint32_t initial_cap0, initial_hcs1, initial_gctl, initial_hw0;
    uint32_t initial_usbcmd, initial_usbsts;
    uint32_t smmu_bypassed, gctl_switched, dwc3_active, console_ready;
    uint64_t start_ticks, last_req_ticks, last_status_ticks, seen_requests;
    uint64_t connect_timeout_s, idle_timeout_s;
    int last_error, fail_step;
    uint32_t fail_detail;
};

int sp11_cdc_start(struct sp11_cdc *c, const struct sp11_cdc_ops *ops,
                   uintptr_t dwc3_base, uintptr_t qscratch_base, uintptr_t smmu_base,
                   uint8_t *arena, uint64_t arena_size);
void sp11_cdc_stop(struct sp11_cdc *c);
int sp11_cdc_timed_out(const struct sp11_cdc *c);
uint64_t sp11_cdc_remaining_s(const struct sp11_cdc *c);
const char *sp11_cdc_error_name(int err);
const char *sp11_cdc_link_state_name(uint32_t link_state);

#endif /* Q1N1_SP11_CDC_PROXY */
