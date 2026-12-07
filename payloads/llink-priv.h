/* SPDX-License-Identifier: MIT */
/* The internal interface of the payload "llink" (docs/SP11-PAYLOAD-LLINK.md): one boot's ladder to a live USB link on the Surface Pro 11.
 *
 * llink.c is one translation unit. It includes the parts of the payload "xhci" (A1) unchanged (xhci-io.c, xhci-text.c, xhci-map.c, xhci-smmu.c, xhci-ctl.c), so that
 * the reset, program, run and No Op sequence, the store gates, the arena and the page formatter are the reviewed ones, and adds what the ladder needs around them:
 * the SMMU fix through the runner's write table, the liveness witness (PSCI SYSTEM_RESET), the port stage and one enumeration. It also includes llink-xhc.c. The new
 * stores are made by the two sinks of xhci-io.c (mmio_store32, ram_store32) behind gates of this payload, and the only other new instructions are the two SMCs.
 * Evidence: EXPERIMENTAL; hardware NOT RUN. */
#pragma once
#include "payload-wtab.h"
#include "xhci-priv.h"
#undef PREFIX
#define PREFIX "PAYLOAD LLINK "

/* Groups beyond those of xhci-regs.h (1 to 16): the port reset and the slot's doorbell, each opened by its own NEXT line. */
enum { G_PORT = 32u, G_SLOT = 64u };

/* The ladder after the R/S store: everything that is not finished LADDER_S seconds after it is given up, and the reset follows RESET_BASE_S + RESET_STEP_S * code
 * seconds after it, so that a dark panel can still say how far the ladder got by the time between the dark and the restart. */
#define LADDER_S 25u
#define RESET_BASE_S 30u
#define RESET_STEP_S 15u
#define PORT_WATCH_S 10u
#define PORT_SAMPLE_US 250000u
#define PORT_RESET_WAIT_US 1000000u
#define PORT_RECOVERY_US 100000u
#define CMD_WAIT_US 1000000u
#define XFER_WAIT_US 1000000u
#define PORT_CHANGE_LINES 4u
#define ENUM_PAGES 2u
#define WAIT_PRE_S 3u               /* ARENA, RESET and PROGRAM went through on the unit in boots 16, 17 and 19 (OBSERVED): the shorter wait */
#define WAIT_NEW_S 8u               /* every class of store that was never made on the unit */

/* PSCI (Linux include/uapi/linux/psci.h at 7475ea8b: PSCI_1_0_FN_PSCI_FEATURES line 50, PSCI_0_2_FN_SYSTEM_RESET line 42). */
#define PSCI_FEATURES_ID UINT64_C(0x8400000a)
#define PSCI_SYSTEM_RESET_ID UINT64_C(0x84000009)

/* PORTSC (xhci-port.h of the same revision: bits at lines 5 to 97, PORT_WR line 119); the mask is q1n1's PORTSC_RW (platform/uefi/xhci.c:39), the read-modify-write
 * that keeps every write-one-to-clear bit and the write-one-to-disable PED out of a store. */
enum { P_CCS = 1u << 0, P_PED = 1u << 1, P_PR = 1u << 4, P_PP = 1u << 9, P_CSC = 1u << 17, P_PEC = 1u << 18, P_WRC = 1u << 19, P_OCC = 1u << 20, P_PRC = 1u << 21,
       P_PLC = 1u << 22, P_CEC = 1u << 23, P_WPR = 1u << 31 };
#define PORTSC_KEEP (~(uint32_t)(P_PED | P_CSC | P_PEC | P_WRC | P_OCC | P_PRC | P_PLC | P_CEC))
#define PLS_INACTIVE 6u
#define PLS_COMPLIANCE 10u
enum { TRB_SETUP = 2, TRB_DATA = 3, TRB_STATUS = 4, TRB_ENABLE_SLOT = 9, TRB_ADDRESS_DEVICE = 11, TRB_TRANSFER_EVENT = 32 };
/* Offsets inside the enumeration pages (the two pages after the scratchpad pages): device context (2048 bytes at most), the control endpoint's ring, a setup and data buffer,
 * the input context (33 contexts of 64 bytes at most). */
enum { E_DEVCTX = 0x000, E_RING = 0x800, E_BUF = 0x900, E_INCTX = 0x1000, RING_TRBS = 16 };

enum { FIX_NONE, FIX_APPLIED, FIX_STOPPED };
enum { CODE_RS, CODE_NOOP, CODE_CONNECTED, CODE_ENUMERATED };
enum { RST_NO, RST_SENT, RST_RETURNED };

struct ll {
    const struct q1n1_payload_wtab_ops *wtab;
    uint64_t t_rs, enum_base;
    uint32_t witness, fix, fix_why, code, rs_done, reset_state, port, port_speed, slot, cmd_next, evidx, psc_events, ports_changes, wpr_used;
    uint32_t vid, pid, devclass, mps0, usb;
    uint32_t portsc[PORTS_WATCHED];
};

/* llink-xhc.c */
int ll_port_stage(struct ctx *c, struct ll *l);
int ll_enum_stage(struct ctx *c, struct ll *l);
