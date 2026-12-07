/* SPDX-License-Identifier: MIT */
/* Host model of the live-link ladder (payloads/llink.c, built for controller 0): the real runner loop (platform/uefi/sp11-payload-run.c and the write table of
 * sp11-payload-wtab.c) running the real payload source against a model of what the ladder touches: an xHC with a command ring, an event ring, one slot and one control
 * endpoint and two ports, the DWC3 words the payload reads, the apps SMMU's stream match, S2CR and fault words, the generic counter and PSCI. Driven by
 * tools/test-q1n1-sp11-payload-llink.py under ASan and UBSan.
 *
 * The model is this harness's own statement of what the xHCI specification, the pinned Linux sources and boot 38's words say; none of it is the unit (hardware NOT RUN). Two
 * of its worlds are the hypotheses the ladder tests: a translated stream whose DMA hangs the SoC (the leading explanation of boots 15 to 19) and a stream in bypass that works.
 * Its audits are independent of the payload: every device store the payload makes itself, and every one the runner makes for it, is held to a whitelist of its own. */
#include <inttypes.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SNAP_PLATFORM_SP11 1
#define Q1N1_SP11_PAYLOAD 1
#define Q1N1_SP11_WTAB 1
#define XHCI_S1_CONTROLLER 0
#include "sp11-payload.h"
#include "sp11-payload-wtab.h"
#include "sha256.h"

static uint8_t table_page[4096] __attribute__((aligned(4096)));
#define WTAB_TABLE_ADDRESS ((const struct q1n1_wtab_header *)table_page)
#define payload_entry llink_entry
#include "llink.c"
#undef payload_entry

#define HZ 19200000u
#define TICK_STEP 96u                       /* 5 us per read of the counter */
#define SECONDS(n) ((uint64_t)(n) * HZ)
#define U0_BASE UINT64_C(0x0a600000)
#define SMMU_BASE UINT64_C(0x15000000)
#define RAM_BASE UINT64_C(0xFFF00000)
#define RAM_BYTES 0x100000u
#define ENTRY LL_SMR_ENTRY

static unsigned checks, fails;
static const char *suite_name = "";
#define CHECK(name, cond) do { \
        checks++; \
        if (!(cond)) { fails++; fprintf(stderr, "FAIL %s/%s (%s:%d)\n", suite_name, name, __FILE__, __LINE__); if (getenv("LLINK_DEBUG")) dump(); } \
    } while (0)

/* ---- The world a scenario sets ---------------------------------------------------------------------------------------------------------- */

enum { DMA_OK, DMA_HANG_UNLESS_BYPASS, DMA_HSE_UNLESS_BYPASS };
struct world {
    int dma;                        /* what a DMA of the xHC does while its stream is still translated */
    int psci_features;              /* PSCI_FEATURES(SYSTEM_RESET) answer: 0 implemented, -1 not */
    int reset_returns;              /* SYSTEM_RESET comes back with an error instead of restarting */
    int no_wtab;                    /* the runner has no write table */
    int attr;                       /* Q1N1_WTAB_ATTR_* the platform reports for the SMMU's page, or -1 for Device */
    uint32_t s2cr, smr;             /* what the unit's entry holds */
    uint32_t fault_store;           /* a store to this SMMU word faults (0: none) */
    int connect[2];                 /* a device on port n (1 = HS, 2 = SS ... speed id in dev_speed) */
    uint32_t dev_speed[2];
    uint32_t port_init[2];          /* PORTSC the ports start with */
    int pr_never_ends, hse_after_rs, noop_silent, warm_connects, bad_descriptor;
    uint32_t vid, pid, mps0, devclass;
    int dark;                       /* the panel is dark after R/S: no effect on the payload, which cannot see it */
    int running;                    /* the controller is found running */
    int wpr_inactive_again;         /* a warm reset leaves the link Inactive */
} W;

static void world_default(void)
{
    memset(&W, 0, sizeof W);
    W.dma = DMA_HANG_UNLESS_BYPASS;
    W.attr = -1;
    W.s2cr = 3;
    W.smr = 0x80001420u;
    W.port_init[0] = W.port_init[1] = 0x20002a0u;
    W.vid = 0x05ac; W.pid = 0x1905; W.mps0 = 64; W.devclass = 0;
}

/* ---- Model state ----------------------------------------------------------------------------------------------------------------------- */

enum { EV_LINE, EV_STORE, EV_DIRECT, EV_RAM, EV_SMC };
struct event { int kind; uint64_t tick; uint64_t addr; uint32_t value; char text[128]; };
static struct event ev[4096];
static unsigned nev;
static uint64_t now_ticks;
static jmp_buf stop_jump;
static int hung, reset_called, violations, serror_pending;
static char first_violation[160];
static uint64_t rs_tick, reset_tick;
static unsigned rs_stores, usbcmd_stores, ram_stores;

static struct {
    uint32_t cmd, sts, crcr_lo, crcr_hi, dcbaap_lo, dcbaap_hi, config, imap, iman, erstsz, erstba_lo, erstba_hi, erdp_lo, erdp_hi;
    uint32_t port[2];
    uint32_t smmu_s2cr[8], smmu_smr[8];
    uint64_t cmd_ptr, ev_enq, ep0_ring;
    uint32_t cmd_cycle, nslots, ep0_mps, slot_speed, slot_port;
    unsigned events_posted, doorbells, commands[32], pr_writes, wpr_writes, dma_faults, hse;
} X;
static uint8_t ram[RAM_BYTES];

static void dump(void)
{
    for (unsigned i = 0; i < nev; i++) {
        if (ev[i].kind == EV_LINE) fprintf(stderr, "    | %s\n", ev[i].text);
        else fprintf(stderr, "    | %s %#" PRIx64 " <- %#" PRIx32 "\n", ev[i].kind == EV_STORE ? "RSTORE" : ev[i].kind == EV_DIRECT ? "STORE " : ev[i].kind == EV_RAM ? "RAM   " : "SMC   ",
                     ev[i].addr, ev[i].value);
    }
}

static void emit_event(int kind, uint64_t addr, uint32_t value, const char *text)
{
    if (nev >= sizeof ev / sizeof ev[0]) { fprintf(stderr, "FAIL harness: event log full\n"); exit(2); }
    ev[nev].kind = kind; ev[nev].tick = now_ticks; ev[nev].addr = addr; ev[nev].value = value;
    snprintf(ev[nev].text, sizeof ev[nev].text, "%s", text ? text : "");
    nev++;
}

static void violation(const char *what)
{
    if (!violations++) snprintf(first_violation, sizeof first_violation, "%s", what);
    if (getenv("LLINK_DEBUG")) fprintf(stderr, "VIOLATION: %s\n", what);
}

static void model_reset(void)
{
    memset(&X, 0, sizeof X);
    memset(ram, 0, sizeof ram);
    X.sts = 1;
    if (W.running) { X.cmd = CMD_RS; X.sts = 0; }
    X.port[0] = W.port_init[0]; X.port[1] = W.port_init[1];
    for (unsigned i = 0; i < 8; i++) X.smmu_s2cr[i] = 3, X.smmu_smr[i] = 0x80000000u | (0x2000u + 0x40u * i);
    X.smmu_smr[2] = 0x80021c00u; X.smmu_smr[4] = 0x80001460u; X.smmu_smr[5] = 0x800014a0u;      /* the unit's entries 2, 4 and 5 (boot 38) */
    X.smmu_smr[ENTRY] = W.smr;
    X.smmu_s2cr[ENTRY] = W.s2cr;
    for (unsigned p = 0; p < 2; p++)
        if (W.connect[p]) X.port[p] |= P_CCS;
    nev = 0; now_ticks = 100000;
    hung = reset_called = violations = serror_pending = 0;
    first_violation[0] = 0;
    rs_tick = reset_tick = 0;
    rs_stores = usbcmd_stores = ram_stores = 0;
}

static int bypass(void) { return (X.smmu_s2cr[ENTRY] >> 16 & 3) == 1; }

/* ---- DMA and RAM ------------------------------------------------------------------------------------------------------------------------- */

static uint8_t *mem(uint64_t phys, size_t n)
{
    if (phys < RAM_BASE || phys - RAM_BASE > RAM_BYTES - n) return NULL;
    return ram + (phys - RAM_BASE);
}

/* What a DMA of the xHC meets: with the stream translated and stage 2 not ours the first one hangs the SoC (the hypothesis) or ends the xHC with HSE. */
static int dma_ok(void)
{
    if (W.dma == DMA_OK || bypass()) return 1;
    X.dma_faults++;
    if (W.dma == DMA_HANG_UNLESS_BYPASS) {
        hung = 1;
        longjmp(stop_jump, 1);
    }
    X.sts |= STS_HSE;
    return 0;
}

static int dma_rd(uint64_t phys, void *out, size_t n)
{
    uint8_t *p = dma_ok() ? mem(phys, n) : NULL;
    if (!p) return 0;
    memcpy(out, p, n);
    return 1;
}

static int dma_wr(uint64_t phys, const void *in, size_t n)
{
    uint8_t *p = dma_ok() ? mem(phys, n) : NULL;
    if (!p) return 0;
    memcpy(p, in, n);
    return 1;
}

uint32_t pl_host_ram_load32(uint64_t phys);
uint32_t pl_host_ram_load32(uint64_t phys)
{
    uint8_t *p = mem(phys, 4);
    uint32_t v = 0;
    if (!p) { violation("RAM load outside the model"); return 0; }
    memcpy(&v, p, 4);
    return v;
}

void pl_host_ram_store32(uint64_t phys, uint32_t value);
void pl_host_ram_store32(uint64_t phys, uint32_t value)
{
    uint8_t *p = mem(phys, 4);
    if (!p) { violation("RAM store outside the model"); return; }
    memcpy(p, &value, 4);
    ram_stores++;
}

void pl_host_cache(const char *op, uint64_t phys);
void pl_host_cache(const char *op, uint64_t phys) { (void)op; if (phys && !mem(phys, 16)) violation("cache operation outside the model"); }

/* ---- The xHC ---------------------------------------------------------------------------------------------------------------------------- */

static void post_event(uint64_t param, uint32_t status, uint32_t control)
{
    uint64_t seg = 0;
    uint32_t trb[4] = {(uint32_t)param, (uint32_t)(param >> 32), status, control | 1u};
    uint8_t entry[16];
    if (!dma_rd((uint64_t)X.erstba_lo | (uint64_t)X.erstba_hi << 32, entry, 16)) return;
    memcpy(&seg, entry, 8);
    if (!X.ev_enq) X.ev_enq = seg;
    if (!dma_wr(X.ev_enq, trb, 16)) return;
    X.ev_enq += 16;
    X.events_posted++;
    X.sts |= STS_EINT;
}

static int ring_trb(uint64_t at, uint32_t trb[4]) { return dma_rd(at, trb, 16); }

static void command_ring(void)
{
    for (unsigned guard = 0; guard < 16; guard++) {
        uint32_t trb[4];
        uint64_t trb_at = X.cmd_ptr;
        unsigned type;
        if (!ring_trb(trb_at, trb) || (trb[3] & 1u) != X.cmd_cycle) return;
        type = trb[3] >> 10 & 0x3f;
        X.cmd_ptr += 16;
        if (type == TRB_LINK) {
            X.cmd_ptr = (uint64_t)trb[0] | (uint64_t)trb[1] << 32;
            if (trb[3] & 2u) X.cmd_cycle ^= 1u;
            continue;
        }
        if (type < 32) X.commands[type]++;
        if (type == TRB_NOOP_CMD) {
            post_event(trb_at, 1u << 24, TRB_CMD_COMPLETION << 10);
        } else if (type == TRB_ENABLE_SLOT) {
            X.nslots++;
            post_event(trb_at, 1u << 24, TRB_CMD_COMPLETION << 10 | X.nslots << 24);
        } else if (type == TRB_ADDRESS_DEVICE) {
            uint64_t input = (uint64_t)trb[0] | (uint64_t)trb[1] << 32, dcbaa = (uint64_t)X.dcbaap_lo | (uint64_t)X.dcbaap_hi << 32, dev = 0;
            uint32_t slot = trb[3] >> 24, ic[16], cc = 1;
            uint8_t raw[8];
            if (slot != X.nslots || !slot || !dma_rd(dcbaa + 8u * slot, raw, 8) || !dma_rd(input, ic, 64)) cc = 5;
            else {
                uint32_t sl[16], ep[16];
                memcpy(&dev, raw, 8);
                if (!dev || !dma_rd(input + 64, sl, 64) || !dma_rd(input + 128, ep, 64) || ic[1] != 3u || (sl[0] >> 27) != 1u || (ep[1] >> 3 & 7) != 4u || !(ep[2] & 1u)) cc = 5;
                else {
                    X.slot_speed = sl[0] >> 20 & 15u;
                    X.slot_port = sl[1] >> 16 & 0xff;
                    X.ep0_mps = ep[1] >> 16;
                    X.ep0_ring = ((uint64_t)ep[2] | (uint64_t)ep[3] << 32) & ~(uint64_t)0xf;
                }
            }
            post_event(trb_at, cc << 24, TRB_CMD_COMPLETION << 10 | slot << 24);
        } else {
            post_event(trb_at, 5u << 24, TRB_CMD_COMPLETION << 10);
        }
    }
}

static void control_transfer(void)
{
    uint32_t setup[4], data[4], status[4], cc = 1;
    uint64_t ring = X.ep0_ring;
    uint8_t desc[18] = {18, 1, 0x00, 0x02, (uint8_t)W.devclass, 0, 0, (uint8_t)W.mps0, (uint8_t)W.vid, (uint8_t)(W.vid >> 8), (uint8_t)W.pid, (uint8_t)(W.pid >> 8), 0, 1, 1, 2, 3, 1};
    if (W.bad_descriptor) desc[1] = 3;
    if (!ring || !ring_trb(ring, setup) || !ring_trb(ring + 16, data) || !ring_trb(ring + 32, status)) return;
    if ((setup[3] >> 10 & 0x3f) != TRB_SETUP || (setup[3] >> 6 & 1u) != 1u || (setup[3] >> 16 & 3u) != 3u || (data[3] >> 10 & 0x3f) != TRB_DATA ||
        (status[3] >> 10 & 0x3f) != TRB_STATUS || !(status[3] & 0x20u) || (setup[3] & 1u) != 1u) cc = 5;
    else if ((setup[0] & 0xffff) != 0x0680u || setup[0] >> 16 != 0x0100u) cc = 5;
    else {
        uint32_t length = data[2] & 0x1ffff, wlen = setup[1] >> 16;
        if (length > X.ep0_mps && W.mps0 > X.ep0_mps) cc = 3;     /* babble: the device sends a packet the endpoint context cannot take */
        else if (length != wlen || length > 18 || !dma_wr((uint64_t)data[0] | (uint64_t)data[1] << 32, desc, length)) cc = 5;
    }
    post_event(ring + 32, cc << 24, TRB_TRANSFER_EVENT << 10 | 1u << 16 | X.nslots << 24);
}

static void port_write(unsigned p, uint32_t value)
{
    uint32_t cur = X.port[p];
    if (value & (P_PED | P_CSC | P_PEC | P_WRC | P_OCC | P_PRC | P_PLC | P_CEC)) violation("PORTSC store with PED or a change bit set");
    if (value & P_PR) {
        X.pr_writes++;
        if (!(cur & P_CCS)) violation("PR on an unconnected port");
        if (!W.pr_never_ends) {
            uint32_t speed = W.dev_speed[p] ? W.dev_speed[p] : 3u;
            X.port[p] = (cur & ~(uint32_t)(P_PR | 0xf << 5 | 0xf << 10)) | P_PED | P_PRC | speed << 10;
        } else {
            X.port[p] = cur | P_PR;
        }
    } else if (value & P_WPR) {
        uint32_t pls = cur >> 5 & 15u;
        X.wpr_writes++;
        if (pls != PLS_INACTIVE && pls != PLS_COMPLIANCE) violation("WPR on a link that is not Inactive");
        X.port[p] = (cur & ~(uint32_t)(0xf << 5 | 0xf << 10 | P_PLC)) | 5u << 5 | P_WRC;
        if (W.warm_connects) X.port[p] = (X.port[p] & ~(uint32_t)(0xf << 5)) | P_CCS | P_PED | 4u << 10;
        if (W.wpr_inactive_again) X.port[p] = (X.port[p] & ~(uint32_t)(0xf << 5)) | PLS_INACTIVE << 5;
    } else {
        X.port[p] = cur;
    }
}

static void xhc_write(uint64_t off, uint32_t value)
{
    if (off == 0x20) {
        usbcmd_stores++;
        if (value & CMD_HCRST) {
            X.cmd = 0; X.sts = 1; X.config = 0; X.crcr_lo = X.crcr_hi = X.dcbaap_lo = X.dcbaap_hi = 0; X.erstsz = X.erstba_lo = X.erstba_hi = X.erdp_lo = X.erdp_hi = 0;
            X.ev_enq = 0; X.nslots = 0;
            return;
        }
        if ((value & CMD_RS) && !(X.cmd & CMD_RS)) {
            rs_tick = now_ticks;
            rs_stores++;
            X.cmd = value;
            X.sts &= ~(uint32_t)STS_HCH;
            X.cmd_ptr = (uint64_t)(X.crcr_lo & ~0x3fu) | (uint64_t)X.crcr_hi << 32;
            X.cmd_cycle = X.crcr_lo & 1u;
            if (W.hse_after_rs) X.sts |= STS_HSE;
            for (unsigned p = 0; p < 2; p++)
                if (X.port[p] & P_CCS) post_event((uint64_t)(p + 1) << 24, 0, TRB_PORT_STATUS << 10);
        } else if (!(value & CMD_RS)) {
            X.cmd = value;
            X.sts |= STS_HCH;
        } else {
            X.cmd = value;
        }
    } else if (off == 0x58) X.config = value;
    else if (off == 0x50) X.dcbaap_lo = value;
    else if (off == 0x54) X.dcbaap_hi = value;
    else if (off == 0x38) X.crcr_lo = value;
    else if (off == 0x3c) X.crcr_hi = value;
    else if (off == 0x1028) X.erstsz = value;
    else if (off == 0x1030) X.erstba_lo = value;
    else if (off == 0x1034) X.erstba_hi = value;
    else if (off == 0x1038) { X.erdp_lo = value; if (value & ERDP_EHB) X.sts &= ~(uint32_t)STS_EINT; }
    else if (off == 0x103c) X.erdp_hi = value;
    else if (off == 0x1020) { if (value & IMAN_IP) X.iman &= ~1u; }
    else if (off == 0x2000) {
        X.doorbells++;
        if (value) violation("doorbell 0 with a target");
        if (X.cmd & CMD_RS) command_ring();
    } else if (off == 0x2004) {
        X.doorbells++;
        if (value != 1u) violation("slot doorbell with a target other than 1");
        if (X.cmd & CMD_RS) control_transfer();
    } else if (off >= 0x20 + 0x400 && off < 0x20 + 0x400 + 0x20 && !((off - 0x420) & 0xf)) port_write((unsigned)((off - 0x420) / 0x10), value);
    else violation("device store outside the whitelist");
}

static int xhc_read(uint64_t off, uint32_t *out)
{
    switch (off) {
    case 0x00: *out = 0x01100020u; return 0;
    case 0x04: *out = 0x02000340u; return 0;
    case 0x08: *out = 0x140000f1u; return 0;
    case 0x10: *out = 0x0110ffc5u; return 0;
    case 0x14: *out = 0x2000; return 0;
    case 0x18: *out = 0x1000; return 0;
    case 0x20: *out = X.cmd; return 0;
    case 0x24: *out = X.sts; return 0;
    case 0x28: *out = 1; return 0;
    case 0x38: *out = X.crcr_lo & 0x8u; return 0;        /* CRCR reads zero while the controller is halted (INFERRED by A1) */
    case 0x3c: *out = 0; return 0;
    case 0x50: *out = X.dcbaap_lo; return 0;
    case 0x54: *out = X.dcbaap_hi; return 0;
    case 0x58: *out = X.config; return 0;
    case 0x420: *out = X.port[0]; return 0;
    case 0x430: *out = X.port[1]; return 0;
    case 0x1000 + 0x28: *out = X.erstsz; return 0;
    case 0x1000 + 0x30: *out = X.erstba_lo; return 0;
    case 0x1000 + 0x34: *out = X.erstba_hi; return 0;
    case 0x1000 + 0x38: *out = X.erdp_lo; return 0;
    case 0x1000 + 0x3c: *out = X.erdp_hi; return 0;
    case 0xc118: *out = 0x7e800001u; return 0;
    case 0xc120: *out = 0x33313130u; return 0;
    case 0xc130: case 0xc134: *out = 0; return 0;
    default: return -1;
    }
}

/* The model's offsets for the xHC registers: operational registers are at 0x20 + their own offset, runtime at 0x1000 + 0x20, doorbells at 0x2000. xhc_write above uses the
 * same numbers; the payload's reads and stores are translated here. */
static uint64_t xoff(uint64_t off) { return off; }

/* ---- The SMMU --------------------------------------------------------------------------------------------------------------------------- */

static int smmu_read(uint64_t off, uint32_t *out)
{
    if (off == 0x20) { *out = 0x7c017e9au; return 0; }
    if (off == 0x24) { *out = 0x6000005fu; return 0; }
    if (off == 0x48) { *out = 0; return 0; }
    if (off >= 0x800 && off < 0x800 + 4u * 154u) { unsigned n = (unsigned)(off - 0x800) / 4; *out = n < 8 ? X.smmu_smr[n] : 0; return 0; }
    if (off >= 0xc00 && off < 0xc00 + 4u * 154u) { unsigned n = (unsigned)(off - 0xc00) / 4; *out = n < 8 ? X.smmu_s2cr[n] : 0; return 0; }
    if (off == 0x80000 + 3 * 0x1000 + 0x58) { *out = 0x400; return 0; }
    if (off == 0x80000 + 3 * 0x1000 + 0x60 || off == 0x80000 + 3 * 0x1000 + 0x64 || off == 0x80000 + 3 * 0x1000 + 0x68) { *out = 0x460d5d; return 0; }
    return -1;
}

/* ---- The runner's environment and the payload's hooks ------------------------------------------------------------------------------- */

static unsigned unknown_reads;
static int dev_read(uint64_t addr, uint32_t *out)
{
    int rc;
    if (addr >= U0_BASE && addr < U0_BASE + 0xfc100u) rc = xhc_read(xoff(addr - U0_BASE), out);
    else if (addr >= SMMU_BASE && addr < SMMU_BASE + 0x100000u) rc = smmu_read(addr - SMMU_BASE, out);
    else rc = -1;
    if (rc) { unknown_reads++; if (getenv("LLINK_DEBUG")) fprintf(stderr, "UNKNOWN READ %#" PRIx64 "\n", addr); }
    return rc ? 1 : 0;
}

static int smmu_store(uint32_t addr, uint32_t value, int by_runner)
{
    if (!by_runner) { violation("the payload stored to the SMMU itself"); return 1; }
    if (addr == SMMU_BASE + 0xc00 + 4 * ENTRY) {
        uint32_t cur = X.smmu_s2cr[ENTRY];
        if (value != ((cur & ~0x30000u) | 0x10000u) && value != ((cur & ~0x30000u))) violation("the runner stored a value the table does not name to S2CR");
        if (W.fault_store == addr) return 1;
        X.smmu_s2cr[ENTRY] = value;
        return 0;
    }
    violation("the runner stored to an SMMU word the table does not name");
    return 1;
}

static int env_store32(uint32_t pa, uint32_t value)
{
    emit_event(EV_STORE, pa, value, "");
    return smmu_store(pa, value, 1);
}

void pl_host_mmio_store32(uint64_t phys, uint32_t value);
void pl_host_mmio_store32(uint64_t phys, uint32_t value)
{
    emit_event(EV_DIRECT, phys, value, "");
    if (phys >= U0_BASE && phys < U0_BASE + 0xc100u) xhc_write(xoff(phys - U0_BASE), value);
    else violation("device store outside the controller's registers below the DWC3 core");
}

uint64_t pl_host_sysreg(const char *name);
uint64_t pl_host_sysreg(const char *name)
{
    if (!strcmp(name, "CurrentEL")) return 2u << 2;
    if (!strcmp(name, "cntfrq_el0")) return HZ;
    violation("system register read");
    return 0;
}

void pl_host_smc(uint64_t regs[4]);
void pl_host_smc(uint64_t regs[4])
{
    emit_event(EV_SMC, regs[0], (uint32_t)regs[1], "");
    if (regs[0] == PSCI_FEATURES_ID && regs[1] == PSCI_SYSTEM_RESET_ID) {
        regs[0] = W.psci_features ? UINT64_C(0xffffffffffffffff) : 0;
    } else if (regs[0] == PSCI_SYSTEM_RESET_ID) {
        reset_called++;
        reset_tick = now_ticks;
        if (W.reset_returns) { regs[0] = UINT64_C(0xffffffffffffffff); return; }
        longjmp(stop_jump, 2);
    } else {
        violation("an SMC the payload may not make");
    }
}

static void model_emit(const char *line) { emit_event(EV_LINE, 0, 0, line); }
static int env_read32(uint32_t pa, uint32_t *out) { return dev_read(pa, out); }
static int env_serror(void) { int p = serror_pending; serror_pending = 0; return p; }
static uint64_t env_counter(void) { now_ticks += TICK_STEP; return now_ticks; }
static int env_attr(uint32_t pa)
{
    (void)pa;
    return W.attr < 0 ? Q1N1_WTAB_ATTR_DEVICE : W.attr;
}
static struct q1n1_wtab_env wenv = {model_emit, env_read32, env_store32, env_serror, env_counter, HZ, env_attr};

static struct q1n1_payload_loaded loaded;
static struct q1n1_preload_cache *cache;
static void chain_emit(const char *line) { model_emit(line); }
static void chain_sync(uint64_t base, uint64_t bytes) { (void)base; (void)bytes; }
static uint64_t chain_call(uint64_t entry, const struct q1n1_payload_args *args, uint64_t top)
{
    struct q1n1_payload_args copy = *args;
    (void)entry; (void)top;
    if (W.no_wtab) copy.reserved[0] = 0;
    return llink_entry(&copy);
}
static int chain_guarded(int kind, uint64_t dst, uint64_t src, uint64_t size)
{
    uint32_t value = 0;
    int rc;
    if (kind != Q1N1_PAYLOAD_G_COPY32 || size != 4) { fprintf(stderr, "FAIL tripwire: the runner asked for guarded kind %d\n", kind); exit(3); }
    rc = dev_read(src, &value);
    if (!rc) *(uint32_t *)(uintptr_t)dst = value;
    return rc;
}
static struct q1n1_payload_env chain_env = {.emit = chain_emit, .sync_code = chain_sync, .call = chain_call, .guarded = chain_guarded, .counter = env_counter};

static void build_chain(void)
{
    uintptr_t frame = (uintptr_t)__builtin_frame_address(0);
    struct q1n1_payload_file *f = &loaded.file[0];
    free(cache);
    cache = aligned_alloc(4096, 8192);
    memset(cache, 0, 8192);
    memset(&loaded, 0, sizeof loaded);
    loaded.count = 1;
    cache->magic = Q1N1_CACHE_MAGIC; cache->version = 1; cache->count = 1; cache->entry_size = sizeof cache->files[0];
    memset(table_page, 0, sizeof table_page);
    memcpy(table_page, &WTAB_TABLE_SYMBOL, sizeof WTAB_TABLE_SYMBOL);
    f->base = (uint64_t)(uintptr_t)table_page;
    f->bytes = sizeof WTAB_TABLE_SYMBOL;
    f->alloc = 4096;
    f->memory_type = Q1N1_PAYLOAD_TYPE_CODE;
    q1n1_sha256((const void *)(uintptr_t)f->base, (size_t)f->bytes, f->sha256);
    loaded.code_count = 1;
    cache->files[0].base = f->base;
    cache->files[0].allocation = f->alloc;
    cache->files[0].file.size = f->bytes;
    memcpy(cache->files[0].file.sha256, f->sha256, 32);
    snprintf(cache->files[0].file.path, sizeof cache->files[0].file.path, "\\SP11\\LLINK0.BIN");
    loaded.table_base = (uint64_t)(uintptr_t)cache;
    /* A stack the payload runs on in this process, smaller than the 64 KiB of the unit's: arena 2, which lies in that stack on the unit, is then refused as SMALL_STACK and the
     * arena is the model's RAM (arena 3). */
    loaded.stack_base = (frame - 48 * 1024) & ~(uintptr_t)15;
    loaded.stack_alloc = 48 * 1024;
}

static struct q1n1_payload_result result;

static void run_payload(void)
{
    static uint8_t map[48] __attribute__((aligned(8)));
    uint32_t type = 7;
    uint64_t start = RAM_BASE, pages = RAM_BYTES / 4096;
    memset(map, 0, sizeof map);
    memcpy(map, &type, 4); memcpy(map + 8, &start, 8); memcpy(map + 24, &pages, 8);
    struct q1n1_payload_platform plat = {.fb_base = 0xe4800000, .fb_bytes = 0x1000, .map_base = (uint64_t)(uintptr_t)map, .map_size = 48,
                                         .map_stride = 48, .fb_width = 100, .fb_height = 100, .fb_stride = 100, .fb_format = 1};
    model_reset();
    build_chain();
    q1n1_wtab_attach(&wenv);
    memset(&result, 0, sizeof result);
    unknown_reads = 0;
    int jumped = setjmp(stop_jump);
    if (!jumped) q1n1_payload_run(&chain_env, &loaded, &plat, &result);
    CHECK("no_op_pointer_of_the_payload_is_refused", 1);
}

/* ---- Looking at what happened ----------------------------------------------------------------------------------------------------------- */

#pragma clang diagnostic ignored "-Wunused-function"
static int line_index(const char *prefix)
{
    for (unsigned i = 0; i < nev; i++)
        if (ev[i].kind == EV_LINE && !strncmp(ev[i].text, prefix, strlen(prefix))) return (int)i;
    return -1;
}
static unsigned lines_with(const char *prefix)
{
    unsigned n = 0;
    for (unsigned i = 0; i < nev; i++) n += ev[i].kind == EV_LINE && !strncmp(ev[i].text, prefix, strlen(prefix));
    return n;
}
static unsigned lines_containing(const char *text)
{
    unsigned n = 0;
    for (unsigned i = 0; i < nev; i++) n += ev[i].kind == EV_LINE && strstr(ev[i].text, text);
    return n;
}
static int store_index(int kind, uint64_t addr, int nth)
{
    for (unsigned i = 0; i < nev; i++)
        if (ev[i].kind == kind && ev[i].addr == addr && nth-- == 0) return (int)i;
    return -1;
}
static unsigned stores_of(int kind)
{
    unsigned n = 0;
    if (kind == EV_RAM) return ram_stores;
    for (unsigned i = 0; i < nev; i++) n += ev[i].kind == kind;
    return n;
}
static int smc_index(uint64_t id)
{
    for (unsigned i = 0; i < nev; i++) if (ev[i].kind == EV_SMC && ev[i].addr == id) return (int)i;
    return -1;
}
#define PL "PAYLOAD LLINK "
#define XOFFSET(x) (U0_BASE + (x))
static double reset_after_rs_s(void) { return rs_tick && reset_tick ? (double)(reset_tick - rs_tick) / HZ : -1.0; }
/* The audits that hold of every run. */
static void audits(const char *label)
{
    char name[96];
    snprintf(name, sizeof name, "%s.no_violation", label);
    CHECK(name, violations == 0);
    if (violations) fprintf(stderr, "    first violation: %s\n", first_violation);
    snprintf(name, sizeof name, "%s.no_unknown_read", label);
    CHECK(name, unknown_reads == 0);
    snprintf(name, sizeof name, "%s.no_line_dropped", label);
    CHECK(name, result.call[0].dropped == 0);
    snprintf(name, sizeof name, "%s.within_forty_lines", label);
    CHECK(name, result.call[0].lines <= 40);
    snprintf(name, sizeof name, "%s.at_most_one_reset_call", label);
    CHECK(name, reset_called <= 1);
    /* Every store of the xHC is preceded on the page by a NEXT line, and the first R/S by the one for RUN. */
    if (rs_stores) {
        snprintf(name, sizeof name, "%s.next_run_before_rs", label);
        CHECK(name, line_index(PL "NEXT RUN AFTER 8 S") >= 0 && line_index(PL "NEXT RUN AFTER 8 S") < store_index(EV_DIRECT, XOFFSET(0x20), 1));
        snprintf(name, sizeof name, "%s.exactly_one_rs_store", label);
        CHECK(name, rs_stores == 1);
        snprintf(name, sizeof name, "%s.the_witness_was_checked_before_rs", label);
        CHECK(name, smc_index(PSCI_FEATURES_ID) >= 0 && smc_index(PSCI_FEATURES_ID) < store_index(EV_DIRECT, XOFFSET(0x20), 1));
    }
    for (unsigned i = 0; i < nev; i++) {
        unsigned j = i;
        int halt;
        if (ev[i].kind != EV_DIRECT) continue;
        while (j && ev[j - 1].kind != EV_LINE) j--;
        halt = ev[i].addr == XOFFSET(0x20) && !(ev[i].value & (CMD_RS | CMD_HCRST));
        snprintf(name, sizeof name, "%s.next_line_before_every_store", label);
        CHECK(name, halt || (j && !strncmp(ev[j - 1].text, PL "NEXT ", strlen(PL "NEXT "))));
        if (fails) break;
    }
}

#include "test-q1n1-sp11-payload-llink-suites.inc"
