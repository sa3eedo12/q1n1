/* SPDX-License-Identifier: MIT */
/* Surface Pro 11 EL2 DWC3 CDC-ACM proxy bring-up on usb_1_ss0.
 * See sp11-cdc-proxy.h for hardware provenance and safety invariants. */
#include "sp11-cdc-proxy.h"

#if Q1N1_SP11_CDC_PROXY

#define DWC3_GSBUSCFG0 0xc100u
#define DWC3_GSBUSCFG1 0xc104u
#define DWC3_GCTL 0xc110u
#define DWC3_GUCTL1 0xc11cu
#define DWC3_GSNPSID 0xc120u
#define DWC3_GUCTL 0xc12cu
#define DWC3_GHWPARAMS0 0xc140u
#define DWC3_GUCTL2 0xc19cu
#define DWC3_GUSB2PHYCFG0 0xc200u
#define DWC3_GUSB3PIPECTL0 0xc2c0u
#define DWC3_GFLADJ 0xc630u
#define DWC3_DCFG 0xc700u
#define DWC3_DSTS 0xc70cu
#define DWC3_GCTL_PRTCAP_MASK (3u << 12)
#define DWC3_GCTL_PRTCAP_HOST 1u
#define DWC3_GCTL_PRTCAP_DEVICE 2u
#define QSCRATCH_HS_PHY_CTRL 0x10u
#define QSCRATCH_SS_PHY_CTRL 0x30u

static void log_line(struct sp11_cdc *c, const char *s)
{
    if (c->ops.log) c->ops.log(c->ops.ctx, s);
}

static int fail(struct sp11_cdc *c, int err, int step, uint32_t detail)
{
    c->last_error = err;
    c->fail_step = step;
    c->fail_detail = detail;
    return err;
}

static int rd32(struct sp11_cdc *c, uint64_t addr, uint32_t *out, int step)
{
    if (c->ops.rd32(c->ops.ctx, addr, out))
        return fail(c, SP11_CDC_ERR_FAULT, step, (uint32_t)addr);
    return SP11_CDC_OK;
}

static int wr32(struct sp11_cdc *c, uint64_t addr, uint32_t val, int step)
{
    if (c->ops.wr32(c->ops.ctx, addr, val))
        return fail(c, SP11_CDC_ERR_FAULT, step, (uint32_t)addr);
    return SP11_CDC_OK;
}

static size_t cdc_io_read(void *ctx, uint8_t *buf, size_t count)
{
    struct sp11_cdc *c = ctx;
    return qdwc3_read(&c->dev, 0, buf, count);
}

static size_t cdc_io_write(void *ctx, const uint8_t *buf, size_t count)
{
    struct sp11_cdc *c = ctx;
    return qdwc3_write(&c->dev, 0, buf, count);
}

static int cdc_io_ready(void *ctx)
{
    struct sp11_cdc *c = ctx;
    return !qdwc3_link_down(&c->dev) && qdwc3_ready(&c->dev, 0);
}

static void cdc_io_poll(void *ctx)
{
    struct sp11_cdc *c = ctx;
    qdwc3_poll(&c->dev);

    /* Drain pipe 1 (secondary CDC console port) and greet once on DTR. */
    uint8_t discard[64];
    qdwc3_read(&c->dev, 1, discard, sizeof(discard));
    int ready1 = qdwc3_ready(&c->dev, 1);
    if (ready1 && !c->console_ready) {
        static const uint8_t banner[] = "q1n1 SP11 EL2: proxy is on the first CDC port.\r\n";
        qdwc3_write(&c->dev, 1, banner, sizeof(banner) - 1);
    }
    c->console_ready = (uint32_t)ready1;

    uint64_t now = c->ops.now_ticks(c->ops.ctx);
    uint64_t freq = c->ops.hz(c->ops.ctx);
    if (q1n1_proxy_stats.requests > c->seen_requests) {
        c->seen_requests = q1n1_proxy_stats.requests;
        c->last_req_ticks = now;
    }
    if (c->ops.on_status && freq && now - c->last_status_ticks >= freq) {
        c->last_status_ticks = now;
        c->ops.on_status(c->ops.ctx, c);
    }
}

int sp11_cdc_timed_out(const struct sp11_cdc *c)
{
    if (!c || !c->ops.now_ticks || !c->ops.hz) return 0;
    uint64_t freq = c->ops.hz(c->ops.ctx);
    if (!freq) return 0;
    uint64_t now = c->ops.now_ticks(c->ops.ctx);
    if (!c->seen_requests)
        return (now - c->start_ticks) >= c->connect_timeout_s * freq;
    return (now - c->last_req_ticks) >= c->idle_timeout_s * freq;
}

uint64_t sp11_cdc_remaining_s(const struct sp11_cdc *c)
{
    if (!c || !c->ops.now_ticks || !c->ops.hz) return 0;
    uint64_t freq = c->ops.hz(c->ops.ctx);
    if (!freq) return 0;
    uint64_t now = c->ops.now_ticks(c->ops.ctx);
    uint64_t limit = (c->seen_requests ? c->idle_timeout_s : c->connect_timeout_s) * freq;
    uint64_t elapsed = now - (c->seen_requests ? c->last_req_ticks : c->start_ticks);
    return elapsed >= limit ? 0 : (limit - elapsed) / freq;
}

static int cdc_io_abort(void *ctx)
{
    return sp11_cdc_timed_out((const struct sp11_cdc *)ctx);
}

void sp11_cdc_stop(struct sp11_cdc *c)
{
    if (!c) return;
    if (c->dwc3_active) {
        qdwc3_stop(&c->dev);
        c->dwc3_active = 0;
    }
    if (c->gctl_switched && c->ops.wr32) {
        c->ops.wr32(c->ops.ctx, c->qscratch_base + QSCRATCH_HS_PHY_CTRL, c->saved_qs_hs);
        c->ops.wr32(c->ops.ctx, c->qscratch_base + QSCRATCH_SS_PHY_CTRL, c->saved_qs_ss);
        c->ops.wr32(c->ops.ctx, c->dwc3_base + DWC3_GCTL, c->saved.gctl);
        c->gctl_switched = 0;
    }
    if (c->smmu_bypassed && c->ops.wr32) {
        uint32_t dummy = 0;
        c->ops.wr32(c->ops.ctx, c->smmu_base + SP11_CDC_S2CR3_OFF, c->saved_s2cr3);
        if (c->ops.rd32) c->ops.rd32(c->ops.ctx, c->smmu_base + SP11_CDC_S2CR3_OFF, &dummy);
        c->smmu_bypassed = 0;
    }
}

int sp11_cdc_start(struct sp11_cdc *c, const struct sp11_cdc_ops *ops,
                   uintptr_t dwc3_base, uintptr_t qscratch_base, uintptr_t smmu_base,
                   uint8_t *arena, uint64_t arena_size)
{
    if (!c || !ops || !ops->rd32 || !ops->wr32 || !ops->now_ticks || !ops->hz || !ops->delay_us)
        return SP11_CDC_ERR_ARG;

    for (size_t i = 0; i < sizeof(*c); i++) ((uint8_t *)c)[i] = 0;
    c->ops = *ops;
    c->dwc3_base = dwc3_base;
    c->qscratch_base = qscratch_base;
    c->smmu_base = smmu_base;
    c->connect_timeout_s = SP11_CDC_CONNECT_TIMEOUT_S;
    c->idle_timeout_s = SP11_CDC_IDLE_TIMEOUT_S;

    /* Strict hardware target gate: only usb_1_ss0 (bottom port, Mac cable).
     * Never touch usb_1_ss1 (0x0a800000, top port, boot stick) or SMR[4]/S2CR[4]. */
    if (dwc3_base != SP11_CDC_DWC3_BASE || qscratch_base != SP11_CDC_QSCRATCH_BASE ||
        smmu_base != SP11_CDC_SMMU_BASE)
        return fail(c, SP11_CDC_ERR_BAD_BASE, 1, (uint32_t)dwc3_base);

    /* Identity DMA arena must be page-aligned and wholly below 4 GiB (matching
     * the 32-bit-safe allocation discipline used across q1n1). */
    uint64_t arena_addr = (uint64_t)(uintptr_t)arena;
    if (!arena || arena_size < QDWC3_ARENA_SIZE || (arena_addr & 0xfffu))
        return fail(c, SP11_CDC_ERR_ARENA, 2, (uint32_t)arena_size);
#if !defined(Q1N1_CDC_HOST_TEST)
    if (arena_addr > UINT64_C(0x100000000) - arena_size)
        return fail(c, SP11_CDC_ERR_ARENA, 2, (uint32_t)(arena_addr >> 32));
#endif

    if (c->ops.is_device_mapped) {
        log_line(c, "NEXT CHECK MMU DEVICE ATTRS (U0/QSCRATCH/SMMU)");
        static const uint64_t check_addrs[4] = {
            SP11_CDC_DWC3_BASE, SP11_CDC_DWC3_BASE + 0xc000u,
            SP11_CDC_QSCRATCH_BASE, SP11_CDC_SMMU_BASE,
        };
        for (unsigned i = 0; i < 4; i++) {
            if (!c->ops.is_device_mapped(c->ops.ctx, check_addrs[i]))
                return fail(c, SP11_CDC_ERR_ATTR, 3, (uint32_t)check_addrs[i]);
        }
    }

    log_line(c, "NEXT READ U0 ID/CAPS/DWC3");
    uint32_t gsnpsid = 0;
    if (rd32(c, dwc3_base + 0x00u, &c->initial_cap0, 4) ||
        rd32(c, dwc3_base + 0x04u, &c->initial_hcs1, 4) ||
        rd32(c, dwc3_base + DWC3_GSNPSID, &gsnpsid, 4) ||
        rd32(c, dwc3_base + DWC3_GCTL, &c->initial_gctl, 4) ||
        rd32(c, dwc3_base + DWC3_GHWPARAMS0, &c->initial_hw0, 4))
        return c->last_error;

    if (gsnpsid != SP11_CDC_EXPECT_GSNPSID)
        return fail(c, SP11_CDC_ERR_IDENTITY, 5, gsnpsid);
    if ((c->initial_cap0 & 0xffu) != SP11_CDC_EXPECT_CAPLEN ||
        (c->initial_cap0 >> 16) != SP11_CDC_EXPECT_HCIVER)
        return fail(c, SP11_CDC_ERR_IDENTITY, 6, c->initial_cap0);
    if ((c->initial_hcs1 >> 24) != SP11_CDC_EXPECT_PORTS)
        return fail(c, SP11_CDC_ERR_IDENTITY, 7, c->initial_hcs1);

    /* GHWPARAMS0[2:0]: 0 = device-only, 1 = host-only, 2 = DRD (Linux dwc3/core.h). */
    uint32_t hw_mode = c->initial_hw0 & 7u;
    uint32_t prtcap = (c->initial_gctl >> 12) & 3u;
    if ((hw_mode != 0u && hw_mode != 2u) ||
        (prtcap != DWC3_GCTL_PRTCAP_HOST && prtcap != DWC3_GCTL_PRTCAP_DEVICE))
        return fail(c, SP11_CDC_ERR_MODE, 8, (prtcap << 16) | hw_mode);

    /* Ensure xHCI is halted before switching DWC3 role or touching SMMU. */
    if (rd32(c, dwc3_base + SP11_CDC_EXPECT_CAPLEN + 0x00u, &c->initial_usbcmd, 9) ||
        rd32(c, dwc3_base + SP11_CDC_EXPECT_CAPLEN + 0x04u, &c->initial_usbsts, 9))
        return c->last_error;
    if ((c->initial_usbcmd & 1u) || !(c->initial_usbsts & 1u)) {
        log_line(c, "NEXT HALT U0 XHCI");
        if (wr32(c, dwc3_base + SP11_CDC_EXPECT_CAPLEN + 0x00u, c->initial_usbcmd & ~1u, 10))
            return c->last_error;
        uint32_t sts = 0;
        unsigned n;
        for (n = 0; n < 1000; n++) {
            if (rd32(c, dwc3_base + SP11_CDC_EXPECT_CAPLEN + 0x04u, &sts, 10))
                return c->last_error;
            if (sts & 1u) break;
            c->ops.delay_us(c->ops.ctx, 100);
        }
        if (!(sts & 1u)) return fail(c, SP11_CDC_ERR_HALT, 10, sts);
    }

    log_line(c, "NEXT READ SMMU SMR3/S2CR3");
    uint32_t smr3 = 0, s2cr3 = 0;
    if (rd32(c, smmu_base + SP11_CDC_SMR3_OFF, &smr3, 11) ||
        rd32(c, smmu_base + SP11_CDC_S2CR3_OFF, &s2cr3, 11))
        return c->last_error;
    if (smr3 != SP11_CDC_EXPECT_SMR3)
        return fail(c, SP11_CDC_ERR_SMR, 11, smr3);
    if (s2cr3 != SP11_CDC_EXPECT_S2CR3)
        return fail(c, SP11_CDC_ERR_S2CR, 12, s2cr3);
    c->saved_s2cr3 = s2cr3;

    log_line(c, "NEXT WRITE SMMU S2CR3=0X10003 (BYPASS)");
    if (wr32(c, smmu_base + SP11_CDC_S2CR3_OFF, SP11_CDC_BYPASS_S2CR3, 13))
        return c->last_error;
    uint32_t readback = 0;
    if (rd32(c, smmu_base + SP11_CDC_S2CR3_OFF, &readback, 13))
        return c->last_error;
    if (readback != SP11_CDC_BYPASS_S2CR3) {
        c->ops.wr32(c->ops.ctx, smmu_base + SP11_CDC_S2CR3_OFF, c->saved_s2cr3);
        return fail(c, SP11_CDC_ERR_SMMU_VERIFY, 13, readback);
    }
    c->smmu_bypassed = 1;

    log_line(c, "NEXT READ QSCRATCH + DWC3 SAVED REGS");
    if (rd32(c, dwc3_base + DWC3_GSBUSCFG0, &c->saved.gsbuscfg0, 14) ||
        rd32(c, dwc3_base + DWC3_GSBUSCFG1, &c->saved.gsbuscfg1, 14) ||
        rd32(c, dwc3_base + DWC3_GUCTL, &c->saved.guctl, 14) ||
        rd32(c, dwc3_base + DWC3_GUCTL1, &c->saved.guctl1, 14) ||
        rd32(c, dwc3_base + DWC3_GUCTL2, &c->saved.guctl2, 14) ||
        rd32(c, dwc3_base + DWC3_GUSB2PHYCFG0, &c->saved.gusb2phycfg, 14) ||
        rd32(c, dwc3_base + DWC3_GUSB3PIPECTL0, &c->saved.gusb3pipectl, 14) ||
        rd32(c, dwc3_base + DWC3_GFLADJ, &c->saved.gfladj, 14) ||
        rd32(c, dwc3_base + DWC3_DCFG, &c->saved.dcfg, 14) ||
        rd32(c, qscratch_base + QSCRATCH_HS_PHY_CTRL, &c->saved_qs_hs, 14) ||
        rd32(c, qscratch_base + QSCRATCH_SS_PHY_CTRL, &c->saved_qs_ss, 14)) {
        int err = c->last_error;
        sp11_cdc_stop(c);
        return err;
    }
    c->saved.gctl = c->initial_gctl;
    c->saved.gsnpsid = gsnpsid;

    log_line(c, "NEXT GCTL PRTCAPDIR=2 (DEVICE)");
    uint32_t dev_gctl = (c->saved.gctl & ~DWC3_GCTL_PRTCAP_MASK) | (DWC3_GCTL_PRTCAP_DEVICE << 12);
    if (wr32(c, dwc3_base + DWC3_GCTL, dev_gctl, 15)) {
        int err = c->last_error;
        sp11_cdc_stop(c);
        return err;
    }
    c->gctl_switched = 1;
    c->ops.delay_us(c->ops.ctx, 50000);

    log_line(c, "NEXT QDWC3 TAKEOVER (DCTL CSFTRST + RUN)");
    int rc = qdwc3_takeover(&c->dev, dwc3_base, qscratch_base, &c->saved, arena, arena_size);
    if (rc) {
        uint32_t step_detail = (uint32_t)((-rc & 0xffu) | ((c->dev.stats.init_step & 0xffu) << 8));
        c->dwc3_active = 1;
        sp11_cdc_stop(c);
        return fail(c, SP11_CDC_ERR_TAKEOVER, 16, step_detail);
    }
    c->dwc3_active = 1;

    uint64_t now = c->ops.now_ticks(c->ops.ctx);
    c->start_ticks = now;
    c->last_req_ticks = now;
    c->last_status_ticks = now;
    c->seen_requests = q1n1_proxy_stats.requests;

    c->io = (struct q1n1_io){
        .read = cdc_io_read,
        .write = cdc_io_write,
        .poll = cdc_io_poll,
        .ready = cdc_io_ready,
        .abort = cdc_io_abort,
        .ctx = c,
    };
    return SP11_CDC_OK;
}

const char *sp11_cdc_error_name(int err)
{
    switch (err) {
    case SP11_CDC_OK: return "OK";
    case SP11_CDC_ERR_ARG: return "ARG";
    case SP11_CDC_ERR_BAD_BASE: return "BAD_BASE";
    case SP11_CDC_ERR_ARENA: return "ARENA";
    case SP11_CDC_ERR_ATTR: return "MMU_ATTR";
    case SP11_CDC_ERR_FAULT: return "MMIO_FAULT";
    case SP11_CDC_ERR_IDENTITY: return "IDENTITY";
    case SP11_CDC_ERR_MODE: return "MODE";
    case SP11_CDC_ERR_HALT: return "XHCI_HALT";
    case SP11_CDC_ERR_SMR: return "SMMU_SMR3";
    case SP11_CDC_ERR_S2CR: return "SMMU_S2CR3";
    case SP11_CDC_ERR_SMMU_VERIFY: return "SMMU_VERIFY";
    case SP11_CDC_ERR_TAKEOVER: return "TAKEOVER";
    default: return "UNKNOWN";
    }
}

const char *sp11_cdc_link_state_name(uint32_t link_state)
{
    switch (link_state & 0xfu) {
    case 0: return "ON/U0";
    case 1: return "L1/U1";
    case 2: return "L2/U2";
    case 3: return "SUSP/U3";
    case 4: return "DISCONN";
    case 5: return "RXDET";
    case 6: return "INACT";
    case 7: return "POLL";
    case 8: return "RECOV";
    case 9: return "HRESET";
    case 10: return "CMPLY";
    case 11: return "LPBK";
    case 14: return "RESET";
    case 15: return "RESUME";
    default: return "?";
    }
}

/* ---- EL2 payload launch service (struct q1n1_payload_args ABI v1) ---- */

#define CDC_ADDR_LIMIT (UINT64_C(1) << 48)
#define CDC_GUARD_WORDS 2u
#define CDC_GUARD_PATTERN UINT64_C(0x5afe5afe5afe5afe)

static struct sp11_cdc_launch_env launch_env;
static struct sp11_cdc_launch_state launch_state;
static char launch_log[SP11_CDC_LOG_BYTES];
static uint64_t launch_stack_base, launch_stack_size, launch_flags;

static int cdc_in_font(char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == ' ' || c == ':' || c == '-' || c == '.' ||
           c == '/' || c == '=' || c == '?' || c == '(' || c == ')' || c == '_';
}

static void cdc_op_puts(const char *line)
{
    char text[Q1N1_PAYLOAD_LINE_MAX + 1];
    unsigned n = 0;
    if (!line) return;
    while (line[n] && n < Q1N1_PAYLOAD_LINE_MAX) {
        char c = line[n];
        if (c >= 'a' && c <= 'z') c = (char)(c - 32);
        text[n++] = cdc_in_font(c) ? c : '_';
    }
    text[n] = 0;
    /* Reserve 2 bytes for trailing '\n' and NUL terminator. */
    if (launch_state.log_len + n + 2 <= SP11_CDC_LOG_BYTES) {
        for (unsigned i = 0; i < n; i++) launch_log[launch_state.log_len++] = text[i];
        launch_log[launch_state.log_len++] = '\n';
        launch_log[launch_state.log_len] = 0;
        launch_state.lines++;
    } else {
        launch_state.dropped++;
    }
    if (!(launch_flags & SP11_CDC_LAUNCH_QUIET_FB) && launch_env.cdc && launch_env.cdc->ops.log)
        launch_env.cdc->ops.log(launch_env.cdc->ops.ctx, text);
}

static uint32_t cdc_op_hex(char *dst, uint32_t cap, uint64_t value)
{
    char digits[16];
    unsigned n = 0;
    uint32_t len = 0;
    do { digits[n++] = "0123456789ABCDEF"[value & 15u]; value >>= 4; } while (value);
    if (!cap) return 0;
    if (len + 1 < cap) dst[len++] = '0';
    if (len + 1 < cap) dst[len++] = 'X';
    while (n && len + 1 < cap) dst[len++] = digits[--n];
    dst[len] = 0;
    return len;
}

static int32_t cdc_op_load32(uint64_t addr, uint32_t *out)
{
    uint64_t where = (uint64_t)(uintptr_t)out;
    if (!out) { launch_state.refused++; return Q1N1_PAYLOAD_LOAD_E_PARAM; }
    if ((addr & 3u) || (where & 3u)) { launch_state.refused++; return Q1N1_PAYLOAD_LOAD_E_ALIGN; }
#if !defined(Q1N1_CDC_HOST_TEST)
    if (addr > CDC_ADDR_LIMIT - 4u) { launch_state.refused++; return Q1N1_PAYLOAD_LOAD_E_RANGE; }
#else
    if (addr > UINT64_MAX - 4u) { launch_state.refused++; return Q1N1_PAYLOAD_LOAD_E_RANGE; }
#endif
    if (launch_stack_size < 4u || where < launch_stack_base || where - launch_stack_base > launch_stack_size - 4u) {
        launch_state.refused++;
        return Q1N1_PAYLOAD_LOAD_E_OUT;
    }
    if (launch_state.loads >= Q1N1_PAYLOAD_LOADS_MAX) {
        launch_state.refused++;
        return Q1N1_PAYLOAD_LOAD_E_BUDGET;
    }
    launch_state.loads++;
    uint32_t val = 0;
    if (!launch_env.cdc || !launch_env.cdc->ops.rd32 ||
        launch_env.cdc->ops.rd32(launch_env.cdc->ops.ctx, addr, &val)) {
        launch_state.faults++;
        return Q1N1_PAYLOAD_LOAD_E_FAULT;
    }
    *out = val;
    return Q1N1_PAYLOAD_LOAD_OK;
}

static uint64_t cdc_op_counter(void)
{
    if (!launch_env.cdc || !launch_env.cdc->ops.now_ticks) return 0;
    return launch_env.cdc->ops.now_ticks(launch_env.cdc->ops.ctx);
}

void sp11_cdc_launch_init(const struct sp11_cdc_launch_env *env)
{
    for (size_t i = 0; i < sizeof(launch_env); i++) ((uint8_t *)&launch_env)[i] = 0;
    for (size_t i = 0; i < sizeof(launch_state); i++) ((uint8_t *)&launch_state)[i] = 0;
    launch_log[0] = 0;
    if (env) launch_env = *env;
    launch_state.magic = SP11_CDC_LAUNCH_STATE_MAGIC;
    launch_state.version = SP11_CDC_LAUNCH_VERSION;
    launch_state.size = sizeof(launch_state);
    launch_state.log_base = (uint64_t)(uintptr_t)launch_log;
    launch_state.log_size = SP11_CDC_LOG_BYTES;
    launch_state.ops_puts = (uint64_t)(uintptr_t)cdc_op_puts;
    launch_state.ops_hex = (uint64_t)(uintptr_t)cdc_op_hex;
    launch_state.ops_load32 = (uint64_t)(uintptr_t)cdc_op_load32;
    launch_state.ops_counter = (uint64_t)(uintptr_t)cdc_op_counter;
}

const struct sp11_cdc_launch_state *sp11_cdc_launch_state(void)
{
    return &launch_state;
}

static int cdc_ranges_overlap(uint64_t a, uint64_t an, uint64_t b, uint64_t bn)
{
    if (an > UINT64_MAX - a || bn > UINT64_MAX - b) return 1;
    return an && bn && a < b + bn && b < a + an;
}

uint64_t sp11_cdc_launch_call(uint64_t args_pa, uint64_t flags)
{
    if (!launch_env.cdc || !launch_env.call || !launch_env.stage_base || !launch_env.stage_size)
        return Q1N1_PAYLOAD_RET_BAD_ARGS;
    if (!args_pa || (args_pa & 7u)) return Q1N1_PAYLOAD_RET_BAD_ARGS;
#if !defined(Q1N1_CDC_HOST_TEST)
    if (args_pa > CDC_ADDR_LIMIT - sizeof(struct q1n1_payload_args)) return Q1N1_PAYLOAD_RET_BAD_ARGS;
#endif
    if (flags & ~(uint64_t)(SP11_CDC_LAUNCH_QUIET_FB | SP11_CDC_LAUNCH_APPEND_LOG))
        return Q1N1_PAYLOAD_RET_BAD_ARGS;

    struct q1n1_payload_args *args = (struct q1n1_payload_args *)(uintptr_t)args_pa;
    if (args->magic != Q1N1_PAYLOAD_ABI_MAGIC || args->version != Q1N1_PAYLOAD_ABI_VERSION ||
        args->size != sizeof(struct q1n1_payload_args))
        return Q1N1_PAYLOAD_RET_BAD_ARGS;

    /* Payload entry must be page-aligned and wholly inside the declared EFI_LOADER_CODE stage. */
    uint64_t pbase = args->payload_base, psize = args->payload_size;
    if (!pbase || (pbase & 0xfffu) || !psize || psize > UINT64_MAX - pbase ||
        pbase < launch_env.stage_base || pbase - launch_env.stage_base > launch_env.stage_size ||
        psize > launch_env.stage_size - (pbase - launch_env.stage_base))
        return Q1N1_PAYLOAD_RET_BAD_ARGS;

    uint64_t sbase = args->stack_base, ssize = args->stack_size;
    if (!sbase || (sbase & 15u) || ssize < SP11_CDC_MIN_STACK_BYTES || ssize > UINT64_MAX - sbase)
        return Q1N1_PAYLOAD_RET_BAD_ARGS;
#if !defined(Q1N1_CDC_HOST_TEST)
    if (sbase + ssize > CDC_ADDR_LIMIT) return Q1N1_PAYLOAD_RET_BAD_ARGS;
#endif
    if (cdc_ranges_overlap(pbase, psize, sbase, ssize)) return Q1N1_PAYLOAD_RET_BAD_ARGS;

    /* Bind the target-side ops table and reset per-call telemetry. */
    args->ops.puts = cdc_op_puts;
    args->ops.hex = cdc_op_hex;
    args->ops.load32 = cdc_op_load32;
    args->ops.counter = cdc_op_counter;

    if (!(flags & SP11_CDC_LAUNCH_APPEND_LOG)) {
        launch_state.log_len = 0;
        launch_log[0] = 0;
    }
    launch_state.lines = launch_state.dropped = 0;
    launch_state.loads = launch_state.faults = launch_state.refused = 0;
    launch_state.stack_ok = 0;
    launch_state.last_entry = pbase;
    launch_stack_base = sbase;
    launch_stack_size = ssize;
    launch_flags = flags;

    volatile uint64_t *guard = (volatile uint64_t *)(uintptr_t)sbase;
    for (unsigned i = 0; i < CDC_GUARD_WORDS; i++) guard[i] = CDC_GUARD_PATTERN;
    if (launch_env.sync_code) launch_env.sync_code(pbase, psize);

    uint64_t ret = launch_env.call(pbase, args, sbase + ssize);

    uint64_t intact = 1;
    for (unsigned i = 0; i < CDC_GUARD_WORDS; i++) intact &= (guard[i] == CDC_GUARD_PATTERN);
    launch_state.stack_ok = intact;
    launch_state.last_return = ret;
    launch_state.calls++;
    launch_stack_base = launch_stack_size = 0;

    /* Refresh idle watchdog so a long monitor run (e.g. 110 s box) does not expire immediately on return. */
    if (launch_env.cdc->ops.now_ticks)
        launch_env.cdc->last_req_ticks = launch_env.cdc->ops.now_ticks(launch_env.cdc->ops.ctx);
    return ret;
}

#endif /* Q1N1_SP11_CDC_PROXY */
