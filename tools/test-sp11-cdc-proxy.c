/* SPDX-License-Identifier: MIT */
/* Host ASan/UBSan register model & end-to-end proxy test for Surface Pro 11
 * direct USB-C DWC3 CDC-ACM EL2 proxy (sp11-cdc-proxy.c + qcom-dwc3.c + q1n1-proxy.c). */
#include <assert.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../platform/uefi/sp11-cdc-proxy.h"

#define BASE SP11_CDC_DWC3_BASE
#define QS SP11_CDC_QSCRATCH_BASE
#define SMMU SP11_CDC_SMMU_BASE

static uint32_t u0_regs[0x10000 / 4];
static uint32_t qs_regs[0x100 / 4];
static uint32_t smmu_regs[0x1000 / 4];
static uint64_t trb_addr[10];
static uint32_t ev_wp;
static int block_device_attr = 0;
static int block_s2cr_write = 0;
static int block_xhci_halt = 0;
static int block_csftrst = 0;
static int u0_writes, smmu_writes, u1_touches;
static uint64_t fake_ticks;
static const uint64_t FAKE_HZ = 19200000ULL;
static int reboot_called;
static jmp_buf reboot_jmp;
static struct sp11_cdc *active_cdc;
static uint32_t target_mem[64];

static void reset_hw(void)
{
    memset(u0_regs, 0, sizeof(u0_regs));
    memset(qs_regs, 0, sizeof(qs_regs));
    memset(smmu_regs, 0, sizeof(smmu_regs));
    memset(trb_addr, 0, sizeof(trb_addr));
    ev_wp = 0;
    block_device_attr = block_s2cr_write = block_xhci_halt = block_csftrst = 0;
    u0_writes = smmu_writes = u1_touches = 0;
    fake_ticks = 1000 * FAKE_HZ;
    reboot_called = 0;
    memset(&q1n1_proxy_stats, 0, sizeof(q1n1_proxy_stats));
    memset(&q1n1_serror, 0, sizeof(q1n1_serror));
    q1n1_serror.magic = Q1N1_SERROR_MAGIC;

    /* Exact Boot 38 / Boot 39 / S0 OBSERVED SP11 usb_1_ss0 + apps_smmu state. */
    u0_regs[0x0000 / 4] = 0x01100020u; /* HCIVER=0x0110, CAPLENGTH=0x20 */
    u0_regs[0x0004 / 4] = 0x02000340u; /* MaxPorts=2, MaxSlots=64 */
    u0_regs[0x0020 / 4] = 0x00000000u; /* USBCMD=0 (halted) */
    u0_regs[0x0024 / 4] = 0x00000011u; /* USBSTS=HCH|PCD */
    u0_regs[0xc100 / 4] = 0x2222000eu; /* GSBUSCFG0 */
    u0_regs[0xc104 / 4] = 0x00007e00u; /* GSBUSCFG1 */
    u0_regs[0xc110 / 4] = 0x00101005u; /* GCTL: PRTCAPDIR=1 (host) */
    u0_regs[0xc11c / 4] = 0x81601808u; /* GUCTL1 */
    u0_regs[0xc120 / 4] = 0x33313130u; /* GSNPSID */
    u0_regs[0xc12c / 4] = 0x0d014802u; /* GUCTL */
    u0_regs[0xc140 / 4] = 0x2020c002u; /* GHWPARAMS0: MODE=2 (DRD) */
    u0_regs[0xc200 / 4] = 0x00102400u; /* GUSB2PHYCFG0 */
    u0_regs[0xc2c0 / 4] = 0x0b081402u; /* GUSB3PIPECTL0 */
    u0_regs[0xc630 / 4] = 0x8c80c8a0u; /* GFLADJ */
    u0_regs[0xc700 / 4] = 0x00480804u; /* DCFG */
    u0_regs[0xc70c / 4] = (1u << 22);  /* DSTS: DEVCTRLHLT */
    qs_regs[0x0010 / 4] = 0x10000000u; /* HS_PHY_CTRL (S0 observed) */
    qs_regs[0x0030 / 4] = 0x00000000u; /* SS_PHY_CTRL (S0 observed) */
    smmu_regs[SP11_CDC_SMR3_OFF / 4] = SP11_CDC_EXPECT_SMR3;
    smmu_regs[SP11_CDC_S2CR3_OFF / 4] = SP11_CDC_EXPECT_S2CR3;
    smmu_regs[0x0810 / 4] = 0x80001460u; /* SMR[4] = usb_1_ss1 (must never be touched!) */
    smmu_regs[0x0c10 / 4] = 0x00000003u; /* S2CR[4] = usb_1_ss1 (must never be touched!) */
}

uint32_t qdwc3_rd(uintptr_t a)
{
    if (a >= 0x0a800000u && a < 0x0a900000u) { u1_touches++; assert(0 && "touched usb_1_ss1"); }
    if (a >= QS && a < QS + 0x100) return qs_regs[(a - QS) / 4];
    if (a >= SMMU && a < SMMU + 0x1000) return smmu_regs[(a - SMMU) / 4];
    assert(a >= BASE && a < BASE + 0x10000 && !(a & 3));
    return u0_regs[(a - BASE) / 4];
}

void qdwc3_wr(uintptr_t a, uint32_t v)
{
    if (a >= 0x0a800000u && a < 0x0a900000u) { u1_touches++; assert(0 && "wrote usb_1_ss1"); }
    if (a >= QS && a < QS + 0x100) { u0_writes++; qs_regs[(a - QS) / 4] = v; return; }
    if (a >= SMMU && a < SMMU + 0x1000) {
        assert(a != SMMU + 0x0810u && a != SMMU + 0x0c10u); /* never touch SMR4/S2CR4 */
        smmu_writes++;
        if (a == SMMU + SP11_CDC_S2CR3_OFF && block_s2cr_write) return;
        smmu_regs[(a - SMMU) / 4] = v;
        return;
    }
    assert(a >= BASE && a < BASE + 0x10000 && !(a & 3));
    u0_writes++;
    uint32_t off = (uint32_t)(a - BASE);
    if (off == 0x0020u) {
        u0_regs[off / 4] = v;
        if (!(v & 1u) && !block_xhci_halt) u0_regs[0x0024 / 4] |= 1u;
        return;
    }
    if (off == 0xc40cu) {
        assert(v <= u0_regs[0xc40c / 4]);
        u0_regs[0xc40c / 4] -= v;
        return;
    }
    u0_regs[off / 4] = v;
    if (off == 0xc704u) {
        if (v & (1u << 30)) {
            if (!block_csftrst) u0_regs[off / 4] &= ~(1u << 30);
        }
        u0_regs[0xc70c / 4] = (u0_regs[0xc70c / 4] & ~(1u << 22)) | ((v >> 31) ? 0u : (1u << 22));
    }
    if (off >= 0xc80cu && off < 0xc80cu + 16u * 10u && !((off - 0xc80cu) % 16u)) {
        unsigned ep = (off - 0xc80cu) / 16u, cmd = v & 0xffu;
        if (cmd == 0x06u) {
            trb_addr[ep] = ((uint64_t)u0_regs[(0xc808u + ep * 16u) / 4] << 32) |
                           u0_regs[(0xc804u + ep * 16u) / 4];
        }
        u0_regs[off / 4] = (v & ~(1u << 10)) | (cmd == 0x06u ? (ep + 1u) << 16 : 0u);
    }
}

void qdwc3_delay_us(uint64_t us) { fake_ticks += us * (FAKE_HZ / 1000000ULL); }

static int ops_rd32(void *ctx, uint64_t addr, uint32_t *out) { (void)ctx; *out = qdwc3_rd((uintptr_t)addr); return 0; }
static int ops_wr32(void *ctx, uint64_t addr, uint32_t val) { (void)ctx; qdwc3_wr((uintptr_t)addr, val); return 0; }
static int ops_attr(void *ctx, uint64_t addr) { (void)ctx; (void)addr; return !block_device_attr; }
static uint64_t ops_ticks(void *ctx) { (void)ctx; return fake_ticks; }
static uint64_t ops_hz(void *ctx) { (void)ctx; return FAKE_HZ; }
static void ops_delay(void *ctx, uint64_t us) { (void)ctx; qdwc3_delay_us(us); }
static int ops_log_calls;
static void ops_log(void *ctx, const char *line) { (void)ctx; (void)line; ops_log_calls++; }

static const struct sp11_cdc_ops test_ops = {
    .ctx = NULL, .rd32 = ops_rd32, .wr32 = ops_wr32, .is_device_mapped = ops_attr,
    .now_ticks = ops_ticks, .hz = ops_hz, .delay_us = ops_delay, .log = ops_log, .on_status = NULL,
};

static uint64_t sync_called_base, sync_called_bytes;
static void fake_sync_code(uint64_t base, uint64_t bytes)
{
    sync_called_base = base;
    sync_called_bytes = bytes;
}

static int fake_payload_mode;
static uint64_t fake_payload_call(uint64_t entry, const void *raw_args, uint64_t stack_top)
{
    (void)entry;
    const struct q1n1_payload_args *a = (const struct q1n1_payload_args *)raw_args;
    assert(stack_top == a->stack_base + a->stack_size);
    assert(a->ops.puts && a->ops.hex && a->ops.load32 && a->ops.counter);

    if (fake_payload_mode == 0) {
        char buf[32];
        uint32_t hlen = a->ops.hex(buf, sizeof(buf), 0x1a2b);
        assert(hlen == 6 && strcmp(buf, "0X1A2B") == 0);
        assert(a->ops.hex(buf, sizeof(buf), 0) == 3 && strcmp(buf, "0X0") == 0);
        assert(a->ops.hex(buf, 4, 0x1234) == 3 && strcmp(buf, "0X1") == 0);
        a->ops.puts("hello sp11! test=0x1a2b");
        assert(a->ops.counter() == fake_ticks);
        /* Valid load32 into payload stack. */
        uint32_t *slot = (uint32_t *)(uintptr_t)(a->stack_base + 128);
        *slot = 0;
        assert(a->ops.load32(BASE + 0xc120u, slot) == Q1N1_PAYLOAD_LOAD_OK);
        assert(*slot == 0x33313130u);
        /* Negative load32 checks: NULL, misaligned, outside stack. */
        uint32_t outside = 0;
        assert(a->ops.load32(BASE, NULL) == Q1N1_PAYLOAD_LOAD_E_PARAM);
        assert(a->ops.load32(BASE + 1, slot) == Q1N1_PAYLOAD_LOAD_E_ALIGN);
        assert(a->ops.load32(BASE, &outside) == Q1N1_PAYLOAD_LOAD_E_OUT);
        /* Simulate a 110 s monitor run before returning. */
        fake_ticks += 110ULL * FAKE_HZ;
        return 0x55aaULL;
    }
    if (fake_payload_mode == 1) {
        /* Deliberately smash the low-end stack guard word. */
        *(volatile uint64_t *)(uintptr_t)a->stack_base = 0xdeadbeefULL;
        a->ops.puts("smashed");
        return 0;
    }
    /* Mode 2: fill the 16 KiB log buffer to verify truncation + dropped counter. */
    for (unsigned i = 0; i < 300; i++) {
        a->ops.puts("01234567890123456789012345678901234567890123456789012345678901234567890123456789");
    }
    return 0;
}

/* Platform hooks for q1n1-proxy.c. */
uint64_t q1n1_platform_ticks(void) { return fake_ticks; }
uint64_t q1n1_platform_hz(void) { return FAKE_HZ; }
uint64_t q1n1_platform_bootargs(void) { return 0x12345678ULL; }
uint64_t q1n1_platform_base(void) { return 0x80000000ULL; }
uint64_t q1n1_platform_fb_console(int enabled) { (void)enabled; return 1; }
void q1n1_platform_reboot(void)
{
    reboot_called++;
    if (active_cdc) sp11_cdc_stop(active_cdc);
    longjmp(reboot_jmp, 1);
}
uint64_t q1n1_platform_serror_mechanism(void) { return Q1N1_SERROR_NONE; }
int q1n1_platform_serror_poll(uint64_t *s, int *p) { *s = 0; *p = 0; return 0; }
uint32_t q1n1_checksum_block(const uint8_t *d, uint64_t n, uint32_t sum)
{
    for (uint64_t i = 0; i < n; i++) sum = sum * 31337u + (uint32_t)(d[i] ^ 0x5au);
    return sum;
}
void q1n1_copy_bytes(uint8_t *dst, const uint8_t *src, uint64_t n) { memcpy(dst, src, (size_t)n); }
void q1n1_memcpy64(uint64_t d, uint64_t s, uint64_t n) { memcpy((void *)(uintptr_t)d, (const void *)(uintptr_t)s, (size_t)n); }
void q1n1_memcpy32(uint64_t d, uint64_t s, uint64_t n) { memcpy((void *)(uintptr_t)d, (const void *)(uintptr_t)s, (size_t)n); }
void q1n1_memcpy16(uint64_t d, uint64_t s, uint64_t n) { memcpy((void *)(uintptr_t)d, (const void *)(uintptr_t)s, (size_t)n); }
void q1n1_memcpy8(uint64_t d, uint64_t s, uint64_t n) { memcpy((void *)(uintptr_t)d, (const void *)(uintptr_t)s, (size_t)n); }
void q1n1_memset64(uint64_t d, uint64_t v, uint64_t n) { for (uint64_t i = 0; i < n; i += 8) memcpy((uint8_t *)(uintptr_t)d + i, &v, 8); }
void q1n1_memset32(uint64_t d, uint64_t v, uint64_t n) { uint32_t w = (uint32_t)v; for (uint64_t i = 0; i < n; i += 4) memcpy((uint8_t *)(uintptr_t)d + i, &w, 4); }
void q1n1_memset16(uint64_t d, uint64_t v, uint64_t n) { uint16_t w = (uint16_t)v; for (uint64_t i = 0; i < n; i += 2) memcpy((uint8_t *)(uintptr_t)d + i, &w, 2); }
void q1n1_memset8(uint64_t d, uint64_t v, uint64_t n) { memset((void *)(uintptr_t)d, (int)v, (size_t)n); }

/* DWC3 simulation helpers (matching test-a16-qcom-dwc3.c). */
static uint32_t le32(const uint8_t *p) { return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint8_t *trb(unsigned ep) { assert(trb_addr[ep]); return (uint8_t *)(uintptr_t)trb_addr[ep]; }
static uint8_t *ep_buf(unsigned ep) { const uint8_t *t = trb(ep); return (uint8_t *)(uintptr_t)(le32(t) | ((uint64_t)le32(t + 4) << 32)); }
static uint32_t trb_len(unsigned ep) { return le32(trb(ep) + 8) & 0xffffffu; }
static void inject(struct qdwc3 *d, uint32_t ev)
{
    uint8_t *events = (uint8_t *)(uintptr_t)(u0_regs[0xc400 / 4] | ((uint64_t)u0_regs[0xc404 / 4] << 32));
    assert(events == d->events);
    memcpy(events + ev_wp, &ev, 4);
    ev_wp = (ev_wp + 4) % 4096;
    u0_regs[0xc40c / 4] += 4;
}
static void complete_ep(struct qdwc3 *d, unsigned ep, uint32_t bytes)
{
    uint8_t *t = trb(ep);
    uint32_t len = trb_len(ep);
    assert(bytes <= len);
    uint32_t rem = len - bytes, ctrl = le32(t + 12) & ~1u;
    memcpy(t + 8, &rem, 4);
    memcpy(t + 12, &ctrl, 4);
    inject(d, (ep << 1) | (1u << 6));
    qdwc3_poll(d);
}
static void not_ready_ep(struct qdwc3 *d, unsigned ep)
{
    inject(d, (ep << 1) | (3u << 6));
    qdwc3_poll(d);
}

static uint8_t ctrl_in[256];
static int do_control(struct qdwc3 *d, const uint8_t setup[8], const uint8_t *out, uint32_t out_len)
{
    memcpy(ep_buf(0), setup, 8);
    complete_ep(d, 0, 8);
    uint16_t length = (uint16_t)(setup[6] | (setup[7] << 8));
    if (length && (setup[0] & 0x80u)) {
        not_ready_ep(d, 1);
        uint32_t n = trb_len(1);
        memcpy(ctrl_in, ep_buf(1), n);
        complete_ep(d, 1, n);
        not_ready_ep(d, 0);
        complete_ep(d, 0, 0);
        return (int)n;
    }
    if (length) {
        not_ready_ep(d, 0);
        memcpy(ep_buf(0), out, out_len);
        complete_ep(d, 0, out_len);
    }
    not_ready_ep(d, 1);
    complete_ep(d, 1, 0);
    return 0;
}

static void put32(uint8_t *p, uint32_t v) { for (unsigned i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i)); }
static void put64(uint8_t *p, uint64_t v) { put32(p, (uint32_t)v); put32(p + 4, (uint32_t)(v >> 32)); }

static void build_req(uint8_t out[64], uint32_t type, uint64_t a0, uint64_t a1, uint64_t a2)
{
    memset(out, 0, 64);
    put32(out, type);
    put64(out + 4, a0);
    put64(out + 12, a1);
    put64(out + 20, a2);
    uint32_t sum = q1n1_checksum_block(out, 60, 0xDEADBEEFu) ^ 0xADDEDBADu;
    put32(out + 60, sum);
}

/* Host-side scripted feeder for end-to-end q1n1_proxy_run verification. */
struct script_ctx {
    struct sp11_cdc *cdc;
    uint8_t rx_reply[512];
    size_t rx_len;
    int step;
};

static void drain_bulk_in(struct script_ctx *s)
{
    struct qdwc3 *d = &s->cdc->dev;
    while (d->ep[5].in_progress) {
        uint32_t n = trb_len(5);
        if (n && s->rx_len + n <= sizeof(s->rx_reply)) {
            memcpy(s->rx_reply + s->rx_len, ep_buf(5), n);
            s->rx_len += n;
        }
        complete_ep(d, 5, n);
    }
}

static void feed_bulk_out(struct sp11_cdc *c, const uint8_t *data, size_t len)
{
    struct qdwc3 *d = &c->dev;
    size_t off = 0;
    while (off < len) {
        qdwc3_poll(d);
        assert(d->ep[4].in_progress);
        size_t chunk = len - off > 512 ? 512 : len - off;
        memcpy(ep_buf(4), data + off, chunk);
        complete_ep(d, 4, (uint32_t)chunk);
        off += chunk;
    }
}

static struct script_ctx g_script;
static void (*orig_poll)(void *ctx);

static void scripted_poll(void *ctx)
{
    orig_poll(ctx);
    drain_bulk_in(&g_script);
    struct sp11_cdc *c = g_script.cdc;

    /* Step 0: wait for REQ_BOOT announcement (36 bytes), then send REQ_NOP. */
    if (g_script.step == 0 && g_script.rx_len >= 36) {
        assert(le32(g_script.rx_reply) == 0x04AA55FFu);
        assert(le32(g_script.rx_reply + 4) == 0);
        g_script.rx_len = 0;
        uint8_t req[64];
        build_req(req, 0x00AA55FFu, 0, 0, 0); /* REQ_NOP */
        feed_bulk_out(c, req, 64);
        g_script.step = 1;
    } else if (g_script.step == 1 && g_script.rx_len >= 36) {
        assert(le32(g_script.rx_reply) == 0x00AA55FFu && le32(g_script.rx_reply + 4) == 0);
        g_script.rx_len = 0;
        uint8_t req[64];
        /* P_WRITE32(0x100+1 = 0x101) to target_mem[3] = 0xCAFEBABE */
        build_req(req, 0x01AA55FFu, 0x101u, (uintptr_t)&target_mem[3], 0xCAFEBABEu);
        feed_bulk_out(c, req, 64);
        g_script.step = 2;
    } else if (g_script.step == 2 && g_script.rx_len >= 36) {
        assert(le32(g_script.rx_reply) == 0x01AA55FFu && le32(g_script.rx_reply + 4) == 0);
        assert(target_mem[3] == 0xCAFEBABEu);
        g_script.rx_len = 0;
        uint8_t req[64];
        /* P_READ32(0x105) from target_mem[3] */
        build_req(req, 0x01AA55FFu, 0x105u, (uintptr_t)&target_mem[3], 0);
        feed_bulk_out(c, req, 64);
        g_script.step = 3;
    } else if (g_script.step == 3 && g_script.rx_len >= 36) {
        assert(le32(g_script.rx_reply) == 0x01AA55FFu && le32(g_script.rx_reply + 4) == 0);
        assert(le32(g_script.rx_reply + 24) == 0xCAFEBABEu);
        g_script.rx_len = 0;
        uint8_t req[64];
        /* P_EXIT(0x001, 42) to exit proxy cleanly */
        build_req(req, 0x01AA55FFu, 0x001u, 42u, 0);
        feed_bulk_out(c, req, 64);
        g_script.step = 4;
    }
}

int main(void)
{
    uint8_t *arena = aligned_alloc(4096, QDWC3_ARENA_SIZE);
    assert(arena);
    struct sp11_cdc cdc;
    unsigned checks = 0;

    /* 1. Refuse usb_1_ss1 (boot stick), bad qscratch, bad smmu: zero writes. */
    reset_hw();
    assert(sp11_cdc_start(&cdc, &test_ops, 0x0a800000u, QS, SMMU, arena, QDWC3_ARENA_SIZE) == SP11_CDC_ERR_BAD_BASE);
    assert(sp11_cdc_start(&cdc, &test_ops, BASE, 0x0a8f8800u, SMMU, arena, QDWC3_ARENA_SIZE) == SP11_CDC_ERR_BAD_BASE);
    assert(sp11_cdc_start(&cdc, &test_ops, BASE, QS, 0x15400000u, arena, QDWC3_ARENA_SIZE) == SP11_CDC_ERR_BAD_BASE);
    assert(!u0_writes && !smmu_writes && !u1_touches);
    checks++;

    /* 2. Refuse bad arena (NULL, unaligned, too small). */
    reset_hw();
    assert(sp11_cdc_start(&cdc, &test_ops, BASE, QS, SMMU, NULL, QDWC3_ARENA_SIZE) == SP11_CDC_ERR_ARENA);
    assert(sp11_cdc_start(&cdc, &test_ops, BASE, QS, SMMU, arena + 1, QDWC3_ARENA_SIZE) == SP11_CDC_ERR_ARENA);
    assert(sp11_cdc_start(&cdc, &test_ops, BASE, QS, SMMU, arena, QDWC3_ARENA_SIZE - 1) == SP11_CDC_ERR_ARENA);
    assert(!u0_writes && !smmu_writes);
    checks++;

    /* 3. Refuse non-Device MMU mapping. */
    reset_hw();
    block_device_attr = 1;
    assert(sp11_cdc_start(&cdc, &test_ops, BASE, QS, SMMU, arena, QDWC3_ARENA_SIZE) == SP11_CDC_ERR_ATTR);
    assert(!u0_writes && !smmu_writes);
    checks++;

    /* 4. Refuse bad GSNPSID, A16 CAPLENGTH (0x30), bad port count, host-only GHWPARAMS0. */
    reset_hw(); u0_regs[0xc120 / 4] = 0xdeadbeefu;
    assert(sp11_cdc_start(&cdc, &test_ops, BASE, QS, SMMU, arena, QDWC3_ARENA_SIZE) == SP11_CDC_ERR_IDENTITY);
    reset_hw(); u0_regs[0x0000 / 4] = 0x01100030u; /* A16 CAPLENGTH=0x30 must be refused on SP11! */
    assert(sp11_cdc_start(&cdc, &test_ops, BASE, QS, SMMU, arena, QDWC3_ARENA_SIZE) == SP11_CDC_ERR_IDENTITY);
    reset_hw(); u0_regs[0x0004 / 4] = 0x01000340u; /* 1 port */
    assert(sp11_cdc_start(&cdc, &test_ops, BASE, QS, SMMU, arena, QDWC3_ARENA_SIZE) == SP11_CDC_ERR_IDENTITY);
    reset_hw(); u0_regs[0xc140 / 4] = 0x2020c001u; /* HOST-only */
    assert(sp11_cdc_start(&cdc, &test_ops, BASE, QS, SMMU, arena, QDWC3_ARENA_SIZE) == SP11_CDC_ERR_MODE);
    assert(!u0_writes && !smmu_writes);
    checks++;

    /* 5. Refuse bad SMR[3], bad S2CR[3], and S2CR[3] verify failure. */
    reset_hw(); smmu_regs[SP11_CDC_SMR3_OFF / 4] = 0x80001460u;
    assert(sp11_cdc_start(&cdc, &test_ops, BASE, QS, SMMU, arena, QDWC3_ARENA_SIZE) == SP11_CDC_ERR_SMR);
    assert(!smmu_writes);
    reset_hw(); smmu_regs[SP11_CDC_S2CR3_OFF / 4] = 0x00000005u;
    assert(sp11_cdc_start(&cdc, &test_ops, BASE, QS, SMMU, arena, QDWC3_ARENA_SIZE) == SP11_CDC_ERR_S2CR);
    assert(!smmu_writes);
    reset_hw(); block_s2cr_write = 1;
    assert(sp11_cdc_start(&cdc, &test_ops, BASE, QS, SMMU, arena, QDWC3_ARENA_SIZE) == SP11_CDC_ERR_SMMU_VERIFY);
    assert(smmu_regs[SP11_CDC_S2CR3_OFF / 4] == SP11_CDC_EXPECT_S2CR3);
    checks++;

    /* 6. Running xHC halts cleanly; stuck xHC fails before touching SMMU. */
    reset_hw(); u0_regs[0x0020 / 4] = 1u; u0_regs[0x0024 / 4] = 0u; block_xhci_halt = 1;
    assert(sp11_cdc_start(&cdc, &test_ops, BASE, QS, SMMU, arena, QDWC3_ARENA_SIZE) == SP11_CDC_ERR_HALT);
    assert(!smmu_writes);
    checks++;

    /* 7. Takeover failure restores qscratch, GCTL, and SMMU S2CR[3] cleanly. */
    reset_hw(); block_csftrst = 1;
    assert(sp11_cdc_start(&cdc, &test_ops, BASE, QS, SMMU, arena, QDWC3_ARENA_SIZE) == SP11_CDC_ERR_TAKEOVER);
    assert(smmu_regs[SP11_CDC_S2CR3_OFF / 4] == SP11_CDC_EXPECT_S2CR3);
    assert(u0_regs[0xc110 / 4] == 0x00101005u);
    assert(qs_regs[0x10 / 4] == 0x10000000u && qs_regs[0x30 / 4] == 0u);
    checks++;

    /* 8. Happy path: SP11 CAPLENGTH=0x20, SMMU S2CR3=0x10003, GCTL=2, takeover,
     *    128-byte TRB spacing, USB enumeration with serial SP11-Q1N1-EL2,
     *    live q1n1_proxy_run (NOP + WRITE32 + READ32 + EXIT), and clean restore! */
    reset_hw();
    assert(sp11_cdc_start(&cdc, &test_ops, BASE, QS, SMMU, arena, QDWC3_ARENA_SIZE) == SP11_CDC_OK);
    assert(smmu_regs[SP11_CDC_S2CR3_OFF / 4] == SP11_CDC_BYPASS_S2CR3);
    assert(smmu_regs[0x0c10 / 4] == 0x00000003u); /* S2CR[4] untouched */
    assert(((u0_regs[0xc110 / 4] >> 12) & 3u) == 2u);
    assert(qs_regs[0x10 / 4] == 0x10100000u && qs_regs[0x30 / 4] == 0x01000000u);
    assert((uintptr_t)cdc.dev.ep[1].trb - (uintptr_t)cdc.dev.ep[0].trb == 128);
    assert((uintptr_t)cdc.dev.ep[5].trb - (uintptr_t)cdc.dev.ep[4].trb == 128);
    checks++;

    /* Enumerate like macOS and check serial descriptor == "SP11-Q1N1-EL2". */
    u0_regs[0xc70c / 4] &= ~7u;
    inject(&cdc.dev, 1u | (1u << 8)); qdwc3_poll(&cdc.dev); /* USBRST */
    inject(&cdc.dev, 1u | (2u << 8)); qdwc3_poll(&cdc.dev); /* CONNECTDONE */
    assert(do_control(&cdc.dev, (uint8_t[]){0x80, 6, 0, 1, 0, 0, 64, 0}, NULL, 0) == 18);
    assert(ctrl_in[8] == 0x09 && ctrl_in[9] == 0x12 && ctrl_in[10] == 0x6d && ctrl_in[11] == 0x31);
    assert(do_control(&cdc.dev, (uint8_t[]){0, 5, 7, 0, 0, 0, 0, 0}, NULL, 0) == 0);
    int slen = do_control(&cdc.dev, (uint8_t[]){0x80, 6, 3, 3, 9, 4, 255, 0}, NULL, 0);
    assert(slen == 2 + 13 * 2);
    const char *want_serial = "SP11-Q1N1-EL2";
    for (int i = 0; i < 13; i++) assert(ctrl_in[2 + i * 2] == (uint8_t)want_serial[i] && ctrl_in[3 + i * 2] == 0);
    assert(do_control(&cdc.dev, (uint8_t[]){0, 9, 1, 0, 0, 0, 0, 0}, NULL, 0) == 0 && cdc.dev.stats.configured);
    assert(do_control(&cdc.dev, (uint8_t[]){0x21, 0x22, 3, 0, 0, 0, 0, 0}, NULL, 0) == 0 && qdwc3_ready(&cdc.dev, 0));
    checks++;

    /* Run q1n1_proxy_run end-to-end over our CDC transport. */
    memset(&g_script, 0, sizeof(g_script));
    g_script.cdc = &cdc;
    orig_poll = cdc.io.poll;
    cdc.io.poll = scripted_poll;
    uint64_t exit_val = q1n1_proxy_run(&cdc.io, Q1N1_START_BOOT, 0, 0x12345678ULL);
    drain_bulk_in(&g_script);
    assert(exit_val == 42u);
    assert(q1n1_proxy_stats.requests == 4);
    assert(target_mem[3] == 0xCAFEBABEu);
    checks++;

    /* 9. Watchdog timeout behavior (connect 120s -> extended to 600s after request). */
    cdc.io.poll = orig_poll;
    q1n1_proxy_stats.requests = 0;
    cdc.seen_requests = 0;
    cdc.start_ticks = fake_ticks;
    assert(!sp11_cdc_timed_out(&cdc));
    fake_ticks += 119ULL * FAKE_HZ;
    assert(!sp11_cdc_timed_out(&cdc));
    assert(sp11_cdc_remaining_s(&cdc) == 1);
    fake_ticks += 1ULL * FAKE_HZ;
    assert(sp11_cdc_timed_out(&cdc));
    assert(q1n1_proxy_run(&cdc.io, Q1N1_START_BOOT, 0, 0) == 0); /* aborts immediately! */
    /* After a request arrives, switches to 600s idle timeout. */
    cdc.seen_requests = 1;
    cdc.last_req_ticks = fake_ticks;
    fake_ticks += 599ULL * FAKE_HZ;
    assert(!sp11_cdc_timed_out(&cdc));
    fake_ticks += 1ULL * FAKE_HZ;
    assert(sp11_cdc_timed_out(&cdc));
    checks++;

    /* 10. P_REBOOT triggers q1n1_platform_reboot -> sp11_cdc_stop -> restores
     *     DWC3, qscratch, GCTL, and SMMU S2CR[3] (and second stop is a no-op). */
    active_cdc = &cdc;
    q1n1_proxy_stats.requests = 1;
    cdc.seen_requests = 1;
    cdc.last_req_ticks = fake_ticks;
    uint8_t reboot_req[64];
    build_req(reboot_req, 0x01AA55FFu, 0x010u, 0, 0); /* P_REBOOT */
    feed_bulk_out(&cdc, reboot_req, 64);
    if (!setjmp(reboot_jmp)) {
        q1n1_proxy_run(&cdc.io, Q1N1_START_BOOT, 0, 0);
        assert(0 && "P_REBOOT must not return");
    }
    assert(reboot_called == 1);
    assert(smmu_regs[SP11_CDC_S2CR3_OFF / 4] == SP11_CDC_EXPECT_S2CR3);
    assert(u0_regs[0xc110 / 4] == 0x00101005u);
    assert(qs_regs[0x10 / 4] == 0x10000000u && qs_regs[0x30 / 4] == 0u);
    assert(u0_regs[0xc70c / 4] & (1u << 22)); /* DEVCTRLHLT */
    sp11_cdc_stop(&cdc); /* second call is a no-op */
    assert(!u1_touches);
    checks++;

    /* 11. Payload launch helper: stage bounds, ABI validation, ops, log capture,
     *     quiet/append flags, stack guard overflow detection, and watchdog refresh. */
    reset_hw();
    assert(sp11_cdc_start(&cdc, &test_ops, BASE, QS, SMMU, arena, QDWC3_ARENA_SIZE) == SP11_CDC_OK);
    uint8_t *stage_buf = aligned_alloc(4096, 1u << 20);
    uint8_t *stack_buf = aligned_alloc(4096, Q1N1_PAYLOAD_STACK_BYTES);
    assert(stage_buf && stack_buf);
    struct sp11_cdc_launch_env lenv = {
        .cdc = &cdc,
        .stage_base = (uint64_t)(uintptr_t)stage_buf,
        .stage_size = 1u << 20,
        .sync_code = fake_sync_code,
        .call = fake_payload_call,
    };
    sp11_cdc_launch_init(&lenv);
    const struct sp11_cdc_launch_state *lst = sp11_cdc_launch_state();
    assert(lst->magic == SP11_CDC_LAUNCH_STATE_MAGIC && lst->version == SP11_CDC_LAUNCH_VERSION);
    assert(lst->size == sizeof(*lst) && lst->log_size == SP11_CDC_LOG_BYTES);
    assert(lst->ops_puts && lst->ops_hex && lst->ops_load32 && lst->ops_counter);

    struct q1n1_payload_args pargs;
    memset(&pargs, 0, sizeof(pargs));
    pargs.magic = Q1N1_PAYLOAD_ABI_MAGIC;
    pargs.version = Q1N1_PAYLOAD_ABI_VERSION;
    pargs.size = sizeof(pargs);
    pargs.payload_base = lenv.stage_base;
    pargs.payload_size = 4096;
    pargs.stack_base = (uint64_t)(uintptr_t)stack_buf;
    pargs.stack_size = Q1N1_PAYLOAD_STACK_BYTES;

    /* Refusal cases: NULL, misaligned, unknown flag, bad magic/version/size, outside stage, small/overlapping stack. */
    assert(sp11_cdc_launch_call(0, 0) == Q1N1_PAYLOAD_RET_BAD_ARGS);
    assert(sp11_cdc_launch_call((uintptr_t)&pargs + 1, 0) == Q1N1_PAYLOAD_RET_BAD_ARGS);
    assert(sp11_cdc_launch_call((uintptr_t)&pargs, 0x80) == Q1N1_PAYLOAD_RET_BAD_ARGS);
    pargs.magic = 0; assert(sp11_cdc_launch_call((uintptr_t)&pargs, 0) == Q1N1_PAYLOAD_RET_BAD_ARGS);
    pargs.magic = Q1N1_PAYLOAD_ABI_MAGIC;
    pargs.payload_base = lenv.stage_base + lenv.stage_size; /* outside stage */
    assert(sp11_cdc_launch_call((uintptr_t)&pargs, 0) == Q1N1_PAYLOAD_RET_BAD_ARGS);
    pargs.payload_base = lenv.stage_base + 4; /* not page-aligned */
    assert(sp11_cdc_launch_call((uintptr_t)&pargs, 0) == Q1N1_PAYLOAD_RET_BAD_ARGS);
    pargs.payload_base = lenv.stage_base;
    pargs.stack_size = 4096; /* < SP11_CDC_MIN_STACK_BYTES */
    assert(sp11_cdc_launch_call((uintptr_t)&pargs, 0) == Q1N1_PAYLOAD_RET_BAD_ARGS);
    pargs.stack_base = lenv.stage_base; pargs.stack_size = Q1N1_PAYLOAD_STACK_BYTES; /* overlaps payload */
    assert(sp11_cdc_launch_call((uintptr_t)&pargs, 0) == Q1N1_PAYLOAD_RET_BAD_ARGS);
    assert(lst->calls == 0);

    /* Happy path: runs payload, syncs cache, captures sanitized log, refreshes watchdog. */
    pargs.stack_base = (uint64_t)(uintptr_t)stack_buf;
    pargs.stack_size = Q1N1_PAYLOAD_STACK_BYTES;
    fake_payload_mode = 0;
    ops_log_calls = 0;
    cdc.seen_requests = 1;
    cdc.last_req_ticks = fake_ticks - 500ULL * FAKE_HZ; /* 500s old before call */
    assert(sp11_cdc_launch_call((uintptr_t)&pargs, 0) == 0x55aaULL);
    assert(sync_called_base == pargs.payload_base && sync_called_bytes == pargs.payload_size);
    assert(lst->stack_ok == 1 && lst->calls == 1 && lst->last_return == 0x55aaULL);
    assert(lst->lines == 1 && lst->dropped == 0 && lst->loads == 1 && lst->faults == 0 && lst->refused == 3);
    assert(ops_log_calls == 1);
    assert(strcmp((const char *)(uintptr_t)lst->log_base, "HELLO SP11_ TEST=0X1A2B\n") == 0);
    assert(!sp11_cdc_timed_out(&cdc) && sp11_cdc_remaining_s(&cdc) == SP11_CDC_IDLE_TIMEOUT_S);

    /* Quiet FB + stack overflow detection + log overflow truncation. */
    fake_payload_mode = 1;
    ops_log_calls = 0;
    assert(sp11_cdc_launch_call((uintptr_t)&pargs, SP11_CDC_LAUNCH_QUIET_FB | SP11_CDC_LAUNCH_APPEND_LOG) == 0);
    assert(lst->stack_ok == 0 && ops_log_calls == 0);
    assert(strcmp((const char *)(uintptr_t)lst->log_base, "HELLO SP11_ TEST=0X1A2B\nSMASHED\n") == 0);

    fake_payload_mode = 2;
    assert(sp11_cdc_launch_call((uintptr_t)&pargs, SP11_CDC_LAUNCH_QUIET_FB) == 0);
    assert(lst->stack_ok == 1 && lst->dropped > 0 && lst->log_len < SP11_CDC_LOG_BYTES);
    sp11_cdc_stop(&cdc);
    free(stage_buf);
    free(stack_buf);
    checks++;

    free(arena);
    printf("PASS: test-sp11-cdc-proxy (%u check groups)\n", checks);
    return 0;
}
