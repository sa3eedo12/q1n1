/* SPDX-License-Identifier: MIT */
/* Payload "llink" (docs/SP11-PAYLOAD-LLINK.md): one boot's ladder to a live USB link on the Surface Pro 11, for one controller per build (XHCI_S1_CONTROLLER 0: usb_1_ss0, the
 * free port, 1: usb_1_ss1). EXPERIMENTAL; hardware NOT RUN. It needs the runner with the write table (Q1N1_SP11_WTAB=1) and refuses by name, with nothing written, on any other.
 *
 *   S0  reads: identity and state of the controller, the SMMU stream and fault words, the ports; refuses by name on anything unexpected
 *   S1  the witness: PSCI_FEATURES says SYSTEM_RESET exists, and the counter runs; without them there is no R/S
 *   S2  the SMMU fix, by the runner's write table: stream match entry of the controller (3 or 4) is checked and its S2CR type goes from translate to bypass
 *   S3  ARENA, RESET, PROGRAM of the A1 payload (xhci-ctl.c, unchanged)
 *   S4  R/S, after eight seconds: the time is taken, and from here the reset is owed
 *   S5  the No Op and the beacons (USBSTS, SMMU and DWC3 fault words)
 *   S6  after a No Op: the port stage (a reset of a connected port that is not enabled, a warm reset of an Inactive link) and one enumeration: ENABLE_SLOT, ADDRESS_DEVICE, GET_DESCRIPTOR
 *   S7  the verdict, then, if R/S was stored, the wait until RESET_BASE_S + RESET_STEP_S * code seconds after it (the counter only), PSCI SYSTEM_RESET. Without R/S: the halt and the undo
 *
 * The reset is the liveness witness: a restart after a dark panel says the CPU was alive, and the delay says how far the ladder got (code 0 R/S stored, 1 No Op completed,
 * 2 a port connected, 3 a device descriptor read). No restart says the SoC (or the CPU, or a bus it was waiting on) was dead. A restart lands where the firmware's boot order says
 * (the Windows logo, OBSERVED once); nothing here sets a boot variable. */
#define attempt(...) static __attribute__((unused)) llink_a1_attempt_unused(__VA_ARGS__)    /* the A1 attempt (R/S once per arena, with its own halt) is not part of the ladder: static, so that it is not in the binary */
#include "llink-priv.h"
#if XHCI_S1_CONTROLLER
#include "llink1-table.h"
#define LL_SMR_ENTRY 4u
#else
#include "llink0-table.h"
#define LL_SMR_ENTRY 3u
#endif
#ifndef WTAB_TABLE_ADDRESS
#define WTAB_TABLE_ADDRESS ((const struct q1n1_wtab_header *)&WTAB_TABLE_SYMBOL)
#endif
#include "xhci-io.c"
#include "xhci-text.c"
#include "xhci-map.c"
#include "xhci-smmu.c"
#include "xhci-ctl.c"
#include "llink-xhc.c"

static const char code_name[4][11] = {"RS", "NOOP", "CONNECTED", "ENUMERATED"};
static const char fix_name[3][8] = {"NONE", "APPLIED", "STOPPED"};

#ifdef Q1N1_PAYLOAD_HOST_TEST
void pl_host_smc(uint64_t regs[4]);
#endif

/* The only two SMCs of the binary, one helper each with its function id as a literal: PSCI_FEATURES(SYSTEM_RESET) and SYSTEM_RESET. Out of line, so that each `smc` is one instruction. */
OUT_OF_LINE uint64_t smc_features_reset(void)
{
#ifdef Q1N1_PAYLOAD_HOST_TEST
    uint64_t regs[4] = {PSCI_FEATURES_ID, PSCI_SYSTEM_RESET_ID, 0, 0};
    pl_host_smc(regs);
    return regs[0];
#else
    register uint64_t x0 __asm__("x0") = PSCI_FEATURES_ID;
    register uint64_t x1 __asm__("x1") = PSCI_SYSTEM_RESET_ID;
    register uint64_t x2 __asm__("x2") = 0;
    register uint64_t x3 __asm__("x3") = 0;
    __asm__ volatile("smc #0" : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3)
                     :
                     : "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "memory");
    return x0;
#endif
}

OUT_OF_LINE uint64_t smc_system_reset(void)
{
#ifdef Q1N1_PAYLOAD_HOST_TEST
    uint64_t regs[4] = {PSCI_SYSTEM_RESET_ID, 0, 0, 0};
    pl_host_smc(regs);
    return regs[0];
#else
    register uint64_t x0 __asm__("x0") = PSCI_SYSTEM_RESET_ID;
    register uint64_t x1 __asm__("x1") = 0;
    register uint64_t x2 __asm__("x2") = 0;
    register uint64_t x3 __asm__("x3") = 0;
    __asm__ volatile("smc #0" : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3)
                     :
                     : "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "memory");
    return x0;
#endif
}

/* ---- S0: the pre-flight ------------------------------------------------------------------------------------------------------------ */

OUT_OF_LINE void refuse(struct ctx *c, const char *name, const char *key, uint64_t value)
{
    c->closing = 1;
    if (key) say(c, "VERDICT REFUSED=%s %s=%x", name, key, value);
    else if (c->failed) say(c, "VERDICT REFUSED=%s AT=%s", name, c->failed);
    else say(c, "VERDICT REFUSED=%s", name);
}

/* The identity, capability words, offsets and operational words of the target, as the A1 payload reads them (xhci.c read_xhc, the full branch), with the same refusals:
 * a refusal name, or 0, and `*detail` the value that was wrong. Every register the payload may store to must lie below the DWC3 global registers. */
OUT_OF_LINE const char *ll_read_xhc(struct ctx *c, uint64_t *detail)
{
    struct xhc *x = &c->x[TARGET];
    uint64_t op_end;
    *detail = 0;
    if (rd32(c, TARGET, CAP_CAP0, &x->cap0, "CAP0") || rd32(c, TARGET, CAP_HCSPARAMS1, &x->hcs1, "HCSPARAMS1")) return "READ_FAULT";
    if (!x->cap0 || x->cap0 == 0xffffffffu) {
        *detail = x->cap0;
        return "NOT_XHCI";
    }
    x->caplen = x->cap0 & 0xff;
    x->slots = x->hcs1 & 0xff;
    x->intrs = x->hcs1 >> 8 & 0x7ff;
    x->ports = x->hcs1 >> 24;
    x->op = x->caplen;
    if (x->caplen != XHCI_S1_CAPLENGTH) {
        *detail = x->caplen;
        return "CAPLENGTH";
    }
    if ((x->cap0 >> 16) != XHCI_S1_HCIVERSION) {
        *detail = x->cap0 >> 16;
        return "HCIVERSION";
    }
    if (XHCI_S1_DWC3_ID) {
        if (rd32(c, TARGET, DWC3_GSNPSID, &x->dwc3_id, "GSNPSID")) return "READ_FAULT";
        if (x->dwc3_id != XHCI_S1_DWC3_ID) {
            *detail = x->dwc3_id;
            return "DWC3_ID";
        }
    }
    if (rd32(c, TARGET, CAP_HCSPARAMS2, &x->hcs2, "HCSPARAMS2") || rd32(c, TARGET, CAP_HCCPARAMS1, &x->hcc1, "HCCPARAMS1") ||
        rd32(c, TARGET, CAP_DBOFF, &x->dboff, "DBOFF") || rd32(c, TARGET, CAP_RTSOFF, &x->rtsoff, "RTSOFF"))
        return "READ_FAULT";
    x->scratch = (x->hcs2 >> 21 & 0x1f) << 5 | x->hcs2 >> 27;
    x->ac64 = x->hcc1 & 1u;
    x->csz = x->hcc1 >> 2 & 1u ? 64u : 32u;
    x->db = x->dboff;
    x->ir0 = (uint64_t)x->rtsoff + IR0;
    if (!x->slots || !x->intrs || !x->ports || x->slots > SLOTS_FIT) return "NOT_XHCI";
    op_end = x->op + 0x400u + 0x10u * x->ports;
    if ((x->dboff & 3u) || (x->rtsoff & 0x1fu)) {
        *detail = x->dboff & 3u ? x->dboff : x->rtsoff;
        return "OFFSET";
    }
    if (op_end > windows[TARGET].size || x->db < op_end || x->db + 4u + 4u * x->slots > store_limit() || x->ir0 < op_end || x->ir0 + 0x20 > windows[TARGET].size) {
        *detail = x->db;
        return "OFFSET";
    }
    for (unsigned reg = 0; reg < SR_COUNT; reg++) {
        if (reg_offset(x, reg) > store_limit() - 4u) {
            *detail = reg_offset(x, reg);
            return "OFFSET";
        }
    }
    if (op_end > store_limit()) {
        *detail = op_end;
        return "OFFSET";
    }
    if (rd32(c, TARGET, x->op + OP_USBCMD, &x->cmd, "USBCMD") || rd32(c, TARGET, x->op + OP_USBSTS, &x->sts, "USBSTS") ||
        rd64(c, TARGET, x->op + OP_CRCR, &x->crcr, "CRCR") || rd64(c, TARGET, x->op + OP_DCBAAP, &x->dcbaap, "DCBAAP") ||
        rd32(c, TARGET, x->op + OP_CONFIG, &x->cfg, "CONFIG") || rd32(c, TARGET, x->op + OP_PAGESIZE, &x->pagesize, "PAGESIZE"))
        return "READ_FAULT";
    for (uint32_t p = 0; p < PORTS_WATCHED && p < x->ports; p++)
        if (rd32(c, TARGET, x->op + OP_PORTSC(p + 1), &x->portsc[p], "PORTSC")) return "READ_FAULT";
    return 0;
}

/* Halted, no HCE, HSE or CNR, not running, 4 KiB pages: the state boot 38 found (USBCMD 0, USBSTS 1 or 0x11) and no other is the one the ladder starts from. */
OUT_OF_LINE const char *ll_check_state(struct ctx *c, uint64_t *detail, const char **key)
{
    struct xhc *x = &c->x[TARGET];
    uint32_t sts = x->sts;
    *key = "STS";
    *detail = sts;
    if (sts == 0xffffffffu) return "NOT_XHCI";
    if (sts & STS_HCE) return "HCE";
    if (sts & STS_HSE) return "HSE";
    if (sts & STS_CNR) {
        if (poll_xhc(c, x->op + OP_USBSTS, "USBSTS", STS_CNR, 0, T_CNR_US, &sts)) {
            *detail = sts;
            return "CNR";
        }
        x->sts = sts;
    }
    if ((x->cmd & CMD_RS) || !(x->sts & STS_HCH)) {
        *key = "CMD";
        *detail = x->cmd;
        return "RUNNING";
    }
    if (!(x->pagesize & 1u)) {
        *key = "VALUE";
        *detail = x->pagesize;
        return "PAGESIZE";
    }
    return 0;
}

OUT_OF_LINE void say_preflight(struct ctx *c)
{
    const struct xhc *x = &c->x[TARGET];
    const char *name = TARGET ? "U1" : "U0";
    say(c, "%s ID=%x CAPL=%x VER=%x HCS1=%x HCS2=%x HCC1=%x", name, U(x->dwc3_id), U(x->caplen), U(x->cap0 >> 16), U(x->hcs1), U(x->hcs2), U(x->hcc1));
    say(c, "%s CMD=%x STS=%S DCBAAP=%x SCRATCH=%d CSZ=%d", name, U(x->cmd), U(x->sts), x->dcbaap, U(x->scratch), U(x->csz));
    say(c, "%s PORTS P1=%P P2=%P", name, U(x->portsc[0]), U(x->portsc[1]));
}

/* ---- S2: the SMMU fix through the write table --------------------------------------------------------------------------------------- */

/* A refusal or a stop of the table after which nothing was stored and the bus is as trusted as before: the unit's words are not what the table expects (FOUND), the runner would
 * not take a row (the page's attribute, its address type, the platform) or the table itself was refused. The ladder goes on without the fix and says so; any other stop (a fault,
 * an SError, a read-back that never matched, an undo that failed, the counter) ends the run before any R/S. */
OUT_OF_LINE int ll_fix_refusal_is_clean(int rc)
{
    return rc == Q1N1_WTAB_FOUND || (rc >= Q1N1_WTAB_SIZE_SHORT && rc <= Q1N1_WTAB_ROW_ATTR);
}

OUT_OF_LINE void ll_fix_stage(struct ctx *c, struct ll *l)
{
    uint32_t s2cr = 0;
    int rc = l->wtab->open(WTAB_TABLE_ADDRESS);
    if (rc) {
        l->fix_why = (uint32_t)rc;
        l->fix = ll_fix_refusal_is_clean(rc) ? FIX_NONE : FIX_STOPPED;
        say(c, "SMMU FIX=%s WHY=OPEN RC=%d", fix_name[l->fix], U(rc));
        return;
    }
    if (!say(c, "NEXT SMMU S2CR%d BYPASS AFTER %d S", U(LL_SMR_ENTRY), U(WAIT_NEW_S))) {
        l->fix = FIX_NONE;
        return;
    }
    rc = l->wtab->row(0);
    if (!rc) rc = l->wtab->row(1);
    if (rc) {
        l->fix_why = (uint32_t)rc;
        l->fix = ll_fix_refusal_is_clean(rc) ? FIX_NONE : FIX_STOPPED;
        say(c, "SMMU FIX=%s RC=%d", fix_name[l->fix], U(rc));
        return;
    }
    l->fix = FIX_APPLIED;
    if (rd32(c, WIN_SMMU, SMMU_S2CR(LL_SMR_ENTRY), &s2cr, "SMMU_S2CR")) return;
    say(c, "SMMU FIX=APPLIED S2CR%d=%x", U(LL_SMR_ENTRY), U(s2cr));
}

/* ---- The ending ---------------------------------------------------------------------------------------------------------------------- */

OUT_OF_LINE void say_noop(struct ctx *c, const struct result *r, const char *smmu)
{
    struct pl_line line;
    pl_begin(&line);
    pl_text(&line, PREFIX);
    line_to(c, &line, "RS ARENA=%d %s STAGE=%s", U(c->arena.id), verdict_name[r->verdict], stage_name[r->stage]);
    if (r->why) line_to(c, &line, " WHY=%s", why_name[r->why]);
    if (r->cc) line_to(c, &line, " CC=%d", U(r->cc));
    line_to(c, &line, " STS=%S EV=%d PSC=%d SMMU=%s", U(r->sts), U(r->events), U(r->psc), smmu);
    emit(c, &line);
}

OUT_OF_LINE const char *ll_why(int why)
{
    return why >= 0 && why < (int)(sizeof why_name / sizeof why_name[0]) ? why_name[why] : "";
}

uint64_t payload_entry(const struct q1n1_payload_args *a);
uint64_t payload_entry(const struct q1n1_payload_args *a)
{
    struct ctx c;
    struct ll l;
    struct result r;
    struct arena ar;
    struct faults now;
    const char *bad, *key = 0, *smmu = "SAME";
    uint64_t cntfrq, detail = 0, elapsed;
    uint32_t pages, reason = AR_NOT_APPLICABLE, delay_s;
    unsigned k;
    int why = W_NONE;

    if (!pl_args_ok(a)) return Q1N1_PAYLOAD_RET_BAD_ARGS;
    for (size_t i = 0; i < sizeof c; i++) ((volatile uint8_t *)&c)[i] = 0;
    for (size_t i = 0; i < sizeof l; i++) ((volatile uint8_t *)&l)[i] = 0;
    for (size_t i = 0; i < sizeof r; i++) ((volatile uint8_t *)&r)[i] = 0;
    c.a = a;
    if ((SYSREG(CurrentEL) >> 2 & 3) != 2) {
        say(&c, "SKIPPED_NOT_AT_EL2");
        return 0;
    }
    if (!a->ops.counter || !a->ops.load32) {
        refuse(&c, a->ops.counter ? "NO_LOAD32" : "NO_COUNTER", 0, 0);
        return 0;
    }
    l.wtab = pl_wtab_ops(a);
    if (!l.wtab) {
        refuse(&c, "NO_WTAB_RUNNER", 0, 0);
        return 0;
    }
    cntfrq = SYSREG(cntfrq_el0);
    c.hz = cntfrq >= COUNTER_HZ_MIN && cntfrq <= COUNTER_HZ_MAX ? cntfrq : COUNTER_HZ_DEFAULT;
    if (!delay_ticks(&c, c.hz / 1000u)) {
        refuse(&c, "COUNTER_STUCK", 0, 0);
        return 0;
    }
    map_init(&c);

    /* S0: reads only. */
    bad = ll_read_xhc(&c, &detail);
    if (bad) {
        refuse(&c, bad, detail ? "VALUE" : 0, detail);
        return 0;
    }
    say_preflight(&c);
    bad = ll_check_state(&c, &detail, &key);
    if (bad) {
        refuse(&c, bad, key, detail);
        return 0;
    }
    c.failed = 0;
    for (k = 0; k < PORTS_WATCHED; k++) l.portsc[k] = c.x[TARGET].portsc[k];
    if (smmu_scan(&c, &c.smmu) || fault_regs(&c, &c.before)) {
        refuse(&c, "SMMU_UNREADABLE", 0, 0);
        return 0;
    }
    if (c.smmu.ok && c.smmu.matched)
        say(&c, "SMMU STREAM=%x SMR=%d %s CB=%d NCB=%x", U(XHCI_S1_STREAM_ID), U(c.smmu.matched - 1u), c.smmu.type == 0 ? "TRANS" : c.smmu.type == 1 ? "BYPASS" : "FAULT",
            U(c.smmu.cb), U(c.smmu.numcb));
    else
        say(&c, "SMMU STREAM=%x MATCH=NONE", U(XHCI_S1_STREAM_ID));
    say_faults(&c, "SMMU0", 0, &c.before);

    /* The arena: one, the first that fits the structures, the scratchpad buffers and the two enumeration pages. */
    if (c.x[TARGET].scratch > SCRATCH_MAX) {
        refuse(&c, "SCRATCHPADS", "VALUE", c.x[TARGET].scratch);
        return 0;
    }
    pages = 1u + c.x[TARGET].scratch + ENUM_PAGES;
    for (k = 1; k <= ARENAS; k++) {
        reason = (uint32_t)arena_for(&c, k, pages, &ar);
        if (reason == AR_OK) break;
    }
    if (reason != AR_OK) {
        refuse(&c, "NO_ARENA", 0, 0);
        return 0;
    }

    /* S1: the witness. */
    l.witness = smc_features_reset() == 0;
    say(&c, "WITNESS PSCI_RESET=%s ARENA=%d PAGES=%d RESET_AFTER_RS=%d..%d S", l.witness ? "OK" : "MISSING", U(ar.id), U(pages), U(RESET_BASE_S),
        U(RESET_BASE_S + 3 * RESET_STEP_S));
    if (!l.witness) {
        refuse(&c, "NO_WITNESS", 0, 0);
        return 0;
    }

    /* S2: the fix, or the reason there is none. */
    ll_fix_stage(&c, &l);
    if (l.fix == FIX_STOPPED) {
        c.closing = 1;
        say(&c, "VERDICT STOPPED=SMMU_FIX WHY=%d", U(l.fix_why));
        say(&c, "END FIX=STOPPED WRITES=%d LOADS=%d", U(c.stores), U(c.loads));
        return 0;
    }

    /* S3: ARENA, RESET, PROGRAM. */
    c.arena = ar;
    c.armed = 0;
    r.verdict = V_NONE;
    r.stage = STG_ARENA;
    r.halted = 2;
    l.enum_base = ar.base + (uint64_t)(1u + c.x[TARGET].scratch) * PAGE;
    l.cmd_next = 1;
    if (!say(&c, "NEXT ARENA %d %s %x PAGES %d AFTER %d S", U(ar.id), arena_name[ar.id], ar.base, U(ar.pages), U(WAIT_PRE_S))) why = W_LINES;
    if (!why && !delay_ticks(&c, c.hz * WAIT_PRE_S)) why = W_CLOCK;
    if (!why) {
        c.armed |= G_ARENA;
        arena_build(&c, c.x[TARGET].scratch);
        if (c.ram_refusal) why = W_STORE;
    }
    if (!why) why = ll_announce_group(&c, G_RESET, "RESET", 0, WAIT_PRE_S);
    if (!why) why = xhc_reset(&c, &r);
    if (!why) why = ll_announce_group(&c, G_PROGRAM, "PROGRAM", 0, WAIT_PRE_S);
    if (!why) why = xhc_program(&c, &r);

    /* S4: R/S. The witness was checked above; it is checked again here, where the store is. */
    if (!why && !l.witness) why = W_STORE;
    if (!why) why = ll_announce_group(&c, G_RUN, "RUN", 0, WAIT_NEW_S);
    if (!why) {
        uint32_t stores_before = c.stores;
        l.t_rs = c.a->ops.counter();
        why = xhc_run(&c, &r);
        l.rs_done = c.stores != stores_before;      /* the reset is owed only if the R/S store was really made */
    }
    /* S5: the No Op, then the beacons. */
    if (!why) why = ll_announce_group(&c, G_NOOP, "NOOP", 0, 2);
    if (!why) why = xhc_noop(&c, &r);
    classify(&r, why);
    if (r.verdict == V_OK) l.code = CODE_NOOP;
    if (l.rs_done) {
        if (fault_regs(&c, &now)) {
            smmu = "UNREAD";
        } else {
            if (!faults_same(&c.before, &now)) smmu = "CHANGED";
            c.before = now;
        }
        say_noop(&c, &r, smmu);
        say_faults(&c, "BEACON", 0, &c.before);
    }

    /* S6: the port stage and one enumeration, only over a controller that has just completed a command. */
    if (r.verdict == V_OK && !c.store_refusal && !c.ram_refusal) {
        why = ll_port_stage(&c, &l);
        if (!why && l.port) why = ll_enum_stage(&c, &l);
        if (why) say(&c, "LINK STOPPED=%s", ll_why(why));
        if (l.code == CODE_ENUMERATED)
            say(&c, "DEV P%d USB=%x CLASS=%x MPS0=%d VID=%x PID=%x%s", U(l.port), U(l.usb), U(l.devclass), U(l.mps0), U(l.vid), U(l.pid),
                l.vid == 0x05ac && l.pid == 0x1905 ? " MAC_GADGET" : "");
        else if (l.code == CODE_CONNECTED)
            say(&c, "DEV P%d CONNECTED SPEED=%d NO_DESCRIPTOR", U(l.port), U(l.port_speed));
    }

    /* S7: the verdict. */
    c.closing = 1;
    if (r.verdict == V_OK) say(&c, "VERDICT NOOP_OK ARENA=%d CODE=%d %s", U(c.arena.id), U(l.code), code_name[l.code]);
    else if (r.why) say(&c, "VERDICT %s STAGE=%s WHY=%s CODE=%d", verdict_name[r.verdict], stage_name[r.stage], why_name[r.why], U(l.code));
    else say(&c, "VERDICT %s STAGE=%s CODE=%d", verdict_name[r.verdict], stage_name[r.stage], U(l.code));
    if (l.rs_done) {
        delay_s = RESET_BASE_S + RESET_STEP_S * l.code;
        elapsed = (c.a->ops.counter() - l.t_rs) / c.hz;
        say(&c, "RESET CODE=%d AFTER=%d S FIX=%s STORES=%d LOADS=%d%s", U(l.code), U(delay_s > elapsed ? delay_s - elapsed : 0), fix_name[l.fix], U(c.stores), U(c.loads),
            c.store_refusal || c.ram_refusal ? " STORE_REFUSED" : "");
        /* Only the counter and the SMC from here: a register read of a controller that may be wedged could hold the witness back. */
        if (delay_s > elapsed) (void)delay_ticks(&c, (delay_s - elapsed) * c.hz);
        l.reset_state = RST_SENT;
        (void)smc_system_reset();
        l.reset_state = RST_RETURNED;
        say(&c, "RESET RETURNED");
    }
    /* No R/S, or the reset came back: the halt (when anything beyond the arena was armed) and the undo of the table. */
    {
        uint32_t sts = 0;
        int stopped = W_NONE;
        if (c.armed & ~(unsigned)G_ARENA) stopped = xhc_halt(&c, &sts);
        r.halted = !stopped ? 1 : stopped == W_READ || stopped == W_STORE ? 2 : 0;
        if (r.halted == 1 && (c.armed & G_ARENA)) arena_zero(&c);
        if (l.fix == FIX_APPLIED && l.wtab->unwind()) say(&c, "SMMU UNDO FAILED");
        say(&c, "END HALTED=%s FIX=%s STORES=%d LOADS=%d%s", r.halted == 1 ? "YES" : r.halted == 0 ? "NO" : "UNKNOWN", fix_name[l.fix], U(c.stores), U(c.loads),
            c.store_refusal || c.ram_refusal ? " STORE_REFUSED" : "");
    }
    return 0;
}
