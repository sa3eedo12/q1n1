/* SPDX-License-Identifier: MIT */
/* Payload "llink", the port stage and the enumeration (docs/SP11-PAYLOAD-LLINK.md; llink-priv.h): what happens after the No Op completed. Two new classes of device
 * store, a PORTSC reset (PR, or WPR on an Inactive link) and the doorbell of one slot, each behind its own gate and each opened by its own NEXT line; the words of the
 * arena are stored through ram_put (xhci-io.c), whose gate knows the arena. Every device register read goes through rd32. */
#include "llink-priv.h"

/* NEXT <what>[<number>] AFTER <seconds> S, the wait on the counter, then the group is open (a number of 0 is not printed). W_LINES, nothing opened, if the line could
 * not be printed; W_CLOCK if the counter does not run. The A1 announce is fixed at eight seconds; the ladder waits eight seconds before the stores that no boot ever made
 * (the SMMU, R/S) and three before the others. */
OUT_OF_LINE int ll_announce_group(struct ctx *c, unsigned group, const char *what, unsigned number, unsigned seconds)
{
    int printed = number ? say(c, "NEXT %s%d AFTER %d S", what, U(number), U(seconds)) : say(c, "NEXT %s AFTER %d S", what, U(seconds));
    if (!printed) return W_LINES;
    if (!delay_ticks(c, c->hz * seconds)) return W_CLOCK;
    c->armed |= group;
    return W_NONE;
}

/* ---- Time ----------------------------------------------------------------------------------------------------------------------------- */

/* Microseconds left of the ladder after the R/S store; 0 when it is over or the counter went backwards. */
OUT_OF_LINE uint64_t ll_left_us(const struct ctx *c, const struct ll *l)
{
    uint64_t now = c->a->ops.counter(), used;
    if (now < l->t_rs) return 0;
    used = (now - l->t_rs) * 1000000u / c->hz;
    return used >= (uint64_t)LADDER_S * 1000000u ? 0 : (uint64_t)LADDER_S * 1000000u - used;
}

/* ---- The two new gates ---------------------------------------------------------------------------------------------------------------- */

/* The only store to PORTSC. The group must be open, the controller alive and the port one of the controller's. The value is the current word through PORTSC_KEEP and
 * exactly one more bit: PR on a connected port that is not in reset, or WPR on a link that reads Inactive or in compliance (the warm reset is for a link that no longer
 * trains: xHCI 1.2 section 4.19.5, from memory: INFERRED). Anything else, a change bit included, is refused. */
GATE int port_store(struct ctx *c, unsigned port, uint32_t current, uint32_t value)
{
    const struct xhc *x = &c->x[TARGET];
    uint64_t off;
    uint32_t extra = value ^ (current & PORTSC_KEEP), pls = current >> 5 & 15u;
    if (!(c->armed & G_PORT)) return STORE_NOT_ARMED;
    if (c->dead & (1u << TARGET)) return STORE_DEAD;
    if (!port || port > x->ports || port > PORTS_WATCHED) return STORE_BAD_REG;
    if ((value & PORTSC_KEEP) != value || (extra != P_PR && extra != P_WPR)) return STORE_BITS;
    if (extra == P_PR && (!(current & P_CCS) || (current & P_PR))) return STORE_BITS;
    if (extra == P_WPR && pls != PLS_INACTIVE && pls != PLS_COMPLIANCE) return STORE_BITS;
    off = x->op + OP_PORTSC(port);
    if (off & 3 || off > store_limit() - 4) return STORE_RANGE;
    c->stores++;
    mmio_store32(windows[TARGET].base + off, value);
    return STORE_OK;
}

/* The only store to a doorbell but the command doorbell: doorbell `slot` with target 1, the control endpoint, once the slot's group is open. */
GATE int slot_doorbell(struct ctx *c, uint32_t slot)
{
    const struct xhc *x = &c->x[TARGET];
    uint64_t off = x->db + 4u * (uint64_t)slot;
    if (!(c->armed & G_SLOT)) return STORE_NOT_ARMED;
    if (c->dead & (1u << TARGET)) return STORE_DEAD;
    if (!slot || slot > x->slots) return STORE_BAD_REG;
    if (off & 3 || off > store_limit() - 4) return STORE_RANGE;
    c->stores++;
    mmio_store32(windows[TARGET].base + off, 1u);
    return STORE_OK;
}

OUT_OF_LINE int ll_port_store(struct ctx *c, unsigned port, uint32_t current, uint32_t bit)
{
    int rc = port_store(c, port, current, (current & PORTSC_KEEP) | bit);
    if (rc && !c->store_refusal) c->store_refusal = (uint32_t)rc | 0x80u << 8;
    return rc;
}

OUT_OF_LINE int ll_slot_doorbell(struct ctx *c, uint32_t slot)
{
    int rc = slot_doorbell(c, slot);
    if (rc && !c->store_refusal) c->store_refusal = (uint32_t)rc | 0x81u << 8;
    return rc;
}

/* ---- The port stage ------------------------------------------------------------------------------------------------------------------ */

OUT_OF_LINE int ll_read_port(struct ctx *c, unsigned port, uint32_t *value)
{
    return rd32(c, TARGET, c->x[TARGET].op + OP_PORTSC(port), value, "PORTSC");
}

/* PR on a connected port and a wait for the end of the reset (PR clear, PED set and a change bit, as q1n1's xhci_wait_port: platform/uefi/xhci.c:354-370, OBSERVED on the A16),
 * then the reset recovery time. Returns W_NONE with *after holding the port's word. */
OUT_OF_LINE int ll_port_reset(struct ctx *c, unsigned port, uint32_t current, uint32_t *after)
{
    uint64_t start;
    int why = ll_announce_group(c, G_PORT, "PORT RESET P", port, WAIT_PRE_S);
    if (why) return why;
    if (ll_port_store(c, port, current, P_PR)) return W_STORE;
    start = c->a->ops.counter();
    for (;;) {
        if (ll_read_port(c, port, after)) return c->failure == RD_BUDGET ? W_BUDGET : W_READ;
        if (!(*after & P_CCS)) return W_EVENT;
        if (!(*after & P_PR) && (*after & P_PED) && (*after & (P_PRC | P_WRC))) break;
        if (c->a->ops.counter() - start >= (uint64_t)PORT_RESET_WAIT_US * c->hz / 1000000u) return W_EVENT;
        if (!delay_us(c, POLL_US)) return W_CLOCK;
    }
    if (!delay_us(c, PORT_RECOVERY_US)) return W_CLOCK;
    return ll_read_port(c, port, after) ? W_READ : W_NONE;
}

/* Samples the ports of the target every 250 ms for PORT_WATCH_S (or what is left of the ladder). A link that reads Inactive with nothing connected gets one warm reset
 * (WPR) and is watched on. The first port that is connected is reset if it is not enabled, and is the one enumerated: l->port, l->port_speed, code CONNECTED.
 * Port lines: the first PORT_CHANGE_LINES changes of any word. W_NONE even when no port connects (that is an answer, the code stays); a store or read failure is returned. */
int ll_port_stage(struct ctx *c, struct ll *l)
{
    const struct xhc *x = &c->x[TARGET];
    uint64_t start = c->a->ops.counter(), limit = (uint64_t)PORT_WATCH_S * c->hz;
    unsigned shown = 0, ports = x->ports < PORTS_WATCHED ? x->ports : PORTS_WATCHED;
    for (;;) {
        for (unsigned p = 1; p <= ports; p++) {
            uint32_t sc = 0, after = 0;
            int why;
            if (ll_read_port(c, p, &sc)) return c->failure == RD_BUDGET ? W_BUDGET : W_READ;
            if (sc != l->portsc[p - 1]) {
                if (shown++ < PORT_CHANGE_LINES) say(c, "PORT P%d %P", U(p), U(sc));
                l->portsc[p - 1] = sc;
            }
            if (!(sc & P_CCS)) {
                if ((sc >> 5 & 15u) == PLS_INACTIVE && (sc & P_PP) && !(l->wpr_used >> p & 1u)) {
                    l->wpr_used |= 1u << p;
                    if (ll_left_us(c, l) < (uint64_t)(WAIT_PRE_S + 1) * 1000000u) continue;
                    why = ll_announce_group(c, G_PORT, "WARM RESET P", p, WAIT_PRE_S);
                    if (why) return why;
                    if (ll_port_store(c, p, sc, P_WPR)) return W_STORE;
                }
                continue;
            }
            if (!(sc & P_PED)) {
                if (ll_left_us(c, l) < (uint64_t)(WAIT_PRE_S + 3) * 1000000u) return W_NONE;
                why = ll_port_reset(c, p, sc, &after);
                if (why == W_EVENT) {
                    say(c, "PORT P%d RESET NOT_ENABLED %P", U(p), U(after));
                    continue;
                }
                if (why) return why;
                sc = after;
                l->portsc[p - 1] = sc;
                say(c, "PORT P%d %P", U(p), U(sc));
            }
            if ((sc & P_CCS) && (sc & P_PED)) {
                l->port = p;
                l->port_speed = sc >> 10 & 15u;
                if (l->code < CODE_CONNECTED) l->code = CODE_CONNECTED;
                return W_NONE;
            }
        }
        if (c->a->ops.counter() - start >= limit || !ll_left_us(c, l)) return W_NONE;
        if (!delay_us(c, PORT_SAMPLE_US)) return W_CLOCK;
    }
}

/* ---- Events and commands ----------------------------------------------------------------------------------------------------------- */

/* Writes one TRB of the arena: the parameter and status words, then the control word with its cycle bit last, and cleans the 16 bytes for the xHC. */
OUT_OF_LINE int ll_trb(struct ctx *c, uint64_t at, uint64_t param, uint32_t status, uint32_t control)
{
    ram_put64(c, at, param);
    ram_put(c, at + 8, status);
    dsb_sy();
    ram_put(c, at + 12, control);
    clean_range(c, at, TRB_BYTES);
    return c->ram_refusal ? W_STORE : W_NONE;
}

/* Scans the event ring from its start for the event of `type` that points at `pointer`; the ring holds its first lap only (the cycle bit is 1), and everything valid is
 * taken. W_NONE when found (cc and slot filled), -1 when not yet. The dequeue index is the first slot that is not valid. */
OUT_OF_LINE int ll_scan_events(struct ctx *c, struct ll *l, unsigned type, uint64_t pointer, uint32_t *cc, uint32_t *slot)
{
    uint64_t ring = c->arena.base + OFF_EVENT;
    int found = -1;
    uint32_t index = 0, psc = 0;
    while (index < EVENT_TRBS) {
        uint64_t at = ring + (uint64_t)index * TRB_BYTES, ptr;
        uint32_t control, status;
        for (uint64_t p = at; p < at + TRB_BYTES; p += CACHE_STEP) {
            if (!arena_range(c, p, CACHE_STEP)) return W_STORE;
            dc_civac(p);
        }
        dsb_sy();
        control = ram_load32(at + 12);
        if (!(control & 1u)) break;
        ptr = (uint64_t)ram_load32(at) | (uint64_t)ram_load32(at + 4) << 32;
        status = ram_load32(at + 8);
        if ((control >> 10 & 0x3f) == TRB_PORT_STATUS) psc++;
        if ((control >> 10 & 0x3f) == type && ptr == pointer && found == -1) {
            *cc = status >> 24;
            *slot = control >> 24;
            found = W_NONE;
        }
        index++;
    }
    l->evidx = index;
    if (psc > l->psc_events) l->psc_events = psc;
    return found;
}

/* The ring is handed back and IP cleared once an event was taken: ERDP with EHB at the first slot that is not valid. */
OUT_OF_LINE int ll_ack_events(struct ctx *c, const struct ll *l)
{
    uint64_t dequeue = c->arena.base + OFF_EVENT + (uint64_t)l->evidx * TRB_BYTES;
    if (l->evidx >= EVENT_TRBS - 2u) return W_BUDGET;
    if (store(c, G_NOOP, SR_ERDP_LO, (uint32_t)dequeue | ERDP_EHB) || store(c, G_NOOP, SR_ERDP_HI, (uint32_t)(dequeue >> 32))) return W_STORE;
    if (store(c, G_NOOP, SR_IMAN, IMAN_IP)) return W_STORE;
    return W_NONE;
}

/* Waits for the event of `type` for `pointer` within `timeout_us` (and the rest of the ladder), reading USBSTS between looks: HSE or HCE end the wait. */
OUT_OF_LINE int ll_wait_event(struct ctx *c, struct ll *l, unsigned type, uint64_t pointer, uint32_t timeout_us, uint32_t *cc, uint32_t *slot)
{
    uint64_t start = c->a->ops.counter(), left;
    for (;;) {
        uint32_t sts = 0;
        int found;
        if (rd32(c, TARGET, c->x[TARGET].op + OP_USBSTS, &sts, "USBSTS")) return c->failure == RD_BUDGET ? W_BUDGET : W_READ;
        if (sts & STS_HCE) return W_HCE;
        if (sts & STS_HSE) return W_HSE;
        found = ll_scan_events(c, l, type, pointer, cc, slot);
        if (found == W_STORE) return W_STORE;
        if (found == W_NONE) return ll_ack_events(c, l);
        left = ll_left_us(c, l);
        if (!left || c->a->ops.counter() - start >= (uint64_t)timeout_us * c->hz / 1000000u) return W_EVENT;
        if (!delay_us(c, POLL_US)) return W_CLOCK;
    }
}

/* One command TRB in the next slot of the command ring (the No Op took slot 0 and the ring has 15 usable slots), doorbell 0, and its completion event. */
OUT_OF_LINE int ll_command(struct ctx *c, struct ll *l, uint64_t param, uint32_t control, uint32_t *cc, uint32_t *slot)
{
    uint64_t trb = c->arena.base + OFF_CMD + (uint64_t)l->cmd_next * TRB_BYTES;
    int why;
    if (l->cmd_next >= CMD_TRBS - 1u) return W_BUDGET;
    l->cmd_next++;
    why = ll_trb(c, trb, param, 0, control | 1u);
    if (why) return why;
    if (store(c, G_NOOP, SR_DB0, 0)) return W_STORE;
    why = ll_wait_event(c, l, TRB_CMD_COMPLETION, trb, CMD_WAIT_US, cc, slot);
    if (why) return why;
    return *cc == CC_SUCCESS ? W_NONE : W_CODE;
}

/* ---- The enumeration ------------------------------------------------------------------------------------------------------------------ */

OUT_OF_LINE uint32_t ll_mps0(uint32_t speed)
{
    return speed == 3 ? 64u : speed >= 4 ? 512u : 8u;
}

/* ENABLE_SLOT, the device and input contexts, ADDRESS_DEVICE (BSR 0) and one GET_DESCRIPTOR(DEVICE) on the control endpoint, after the slot's NEXT line. A low or full speed
 * device is read for 8 bytes only (its real packet size is in that eighth byte, and the endpoint context was set to 8: reading 18 would overrun it); a high or super speed
 * device for 18. Nothing else: no SET_CONFIGURATION, no endpoint but the control one. The layout is xHCI 1.2 sections 6.2.2, 6.2.3, 6.2.5 and 6.4.1.2.1, and q1n1's
 * xhci_address_device (platform/uefi/xhci.c:381-): VERIFIED against that code, which enumerated a Mac on the A16. */
int ll_enum_stage(struct ctx *c, struct ll *l)
{
    const struct xhc *x = &c->x[TARGET];
    uint64_t dev = l->enum_base + E_DEVCTX, ring = l->enum_base + E_RING, buf = l->enum_base + E_BUF, input = l->enum_base + E_INCTX, ctx = x->csz;
    uint32_t cc = 0, slot = 0, length = l->port_speed >= 3 ? 18u : 8u, mps = ll_mps0(l->port_speed), w[5];
    int why;
    if (!l->port || !l->port_speed || (x->csz != 32u && x->csz != 64u)) return W_READ;
    if (ll_left_us(c, l) < (uint64_t)(WAIT_PRE_S + 3) * 1000000u) return W_EVENT;
    why = ll_announce_group(c, G_SLOT, "ENUMERATE P", l->port, WAIT_PRE_S);
    if (why) return why;
    why = ll_command(c, l, 0, TRB_ENABLE_SLOT << 10, &cc, &slot);
    if (why) return why;
    l->slot = slot;
    if (!slot || slot > x->slots) return W_CODE;
    /* Device context pointer in DCBAA[slot]; input context: add slot and EP0, the slot context (speed, one entry, root port), EP0 (control, CErr 3, packet size, ring). */
    ram_put64(c, c->arena.base + OFF_DCBAA + 8u * l->slot, dev);
    ram_put(c, input + 4, 3u);
    ram_put(c, input + ctx, 1u << 27 | l->port_speed << 20);
    ram_put(c, input + ctx + 4, l->port << 16);
    ram_put(c, input + 2 * ctx + 4, 3u << 1 | 4u << 3 | mps << 16);
    ram_put64(c, input + 2 * ctx + 8, ring | 1u);
    ram_put(c, input + 2 * ctx + 16, 8u);
    clean_range(c, c->arena.base + OFF_DCBAA, 8u * (l->slot + 1u));
    clean_range(c, input, 3 * ctx);
    if (c->ram_refusal) return W_STORE;
    why = ll_command(c, l, input, TRB_ADDRESS_DEVICE << 10 | l->slot << 24, &cc, &slot);
    if (why) return why;
    /* GET_DESCRIPTOR(DEVICE): setup (immediate data, IN), data, status with IOC; the event points at the status TRB. */
    w[0] = 0x0100u << 16 | 6u << 8 | 0x80u;
    w[1] = length << 16;
    ram_put(c, ring, w[0]);
    ram_put(c, ring + 4, w[1]);
    ram_put(c, ring + 8, 8u);
    ram_put(c, ring + 12, TRB_SETUP << 10 | 3u << 16 | 1u << 6 | 1u);
    ram_put64(c, ring + TRB_BYTES, buf);
    ram_put(c, ring + TRB_BYTES + 8, length);
    ram_put(c, ring + TRB_BYTES + 12, TRB_DATA << 10 | 1u << 16 | 1u);
    ram_put(c, ring + 2 * TRB_BYTES + 12, TRB_STATUS << 10 | 1u << 5 | 1u);
    clean_range(c, ring, 3 * TRB_BYTES);
    if (c->ram_refusal) return W_STORE;
    if (ll_slot_doorbell(c, l->slot)) return W_STORE;
    why = ll_wait_event(c, l, TRB_TRANSFER_EVENT, ring + 2 * TRB_BYTES, XFER_WAIT_US, &cc, &slot);
    if (why) return why;
    if (cc != CC_SUCCESS) return W_CODE;
    for (uint64_t p = buf & ~(uint64_t)(CACHE_STEP - 1); p < buf + 32; p += CACHE_STEP) {
        if (!arena_range(c, p, CACHE_STEP)) return W_STORE;
        dc_civac(p);
    }
    dsb_sy();
    w[0] = ram_load32(buf);
    w[1] = ram_load32(buf + 4);
    w[2] = ram_load32(buf + 8);
    w[3] = ram_load32(buf + 12);
    if ((w[0] >> 8 & 0xff) != 1u || (w[0] & 0xff) < 8u) return W_CODE;
    l->usb = w[0] >> 16;
    l->devclass = w[1] & 0xff;
    l->mps0 = w[1] >> 24;
    if (length >= 18) {
        l->vid = w[2] & 0xffff;
        l->pid = w[2] >> 16;
    }
    l->code = CODE_ENUMERATED;
    return W_NONE;
}
