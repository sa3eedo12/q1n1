/* SPDX-License-Identifier: MIT */
/* Payload "linksnap1" (stick name LINKSNP1.BIN, because the manifest tool refuses a nine-letter stem): step L0 of the live-link study, a read-only survey of the two USB controllers the
 * firmware left behind and of the SMMU words that decide whether their DMA can reach RAM. docs/SP11-PAYLOAD-LINKSNAP1.md has the page, what each token means and what it does not answer;
 * docs/SP11-PAYLOAD-LINKSNAP1-EVIDENCE.md every register with its file:line, its risk class and its evidence label.
 * It reads, in this order and each at most once: the power and bus-clock words of both controllers (GATE); their xHCI capability words, and, where the capability word says CAPLENGTH 0x20,
 * USBCMD, USBSTS, the low half of DCBAAP and the two PORTSC words (XHC); their DWC3 core words, GSNPSID, GCTL, GSTS, GUID, GBUSERRADDR0 and GHWPARAMS0 to 8 (DWC); the apps SMMU's identity and
 * fault words, three stream match entries and context-bank types around the two USB streams, and the words of context bank 3 (SMMU). It stores nothing: no run/stop, no reset, no port
 * power, no ring, no DMA, no write to a device, to the SMMU or to RAM but this payload's own stack. It is not a link, and it
 * proves nothing about one: the xHC stores of boots 15 to 19 are what ended in a dark panel, and this payload makes none of them.
 *
 * Every access is an ops.load32 (a synchronous abort comes back as a code, never as an exception; an SError is neither caught by it nor printed); the only system register is CurrentEL:
 * there is no counter, no wait and no second snapshot. A controller's rows are read only while its GDSC reports power and its master, cfg-noc and aggre clocks run (a load from a block
 * without its bus clock can hang the SoC and no guard recovers that): otherwise they print GATED. Operational rows need CAPLENGTH 0x20 and a port row needs the port to exist; the
 * SMMU's match entries and banks need the geometry its ID words report. The first all-ones word of a row where that cannot be a value ends the page; the first abort in a window ends the
 * reads of the window. Every block is announced by a `NEXT <block>` line before its first load and is not read at all if the line cannot be printed, so that the last line on the panel
 * names what hung; a line is read whole and printed before the first load of the next, so that a hang keeps every line before it. No pointer is kept in memory (the three ops are copied
 * into the context as function pointers, every data pointer is an argument or a local), so that the compiled-code audit (tools/sp11_payload_linksnap1_audit.py) and the binary check of
 * tools/sp11_payload_memcheck.py can both check the base of every store (neither checks its offset). No tick, no SMC, no HVC, no barrier.
 *
 * Page: two header lines; for each block its `NEXT` line and its lines of at most four words, `KEY=VALUE` with a check `K=` of the line; the end line. A value below 10 is one digit, a
 * larger one 0X and the fewest upper-case hex digits; the words are raw, the host parser decodes them. At most LINE_CAP lines whatever the hardware says. */
#include "payload-util.h"

#ifdef Q1N1_PAYLOAD_HOST_TEST
/* No MRS can run on a build machine: the host test supplies the register file. */
uint64_t pl_host_sysreg(const char *name);
#define SYSREG(name) pl_host_sysreg(#name)
#else
#define SYSREG(name) ({ uint64_t value_; __asm__ volatile("mrs %0, " #name : "=r"(value_)); value_; })
#endif

#include "linksnap1-regs.h"

#define PREFIX "PAYLOAD LINKSNAP1 "
#define OUT_OF_LINE static __attribute__((noinline))     /* one body per helper: the binary stays small enough to audit by eye */
#define LEGEND "KEY=VALUE FAULT:6=ABORT SKIP=NOT READ GATED=NOT SAFE TO READ K=LINE CRC16"
_Static_assert(sizeof PREFIX - 1 + sizeof LEGEND - 1 <= Q1N1_PAYLOAD_LINE_MAX, "linksnap1: the legend fits a line");
/* The widest line: four words of the widest form (`KEY=0XFFFFFFFF`, four-character keys) and the check, after a head of at most four characters. */
_Static_assert(sizeof PREFIX - 1 + 4 + 4 * (1 + 4 + 1 + 10) + 7 <= LINE_FILL, "linksnap1: a line of four words fits");

/* Why a read did not give a value: RD_RANGE and RD_ALIGN are table defects (nothing is loaded), RD_DEAD an earlier abort in the window, RD_STOP an earlier all-ones word. */
enum { RD_OK, RD_RANGE, RD_ALIGN, RD_DEAD, RD_STOP, RD_BUDGET, RD_FAULT };

struct val {
    uint32_t v;                     /* the word; for V_FAULT, the code load32 returned */
    uint8_t st, pad[3];
};
_Static_assert(sizeof(struct val) == 8, "linksnap1: a word record is 8 bytes");

struct ctx {
    void (*puts)(const char *line);
    uint32_t (*hex)(char *dst, uint32_t cap, uint64_t value);
    int32_t (*load32)(uint64_t addr, uint32_t *out);
    uint32_t word;                  /* the load32 destination: the runner wants it on the payload stack, and the context is */
    uint32_t err;                   /* what the last failed load32 returned */
    uint32_t loads, lines, cuts, faults, skips, gated, blocks;
    uint32_t dead;                  /* a bit per window in which a load aborted */
    uint32_t stop;                  /* 0, or the row of the first all-ones word plus one: nothing is read after it */
    struct val v[R_COUNT];
};

/* ---- Text ---- */

OUT_OF_LINE void tx(struct pl_line *line, const char *text)
{
    pl_text(line, text);
}

OUT_OF_LINE void hx(const struct ctx *c, struct pl_line *line, uint64_t value)
{
    line->len += c->hex(line->buf + line->len, Q1N1_PAYLOAD_LINE_MAX + 1 - line->len, value);
}

OUT_OF_LINE void dec(struct pl_line *line, uint64_t value)
{
    char digits[20];
    unsigned n = 0;
    do {
        digits[n++] = (char)('0' + value % 10);
        value /= 10;
    } while (value);
    while (n && line->len < Q1N1_PAYLOAD_LINE_MAX) line->buf[line->len++] = digits[--n];
    line->buf[line->len] = 0;
}

OUT_OF_LINE void num(const struct ctx *c, struct pl_line *line, uint64_t value)
{
    if (value < 10) dec(line, value);
    else hx(c, line, value);
}

/* Four digits whatever the value: the check of a line is read in columns. */
OUT_OF_LINE void hex4(struct pl_line *line, uint32_t value)
{
    for (unsigned shift = 16; shift;) {
        shift -= 4;
        if (line->len < Q1N1_PAYLOAD_LINE_MAX) line->buf[line->len++] = "0123456789ABCDEF"[value >> shift & 15];
    }
    line->buf[line->len] = 0;
}

/* The lines that may still be printed: the end line keeps the last of LINE_CAP. */
OUT_OF_LINE int room(const struct ctx *c)
{
    return c->lines + CLOSING_LINES < LINE_CAP;
}

/* A line counts against LINE_CAP; the end line may use what the others may not. */
OUT_OF_LINE int emit(struct ctx *c, const struct pl_line *line, unsigned closing)
{
    if (closing ? c->lines >= LINE_CAP : !room(c)) {
        c->cuts++;
        return 0;
    }
    c->lines++;
    c->puts(line->buf);
    return 1;
}

OUT_OF_LINE int say(struct ctx *c, const char *text, unsigned closing)
{
    struct pl_line line;
    pl_begin(&line);
    tx(&line, PREFIX);
    tx(&line, text);
    return emit(c, &line, closing);
}

/* `NEXT <block>`: no line, no read, so that what hangs is named. */
OUT_OF_LINE int announce(struct ctx *c, unsigned block)
{
    struct pl_line line;
    pl_begin(&line);
    tx(&line, PREFIX);
    tx(&line, "NEXT ");
    tx(&line, block_head[block]);
    return emit(c, &line, 0);
}

/* ---- The check of a line ---- */

OUT_OF_LINE uint32_t crc_byte(uint32_t crc, uint32_t byte)
{
    crc ^= byte << 8;
    for (unsigned bit = 0; bit < 8; bit++) crc = (crc & 0x8000u ? crc << 1 ^ CRC_POLY : crc << 1) & 0xffffu;
    return crc;
}

OUT_OF_LINE uint32_t crc_word(uint32_t crc, const struct val *w)
{
    crc = crc_byte(crc, w->st);
    for (unsigned byte = 0; byte < 4; byte++) crc = crc_byte(crc, w->v >> 8 * byte & 0xffu);
    return crc;
}

/* ---- Reads: every access this payload makes goes through load() ---- */

OUT_OF_LINE int load(struct ctx *c, uint64_t phys, uint32_t *value)
{
    int32_t err;
    *value = 0;
    if (c->loads >= LOAD_CAP) return RD_BUDGET;
    c->loads++;
    err = c->load32(phys, &c->word);
    if (err) {
        c->err = (uint32_t)err;
        return RD_FAULT;
    }
    *value = c->word;
    return RD_OK;
}

/* A register at a place. A window the table does not have, an unaligned offset and an offset past the end of its window are refused before anything is loaded (the window's size is a whole
 * number of words, so an aligned offset inside it has its four bytes); nothing is loaded after an all-ones word; and the first abort in a window ends the reads of the window: whatever
 * stopped one load would stop the next, and nothing is retried. The shipped table never trips the first three: the host test calls this on its own to hold them. */
OUT_OF_LINE int rd_at(struct ctx *c, unsigned win, uint32_t off, uint32_t *value)
{
    int rc;
    *value = 0;
    if (win >= WINDOWS) return RD_RANGE;
    if (off & 3) return RD_ALIGN;
    if (off >= windows[win].size) return RD_RANGE;
    if (c->stop) return RD_STOP;
    if (c->dead >> win & 1) return RD_DEAD;
    rc = load(c, windows[win].base + off, value);
    if (rc == RD_FAULT) c->dead |= 1u << win;
    return rc;
}

/* A register of the table; a row the table does not have is refused. */
OUT_OF_LINE int rd32(struct ctx *c, unsigned id, uint32_t *value)
{
    *value = 0;
    if (id >= R_COUNT) return RD_RANGE;
    return rd_at(c, regs[id].win, regs[id].off, value);
}

/* ---- The gates ---- */

/* A word that read and is not what a failed read returns. */
OUT_OF_LINE int word_ok(const struct ctx *c, unsigned id)
{
    return c->v[id].st == V_OK && c->v[id].v != 0xffffffffu;
}

/* Whether controller `k` (0 usb_1_ss0, 1 usb_1_ss1) may be read: every word of its gate rows read, its GDSC says the domain is powered (PWR_ON, bit 31: gdsc.c:21) and its master, cfg-noc and
 * aggre branch clocks run (CLK_OFF, bit 31, clear, or the NoC FSM status, bits 30:28, ON: clk-branch.c:54-58 counts that as running). Anything else, including a word that did not read,
 * keeps the controller unread: a controller whose bus clock is stopped may hang the SoC on a load, and a GDSC that reads unpowered because it polls CFG_GDSCR instead (gdsc.c:67-83) only
 * costs this page its values, which is an answer too. */
OUT_OF_LINE int ctrl_open(const struct ctx *c, unsigned k)
{
    unsigned first = 4u * k;
    if (!word_ok(c, first) || !(c->v[first].v >> 31 & 1)) return 0;
    for (unsigned i = 1; i < 4; i++) {
        uint32_t word;
        if (!word_ok(c, first + i)) return 0;
        word = c->v[first + i].v;
        if (word >> 31 & 1 && (word >> 28 & 7) != 2) return 0;
    }
    return 1;
}

/* The operational offsets of the table assume CAPLENGTH 0x20 (the low byte of the first capability word; OBSERVED on both controllers in S0, S0b and boot 18A). */
OUT_OF_LINE int oper_open(const struct ctx *c, unsigned k)
{
    unsigned cap = k ? R_CAPB : R_CAPA;
    return ctrl_open(c, k) && word_ok(c, cap) && (c->v[cap].v & 0xffu) == 0x20u;
}

/* HCSPARAMS1 bits 31:24 are MaxPorts (xhci-caps.h:24). */
OUT_OF_LINE int port_open(const struct ctx *c, unsigned k, unsigned port)
{
    unsigned hcs1 = (k ? R_CAPB : R_CAPA) + 1u;
    return oper_open(c, k) && word_ok(c, hcs1) && (c->v[hcs1].v >> 24) >= port;
}

/* ID0 bits 7:0 are NUMSMRG, the number of stream match registers (arm-smmu.h:57). */
OUT_OF_LINE int smr_open(const struct ctx *c, unsigned index)
{
    return word_ok(c, R_ID0) && (c->v[R_ID0].v & 0xffu) > index;
}

/* The context banks are at 0x80000 + n * 0x1000 when ID1 says 4 KiB pages (bit 31 clear) and NUMPAGENDXB 6 (bits 30:28): 2 << NUMPAGENDXB pages of the global spaces come first
 * (arm-smmu.c:1845-1854, arm-smmu.h:479-482 and 516-518); NUMCB, bits 7:0, bounds the bank. */
OUT_OF_LINE int bank_open(const struct ctx *c, unsigned bank)
{
    uint32_t id1 = c->v[R_ID1].v;
    return word_ok(c, R_ID1) && !(id1 >> 31) && (id1 >> 28 & 7) == 6 && (id1 & 0xffu) > bank;
}

/* Whether a row's own condition holds. The gate rows' words are read before any row that depends on them, because they are earlier in the table. */
OUT_OF_LINE int gate_closed(const struct ctx *c, unsigned id)
{
    const struct reg *r = &regs[id];
    unsigned k = r->win == WIN_U1;
    switch (r->gate) {
    case GT_CTRL:
        return !ctrl_open(c, k);
    case GT_OPER:
        return !oper_open(c, k);
    case GT_PORT:
        return !port_open(c, k, r->arg);
    case GT_SMR:
        return !smr_open(c, r->arg);
    case GT_CB:
        return !bank_open(c, r->arg);
    default:
        return 0;
    }
}

/* One row: its load, or the reason there is none. A word of all ones is what a failed read returns: where it cannot be a value of the register it ends the page, after the line it is in. */
OUT_OF_LINE void read_row(struct ctx *c, unsigned id)
{
    struct val *w = &c->v[id];
    uint32_t word = 0;
    int rc = RD_STOP;
    w->v = 0;
    w->st = V_NONE;
    w->pad[0] = w->pad[1] = w->pad[2] = 0;
    if (!c->stop) {
        if (gate_closed(c, id)) {
            w->st = V_GATED;
            c->gated++;
            c->blocks |= 1u << regs[id].block;
            return;
        }
        rc = rd32(c, id, &word);
    }
    switch (rc) {
    case RD_OK:
        w->v = word;
        w->st = V_OK;
        if (word == 0xffffffffu && !(regs[id].flags & F_ANY)) c->stop = id + 1u;
        break;
    case RD_FAULT:
        w->v = c->err;
        w->st = V_FAULT;
        c->faults++;
        c->blocks |= 1u << regs[id].block;
        break;
    case RD_DEAD:
    case RD_STOP:
        w->st = V_SKIP;
        c->skips++;
        c->blocks |= 1u << regs[id].block;
        break;
    case RD_BUDGET:
        w->st = V_BUDGET;
        c->blocks |= 1u << regs[id].block;
        break;
    default:
        break;
    }
}

/* ---- The page ---- */

/* The text of one word: the runner's 0X form, or why there is none. */
OUT_OF_LINE void put_row(const struct ctx *c, struct pl_line *line, unsigned id)
{
    const struct val *w = &c->v[id];
    tx(line, " ");
    tx(line, regs[id].key);
    tx(line, "=");
    switch (w->st) {
    case V_OK:
        num(c, line, w->v);
        break;
    case V_FAULT:
        tx(line, "FAULT:");
        dec(line, w->v);
        break;
    case V_SKIP:
        tx(line, "SKIP");
        break;
    case V_BUDGET:
        tx(line, "BUDGET");
        break;
    case V_GATED:
        tx(line, "GATED");
        break;
    default:
        tx(line, "NA");
        break;
    }
}

/* One line of the table: its rows are read, then the line goes out with the check of what it shows. A line the page has no room for is not read: nothing is read that cannot be shown. */
OUT_OF_LINE void table_line(struct ctx *c, unsigned li)
{
    const struct line_def *d = &lines[li];
    struct pl_line line;
    uint32_t crc = CRC_INIT;
    if (!room(c)) {
        c->cuts++;
        c->blocks |= 1u << d->block;
        return;
    }
    for (unsigned id = d->first; id < d->end; id++) read_row(c, id);
    pl_begin(&line);
    tx(&line, PREFIX);
    tx(&line, d->head);
    for (unsigned id = d->first; id < d->end; id++) {
        put_row(c, &line, id);
        crc = crc_word(crc, &c->v[id]);
    }
    tx(&line, " K=");
    hex4(&line, crc);
    emit(c, &line, 0);
}

/* A block of the table. Nothing is announced after an all-ones word. */
OUT_OF_LINE void run_block(struct ctx *c, unsigned block)
{
    if (c->stop) return;
    if (!announce(c, block)) {
        c->blocks |= 1u << block;
        return;
    }
    for (unsigned li = 0; li < LINES && !c->stop; li++) {
        if (lines[li].block == block) table_line(c, li);
    }
}

uint64_t payload_entry(const struct q1n1_payload_args *a);
uint64_t payload_entry(const struct q1n1_payload_args *a)
{
    struct ctx c;
    struct pl_line line;
    if (!pl_args_ok(a)) return Q1N1_PAYLOAD_RET_BAD_ARGS;
    for (size_t i = 0; i < sizeof c; i++) ((volatile uint8_t *)&c)[i] = 0;
    c.puts = a->ops.puts;
    c.hex = a->ops.hex;
    c.load32 = a->ops.load32;
    if ((SYSREG(CurrentEL) >> 2 & 3) != 2) {
        say(&c, "SKIPPED_NOT_AT_EL2", 1);
        return 0;
    }
    if (!c.load32) {
        say(&c, "REFUSED_NO_LOAD32", 1);
        return Q1N1_PAYLOAD_RET_BAD_ARGS;
    }

    pl_begin(&line);
    tx(&line, PREFIX);
    tx(&line, "READ ONLY EL=2 STAGE=L0 CAP=");
    dec(&line, LOAD_CAP);
    tx(&line, "/");
    dec(&line, LINE_CAP);
    emit(&c, &line, 0);
    say(&c, LEGEND, 0);

    for (unsigned block = 0; block < BLOCKS; block++) run_block(&c, block);
    if (c.stop) {
        for (unsigned block = regs[c.stop - 1u].block; block < BLOCKS; block++) c.blocks |= 1u << block;
    }

    pl_begin(&line);
    tx(&line, PREFIX);
    tx(&line, "END LOADS=");
    dec(&line, c.loads);
    tx(&line, " FAULTS=");
    dec(&line, c.faults);
    tx(&line, " SKIPS=");
    dec(&line, c.skips);
    tx(&line, " GATED=");
    dec(&line, c.gated);
    tx(&line, " BLK=");
    num(&c, &line, c.blocks);
    tx(&line, " CUTS=");
    dec(&line, c.cuts);
    tx(&line, " LINES=");
    dec(&line, c.lines + 1u);
    tx(&line, " STOP=");
    if (c.stop) tx(&line, regs[c.stop - 1u].key);
    else tx(&line, "NONE");
    emit(&c, &line, 1);
    return 0;
}
