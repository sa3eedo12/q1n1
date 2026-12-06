/* SPDX-License-Identifier: MIT */
/* Host test of the payload "linksnap1" (payloads/linksnap1.c): the model, the reference and the suites in one file. The payload is built natively with Q1N1_PAYLOAD_HOST_TEST, so that
 * CurrentEL comes from a scripted register file and every load from a model of the four windows with this file's OWN list of rows (below, written from the design, docs/SP11-PAYLOAD-
 * LINKSNAP1.md, and not from the payload's table). tools/test-q1n1-sp11-payload-linksnap1.py drives the build under ASan and UBSan, and builds it again with LINKSNAP1_SRC pointing at a
 * seeded-bug copy of the payload to show that each mutant is refused.
 *
 * Two independent things judge every run. The first is a REFERENCE: an interpreter written apart from the payload that reads the model's fixture (a word per row, an abort per row or per
 * window) and says what the page must be, line by line, and which rows the payload must load and when. The second is a set of RULES checked at every load and every line, whatever the
 * fixture: a load that is not 4-byte aligned, past the ABI's 4096 or the payload's cap, at an address this file's list does not name, of a row twice, in a window after an abort in it, after an
 * all-ones word, of a controller's row while this file's own rule says its gate is closed, of a block's first row without its `NEXT` line as the last line printed, of a line's first row
 * without the line before it printed, in the middle of a line after a line went out; a system register other than CurrentEL; more lines than the ABI or the payload's cap; a line of more than
 * 95 characters or outside the page font; a missing end line. Any access that reaches a device window other than through load32 (the windows are unmapped here, so a payload that dereferences
 * one dies on a signal that this file turns into that verdict). Suites: table, unit, decode, gate, stop, faults, hang, random, units, el, and (smaller caps only) caps.
 * `--page` prints the unit-like page, `--numbers` the numbers the document quotes. Nothing here ran on hardware. Evidence: EXPERIMENTAL (host model only). */
#define _GNU_SOURCE
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef LINKSNAP1_SRC
#define LINKSNAP1_SRC "../payloads/linksnap1.c"
#endif
#include LINKSNAP1_SRC

#pragma clang diagnostic ignored "-Wunused-function"     /* a capped build runs only the cap suite, the shipped one all the others */

/* ---- This file's own list of rows ----------------------------------------------------------------------------------------------------------------- */

enum { XW_GCC, XW_U0, XW_U1, XW_SMMU, XW_COUNT };
enum { XB_GATE, XB_XHC, XB_DWC, XB_SMMU, XB_COUNT };
static const struct {
    uint64_t base;
    uint32_t size;
} XW[XW_COUNT] = {{0x00100000u, 0x200000u}, {0x0a600000u, 0xfc100u}, {0x0a800000u, 0xfc100u}, {0x15000000u, 0x100000u}};
static const char XB_HEAD[XB_COUNT][5] = {"GATE", "XHC", "DWC", "SMMU"};

/* Page order, window, block, offset, key, `any` (an all-ones word is a possible value: it does not end the page), and the row's gate: N none, C the controller is open, O C and CAPLENGTH is
 * 0x20, P O and the port exists (`arg` is the port), S the SMMU has more than `arg` match entries, B the SMMU's 4 KiB pages and NUMPAGENDXB 6 hold and it has more than `arg` banks. */
struct x_reg {
    uint8_t win, block, any, gate, arg;
    uint32_t off;
    char key[8];
};
#define XR(w, b, o, key, any, g, arg) {w, b, any, g, arg, o, key}
static const struct x_reg XR_[] = {
    XR(XW_GCC, XB_GATE, 0x39004, "GDSA", 0, 'N', 0), XR(XW_GCC, XB_GATE, 0x39018, "MSTA", 0, 'N', 0), XR(XW_GCC, XB_GATE, 0x3908c, "CFGA", 0, 'N', 0), XR(XW_GCC, XB_GATE, 0x39090, "AGGA", 0, 'N', 0),
    XR(XW_GCC, XB_GATE, 0xa1004, "GDSB", 0, 'N', 0), XR(XW_GCC, XB_GATE, 0xa1018, "MSTB", 0, 'N', 0), XR(XW_GCC, XB_GATE, 0xa108c, "CFGB", 0, 'N', 0), XR(XW_GCC, XB_GATE, 0xa1090, "AGGB", 0, 'N', 0),
    XR(XW_U0, XB_XHC, 0x00, "CAPA", 0, 'C', 0), XR(XW_U0, XB_XHC, 0x04, "HS1A", 0, 'C', 0), XR(XW_U0, XB_XHC, 0x08, "HS2A", 0, 'C', 0), XR(XW_U0, XB_XHC, 0x0c, "HS3A", 0, 'C', 0),
    XR(XW_U0, XB_XHC, 0x10, "HC1A", 0, 'C', 0), XR(XW_U0, XB_XHC, 0x14, "DBOA", 0, 'C', 0), XR(XW_U0, XB_XHC, 0x18, "RTOA", 0, 'C', 0), XR(XW_U0, XB_XHC, 0x1c, "HC2A", 0, 'C', 0),
    XR(XW_U1, XB_XHC, 0x00, "CAPB", 0, 'C', 0), XR(XW_U1, XB_XHC, 0x04, "HS1B", 0, 'C', 0), XR(XW_U1, XB_XHC, 0x08, "HS2B", 0, 'C', 0), XR(XW_U1, XB_XHC, 0x0c, "HS3B", 0, 'C', 0),
    XR(XW_U1, XB_XHC, 0x10, "HC1B", 0, 'C', 0), XR(XW_U1, XB_XHC, 0x14, "DBOB", 0, 'C', 0), XR(XW_U1, XB_XHC, 0x18, "RTOB", 0, 'C', 0), XR(XW_U1, XB_XHC, 0x1c, "HC2B", 0, 'C', 0),
    XR(XW_U0, XB_XHC, 0x20, "CMDA", 0, 'O', 0), XR(XW_U0, XB_XHC, 0x24, "STSA", 0, 'O', 0), XR(XW_U0, XB_XHC, 0x50, "DCBA", 1, 'O', 0), XR(XW_U0, XB_XHC, 0x420, "PR1A", 0, 'P', 1),
    XR(XW_U0, XB_XHC, 0x430, "PR2A", 0, 'P', 2), XR(XW_U1, XB_XHC, 0x20, "CMDB", 0, 'O', 0), XR(XW_U1, XB_XHC, 0x24, "STSB", 0, 'O', 0), XR(XW_U1, XB_XHC, 0x50, "DCBB", 1, 'O', 0),
    XR(XW_U1, XB_XHC, 0x420, "PR1B", 0, 'P', 1), XR(XW_U1, XB_XHC, 0x430, "PR2B", 0, 'P', 2),
    XR(XW_U0, XB_DWC, 0xc120, "IDA", 0, 'C', 0), XR(XW_U0, XB_DWC, 0xc110, "GCA", 0, 'C', 0), XR(XW_U0, XB_DWC, 0xc118, "GSA", 0, 'C', 0), XR(XW_U0, XB_DWC, 0xc130, "BE0A", 1, 'C', 0),
    XR(XW_U1, XB_DWC, 0xc120, "IDB", 0, 'C', 0), XR(XW_U1, XB_DWC, 0xc110, "GCB", 0, 'C', 0), XR(XW_U1, XB_DWC, 0xc118, "GSB", 0, 'C', 0), XR(XW_U1, XB_DWC, 0xc130, "BE0B", 1, 'C', 0),
    XR(XW_U0, XB_DWC, 0xc128, "GUA", 1, 'C', 0), XR(XW_U0, XB_DWC, 0xc140, "HW0A", 0, 'C', 0), XR(XW_U0, XB_DWC, 0xc144, "HW1A", 0, 'C', 0), XR(XW_U0, XB_DWC, 0xc148, "HW2A", 0, 'C', 0),
    XR(XW_U0, XB_DWC, 0xc14c, "HW3A", 0, 'C', 0), XR(XW_U0, XB_DWC, 0xc150, "HW4A", 0, 'C', 0), XR(XW_U0, XB_DWC, 0xc154, "HW5A", 0, 'C', 0), XR(XW_U0, XB_DWC, 0xc158, "HW6A", 0, 'C', 0),
    XR(XW_U0, XB_DWC, 0xc15c, "HW7A", 0, 'C', 0), XR(XW_U1, XB_DWC, 0xc128, "GUB", 1, 'C', 0), XR(XW_U1, XB_DWC, 0xc140, "HW0B", 0, 'C', 0), XR(XW_U1, XB_DWC, 0xc144, "HW1B", 0, 'C', 0),
    XR(XW_U1, XB_DWC, 0xc148, "HW2B", 0, 'C', 0), XR(XW_U1, XB_DWC, 0xc14c, "HW3B", 0, 'C', 0), XR(XW_U1, XB_DWC, 0xc150, "HW4B", 0, 'C', 0), XR(XW_U1, XB_DWC, 0xc154, "HW5B", 0, 'C', 0),
    XR(XW_U1, XB_DWC, 0xc158, "HW6B", 0, 'C', 0), XR(XW_U1, XB_DWC, 0xc15c, "HW7B", 0, 'C', 0), XR(XW_U0, XB_DWC, 0xc600, "HW8A", 0, 'C', 0), XR(XW_U1, XB_DWC, 0xc600, "HW8B", 0, 'C', 0),
    XR(XW_SMMU, XB_SMMU, 0x00, "SCR0", 0, 'N', 0), XR(XW_SMMU, XB_SMMU, 0x10, "SACR", 0, 'N', 0), XR(XW_SMMU, XB_SMMU, 0x20, "ID0", 0, 'N', 0), XR(XW_SMMU, XB_SMMU, 0x24, "ID1", 0, 'N', 0),
    XR(XW_SMMU, XB_SMMU, 0x28, "ID2", 0, 'N', 0), XR(XW_SMMU, XB_SMMU, 0x3c, "ID7", 0, 'N', 0), XR(XW_SMMU, XB_SMMU, 0x48, "GFSR", 0, 'N', 0), XR(XW_SMMU, XB_SMMU, 0x50, "GFY0", 1, 'N', 0),
    XR(XW_SMMU, XB_SMMU, 0x54, "GFY1", 1, 'N', 0), XR(XW_SMMU, XB_SMMU, 0x58, "GFY2", 1, 'N', 0),
    XR(XW_SMMU, XB_SMMU, 0x808, "SM2", 1, 'S', 2), XR(XW_SMMU, XB_SMMU, 0x80c, "SM3", 1, 'S', 3), XR(XW_SMMU, XB_SMMU, 0x810, "SM4", 1, 'S', 4), XR(XW_SMMU, XB_SMMU, 0x814, "SM5", 1, 'S', 5),
    XR(XW_SMMU, XB_SMMU, 0xc08, "SC2", 1, 'S', 2), XR(XW_SMMU, XB_SMMU, 0xc0c, "SC3", 1, 'S', 3), XR(XW_SMMU, XB_SMMU, 0xc10, "SC4", 1, 'S', 4), XR(XW_SMMU, XB_SMMU, 0xc14, "SC5", 1, 'S', 5),
    XR(XW_SMMU, XB_SMMU, 0x1000, "CB0", 1, 'B', 0), XR(XW_SMMU, XB_SMMU, 0x1004, "CB1", 1, 'B', 1), XR(XW_SMMU, XB_SMMU, 0x1008, "CB2", 1, 'B', 2), XR(XW_SMMU, XB_SMMU, 0x100c, "CB3", 1, 'B', 3),
    XR(XW_SMMU, XB_SMMU, 0x1010, "CB4", 1, 'B', 4), XR(XW_SMMU, XB_SMMU, 0x1014, "CB5", 1, 'B', 5), XR(XW_SMMU, XB_SMMU, 0x1018, "CB6", 1, 'B', 6), XR(XW_SMMU, XB_SMMU, 0x101c, "CB7", 1, 'B', 7),
    XR(XW_SMMU, XB_SMMU, 0x180c, "CA3", 1, 'B', 3), XR(XW_SMMU, XB_SMMU, 0x83000, "SCTL", 1, 'B', 3), XR(XW_SMMU, XB_SMMU, 0x83030, "TCR", 1, 'B', 3), XR(XW_SMMU, XB_SMMU, 0x83010, "TCR2", 1, 'B', 3),
    XR(XW_SMMU, XB_SMMU, 0x83020, "TT0L", 1, 'B', 3), XR(XW_SMMU, XB_SMMU, 0x83024, "TT0H", 1, 'B', 3), XR(XW_SMMU, XB_SMMU, 0x83038, "MAI0", 1, 'B', 3), XR(XW_SMMU, XB_SMMU, 0x8303c, "MAI1", 1, 'B', 3),
    XR(XW_SMMU, XB_SMMU, 0x83058, "FSR", 1, 'B', 3), XR(XW_SMMU, XB_SMMU, 0x83060, "FALO", 1, 'B', 3), XR(XW_SMMU, XB_SMMU, 0x83064, "FAHI", 1, 'B', 3), XR(XW_SMMU, XB_SMMU, 0x83068, "FSY0", 1, 'B', 3),
};
#define XN (sizeof XR_ / sizeof XR_[0])
#define XLINES 26u
/* First row of each page line and the number of rows in it. */
static const uint8_t XL_FIRST[XLINES] = {0, 4, 8, 12, 16, 20, 24, 28, 32, 34, 38, 42, 46, 50, 54, 58, 62, 66, 70, 74, 78, 82, 86, 90, 94, 98};
static const uint8_t XL_COUNT[XLINES] = {4, 4, 4, 4, 4, 4, 4, 4, 2, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 2};
static const uint8_t XB_FIRST[XB_COUNT + 1] = {0, 8, 34, 62, 100};

static unsigned x_row(const char *key)
{
    for (unsigned i = 0; i < XN; i++) if (!strcmp(XR_[i].key, key)) return i;
    fprintf(stderr, "this file has no row %s\n", key);
    exit(2);
}

static unsigned x_line_of(unsigned row)
{
    for (unsigned l = 0; l < XLINES; l++) if (row >= XL_FIRST[l] && row < XL_FIRST[l] + XL_COUNT[l]) return l;
    exit(2);
}

/* ---- The state of the model ----------------------------------------------------------------------------------------------------------------------- */

static uint32_t m_val[XN];              /* what a row reads */
static uint8_t m_flt[XN];               /* a row whose load aborts */
static unsigned m_win_faults;           /* a bit per window every load of which aborts */
static int m_el, m_have_load32, m_bad_args;
static struct {
    unsigned row, nlines;               /* the row loaded, and the lines printed when it was */
    uint32_t value;
    int fault;
} m_loadlog[4200];
static unsigned m_nloadlog;
static char m_lines[128][220];
static unsigned m_nlines, m_nloads, m_nfaults, m_violations, m_sysreg_reads, m_checks, m_fails;
static char m_first_violation[260];
static uint8_t m_seen[XN];              /* a row already loaded in this run */
static unsigned m_dead, m_block_rank, m_lines_at_line_start, m_stopped_row;
static int m_cur_line;
static int m_hang_nth;                  /* the load (0-based) that never returns, or -1 */
static jmp_buf m_hang_jmp;
static int m_hung;
static unsigned m_max_lines, m_max_loads;

static void m_violate(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void m_violate(const char *fmt, ...)
{
    va_list ap;
    if (!m_violations++) {
        va_start(ap, fmt);
        vsnprintf(m_first_violation, sizeof m_first_violation, fmt, ap);
        va_end(ap);
    }
}

static void m_dump(FILE *f)
{
    static unsigned dumps;
    if (dumps++) return;                /* the first failure's page is enough to read; the FAIL lines say the rest */
    fprintf(f, "  page (%u lines, %u loads):\n", m_nlines, m_nloads);
    for (unsigned i = 0; i < m_nlines; i++) fprintf(f, "  %2u %s\n", i, m_lines[i]);
}

#define CHECK(cond) do { m_checks++; if (!(cond)) { m_fails++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); m_dump(stderr); } } while (0)
#define CHECKM(cond, what) do { m_checks++; if (!(cond)) { m_fails++; fprintf(stderr, "FAIL %s:%d: %s: %s\n", __FILE__, __LINE__, #cond, what); m_dump(stderr); } } while (0)

#if defined(__SANITIZE_ADDRESS__)
#define M_SANITIZED 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define M_SANITIZED 1
#endif
#endif
/* The windows are not mapped in this process: a payload that reads or writes one through a pointer instead of load32 dies on a signal whose address is in a window, and that is reported as
 * what it is. Any other signal keeps its default action (and a sanitized build keeps its own report). */
#ifndef M_SANITIZED
static int m_in_window(uint64_t addr)
{
    for (unsigned w = 0; w < XW_COUNT; w++) if (addr >= XW[w].base && addr - XW[w].base < XW[w].size) return 1;
    return 0;
}

static void m_trap(int sig, siginfo_t *info, void *unused)
{
    static const char verdict[] = "FAIL: an access reached a device window without load32\n";
    (void)unused;
    if (m_in_window((uint64_t)(uintptr_t)info->si_addr)) {
        if (write(2, verdict, sizeof verdict - 1) < 0) _exit(2);
        _exit(1);
    }
    signal(sig, SIG_DFL);
}
#endif

static void m_install_trap(void)
{
#ifndef M_SANITIZED
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = m_trap;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
#endif
}

static int m_row_of(uint64_t addr)
{
    for (unsigned i = 0; i < XN; i++) if (XW[XR_[i].win].base + XR_[i].off == addr) return (int)i;
    return -1;
}

/* ---- This file's own rules for the gates ---------------------------------------------------------------------------------------------------------- */

/* `known[i]`: the row was read and gave a word; `value[i]` the word. All ones is no usable word for a gate. */
static int x_usable(const int known[], const uint32_t value[], unsigned i)
{
    return known[i] && value[i] != 0xffffffffu;
}

static int x_ctrl_open(const int known[], const uint32_t value[], unsigned k)
{
    if (!x_usable(known, value, 4 * k) || !(value[4 * k] >> 31)) return 0;
    for (unsigned j = 1; j < 4; j++) {
        uint32_t w = value[4 * k + j];
        if (!x_usable(known, value, 4 * k + j)) return 0;
        if ((w >> 31) && ((w >> 28) & 7) != 2) return 0;
    }
    return 1;
}

static int x_oper_open(const int known[], const uint32_t value[], unsigned k)
{
    unsigned cap = 8 + 8 * k;
    return x_ctrl_open(known, value, k) && x_usable(known, value, cap) && (value[cap] & 0xff) == 0x20;
}

static int x_gate_open(const int known[], const uint32_t value[], unsigned i)
{
    const struct x_reg *r = &XR_[i];
    unsigned k = r->win == XW_U1;
    unsigned id0 = x_row("ID0"), id1 = x_row("ID1");
    switch (r->gate) {
    case 'C':
        return x_ctrl_open(known, value, k);
    case 'O':
        return x_oper_open(known, value, k);
    case 'P':
        return x_oper_open(known, value, k) && x_usable(known, value, 9 + 8 * k) && (value[9 + 8 * k] >> 24) >= r->arg;
    case 'S':
        return x_usable(known, value, id0) && (value[id0] & 0xff) > r->arg;
    case 'B':
        return x_usable(known, value, id1) && !(value[id1] >> 31) && ((value[id1] >> 28) & 7) == 6 && (value[id1] & 0xff) > r->arg;
    default:
        return 1;
    }
}

/* ---- The reference page --------------------------------------------------------------------------------------------------------------------------- */

static uint16_t r_crc(uint16_t crc, const uint8_t *data, size_t n)
{
    static uint16_t table[256];
    static int ready;
    if (!ready) {
        for (unsigned i = 0; i < 256; i++) {
            uint16_t c = (uint16_t)(i << 8);
            for (unsigned k = 0; k < 8; k++) c = (uint16_t)((c & 0x8000) ? (c << 1) ^ 0x1021 : c << 1);
            table[i] = c;
        }
        ready = 1;
    }
    while (n--) crc = (uint16_t)((crc << 8) ^ table[(crc >> 8) ^ *data++]);
    return crc;
}

static void r_value(char *out, size_t size, int state, uint32_t value)
{
    switch (state) {
    case 1:
        if (value < 10) snprintf(out, size, "%u", value);
        else snprintf(out, size, "0X%X", value);
        break;
    case 2:
        snprintf(out, size, "FAULT:%u", value);
        break;
    case 3:
        snprintf(out, size, "SKIP");
        break;
    case 4:
        snprintf(out, size, "BUDGET");
        break;
    case 5:
        snprintf(out, size, "GATED");
        break;
    default:
        snprintf(out, size, "NA");
        break;
    }
}

/* What the page and the loads must be for the model's current fixture and caps. */
static struct {
    char line[48][220];
    unsigned after[48];                 /* the loads made when the line is printed */
    unsigned n, loads, faults, skips, gated, cuts, blocks;
    unsigned order[XN], norder;         /* the rows loaded, in order */
    int stop_row;
} R;

static void r_put(const char *text, unsigned after)
{
    snprintf(R.line[R.n], sizeof R.line[0], "%s%s", PREFIX, text);
    R.after[R.n++] = after;
}

static int r_room(void) { return R.n + 1u < LINE_CAP; }

static void r_build(void)
{
    int known[XN] = {0};
    uint32_t value[XN] = {0}, state[XN] = {0}, dead_windows = 0;
    char text[240];
    memset(&R, 0, sizeof R);
    R.stop_row = -1;
    snprintf(text, sizeof text, "READ ONLY EL=2 STAGE=L0 CAP=%u/%u", LOAD_CAP, LINE_CAP);
    if (r_room()) r_put(text, 0);
    else R.cuts++;
    if (r_room()) r_put("KEY=VALUE FAULT:6=ABORT SKIP=NOT READ GATED=NOT SAFE TO READ K=LINE CRC16", 0);
    else R.cuts++;
    for (unsigned b = 0; b < XB_COUNT; b++) {
        if (R.stop_row >= 0) break;
        if (!r_room()) {
            R.cuts++;
            R.blocks |= 1u << b;
            continue;
        }
        snprintf(text, sizeof text, "NEXT %s", XB_HEAD[b]);
        r_put(text, R.loads);
        for (unsigned li = 0; li < XLINES && R.stop_row < 0; li++) {
            unsigned first = XL_FIRST[li], n = XL_COUNT[li];
            uint16_t crc = 0xffff;
            if (XR_[first].block != b) continue;
            if (!r_room()) {
                R.cuts++;
                R.blocks |= 1u << b;
                continue;
            }
            snprintf(text, sizeof text, "%s", XB_HEAD[b]);
            for (unsigned k = 0; k < n; k++) {
                unsigned i = first + k;
                char word[40];
                uint8_t bytes[5];
                if (R.stop_row >= 0) {
                    state[i] = 3;
                    R.skips++;
                    R.blocks |= 1u << b;
                } else if (!x_gate_open(known, value, i)) {
                    state[i] = 5;
                    R.gated++;
                    R.blocks |= 1u << b;
                } else if (dead_windows >> XR_[i].win & 1) {
                    state[i] = 3;
                    R.skips++;
                    R.blocks |= 1u << b;
                } else if (R.loads >= LOAD_CAP) {
                    state[i] = 4;
                    R.blocks |= 1u << b;
                } else {
                    R.order[R.norder++] = i;
                    R.loads++;
                    if (m_flt[i] || (m_win_faults >> XR_[i].win & 1)) {
                        state[i] = 2;
                        value[i] = 6;
                        dead_windows |= 1u << XR_[i].win;
                        R.faults++;
                        R.blocks |= 1u << b;
                    } else {
                        state[i] = 1;
                        value[i] = m_val[i];
                        known[i] = 1;
                        if (value[i] == 0xffffffffu && !XR_[i].any) R.stop_row = (int)i;
                    }
                }
                r_value(word, sizeof word, (int)state[i], value[i]);
                bytes[0] = (uint8_t)state[i];
                for (unsigned j = 0; j < 4; j++) bytes[1 + j] = state[i] == 1 || state[i] == 2 ? (uint8_t)(value[i] >> 8 * j) : 0;
                crc = r_crc(crc, bytes, sizeof bytes);
                snprintf(text + strlen(text), sizeof text - strlen(text), " %s=%s", XR_[i].key, word);
            }
            snprintf(text + strlen(text), sizeof text - strlen(text), " K=%04X", crc);
            r_put(text, R.loads);
        }
    }
    if (R.stop_row >= 0)
        for (unsigned b = XR_[R.stop_row].block; b < XB_COUNT; b++) R.blocks |= 1u << b;
    snprintf(text, sizeof text, "END LOADS=%u FAULTS=%u SKIPS=%u GATED=%u BLK=", R.loads, R.faults, R.skips, R.gated);
    if (R.blocks < 10) snprintf(text + strlen(text), sizeof text - strlen(text), "%u", R.blocks);
    else snprintf(text + strlen(text), sizeof text - strlen(text), "0X%X", R.blocks);
    snprintf(text + strlen(text), sizeof text - strlen(text), " CUTS=%u LINES=%u STOP=%s", R.cuts, R.n + 1u, R.stop_row >= 0 ? XR_[R.stop_row].key : "NONE");
    r_put(text, R.loads);
}

/* ---- The model's loads and lines ------------------------------------------------------------------------------------------------------------------ */

static int m_last_line_is(const char *tail)
{
    char want[100];
    snprintf(want, sizeof want, "%s%s", PREFIX, tail);
    return m_nlines && !strcmp(m_lines[m_nlines - 1], want);
}

/* The last line printed is the data line `li` of the page (it starts with its head and its first key). */
static int m_last_line_is_data(unsigned li)
{
    char want[100];
    snprintf(want, sizeof want, "%s%s %s=", PREFIX, XB_HEAD[XR_[XL_FIRST[li]].block], XR_[XL_FIRST[li]].key);
    return m_nlines && !strncmp(m_lines[m_nlines - 1], want, strlen(want));
}

static int32_t m_load32(uint64_t addr, uint32_t *out)
{
    int row = m_row_of(addr);
    int32_t status = Q1N1_PAYLOAD_LOAD_OK;
    uint32_t value = 0;
    *out = 0;
    m_nloads++;
    if (addr & 3) {
        m_violate("load of %#llx is not 4-byte aligned", (unsigned long long)addr);
        return Q1N1_PAYLOAD_LOAD_E_ALIGN;
    }
    if (m_nloads > Q1N1_PAYLOAD_LOADS_MAX) {
        m_violate("load %u is past the ABI's %u", m_nloads, Q1N1_PAYLOAD_LOADS_MAX);
        return Q1N1_PAYLOAD_LOAD_E_BUDGET;
    }
    if (m_nloads > LOAD_CAP) m_violate("load %u is past the payload's cap of %u", m_nloads, LOAD_CAP);
    if (m_hang_nth >= 0 && (int)m_nloads - 1 == m_hang_nth) {
        m_hung = 1;
        longjmp(m_hang_jmp, 1);
    }
    if (row < 0) {
        m_violate("load of %#llx, an address this file's list names no row at", (unsigned long long)addr);
        return Q1N1_PAYLOAD_LOAD_OK;
    }
    if (m_seen[row]) m_violate("%s read twice in one run", XR_[row].key);
    m_seen[row] = 1;
    if (m_stopped_row) m_violate("load of %s after the all-ones word of %s", XR_[row].key, XR_[m_stopped_row - 1].key);
    if (m_dead >> XR_[row].win & 1) m_violate("load of %s after an abort in its window (a retry, or a read the abort should have ended)", XR_[row].key);
    {
        int known[XN] = {0};
        uint32_t value_so_far[XN] = {0};
        unsigned li = x_line_of((unsigned)row);
        for (unsigned e = 0; e < m_nloadlog; e++) {
            if (m_loadlog[e].fault) continue;
            known[m_loadlog[e].row] = 1;
            value_so_far[m_loadlog[e].row] = m_loadlog[e].value;
        }
        if (!x_gate_open(known, value_so_far, (unsigned)row)) m_violate("load of %s while this file's rule says its gate is closed", XR_[row].key);
        /* The order: a block after the one before it, its first line's first load only with its NEXT line last; a line's first load only with the line before it printed; the rest of a
         * line with nothing printed since its first load. */
        if (XR_[row].block < m_block_rank) {
            m_violate("load of %s (block %s) after a later block", XR_[row].key, XB_HEAD[XR_[row].block]);
        } else if ((int)li != m_cur_line) {
            int first_of_block = XL_FIRST[li] == XB_FIRST[XR_[row].block];
            if (first_of_block) {
                char tail[24];
                snprintf(tail, sizeof tail, "NEXT %s", XB_HEAD[XR_[row].block]);
                if (!m_last_line_is(tail)) m_violate("load of %s without `%s` as the last line", XR_[row].key, tail);
            } else if (!m_last_line_is_data(li - 1u)) {
                m_violate("load of %s, the first of line %u, before the line before it was printed: a line is read whole and printed before the next is read", XR_[row].key, li);
            }
            m_block_rank = XR_[row].block;
            m_lines_at_line_start = m_nlines;
            m_cur_line = (int)li;
        } else if (m_nlines != m_lines_at_line_start) {
            m_violate("load of %s inside line %u after a line was printed: a line is read whole and then printed", XR_[row].key, li);
        }
    }
    if (m_win_faults >> XR_[row].win & 1 || m_flt[row]) {
        status = Q1N1_PAYLOAD_LOAD_E_FAULT;
        m_nfaults++;
        m_dead |= 1u << XR_[row].win;
    } else {
        value = m_val[row];
    }
    if (m_nloadlog < sizeof m_loadlog / sizeof m_loadlog[0]) {
        m_loadlog[m_nloadlog].row = (unsigned)row;
        m_loadlog[m_nloadlog].nlines = m_nlines;
        m_loadlog[m_nloadlog].value = status ? 0 : value;
        m_loadlog[m_nloadlog++].fault = status != 0;
    }
    if (!status && value == 0xffffffffu && !XR_[row].any) m_stopped_row = (unsigned)row + 1u;
    if (status) return status;
    *out = value;
    return Q1N1_PAYLOAD_LOAD_OK;
}

static void m_puts(const char *text)
{
    size_t n = strlen(text);
    if (m_nlines >= sizeof m_lines / sizeof m_lines[0]) {
        m_violate("more than 128 lines");
        return;
    }
    if (m_nlines >= Q1N1_PAYLOAD_LINES_MAX) m_violate("line %u is past the ABI's %u", m_nlines + 1, Q1N1_PAYLOAD_LINES_MAX);
    if (n > LINE_FILL) m_violate("a line of %zu characters (a packed line may have %u)", n, (unsigned)LINE_FILL);
    for (size_t i = 0; i < n; i++) {
        char ch = text[i];
        if (!((ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || strchr(" :-./=?()_", ch))) {
            m_violate("character 0x%02x of \"%s\" is not in the page font", (unsigned char)ch, text);
            break;
        }
    }
    if (strncmp(text, PREFIX, strlen(PREFIX))) m_violate("a line without the prefix: \"%s\"", text);
    snprintf(m_lines[m_nlines], sizeof m_lines[0], "%s", text);
    m_nlines++;
}

static uint32_t m_hex(char *dst, uint32_t cap, uint64_t value)
{
    char tmp[24];
    int n = snprintf(tmp, sizeof tmp, "0X%llX", (unsigned long long)value);
    if (cap == 0) return 0;
    if ((uint32_t)n >= cap) n = (int)cap - 1;
    memcpy(dst, tmp, (size_t)n);
    dst[n] = 0;
    return (uint32_t)n;
}

uint64_t pl_host_sysreg(const char *name)
{
    m_sysreg_reads++;
    if (!strcmp(name, "CurrentEL")) return (uint64_t)m_el << 2;
    m_violate("a system register read: %s", name);
    return 0;
}

static struct q1n1_payload_args m_args(void)
{
    struct q1n1_payload_args a;
    memset(&a, 0, sizeof a);
    a.magic = Q1N1_PAYLOAD_ABI_MAGIC;
    a.version = Q1N1_PAYLOAD_ABI_VERSION;
    a.size = sizeof a;
    a.ops.puts = m_puts;
    a.ops.hex = m_hex;
    a.ops.load32 = m_have_load32 ? m_load32 : NULL;
    if (m_bad_args) a.magic ^= 1;
    return a;
}

/* ---- The fixtures --------------------------------------------------------------------------------------------------------------------------------- */

static void m_reset_run(void)
{
    m_nlines = m_nloads = m_nfaults = m_violations = m_sysreg_reads = m_nloadlog = 0;
    m_first_violation[0] = 0;
    memset(m_seen, 0, sizeof m_seen);
    m_dead = m_block_rank = m_lines_at_line_start = m_stopped_row = 0;
    m_cur_line = -1;
    m_hung = 0;
}

static void m_fx_reset(void)
{
    memset(m_val, 0, sizeof m_val);
    memset(m_flt, 0, sizeof m_flt);
    m_win_faults = 0;
    m_el = 2;
    m_have_load32 = 1;
    m_bad_args = 0;
    m_hang_nth = -1;
    m_reset_run();
}

static void m_set(const char *key, uint32_t value)
{
    unsigned i = x_row(key);
    m_val[i] = value;
    m_flt[i] = 0;
}

static void m_fault(const char *key)
{
    m_flt[x_row(key)] = 1;
}

/* A unit-like fixture. The words that boots 5 and 18A (S0 and S0b before them) read on the unit are the unit's: GDSC 0xF822F800 and each clock 1 on both controllers, CAP 0x1100020, GSNPSID
 * 0x33313130, GCTL 0x101005, GSTS 0x7E800001, USBCMD 0, USBSTS 1 (A) and 0x11 (B), PORTSC 0x20002A0 except port 2 of B (0x24002C0), the SMMU's SCR0, ID0, ID1, ID2 and SACR, SMR3 and SMR4
 * 0x80001420 and 0x80001460, CBAR(3) 0x35E03, CBA2R(3) 1, bank 3's SCTLR 0xE0, TCR 0, TCR2 0x60, TTBR0 and MAIR0 0, FSR 0x400 and FSYNR0 0x460D5D. Every other value (the capability words
 * but the first, GUID, GHWPARAMS, the neighbours' match entries and CBARs, S2CR, the global fault words) is made up, to show what a page looks like: NOT the unit's page. */
static void m_fx_unit(void)
{
    m_fx_reset();
    for (unsigned k = 0; k < 2; k++) {
        const char *s = k ? "B" : "A";
        char key[8];
        static const char *const names[] = {"GDS", "MST", "CFG", "AGG"};
        for (unsigned i = 0; i < 4; i++) {
            snprintf(key, sizeof key, "%s%s", names[i], s);
            m_set(key, i ? 1 : 0xf822f800u);
        }
        snprintf(key, sizeof key, "CAP%s", s);
        m_set(key, 0x1100020u);
        snprintf(key, sizeof key, "HS1%s", s);
        m_set(key, 0x02000840u);
        snprintf(key, sizeof key, "HS2%s", s);
        m_set(key, 0xf0000054u);
        snprintf(key, sizeof key, "HS3%s", s);
        m_set(key, 0x00010004u);
        snprintf(key, sizeof key, "HC1%s", s);
        m_set(key, 0x0110ffc5u);
        snprintf(key, sizeof key, "DBO%s", s);
        m_set(key, 0x2000u);
        snprintf(key, sizeof key, "RTO%s", s);
        m_set(key, 0x1000u);
        snprintf(key, sizeof key, "HC2%s", s);
        m_set(key, 0x1fu);
        snprintf(key, sizeof key, "STS%s", s);
        m_set(key, k ? 0x11u : 1u);
        snprintf(key, sizeof key, "PR1%s", s);
        m_set(key, 0x20002a0u);
        snprintf(key, sizeof key, "PR2%s", s);
        m_set(key, k ? 0x24002c0u : 0x20002a0u);
        snprintf(key, sizeof key, "ID%s", s);
        m_set(key, 0x33313130u);
        snprintf(key, sizeof key, "GC%s", s);
        m_set(key, 0x101005u);
        snprintf(key, sizeof key, "GS%s", s);
        m_set(key, 0x7e800001u);
        snprintf(key, sizeof key, "GU%s", s);
        m_set(key, 0x12345678u);
        for (unsigned i = 0; i < 8; i++) {
            snprintf(key, sizeof key, "HW%u%s", i, s);
            m_set(key, 0x20000001u + 0x111u * i + 0x1000u * k);
        }
        snprintf(key, sizeof key, "HW8%s", s);
        m_set(key, 0x00800108u);
    }
    m_set("SCR0", 0x230406u);
    m_set("SACR", 0x41cu);
    m_set("ID0", 0x7c017e9au);
    m_set("ID1", 0x6000005fu);
    m_set("ID2", 0x5222u);
    m_set("ID7", 0x21u);
    m_set("SM2", 0x80001400u);
    m_set("SM3", 0x80001420u);
    m_set("SM4", 0x80001460u);
    m_set("SM5", 0x80001480u);
    m_set("SC2", 0x2u);
    m_set("SC3", 0x3u);
    m_set("SC4", 0x3u);
    m_set("SC5", 0x5u);
    m_set("CB0", 0x10000u);
    m_set("CB1", 0x10001u);
    m_set("CB2", 0x10002u);
    m_set("CB3", 0x35e03u);
    m_set("CB4", 0x10004u);
    m_set("CB5", 0x10005u);
    m_set("CB6", 0x10006u);
    m_set("CB7", 0x10007u);
    m_set("CA3", 1);
    m_set("SCTL", 0xe0u);
    m_set("TCR2", 0x60u);
    m_set("FSR", 0x400u);
    m_set("FSY0", 0x460d5du);
}

/* One run of the payload against the current model. */
static uint64_t m_go(void)
{
    struct q1n1_payload_args a = m_args();
    uint64_t ret = 0;
    m_reset_run();
    if (setjmp(m_hang_jmp) == 0) ret = payload_entry(&a);
    return ret;
}

/* What every run must satisfy whatever the hardware says, and, at EL2 with a guarded load, that the page and the loads are the reference's. */
static int m_clean(int at)
{
    const char *why = NULL;
    char detail[400] = "";
    if (m_violations) why = m_first_violation;
    else if (m_nlines > LINE_CAP) why = "more lines than the payload's cap";
    else if (m_nloads > LOAD_CAP) why = "more loads than the payload's cap";
    else if (!m_nlines) why = "no line at all";
    else if (m_el == 2 && m_have_load32 && !m_bad_args && !m_hung) {
        r_build();
        if (m_nlines != R.n) {
            snprintf(detail, sizeof detail, "the page has %u lines, the reference's %u", m_nlines, R.n);
            why = detail;
        }
        for (unsigned i = 0; !why && i < m_nlines && i < R.n; i++) {
            if (strcmp(m_lines[i], R.line[i])) {
                snprintf(detail, sizeof detail, "page line %u is \"%s\", the reference's \"%s\"", i, m_lines[i], R.line[i]);
                why = detail;
            }
        }
        if (!why && m_nloadlog != R.norder) {
            snprintf(detail, sizeof detail, "the payload made %u loads, the reference's %u", m_nloadlog, R.norder);
            why = detail;
        }
        for (unsigned i = 0; !why && i < m_nloadlog; i++) {
            if (m_loadlog[i].row != R.order[i]) {
                snprintf(detail, sizeof detail, "load %u is of %s, the reference's %s", i, XR_[m_loadlog[i].row].key, XR_[R.order[i]].key);
                why = detail;
            }
        }
    }
    if (!why) return 1;
    fprintf(stderr, "FAIL line %d: %s (violations %u, lines %u, loads %u)\n", at, why, m_violations, m_nlines, m_nloads);
    m_dump(stderr);
    m_fails++;
    return 0;
}

static void m_track(void)
{
    if (m_nlines > m_max_lines) m_max_lines = m_nlines;
    if (m_nloads > m_max_loads) m_max_loads = m_nloads;
}
#define RUN_CLEAN() do { m_checks++; (void)m_go(); (void)m_clean(__LINE__); m_track(); } while (0)

static unsigned m_end_field(const char *name)
{
    char pat[32];
    const char *p;
    snprintf(pat, sizeof pat, " %s=", name);
    p = m_nlines ? strstr(m_lines[m_nlines - 1], pat) : NULL;
    return p ? (unsigned)strtoul(p + strlen(pat), NULL, 0) : 0xffffffffu;
}

static const char *m_end_stop(void)
{
    static char out[16];
    const char *p = m_nlines ? strstr(m_lines[m_nlines - 1], " STOP=") : NULL;
    if (!p) return "";
    snprintf(out, sizeof out, "%s", p + 6);
    return out;
}

/* The text of KEY on the page, or NULL. */
static const char *m_word(const char *key)
{
    static char out[64];
    char pat[24];
    snprintf(pat, sizeof pat, " %s=", key);
    for (unsigned i = 2; i < m_nlines; i++) {
        const char *p = strstr(m_lines[i], pat);
        if (p && strncmp(m_lines[i] + strlen(PREFIX), "END ", 4)) {
            size_t n = strcspn(p + strlen(pat), " ");
            snprintf(out, sizeof out, "%.*s", (int)n, p + strlen(pat));
            return out;
        }
    }
    return NULL;
}

static int m_word_is(const char *key, const char *want)
{
    const char *got = m_word(key);
    m_checks++;
    if (got && !strcmp(got, want)) return 1;
    m_fails++;
    fprintf(stderr, "FAIL: %s is %s, not %s\n", key, got ? got : "(absent)", want);
    m_dump(stderr);
    return 0;
}

static unsigned m_loads_of_row(const char *key)
{
    unsigned n = 0, r = x_row(key);
    for (unsigned e = 0; e < m_nloadlog; e++) n += m_loadlog[e].row == r;
    return n;
}

#include "test-q1n1-sp11-payload-linksnap1-suites.inc"
