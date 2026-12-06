/* SPDX-License-Identifier: MIT */
/* Registers, budgets and the read table of the payload "linksnap1" (payloads/linksnap1.c; docs/SP11-PAYLOAD-LINKSNAP1.md has the page, what each token means and what it does not
 * answer; docs/SP11-PAYLOAD-LINKSNAP1-EVIDENCE.md the registers with their file:line, their risk class and their evidence labels). It is step L0 of the live-link study (Snapintosh
 * F/live-link-study.md section 8): what the USB controllers are and the state the firmware left them in, and the SMMU words that decide whether their DMA can reach RAM. Definitions only.
 * Evidence: VERIFIED is a pinned public file at Linux 7475ea8b58616b33c04afb976cf0fbaad9dd63fb (hamoa.dtsi, gcc-x1e80100.c, core.h, arm-smmu.h, arm-smmu.c, xhci.h, xhci-caps.h,
 * core.c, gdsc.c, clk-branch.h); it never says what the unit does. OBSERVED is a boot on the unit (S0, S0b, boots 5 and 18A) and names the words those boots read. Nothing here
 * was ever read on the unit by this payload (EXPERIMENTAL).
 * The table holds no pointer: a pointer in .rodata would need a load-address relocation, which the payload's link check refuses. Every table has a power-of-two row size, so that
 * indexing it is a shift and the binary check of tools/sp11_payload_memcheck.py can follow it. */
#pragma once
#include <stdint.h>

/* Budgets. The ABI allows 40 lines and 4096 loads per call. The page is 33 lines and 100 loads whatever the hardware says: every row of the table at most once, every line a fixed list
 * of rows. The cap is the 34 lines of tsnap, so that a chain with inpsnap2 (21 lines, 24 at its cap) is 9 + 34 + 24 = 67 rows at most against the 73 rows seen drawn in boot 29. The
 * host test builds with smaller caps too, to see what happens when they run out. */
#if !defined(LINKSNAP1_LINE_CAP) && !defined(LINKSNAP1_LOAD_CAP)
#define LINKSNAP1_SHIPPED_CAPS 1
#endif
#ifndef LINKSNAP1_LINE_CAP
#define LINKSNAP1_LINE_CAP 34u
#endif
#ifndef LINKSNAP1_LOAD_CAP
#define LINKSNAP1_LOAD_CAP 100u
#endif
#define LINE_CAP LINKSNAP1_LINE_CAP
#define LOAD_CAP LINKSNAP1_LOAD_CAP
#define CLOSING_LINES 1u                /* the end line is never crowded out by the lines before it */
#define LINE_FILL (Q1N1_PAYLOAD_LINE_MAX - 5u)  /* a packed line stops five characters short of the ABI's 100, as the other snapshot payloads' do */

/* The four windows this payload reads: the clock controller (hamoa.dtsi:758-760), usb_1_ss0 and usb_1_ss1 (hamoa.dtsi:5256, 5347: reg = <0 base 0 0xfc100>) and the apps SMMU
 * (hamoa.dtsi:8436-8438). All four were read on the unit by boots 5 and 18A (OBSERVED). The three other DWC3 nodes of the Hamoa tree (0x0a000000, 0x0a200000, 0x0a400000) are not
 * read: the Denali tree does not enable them, and nothing says the firmware powered them. The PCIe SMMU (0x15400000) is not read either: boot 22 found its page unmapped at EL2. */
enum { WIN_GCC, WIN_U0, WIN_U1, WIN_SMMU, WINDOWS };
#define GCC_BYTES 0x200000u
#define DWC3_BYTES 0xfc100u
#define SMMU_BYTES 0x100000u
static const struct window {
    uint64_t base;
    uint32_t size, pad;
} windows[WINDOWS] = {{0x00100000u, GCC_BYTES, 0}, {0x0a600000u, DWC3_BYTES, 0}, {0x0a800000u, DWC3_BYTES, 0}, {0x15000000u, SMMU_BYTES, 0}};
_Static_assert(sizeof windows[0] == 16, "linksnap1: a window row is 16 bytes");
_Static_assert(!(GCC_BYTES & 3) && !(DWC3_BYTES & 3) && !(SMMU_BYTES & 3), "linksnap1: a window is a whole number of words, so that an aligned offset inside it has four bytes");

/* Blocks in page order, each announced by a `NEXT <block>` line before its first load. GATE: the power and bus-clock words that say whether a controller may be read at all (all
 * read on the unit in boot 18A). XHC: the xHCI capability words, then the operational words and the two ports (CAPLENGTH, USBCMD, USBSTS, DCBAAP low half and PORTSC were read in S0,
 * S0b and boot 18A; the rest of the capability words are new). DWC: the DWC3 core's identity and hardware parameters (GSNPSID, GCTL, GSTS and GBUSERRADDR0 were read; GUID and
 * GHWPARAMS0 to 8 are new; GHWPARAMS8 lies in a region of its own and comes last). SMMU: the apps SMMU's identity and fault words, the match entries and context-bank types around the
 * two USB streams, and the words of context bank 3 (the words of S0b and boot 18A, and a few more). A window that aborts once is not read again. */
enum { B_GATE, B_XHC, B_DWC, B_SMMU, BLOCKS };
static const char block_head[BLOCKS][8] = {"GATE", "XHC", "DWC", "SMMU"};

/* A row's flags. F_GDSC and F_CBCR mark the words the controller gate judges (a GDSC word by PWR_ON, a branch clock word by CLK_OFF); F_ANY marks a word whose all-ones value can be
 * real (an address, a table base, a syndrome), so that it does not end the page. */
enum { F_GDSC = 1, F_CBCR = 2, F_ANY = 4 };
/* What must hold before a row is read; a row that fails it is not read and prints GATED. CTRL: the controller's power domain and its three bus clocks read and run. OPER: CTRL and the
 * capability word says CAPLENGTH 0x20, the value the operational offsets of this table assume (OBSERVED on both controllers). PORT: OPER and HCSPARAMS1 says at least `arg` ports. SMR: the
 * SMMU's ID0 says it has more than `arg` stream match entries. CB: ID1 says 4 KiB pages and NUMPAGENDXB 6 (so that the context banks start at 0x80000) and more than `arg` banks. */
enum { GT_NONE, GT_CTRL, GT_OPER, GT_PORT, GT_SMR, GT_CB };

struct reg {
    uint32_t off;                       /* in the window */
    uint8_t win, block, flags, gate, arg, pad[3];
    char key[8];                        /* as printed: at most four characters, unique in the table */
    uint32_t pad2[3];
};
_Static_assert(sizeof(struct reg) == 32, "linksnap1: a register row is 32 bytes");

/* One row per register, in page order: (id, key as printed, offset, window, block, flags, gate, arg). A controller's A column is usb_1_ss0 (clock controller rows of usb30_prim), its B
 * column usb_1_ss1 (usb30_sec): the GCC offsets are those of gcc-x1e80100.c (GDSCR 0x39004 and 0xa1004; the master, cfg-noc and aggre clocks 0x39018, 0x3908c, 0x39090 and
 * 0xa1018, 0xa108c, 0xa1090). The xHCI offsets are those of struct xhci_cap_regs (0x00 to 0x1c) and, with CAPLENGTH 0x20, struct xhci_op_regs (USBCMD +0, USBSTS +4, DCBAAP +0x30, the
 * ports from +0x400, 0x10 apart). The DWC3 offsets are core.h's. The SMMU offsets are arm-smmu.h's: global space 0 at the base, global space 1 one page up (CBAR(n) at +4n,
 * CBA2R(n) at +0x800+4n), context bank n at page numpage + n (0x80000 + n * 0x1000 for NUMPAGENDXB 6 and 4 KiB pages: S0b and boot 18A OBSERVED bank 3 there). docs/SP11-PAYLOAD-LINKSNAP1-
 * EVIDENCE.md has the line of every row. The first four rows of a controller are the gate's (the controller's gate rows are 4k..4k+3: GDSC, master, cfg-noc, aggre). */
#define REG_LIST(X) \
    X(GDSA, "GDSA", 0x39004, WIN_GCC, B_GATE, F_GDSC, GT_NONE, 0) \
    X(MSTA, "MSTA", 0x39018, WIN_GCC, B_GATE, F_CBCR, GT_NONE, 0) \
    X(CFGA, "CFGA", 0x3908c, WIN_GCC, B_GATE, F_CBCR, GT_NONE, 0) \
    X(AGGA, "AGGA", 0x39090, WIN_GCC, B_GATE, F_CBCR, GT_NONE, 0) \
    X(GDSB, "GDSB", 0xa1004, WIN_GCC, B_GATE, F_GDSC, GT_NONE, 0) \
    X(MSTB, "MSTB", 0xa1018, WIN_GCC, B_GATE, F_CBCR, GT_NONE, 0) \
    X(CFGB, "CFGB", 0xa108c, WIN_GCC, B_GATE, F_CBCR, GT_NONE, 0) \
    X(AGGB, "AGGB", 0xa1090, WIN_GCC, B_GATE, F_CBCR, GT_NONE, 0) \
    X(CAPA, "CAPA", 0x00, WIN_U0, B_XHC, 0, GT_CTRL, 0) \
    X(HS1A, "HS1A", 0x04, WIN_U0, B_XHC, 0, GT_CTRL, 0) \
    X(HS2A, "HS2A", 0x08, WIN_U0, B_XHC, 0, GT_CTRL, 0) \
    X(HS3A, "HS3A", 0x0c, WIN_U0, B_XHC, 0, GT_CTRL, 0) \
    X(HC1A, "HC1A", 0x10, WIN_U0, B_XHC, 0, GT_CTRL, 0) \
    X(DBOA, "DBOA", 0x14, WIN_U0, B_XHC, 0, GT_CTRL, 0) \
    X(RTOA, "RTOA", 0x18, WIN_U0, B_XHC, 0, GT_CTRL, 0) \
    X(HC2A, "HC2A", 0x1c, WIN_U0, B_XHC, 0, GT_CTRL, 0) \
    X(CAPB, "CAPB", 0x00, WIN_U1, B_XHC, 0, GT_CTRL, 0) \
    X(HS1B, "HS1B", 0x04, WIN_U1, B_XHC, 0, GT_CTRL, 0) \
    X(HS2B, "HS2B", 0x08, WIN_U1, B_XHC, 0, GT_CTRL, 0) \
    X(HS3B, "HS3B", 0x0c, WIN_U1, B_XHC, 0, GT_CTRL, 0) \
    X(HC1B, "HC1B", 0x10, WIN_U1, B_XHC, 0, GT_CTRL, 0) \
    X(DBOB, "DBOB", 0x14, WIN_U1, B_XHC, 0, GT_CTRL, 0) \
    X(RTOB, "RTOB", 0x18, WIN_U1, B_XHC, 0, GT_CTRL, 0) \
    X(HC2B, "HC2B", 0x1c, WIN_U1, B_XHC, 0, GT_CTRL, 0) \
    X(CMDA, "CMDA", 0x20, WIN_U0, B_XHC, 0, GT_OPER, 0) \
    X(STSA, "STSA", 0x24, WIN_U0, B_XHC, 0, GT_OPER, 0) \
    X(DCBA, "DCBA", 0x50, WIN_U0, B_XHC, F_ANY, GT_OPER, 0) \
    X(PR1A, "PR1A", 0x420, WIN_U0, B_XHC, 0, GT_PORT, 1) \
    X(PR2A, "PR2A", 0x430, WIN_U0, B_XHC, 0, GT_PORT, 2) \
    X(CMDB, "CMDB", 0x20, WIN_U1, B_XHC, 0, GT_OPER, 0) \
    X(STSB, "STSB", 0x24, WIN_U1, B_XHC, 0, GT_OPER, 0) \
    X(DCBB, "DCBB", 0x50, WIN_U1, B_XHC, F_ANY, GT_OPER, 0) \
    X(PR1B, "PR1B", 0x420, WIN_U1, B_XHC, 0, GT_PORT, 1) \
    X(PR2B, "PR2B", 0x430, WIN_U1, B_XHC, 0, GT_PORT, 2) \
    X(IDA, "IDA", 0xc120, WIN_U0, B_DWC, 0, GT_CTRL, 0) \
    X(GCA, "GCA", 0xc110, WIN_U0, B_DWC, 0, GT_CTRL, 0) \
    X(GSA, "GSA", 0xc118, WIN_U0, B_DWC, 0, GT_CTRL, 0) \
    X(BE0A, "BE0A", 0xc130, WIN_U0, B_DWC, F_ANY, GT_CTRL, 0) \
    X(IDB, "IDB", 0xc120, WIN_U1, B_DWC, 0, GT_CTRL, 0) \
    X(GCB, "GCB", 0xc110, WIN_U1, B_DWC, 0, GT_CTRL, 0) \
    X(GSB, "GSB", 0xc118, WIN_U1, B_DWC, 0, GT_CTRL, 0) \
    X(BE0B, "BE0B", 0xc130, WIN_U1, B_DWC, F_ANY, GT_CTRL, 0) \
    X(GUA, "GUA", 0xc128, WIN_U0, B_DWC, F_ANY, GT_CTRL, 0) \
    X(HW0A, "HW0A", 0xc140, WIN_U0, B_DWC, 0, GT_CTRL, 0) \
    X(HW1A, "HW1A", 0xc144, WIN_U0, B_DWC, 0, GT_CTRL, 0) \
    X(HW2A, "HW2A", 0xc148, WIN_U0, B_DWC, 0, GT_CTRL, 0) \
    X(HW3A, "HW3A", 0xc14c, WIN_U0, B_DWC, 0, GT_CTRL, 0) \
    X(HW4A, "HW4A", 0xc150, WIN_U0, B_DWC, 0, GT_CTRL, 0) \
    X(HW5A, "HW5A", 0xc154, WIN_U0, B_DWC, 0, GT_CTRL, 0) \
    X(HW6A, "HW6A", 0xc158, WIN_U0, B_DWC, 0, GT_CTRL, 0) \
    X(HW7A, "HW7A", 0xc15c, WIN_U0, B_DWC, 0, GT_CTRL, 0) \
    X(GUB, "GUB", 0xc128, WIN_U1, B_DWC, F_ANY, GT_CTRL, 0) \
    X(HW0B, "HW0B", 0xc140, WIN_U1, B_DWC, 0, GT_CTRL, 0) \
    X(HW1B, "HW1B", 0xc144, WIN_U1, B_DWC, 0, GT_CTRL, 0) \
    X(HW2B, "HW2B", 0xc148, WIN_U1, B_DWC, 0, GT_CTRL, 0) \
    X(HW3B, "HW3B", 0xc14c, WIN_U1, B_DWC, 0, GT_CTRL, 0) \
    X(HW4B, "HW4B", 0xc150, WIN_U1, B_DWC, 0, GT_CTRL, 0) \
    X(HW5B, "HW5B", 0xc154, WIN_U1, B_DWC, 0, GT_CTRL, 0) \
    X(HW6B, "HW6B", 0xc158, WIN_U1, B_DWC, 0, GT_CTRL, 0) \
    X(HW7B, "HW7B", 0xc15c, WIN_U1, B_DWC, 0, GT_CTRL, 0) \
    X(HW8A, "HW8A", 0xc600, WIN_U0, B_DWC, 0, GT_CTRL, 0) \
    X(HW8B, "HW8B", 0xc600, WIN_U1, B_DWC, 0, GT_CTRL, 0) \
    X(SCR0, "SCR0", 0x00, WIN_SMMU, B_SMMU, 0, GT_NONE, 0) \
    X(SACR, "SACR", 0x10, WIN_SMMU, B_SMMU, 0, GT_NONE, 0) \
    X(ID0, "ID0", 0x20, WIN_SMMU, B_SMMU, 0, GT_NONE, 0) \
    X(ID1, "ID1", 0x24, WIN_SMMU, B_SMMU, 0, GT_NONE, 0) \
    X(ID2, "ID2", 0x28, WIN_SMMU, B_SMMU, 0, GT_NONE, 0) \
    X(ID7, "ID7", 0x3c, WIN_SMMU, B_SMMU, 0, GT_NONE, 0) \
    X(GFSR, "GFSR", 0x48, WIN_SMMU, B_SMMU, 0, GT_NONE, 0) \
    X(GFY0, "GFY0", 0x50, WIN_SMMU, B_SMMU, F_ANY, GT_NONE, 0) \
    X(GFY1, "GFY1", 0x54, WIN_SMMU, B_SMMU, F_ANY, GT_NONE, 0) \
    X(GFY2, "GFY2", 0x58, WIN_SMMU, B_SMMU, F_ANY, GT_NONE, 0) \
    X(SM2, "SM2", 0x808, WIN_SMMU, B_SMMU, F_ANY, GT_SMR, 2) \
    X(SM3, "SM3", 0x80c, WIN_SMMU, B_SMMU, F_ANY, GT_SMR, 3) \
    X(SM4, "SM4", 0x810, WIN_SMMU, B_SMMU, F_ANY, GT_SMR, 4) \
    X(SM5, "SM5", 0x814, WIN_SMMU, B_SMMU, F_ANY, GT_SMR, 5) \
    X(SC2, "SC2", 0xc08, WIN_SMMU, B_SMMU, F_ANY, GT_SMR, 2) \
    X(SC3, "SC3", 0xc0c, WIN_SMMU, B_SMMU, F_ANY, GT_SMR, 3) \
    X(SC4, "SC4", 0xc10, WIN_SMMU, B_SMMU, F_ANY, GT_SMR, 4) \
    X(SC5, "SC5", 0xc14, WIN_SMMU, B_SMMU, F_ANY, GT_SMR, 5) \
    X(CB0, "CB0", 0x1000, WIN_SMMU, B_SMMU, F_ANY, GT_CB, 0) \
    X(CB1, "CB1", 0x1004, WIN_SMMU, B_SMMU, F_ANY, GT_CB, 1) \
    X(CB2, "CB2", 0x1008, WIN_SMMU, B_SMMU, F_ANY, GT_CB, 2) \
    X(CB3, "CB3", 0x100c, WIN_SMMU, B_SMMU, F_ANY, GT_CB, 3) \
    X(CB4, "CB4", 0x1010, WIN_SMMU, B_SMMU, F_ANY, GT_CB, 4) \
    X(CB5, "CB5", 0x1014, WIN_SMMU, B_SMMU, F_ANY, GT_CB, 5) \
    X(CB6, "CB6", 0x1018, WIN_SMMU, B_SMMU, F_ANY, GT_CB, 6) \
    X(CB7, "CB7", 0x101c, WIN_SMMU, B_SMMU, F_ANY, GT_CB, 7) \
    X(CA3, "CA3", 0x180c, WIN_SMMU, B_SMMU, F_ANY, GT_CB, 3) \
    X(SCTL, "SCTL", 0x83000, WIN_SMMU, B_SMMU, F_ANY, GT_CB, 3) \
    X(TCR, "TCR", 0x83030, WIN_SMMU, B_SMMU, F_ANY, GT_CB, 3) \
    X(TCR2, "TCR2", 0x83010, WIN_SMMU, B_SMMU, F_ANY, GT_CB, 3) \
    X(TT0L, "TT0L", 0x83020, WIN_SMMU, B_SMMU, F_ANY, GT_CB, 3) \
    X(TT0H, "TT0H", 0x83024, WIN_SMMU, B_SMMU, F_ANY, GT_CB, 3) \
    X(MAI0, "MAI0", 0x83038, WIN_SMMU, B_SMMU, F_ANY, GT_CB, 3) \
    X(MAI1, "MAI1", 0x8303c, WIN_SMMU, B_SMMU, F_ANY, GT_CB, 3) \
    X(FSR, "FSR", 0x83058, WIN_SMMU, B_SMMU, F_ANY, GT_CB, 3) \
    X(FALO, "FALO", 0x83060, WIN_SMMU, B_SMMU, F_ANY, GT_CB, 3) \
    X(FAHI, "FAHI", 0x83064, WIN_SMMU, B_SMMU, F_ANY, GT_CB, 3) \
    X(FSY0, "FSY0", 0x83068, WIN_SMMU, B_SMMU, F_ANY, GT_CB, 3)

enum {
#define X(id, key, off, win, block, flags, gate, arg) R_##id,
    REG_LIST(X)
#undef X
    R_COUNT
};
static const struct reg regs[R_COUNT] = {
#define X(id, key, off, win, block, flags, gate, arg) {off, win, block, flags, gate, arg, {0, 0, 0}, key, {0, 0, 0}},
    REG_LIST(X)
#undef X
};
/* The gates in payloads/linksnap1.c find a controller's rows by their place in the table: its four gate words are rows 4k to 4k+3 (GDSC, master, cfg-noc, aggre), and its first capability word
 * and HCSPARAMS1 are neighbours, the B column eight rows after the A column. Moving a row would make a gate judge another word, so the build refuses it. */
_Static_assert(R_GDSA == 0 && R_MSTA == 1 && R_CFGA == 2 && R_AGGA == 3 && R_GDSB == 4 && R_MSTB == 5 && R_CFGB == 6 && R_AGGB == 7, "linksnap1: the gates index the controller gate rows by position");
_Static_assert(R_HS1A == R_CAPA + 1 && R_HS1B == R_CAPB + 1 && R_CAPB == R_CAPA + 8, "linksnap1: the gates index the capability rows by position");

/* The lines of the page, in reading order: a line is read whole and printed before the first load of the next, so that a hang keeps every line before the one it hit, and each line
 * names the same rows whatever the hardware says (a row that was not read prints why). At most four words a line: the widest word, `KEY=0XFFFFFFFF`, makes the widest line 93 of the
 * 95 characters a packed line may have (a static assertion in payloads/linksnap1.c). */
enum { L_GATE0, L_GATE1, L_XHC0, L_XHC1, L_XHC2, L_XHC3, L_XHC4, L_XHC5, L_XHC6, L_DWC0, L_DWC1, L_DWC2, L_DWC3, L_DWC4, L_DWC5, L_DWC6,
       L_SMMU0, L_SMMU1, L_SMMU2, L_SMMU3, L_SMMU4, L_SMMU5, L_SMMU6, L_SMMU7, L_SMMU8, L_SMMU9, LINES };
static const struct line_def {
    uint8_t first, end, block, pad;
    char head[12];
} lines[LINES] = {
    {R_GDSA, R_GDSB, B_GATE, 0, "GATE"}, {R_GDSB, R_CAPA, B_GATE, 0, "GATE"},
    {R_CAPA, R_HC1A, B_XHC, 0, "XHC"}, {R_HC1A, R_CAPB, B_XHC, 0, "XHC"}, {R_CAPB, R_HC1B, B_XHC, 0, "XHC"}, {R_HC1B, R_CMDA, B_XHC, 0, "XHC"},
    {R_CMDA, R_PR2A, B_XHC, 0, "XHC"}, {R_PR2A, R_PR1B, B_XHC, 0, "XHC"}, {R_PR1B, R_IDA, B_XHC, 0, "XHC"},
    {R_IDA, R_IDB, B_DWC, 0, "DWC"}, {R_IDB, R_GUA, B_DWC, 0, "DWC"}, {R_GUA, R_HW3A, B_DWC, 0, "DWC"}, {R_HW3A, R_HW7A, B_DWC, 0, "DWC"},
    {R_HW7A, R_HW2B, B_DWC, 0, "DWC"}, {R_HW2B, R_HW6B, B_DWC, 0, "DWC"}, {R_HW6B, R_SCR0, B_DWC, 0, "DWC"},
    {R_SCR0, R_ID2, B_SMMU, 0, "SMMU"}, {R_ID2, R_GFY1, B_SMMU, 0, "SMMU"}, {R_GFY1, R_SM4, B_SMMU, 0, "SMMU"}, {R_SM4, R_SC4, B_SMMU, 0, "SMMU"},
    {R_SC4, R_CB2, B_SMMU, 0, "SMMU"}, {R_CB2, R_CB6, B_SMMU, 0, "SMMU"}, {R_CB6, R_TCR, B_SMMU, 0, "SMMU"}, {R_TCR, R_MAI0, B_SMMU, 0, "SMMU"},
    {R_MAI0, R_FAHI, B_SMMU, 0, "SMMU"}, {R_FAHI, R_COUNT, B_SMMU, 0, "SMMU"},
};
_Static_assert(sizeof lines[0] == 16, "linksnap1: a line row is 16 bytes");

#define HEADER_LINES 2u
#define PAGE_LINES (HEADER_LINES + BLOCKS + LINES + CLOSING_LINES)
#define LOADS_MAX R_COUNT               /* every row of the table once */
#ifdef LINKSNAP1_SHIPPED_CAPS
_Static_assert(PAGE_LINES <= LINE_CAP, "linksnap1: the page with every gate open fits the line cap");
_Static_assert(LOADS_MAX <= LOAD_CAP, "linksnap1: the loads of every row fit the load cap");
#endif
_Static_assert(R_COUNT == 100 && LINES == 26, "linksnap1: the table has 100 rows in 26 lines");

/* The page's check of a line: CRC-16/CCITT-FALSE (polynomial 0x1021, initial value 0xFFFF, no reflection) of five bytes for each word of the line in order, its state and its value
 * least significant byte first. A transcription of the film is checked against it (tools/sp11_linksnap1_parse.py of the Snapintosh tree). */
#define CRC_INIT 0xffffu
#define CRC_POLY 0x1021u
enum { V_NONE, V_OK, V_FAULT, V_SKIP, V_BUDGET, V_GATED };
