/* SPDX-License-Identifier: MIT */
/* The suites of the host test of the payload "linksnap1" (tools/test-q1n1-sp11-payload-linksnap1.c holds the model, the reference and the rules every run is judged by; the suites pin what they
 * say besides):
 *   table     the payload's table and this file's own list agree row for row (window, offset, key, block, flags, gate), the lines, the blocks and the budgets
 *   unit      the golden page of the unit-like fixture (the words boots 5 and 18A read are the unit's, the rest is made up: NOT the unit's page), its loads, the end line
 *   decode    the number format, the abort, gated and skipped tokens, the check of a line
 *   gate      every condition of every gate, at its edges: a controller's power and clocks, CAPLENGTH, the port count, the SMMU's match-entry count and geometry
 *   stop      an all-ones word at every row in turn ends the page after its line (or does not, where all ones can be a value)
 *   faults    an abort at every row in turn, and every window aborting: one access, FAULT:6, the rest of the window SKIP, the other windows read
 *   hang      a load that never returns, at every load of two fixtures: the page is exactly the lines the reference prints before that load
 *   random    thousands of fixtures with all-ones, zero, aborting and structured words, against the reference and the rules
 *   units     the read primitive, the load budget, the line cap and the gates called directly at their edges
 *   el        any EL but 2, no guarded load, bad arguments
 *   caps      a build with a smaller line or load cap */

/* The page of the unit-like fixture, line by line (without the prefix). */
static const char *const GOLDEN[] = {
    "READ ONLY EL=2 STAGE=L0 CAP=100/34",
    "KEY=VALUE FAULT:6=ABORT SKIP=NOT READ GATED=NOT SAFE TO READ K=LINE CRC16",
    "NEXT GATE",
    "GATE GDSA=0XF822F800 MSTA=1 CFGA=1 AGGA=1 K=49DE",
    "GATE GDSB=0XF822F800 MSTB=1 CFGB=1 AGGB=1 K=49DE",
    "NEXT XHC",
    "XHC CAPA=0X1100020 HS1A=0X2000840 HS2A=0XF0000054 HS3A=0X10004 K=069E",
    "XHC HC1A=0X110FFC5 DBOA=0X2000 RTOA=0X1000 HC2A=0X1F K=1EF4",
    "XHC CAPB=0X1100020 HS1B=0X2000840 HS2B=0XF0000054 HS3B=0X10004 K=069E",
    "XHC HC1B=0X110FFC5 DBOB=0X2000 RTOB=0X1000 HC2B=0X1F K=1EF4",
    "XHC CMDA=0 STSA=1 DCBA=0 PR1A=0X20002A0 K=77D6",
    "XHC PR2A=0X20002A0 CMDB=0 STSB=0X11 DCBB=0 K=5267",
    "XHC PR1B=0X20002A0 PR2B=0X24002C0 K=C8CF",
    "NEXT DWC",
    "DWC IDA=0X33313130 GCA=0X101005 GSA=0X7E800001 BE0A=0 K=9262",
    "DWC IDB=0X33313130 GCB=0X101005 GSB=0X7E800001 BE0B=0 K=9262",
    "DWC GUA=0X12345678 HW0A=0X20000001 HW1A=0X20000112 HW2A=0X20000223 K=72EB",
    "DWC HW3A=0X20000334 HW4A=0X20000445 HW5A=0X20000556 HW6A=0X20000667 K=41F5",
    "DWC HW7A=0X20000778 GUB=0X12345678 HW0B=0X20001001 HW1B=0X20001112 K=A3A7",
    "DWC HW2B=0X20001223 HW3B=0X20001334 HW4B=0X20001445 HW5B=0X20001556 K=DA90",
    "DWC HW6B=0X20001667 HW7B=0X20001778 HW8A=0X800108 HW8B=0X800108 K=06A9",
    "NEXT SMMU",
    "SMMU SCR0=0X230406 SACR=0X41C ID0=0X7C017E9A ID1=0X6000005F K=7250",
    "SMMU ID2=0X5222 ID7=0X21 GFSR=0 GFY0=0 K=7BCB",
    "SMMU GFY1=0 GFY2=0 SM2=0X80001400 SM3=0X80001420 K=777F",
    "SMMU SM4=0X80001460 SM5=0X80001480 SC2=2 SC3=3 K=9372",
    "SMMU SC4=3 SC5=5 CB0=0X10000 CB1=0X10001 K=A1C3",
    "SMMU CB2=0X10002 CB3=0X35E03 CB4=0X10004 CB5=0X10005 K=FF8D",
    "SMMU CB6=0X10006 CB7=0X10007 CA3=1 SCTL=0XE0 K=40BB",
    "SMMU TCR=0 TCR2=0X60 TT0L=0 TT0H=0 K=1E93",
    "SMMU MAI0=0 MAI1=0 FSR=0X400 FALO=0 K=A78E",
    "SMMU FAHI=0 FSY0=0X460D5D K=8DAB",
    "END LOADS=100 FAULTS=0 SKIPS=0 GATED=0 BLK=0 CUTS=0 LINES=33 STOP=NONE",
};

static void m_line_is(unsigned n, const char *text, int at)
{
    char want[240];
    snprintf(want, sizeof want, "%s%s", PREFIX, text);
    m_checks++;
    if (n >= m_nlines || strcmp(m_lines[n], want)) {
        m_fails++;
        fprintf(stderr, "FAIL line %d: page line %u is \"%s\", not \"%s\"\n", at, n, n < m_nlines ? m_lines[n] : "(none)", want);
        m_dump(stderr);
    }
}

static int suite_table(void)
{
    static const char *const gate_name[] = {"N", "C", "O", "P", "S", "B"};
    CHECK(R_COUNT == XN && XN == 100 && LOADS_MAX == 100 && BLOCKS == XB_COUNT && LINES == XLINES && WINDOWS == XW_COUNT);
    CHECK(PAGE_LINES == 33 && HEADER_LINES == 2 && CLOSING_LINES == 1);
    CHECK(R_GDSA == 0 && R_GDSB == 4 && R_CAPA == 8 && R_HS1A == 9 && R_CAPB == 16 && R_HS1B == 17 && R_IDA == 34 && R_SCR0 == 62 && R_ID0 == 64 && R_ID1 == 65);
    for (unsigned w = 0; w < WINDOWS; w++) {
        CHECKM(windows[w].base == XW[w].base, "window base");
        CHECKM(windows[w].size == XW[w].size, "window size");
        CHECKM(!windows[w].pad, "window pad");
    }
    CHECK(!strcmp(PREFIX, "PAYLOAD LINKSNAP1 "));
    for (unsigned b = 0; b < BLOCKS; b++) CHECKM(!strcmp(block_head[b], XB_HEAD[b]), XB_HEAD[b]);
    for (unsigned i = 0; i < R_COUNT; i++) {
        const struct x_reg *x = &XR_[i];
        const struct reg *r = &regs[i];
        CHECKM(r->win == x->win && r->off == x->off && !strcmp(r->key, x->key) && r->block == x->block, x->key);
        CHECKM(!!(r->flags & F_ANY) == x->any, x->key);
        CHECKM(!!(r->flags & F_GDSC) == (i == 0 || i == 4) && !!(r->flags & F_CBCR) == (i < 8 && i != 0 && i != 4), x->key);
        CHECKM(!strcmp(gate_name[r->gate], (char[2]){x->gate, 0}) && (r->gate == GT_NONE || r->gate == GT_CTRL || r->gate == GT_OPER || r->arg == x->arg), x->key);
        CHECKM(!(r->off & 3) && r->off + 4u <= XW[x->win].size && !r->pad[0] && !r->pad[1] && !r->pad[2] && !r->pad2[0] && !r->pad2[1] && !r->pad2[2], x->key);
        CHECKM(XB_FIRST[x->block] <= i && i < XB_FIRST[x->block + 1u], x->key);
        CHECKM(strlen(x->key) <= 4, x->key);
        for (unsigned j = i + 1; j < R_COUNT; j++) CHECKM((x->win != XR_[j].win || x->off != XR_[j].off) && strcmp(x->key, XR_[j].key), x->key);
    }
    for (unsigned l = 0; l < LINES; l++) {
        const struct line_def *d = &lines[l];
        char what[24];
        snprintf(what, sizeof what, "line %u", l);
        CHECKM(d->first == XL_FIRST[l] && d->end == XL_FIRST[l] + XL_COUNT[l] && d->block == XR_[XL_FIRST[l]].block && !d->pad, what);
        CHECKM(!strcmp(d->head, XB_HEAD[XR_[XL_FIRST[l]].block]) && XL_COUNT[l] <= 4, what);
        for (unsigned i = d->first; i < d->end && i < XN; i++) CHECKM(x_line_of(i) == l && XR_[i].block == d->block, what);
    }
    CHECK(XB_FIRST[0] == 0 && XB_FIRST[XB_COUNT] == R_COUNT);
    CHECK(CRC_INIT == 0xffffu && CRC_POLY == 0x1021u && V_OK == 1 && V_FAULT == 2 && V_SKIP == 3 && V_BUDGET == 4 && V_GATED == 5);
    return 0;
}

static int suite_unit(void)
{
    m_fx_unit();
    RUN_CLEAN();
    CHECK(m_nlines == sizeof GOLDEN / sizeof GOLDEN[0]);
    for (unsigned i = 0; i < sizeof GOLDEN / sizeof GOLDEN[0]; i++) m_line_is(i, GOLDEN[i], __LINE__);
    CHECK(m_nloads == 100 && m_nloadlog == 100);
    for (unsigned i = 0; i < 100; i++) CHECK(m_loadlog[i].row == i);              /* the loads are the table, in order, once each */
    CHECK(m_end_field("LOADS") == 100 && m_end_field("FAULTS") == 0 && m_end_field("SKIPS") == 0 && m_end_field("GATED") == 0 && m_end_field("BLK") == 0 && m_end_field("CUTS") == 0);
    CHECK(m_end_field("LINES") == 33 && !strcmp(m_end_stop(), "NONE"));
    CHECK(m_sysreg_reads == 1);                     /* CurrentEL, nothing else */
    return 0;
}

static void m_with(const char *key, uint32_t value)
{
    m_fx_unit();
    m_set(key, value);
    RUN_CLEAN();
}

static int suite_decode(void)
{
    static const struct {
        uint32_t value;
        const char *text;
    } NUMBERS[] = {{0, "0"}, {9, "9"}, {10, "0XA"}, {0x1f, "0X1F"}, {0x20002a0u, "0X20002A0"}, {0x80004000u, "0X80004000"}, {0xfffffffeu, "0XFFFFFFFE"}, {0xffffffffu, "0XFFFFFFFF"}};
    for (unsigned i = 0; i < sizeof NUMBERS / sizeof NUMBERS[0]; i++) {
        m_with("GUA", NUMBERS[i].value);
        m_word_is("GUA", NUMBERS[i].text);
        m_with("TCR", NUMBERS[i].value);
        m_word_is("TCR", NUMBERS[i].text);
    }
    m_fx_unit();
    m_fault("HW3B");
    RUN_CLEAN();
    m_word_is("HW3B", "FAULT:6");
    m_word_is("HW4B", "SKIP");
    m_word_is("HW3A", "0X20000334");
    m_fx_unit();
    m_set("GDSA", 0);
    RUN_CLEAN();
    m_word_is("CAPA", "GATED");
    m_word_is("CAPB", "0X1100020");
    /* The check of a line is CRC-16/CCITT-FALSE of five bytes a word; the standard vector over nine bytes, and the payload's own byte function against this file's table. */
    {
        uint32_t crc = CRC_INIT;
        const uint8_t vec[] = "123456789";
        for (unsigned i = 0; i < 9; i++) crc = crc_byte(crc, vec[i]);
        CHECK(crc == 0x29b1u && crc == r_crc(0xffff, vec, 9));
    }
    return 0;
}

/* A gate scenario: the unit fixture with some rows changed, run clean, then the rows that must be GATED and those that must still be read. */
static void m_expect(const char *const *gated, const char *const *read)
{
    RUN_CLEAN();
    for (; gated && *gated; gated++) {
        m_word_is(*gated, "GATED");
        CHECKM(!m_loads_of_row(*gated), *gated);
    }
    for (; read && *read; read++) {
        const char *w = m_word(*read);
        CHECKM(w && strcmp(w, "GATED") && strcmp(w, "SKIP") && m_loads_of_row(*read) == 1, *read);
    }
}

static int suite_gate(void)
{
    static const char *const A_XHC[] = {"CAPA", "HS1A", "HS2A", "HS3A", "HC1A", "DBOA", "RTOA", "HC2A", "CMDA", "STSA", "DCBA", "PR1A", "PR2A", "IDA", "GCA", "GSA", "BE0A", "GUA", "HW0A", "HW7A", "HW8A", NULL};
    static const char *const B_OPEN[] = {"CAPB", "CMDB", "PR2B", "IDB", "HW8B", "GDSB", "SCR0", "SM3", "CB3", "FSY0", NULL};
    static const char *const A_OPEN[] = {"CAPA", "CMDA", "PR2A", "IDA", "HW8A", "GDSA", NULL};
    static const char *const B_XHC[] = {"CAPB", "HS1B", "CMDB", "STSB", "DCBB", "PR1B", "PR2B", "IDB", "GCB", "GSB", "BE0B", "GUB", "HW0B", "HW8B", NULL};
    static const char *const A_OPER[] = {"CMDA", "STSA", "DCBA", "PR1A", "PR2A", NULL};
    static const char *const A_CAPS[] = {"CAPA", "HS1A", "IDA", "HW8A", "CAPB", "CMDB", NULL};
    static const char *const NO_PORTS[] = {"PR1A", "PR2A", NULL};
    static const char *const OPER3[] = {"CMDA", "STSA", "DCBA", NULL};
    static const char *const PORT1[] = {"PR1A", "CMDA", NULL};
    static const char *const PORT2[] = {"PR2A", NULL};
    static const char *const SMR[] = {"SM2", "SM3", "SM4", "SM5", "SC2", "SC3", "SC4", "SC5", NULL};
    static const char *const BANKS[] = {"CB0", "CB1", "CB2", "CB3", "CB4", "CB5", "CB6", "CB7", "CA3", "SCTL", "TCR", "TCR2", "TT0L", "TT0H", "MAI0", "MAI1", "FSR", "FALO", "FAHI", "FSY0", NULL};
    static const char *const SMMU_ALWAYS[] = {"SCR0", "SACR", "ID0", "ID1", "ID2", "ID7", "GFSR", "GFY0", "GFY1", "GFY2", NULL};
    static const char *const BANK3[] = {"CB3", "CA3", "SCTL", "FSY0", NULL};
    static const char *const BANK4[] = {"CB4", "CB7", NULL};
    static const char *const BANK012[] = {"CB0", "CB1", "CB2", NULL};
    static const char *const SM_LOW[] = {"SM2", "SC2", NULL};
    static const char *const SM_HIGH[] = {"SM3", "SM4", "SM5", "SC3", "SC4", "SC5", NULL};
    static const char *const GCC_ROWS[] = {"GDSA", "MSTA", "CFGA", "AGGA", "GDSB", "MSTB", "CFGB", "AGGB", NULL};
    for (unsigned k = 0; k < 2; k++) {
        const char *s = k ? "B" : "A";
        static const char *const names[] = {"GDS", "MST", "CFG", "AGG"};
        char key[4][8];
        const char *const *closed = k ? B_XHC : A_XHC, *const *other = k ? A_OPEN : B_OPEN;
        for (unsigned i = 0; i < 4; i++) snprintf(key[i], sizeof key[i], "%s%s", names[i], s);
        /* No power: closed, however the clocks read. The other controller and the SMMU are unaffected. */
        m_fx_unit();
        m_set(key[0], 0x7822f800u);
        m_expect(closed, other);
        m_fx_unit();
        m_set(key[0], 0);
        m_expect(closed, other);
        /* Each bus clock: stopped (bit 31 set, FSM not ON) closes it; the NoC FSM ON (bits 30:28 = 2) keeps it open even with bit 31 set; bit 31 clear is running; an FSM of 1, 3 or 7 is no verdict. */
        for (unsigned i = 1; i < 4; i++) {
            static const struct {
                uint32_t value;
                int open;
            } CLOCKS[] = {{0x80000000u, 0}, {0x80000001u, 0}, {0x80000002u, 0}, {0x90000000u, 0}, {0xb0000000u, 0}, {0xf0000000u, 0}, {0xa0000000u, 1}, {0xa0000001u, 1}, {0x20000000u, 1},
                          {0x7fffffffu, 1}, {1, 1}, {0, 1}, {0x80004000u, 0}};
            for (unsigned c = 0; c < sizeof CLOCKS / sizeof CLOCKS[0]; c++) {
                m_fx_unit();
                m_set(key[i], CLOCKS[c].value);
                if (CLOCKS[c].open) m_expect(NULL, closed);
                else m_expect(closed, other);
            }
            /* A clock word that does not read closes the controller. The GCC window is then dead: the words after it are not read, so a later controller's gate words are SKIP and it is closed
             * too, while an earlier controller was read whole and stays open. */
            m_fx_unit();
            m_fault(key[i]);
            RUN_CLEAN();
            m_word_is(key[i], "FAULT:6");
            m_word_is(k ? "CAPA" : "CAPB", k ? "0X1100020" : "GATED");
            m_word_is(k ? "CAPB" : "CAPA", "GATED");
            m_word_is("ID0", "0X7C017E9A");
        }
        m_fx_unit();
        m_fault(key[0]);
        RUN_CLEAN();
        m_word_is(k ? "CAPB" : "CAPA", "GATED");
        m_word_is("SCR0", "0X230406");
    }
    /* CAPLENGTH is the low byte of the first capability word: 0x20 opens the operational rows, anything else closes them and the ports, and leaves the capability and DWC3 rows. */
    {
        static const uint32_t CAPS[] = {0x1100020u, 0x20u, 0xff000020u, 0x1100000u, 0x1100040u, 0x1100021u, 0x110001fu, 0x11000a0u, 0x1102020u, 0};
        for (unsigned c = 0; c < sizeof CAPS / sizeof CAPS[0]; c++) {
            m_fx_unit();
            m_set("CAPA", CAPS[c]);
            if ((CAPS[c] & 0xff) == 0x20) m_expect(NULL, A_OPER);
            else m_expect(A_OPER, A_CAPS);
        }
        m_fx_unit();
        m_set("CAPA", 0xffffffffu);
        RUN_CLEAN();
        CHECK(!strcmp(m_end_stop(), "CAPA") && m_loads_of_row("HS1A") == 0 && m_loads_of_row("CAPB") == 0);
    }
    /* HCSPARAMS1 bits 31:24 are MaxPorts: 0 closes both ports, 1 the second, 2 and more open both. */
    {
        static const struct {
            uint32_t value;
            unsigned open;
        } PORTS[] = {{0, 0}, {0x00ffffffu, 0}, {0x01000840u, 1}, {0x02000840u, 2}, {0x03000000u, 2}, {0x7f000000u, 2}, {0x80000000u, 2}, {0xfe000000u, 2}};
        for (unsigned c = 0; c < sizeof PORTS / sizeof PORTS[0]; c++) {
            m_fx_unit();
            m_set("HS1A", PORTS[c].value);
            if (!PORTS[c].open) m_expect(NO_PORTS, OPER3);
            else if (PORTS[c].open == 1) m_expect(PORT2, PORT1);
            else m_expect(NULL, PORT1);
        }
        m_fx_unit();
        m_set("HS1A", 0xffffffffu);
        RUN_CLEAN();
        CHECK(!strcmp(m_end_stop(), "HS1A") && m_loads_of_row("PR1A") == 0);
    }
    /* The SMMU's ID0 NUMSMRG: a match entry is read only when its index is below it. */
    {
        static const uint32_t ID0S[] = {0x7c017e9au, 0x7c017e06u, 0x7c017e05u, 0x7c017e04u, 0x7c017e03u, 0x7c017e02u, 0x7c017e00u, 0x7c017effu, 0x7c017e80u, 0x7c017e03u | 0x80000000u};
        for (unsigned c = 0; c < sizeof ID0S / sizeof ID0S[0]; c++) {
            unsigned n = ID0S[c] & 0xff;
            m_fx_unit();
            m_set("ID0", ID0S[c]);
            RUN_CLEAN();
            for (unsigned idx = 2; idx < 6; idx++) {
                char sm[8], sc[8];
                snprintf(sm, sizeof sm, "SM%u", idx);
                snprintf(sc, sizeof sc, "SC%u", idx);
                if (n > idx) CHECKM(m_loads_of_row(sm) == 1 && m_loads_of_row(sc) == 1, sm);
                else CHECKM(!m_loads_of_row(sm) && !m_loads_of_row(sc) && !strcmp(m_word(sm), "GATED"), sm);
            }
        }
        m_fx_unit();
        m_set("ID0", 0);
        m_expect(SMR, SMMU_ALWAYS);
        m_fx_unit();
        m_set("ID0", 0x7c017e03u);
        m_expect(SM_HIGH, SM_LOW);
    }
    /* ID1: 4 KiB pages (bit 31 clear), NUMPAGENDXB 6 (bits 30:28) and NUMCB above the bank's index. */
    {
        static const struct {
            uint32_t value;
            int banks;                                  /* how many banks 0..7 are read, or -1 for none */
        } ID1S[] = {{0x6000005fu, 8}, {0x60000008u, 8}, {0x60000007u, 7}, {0x60000004u, 4}, {0x60000003u, 3}, {0x60000001u, 1}, {0x60000000u, 0}, {0xe000005fu, -1}, {0x5000005fu, -1},
                    {0x7000005fu, -1}, {0x4000005fu, -1}, {0x0000005fu, -1}, {0x2000005fu, -1}, {0x600000ffu, 8}, {0x60000080u, 8}, {0xf000005fu, -1}, {0x6100005fu, 8}};
        for (unsigned c = 0; c < sizeof ID1S / sizeof ID1S[0]; c++) {
            m_fx_unit();
            m_set("ID1", ID1S[c].value);
            RUN_CLEAN();
            for (unsigned bank = 0; bank < 8; bank++) {
                char key[8];
                snprintf(key, sizeof key, "CB%u", bank);
                CHECKM(m_loads_of_row(key) == (ID1S[c].banks > (int)bank ? 1u : 0u), key);
            }
            CHECKM(m_loads_of_row("SCTL") == (ID1S[c].banks > 3 ? 1u : 0u) && m_loads_of_row("CA3") == (ID1S[c].banks > 3 ? 1u : 0u), "bank 3");
            if (ID1S[c].banks < 0) CHECK(!strcmp(m_word("SCTL"), "GATED"));
        }
        m_fx_unit();
        m_set("ID1", 0x7000005fu);
        m_expect(BANKS, SMMU_ALWAYS);
        m_fx_unit();
        m_set("ID1", 0x60000004u);
        m_expect(BANK4, BANK012);
        m_fx_unit();
        m_set("ID1", 0x60000004u);
        m_expect(BANK4, BANK3);
    }
    /* The SMMU rows with no gate are read whatever the controllers say, and the GCC rows whatever the SMMU says. */
    m_fx_unit();
    m_set("GDSA", 0);
    m_set("GDSB", 0);
    m_expect(A_XHC, SMMU_ALWAYS);
    m_fx_unit();
    m_set("ID0", 0);
    m_set("ID1", 0x7000005fu);
    m_expect(NULL, GCC_ROWS);
    CHECK(m_end_field("GATED") == 8 + 20);
    return 0;
}

static int suite_stop(void)
{
    for (unsigned i = 0; i < XN; i++) {
        m_fx_unit();
        m_val[i] = 0xffffffffu;
        RUN_CLEAN();
        if (XR_[i].any) {
            CHECKM(!strcmp(m_end_stop(), "NONE"), XR_[i].key);
            CHECKM(!strcmp(m_word(XR_[i].key), "0XFFFFFFFF"), XR_[i].key);
        } else {
            CHECKM(!strcmp(m_end_stop(), XR_[i].key), XR_[i].key);
            CHECKM(!strcmp(m_word(XR_[i].key), "0XFFFFFFFF"), XR_[i].key);
            for (unsigned j = i + 1; j < XN; j++) CHECKM(!m_loads_of_row(XR_[j].key), XR_[j].key);
            CHECKM(m_end_field("LOADS") == i + 1, XR_[i].key);
        }
    }
    m_fx_reset();
    for (unsigned i = 0; i < XN; i++) m_val[i] = 0xffffffffu;
    RUN_CLEAN();
    CHECK(!strcmp(m_end_stop(), "GDSA") && m_end_field("LOADS") == 1 && m_end_field("LINES") == 5);
    m_fx_reset();
    RUN_CLEAN();                                        /* every word zero: no controller powered, the SMMU says nothing it can be read on */
    CHECK(m_end_field("GATED") == 26 + 28 + 20 + 8 && !strcmp(m_end_stop(), "NONE"));
    return 0;
}

static int suite_faults(void)
{
    for (unsigned i = 0; i < XN; i++) {
        m_fx_unit();
        m_flt[i] = 1;
        RUN_CLEAN();
        CHECKM(m_end_field("FAULTS") == 1 && !strcmp(m_end_stop(), "NONE"), XR_[i].key);
        if (m_loads_of_row(XR_[i].key)) CHECKM(!strcmp(m_word(XR_[i].key), "FAULT:6"), XR_[i].key);
        /* Whatever is read after the abort in its window is not read. */
        for (unsigned j = i + 1; j < XN; j++) CHECKM(XR_[j].win != XR_[i].win || !m_loads_of_row(XR_[j].key), XR_[j].key);
    }
    for (unsigned w = 0; w < XW_COUNT; w++) {
        static const char *const FIRST[XW_COUNT] = {"GDSA", "CAPA", "CAPB", "SCR0"};     /* the first row read in each window */
        m_fx_unit();
        m_win_faults = 1u << w;
        RUN_CLEAN();
        CHECK(m_end_field("FAULTS") == 1 && !strcmp(m_end_stop(), "NONE") && m_loads_of_row(FIRST[w]) == 1 && !strcmp(m_word(FIRST[w]), "FAULT:6"));
    }
    m_fx_unit();
    m_win_faults = (1u << XW_COUNT) - 1u;
    RUN_CLEAN();
    CHECK(m_end_field("FAULTS") == 2 && m_nloads == 2);          /* the gate window aborts first, so every controller row is gated; the SMMU's first read aborts too */
    m_fx_unit();
    m_win_faults = 1u << XW_SMMU | 1u << XW_U0 | 1u << XW_U1;
    RUN_CLEAN();
    CHECK(m_end_field("FAULTS") == 3);
    return 0;
}

static int suite_hang(void)
{
    for (unsigned f = 0; f < 3; f++) {
        unsigned total;
        m_fx_unit();
        if (f == 1) m_set("GDSB", 0);
        if (f == 2) m_set("ID1", 0x7000005fu);
        RUN_CLEAN();
        total = m_nloads;
        for (unsigned nth = 0; nth < total; nth++) {
            unsigned expected = 0;
            m_fx_unit();
            if (f == 1) m_set("GDSB", 0);
            if (f == 2) m_set("ID1", 0x7000005fu);
            m_hang_nth = (int)nth;
            (void)m_go();
            m_checks++;
            if (!m_hung || m_violations) {
                m_fails++;
                fprintf(stderr, "FAIL: hang at load %u: hung %d, violations %u (%s)\n", nth, m_hung, m_violations, m_first_violation);
                continue;
            }
            r_build();
            while (expected < R.n && R.after[expected] <= nth) expected++;
            m_checks++;
            if (m_nlines != expected) {
                m_fails++;
                fprintf(stderr, "FAIL: hang at load %u: %u lines, the reference's %u before it\n", nth, m_nlines, expected);
                m_dump(stderr);
            }
            for (unsigned i = 0; i < m_nlines && i < expected; i++) CHECKM(!strcmp(m_lines[i], R.line[i]), "a line before the hang");
        }
    }
    return 0;
}

static uint64_t m_rng = 0x9e3779b97f4a7c15ull;
static uint32_t m_rand(void)
{
    m_rng ^= m_rng << 13;
    m_rng ^= m_rng >> 7;
    m_rng ^= m_rng << 17;
    return (uint32_t)(m_rng >> 16);
}

static int suite_random(void)
{
    static const uint32_t PICK[] = {0, 1, 0xffffffffu, 0x80000000u, 0xa0000000u, 0x20u, 0x1100020u, 0x02000000u, 0x01000000u, 0x60000008u, 0x60000004u, 0x7000005fu, 0xf822f800u, 0x7c017e03u, 0x2a0u};
    for (unsigned n = 0; n < 4000; n++) {
        m_fx_unit();
        for (unsigned i = 0; i < XN; i++) {
            uint32_t r = m_rand();
            if (r % 10 < 6) continue;                              /* the unit-like word */
            if (r % 10 < 9) m_val[i] = PICK[m_rand() % (sizeof PICK / sizeof PICK[0])];
            else m_val[i] = m_rand();
            if (m_rand() % 64 == 0) m_flt[i] = 1;
        }
        if (m_rand() % 50 == 0) m_win_faults = 1u << (m_rand() % XW_COUNT);
        RUN_CLEAN();
        if (n % 7 == 0 && m_nloads) {
            m_hang_nth = (int)(m_rand() % m_nloads);
            (void)m_go();
            CHECK(m_hung && !m_violations);
        }
    }
    return 0;
}

static int u_loads;
static int32_t u_load32(uint64_t addr, uint32_t *out)
{
    (void)addr;
    u_loads++;
    *out = 0x1234;
    return 0;
}

static void u_ctx(struct ctx *c)
{
    memset(c, 0, sizeof *c);
    c->load32 = u_load32;
    c->puts = m_puts;
    c->hex = m_hex;
    u_loads = 0;
}

static int suite_units(void)
{
    struct ctx c;
    uint32_t v = 7;
    /* The read primitive refuses what the table never asks for, before any load. */
    u_ctx(&c);
    CHECK(rd_at(&c, WINDOWS, 0, &v) == RD_RANGE && v == 0 && !u_loads);
    CHECK(rd_at(&c, WIN_GCC, 2, &v) == RD_ALIGN && !u_loads);
    CHECK(rd_at(&c, WIN_GCC, GCC_BYTES, &v) == RD_RANGE && rd_at(&c, WIN_U0, DWC3_BYTES + 4u, &v) == RD_RANGE && !u_loads);
    CHECK(rd_at(&c, WIN_SMMU, SMMU_BYTES - 4u, &v) == RD_OK && v == 0x1234 && u_loads == 1);
    CHECK(rd32(&c, R_COUNT, &v) == RD_RANGE && rd32(&c, 1000u, &v) == RD_RANGE && u_loads == 1);
    u_ctx(&c);
    c.stop = 5;
    CHECK(rd_at(&c, WIN_GCC, 0, &v) == RD_STOP && !u_loads);
    u_ctx(&c);
    c.dead = 1u << WIN_U1;
    CHECK(rd_at(&c, WIN_U1, 0, &v) == RD_DEAD && rd_at(&c, WIN_U0, 0, &v) == RD_OK && u_loads == 1);
    u_ctx(&c);
    c.loads = LOAD_CAP;
    CHECK(rd_at(&c, WIN_GCC, 0, &v) == RD_BUDGET && !u_loads);
    c.loads = LOAD_CAP - 1u;
    CHECK(rd_at(&c, WIN_GCC, 0, &v) == RD_OK && c.loads == LOAD_CAP && rd_at(&c, WIN_GCC, 0, &v) == RD_BUDGET && u_loads == 1);
    /* An abort kills its window and nothing else; the code is kept. */
    /* The line cap: the end line may use the last of it, a data line may not. */
    u_ctx(&c);
    {
        struct pl_line line;
        pl_begin(&line);
        pl_text(&line, PREFIX);
        c.lines = LINE_CAP - 1u;
        m_nlines = 0;
        CHECK(!emit(&c, &line, 0) && c.cuts == 1 && !m_nlines);
        CHECK(emit(&c, &line, 1) && c.lines == LINE_CAP && m_nlines == 1);
        CHECK(!emit(&c, &line, 1) && c.cuts == 2);
        m_nlines = 0;
    }
    /* The gates, directly: a context whose words are set by hand. */
    u_ctx(&c);
    for (unsigned k = 0; k < 2; k++) {
        for (unsigned i = 0; i < 4; i++) {
            c.v[4 * k + i].st = V_OK;
            c.v[4 * k + i].v = i ? 1u : 0x80000000u;
        }
        CHECK(ctrl_open(&c, k));
        c.v[4 * k].v = 0x7fffffffu;
        CHECK(!ctrl_open(&c, k));
        c.v[4 * k].v = 0x80000000u;
        c.v[4 * k + 2].st = V_FAULT;
        CHECK(!ctrl_open(&c, k));
        c.v[4 * k + 2].st = V_SKIP;
        CHECK(!ctrl_open(&c, k));
        c.v[4 * k + 2].st = V_GATED;
        CHECK(!ctrl_open(&c, k));
        c.v[4 * k + 2].st = V_NONE;
        CHECK(!ctrl_open(&c, k));
        c.v[4 * k + 2].st = V_OK;
        c.v[4 * k + 3].v = 0xffffffffu;
        CHECK(!ctrl_open(&c, k));
        c.v[4 * k + 3].v = 0xa0000000u;
        CHECK(ctrl_open(&c, k));
    }
    CHECK(!oper_open(&c, 0));                            /* the capability word has not been read */
    c.v[R_CAPA].st = V_OK;
    c.v[R_CAPA].v = 0x20;
    CHECK(oper_open(&c, 0) && !oper_open(&c, 1));
    c.v[R_HS1A].st = V_OK;
    c.v[R_HS1A].v = 2u << 24;
    CHECK(port_open(&c, 0, 1) && port_open(&c, 0, 2) && !port_open(&c, 0, 3) && !port_open(&c, 1, 1));
    c.v[R_ID0].st = V_OK;
    c.v[R_ID0].v = 3;
    CHECK(smr_open(&c, 2) && !smr_open(&c, 3));
    c.v[R_ID1].st = V_OK;
    c.v[R_ID1].v = 0x60000004u;
    CHECK(bank_open(&c, 3) && !bank_open(&c, 4));
    c.v[R_ID1].v = 0x60000004u | 0x80000000u;
    CHECK(!bank_open(&c, 0));
    /* Text helpers at their edges. */
    {
        struct pl_line line;
        pl_begin(&line);
        dec(&line, 0);
        pl_text(&line, ",");
        dec(&line, 10);
        pl_text(&line, ",");
        dec(&line, 18446744073709551615ull);
        CHECK(!strcmp(line.buf, "0,10,18446744073709551615"));
        pl_begin(&line);
        hex4(&line, 0x1a);
        CHECK(!strcmp(line.buf, "001A"));
        pl_begin(&line);
        num(&c, &line, 9);
        num(&c, &line, 10);
        CHECK(!strcmp(line.buf, "90XA"));
        /* The helpers stop at the end of a full line: the ABI's line is 100 characters in a 101 byte buffer. */
        pl_begin(&line);
        for (unsigned i = 0; i < Q1N1_PAYLOAD_LINE_MAX - 2u; i++) pl_text(&line, "X");
        hex4(&line, 0x1234);
        CHECK(line.len == Q1N1_PAYLOAD_LINE_MAX && !line.buf[line.len] && !strcmp(line.buf + line.len - 2, "12"));
        dec(&line, 123456);
        CHECK(line.len == Q1N1_PAYLOAD_LINE_MAX && !line.buf[line.len]);
    }
    return 0;
}

static int suite_el(void)
{
    for (int el = 0; el < 4; el++) {
        if (el == 2) continue;
        m_fx_unit();
        m_el = el;
        (void)m_go();
        CHECK(m_nlines == 1 && !strcmp(m_lines[0], PREFIX "SKIPPED_NOT_AT_EL2") && !m_nloads && !m_violations);
    }
    m_fx_unit();
    m_have_load32 = 0;
    CHECK(m_go() == Q1N1_PAYLOAD_RET_BAD_ARGS && m_nlines == 1 && !strcmp(m_lines[0], PREFIX "REFUSED_NO_LOAD32") && !m_nloads);
    m_fx_unit();
    m_bad_args = 1;
    CHECK(m_go() == Q1N1_PAYLOAD_RET_BAD_ARGS && !m_nlines && !m_nloads && !m_sysreg_reads);
    m_fx_unit();
    CHECK(m_go() == 0 && m_sysreg_reads == 1);
    return 0;
}

static int suite_caps(void)
{
    m_fx_unit();
    RUN_CLEAN();
    CHECK(m_nlines <= LINE_CAP && m_nloads <= LOAD_CAP && m_end_field("LINES") == m_nlines);
    if (LOAD_CAP < R_COUNT && LINE_CAP >= PAGE_LINES) {
        unsigned budget = 0;
        for (unsigned i = 0; i < m_nlines; i++) budget += strstr(m_lines[i], "=BUDGET") != NULL;
        CHECK(m_end_field("LOADS") == LOAD_CAP && budget);
    }
    if (LINE_CAP < PAGE_LINES) CHECK(m_end_field("CUTS") > 0 && m_end_field("BLK") > 0);
    for (unsigned n = 0; n < 600; n++) {
        m_fx_unit();
        for (unsigned i = 0; i < XN; i++) {
            if (m_rand() % 4 == 0) m_val[i] = m_rand() % 3 ? 0xffffffffu : 0;
            if (m_rand() % 40 == 0) m_flt[i] = 1;
        }
        RUN_CLEAN();
        CHECK(m_nlines <= LINE_CAP && m_nloads <= LOAD_CAP);
    }
    return 0;
}

int main(int argc, char **argv)
{
    static const struct {
        const char *name;
        int (*run)(void);
    } SUITES[] __attribute__((unused)) = {{"table", suite_table}, {"unit", suite_unit}, {"decode", suite_decode}, {"gate", suite_gate}, {"stop", suite_stop},
                  {"faults", suite_faults}, {"hang", suite_hang}, {"random", suite_random}, {"units", suite_units}, {"el", suite_el}};
    m_install_trap();
    if (argc > 1 && !strcmp(argv[1], "--page")) {
        m_fx_unit();
        (void)m_go();
        for (unsigned i = 0; i < m_nlines; i++) printf("%s\n", m_lines[i]);
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "--numbers")) {
        printf("rows %u lines %u page_lines %u loads_max %u line_cap %u load_cap %u\n", (unsigned)R_COUNT, (unsigned)LINES, (unsigned)PAGE_LINES, (unsigned)LOADS_MAX, (unsigned)LINE_CAP, (unsigned)LOAD_CAP);
        return 0;
    }
#ifdef LINKSNAP1_SHIPPED_CAPS
    for (unsigned s = 0; s < sizeof SUITES / sizeof SUITES[0]; s++) {
        unsigned before = m_fails;
        (void)SUITES[s].run();
        printf("SUITE %s %s\n", SUITES[s].name, m_fails == before ? "ok" : "FAIL");
    }
#else
    {
        unsigned before = m_fails;
        (void)suite_caps();
        printf("SUITE caps %s\n", m_fails == before ? "ok" : "FAIL");
    }
#endif
    printf("CHECKS %u FAILS %u MAXLINES %u MAXLOADS %u LINE_CAP %u LOAD_CAP %u\n", m_checks, m_fails, m_max_lines, m_max_loads, (unsigned)LINE_CAP, (unsigned)LOAD_CAP);
    return m_fails ? 1 : 0;
}
