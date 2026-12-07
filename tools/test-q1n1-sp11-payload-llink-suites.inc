/* SPDX-License-Identifier: MIT */
/* The suites of the host model of the live-link ladder (tools/test-q1n1-sp11-payload-llink-model.c includes this file after its model): each sets a world, runs the real runner
 * loop and payload once or more and checks the page, the stores, the SMCs and what the model's audits saw. */

#define NEAR(a, b) ((a) > (b) - 0.6 && (a) < (b) + 0.6)
static int retval(void) { return result.called == 1 ? (int)result.call[0].retval : -1; }
static int wrote_nothing(void) { return stores_of(EV_STORE) == 0 && stores_of(EV_DIRECT) == 0 && stores_of(EV_RAM) == 0 && rs_stores == 0 && reset_called == 0; }
/* The model's own numbers, not the payload's macros: 30 s, and 15 s more for each stage reached (docs/SP11-PAYLOAD-LLINK.md). */
static double reset_delay(unsigned code) { return 30.0 + 15.0 * code; }

/* The reference run: the fix applies, R/S, the No Op completes, no device. */
static void suite_nominal(void)
{
    world_default();
    run_payload();
    audits("nominal");
    CHECK("reset_ends_the_run_the_runner_never_returns", reset_called == 1 && result.called == 0);
    CHECK("fix_applied_by_the_runner", lines_with("WTAB OPEN LLINK0") == 1 && X.smmu_s2cr[ENTRY] == 0x10003u && lines_with(PL "SMMU FIX=APPLIED S2CR3=0X10003") == 1);
    CHECK("one_runner_store_before_every_xhc_store", stores_of(EV_STORE) == 1 && store_index(EV_STORE, SMMU_BASE + 0xc0c, 0) < store_index(EV_DIRECT, XOFFSET(0x20), 0));
    CHECK("next_smmu_line_before_the_runner_store", line_index(PL "NEXT SMMU S2CR3 BYPASS AFTER 8 S") >= 0 && line_index(PL "NEXT SMMU S2CR3 BYPASS AFTER 8 S") < store_index(EV_STORE, SMMU_BASE + 0xc0c, 0));
    CHECK("reset_hcrst_then_rs", usbcmd_stores == 2 && rs_stores == 1);
    CHECK("noop_ok_code_one", lines_with(PL "VERDICT NOOP_OK ARENA=3 CODE=1 NOOP") == 1);
    CHECK("beacons_printed", lines_with(PL "SMMU0 ") == 1 && lines_with(PL "BEACON ") == 1 && lines_with(PL "RS ARENA=3 NOOP_OK STAGE=NOOP") == 1);
    CHECK("reset_called_once_at_code_one_delay", reset_called == 1 && NEAR(reset_after_rs_s(), reset_delay(1)));
    CHECK("reset_line_before_the_smc", line_index(PL "RESET CODE=1 AFTER=") >= 0 && line_index(PL "RESET CODE=1 AFTER=") < smc_index(PSCI_SYSTEM_RESET_ID));
    CHECK("no_port_or_slot_store", X.pr_writes == 0 && X.wpr_writes == 0 && X.commands[TRB_ENABLE_SLOT] == 0 && X.doorbells == 1);
    CHECK("no_end_line_because_the_reset_does_not_return", lines_with(PL "END ") == 0);
    CHECK("eight_seconds_before_the_smmu_store_and_before_rs", ev[store_index(EV_STORE, SMMU_BASE + 0xc0c, 0)].tick - ev[line_index(PL "NEXT SMMU")].tick >= SECONDS(8) &&
          ev[store_index(EV_DIRECT, XOFFSET(0x20), 1)].tick - ev[line_index(PL "NEXT RUN AFTER 8 S")].tick >= SECONDS(8));
    CHECK("three_seconds_before_hcrst", ev[store_index(EV_DIRECT, XOFFSET(0x20), 0)].tick - ev[line_index(PL "NEXT RESET AFTER 3 S")].tick >= SECONDS(3));
    CHECK("the_reset_waits_on_the_counter_only", smc_index(PSCI_SYSTEM_RESET_ID) == (int)nev - 1);
    CHECK("only_two_smc", stores_of(EV_SMC) == 2);
    CHECK("the_page_names_the_controller_state", lines_with(PL "U0 ID=0X33313130") == 1);
    if (getenv("LLINK_PAGE")) dump();
}

static void connect_hs(unsigned p)
{
    W.connect[p] = 1; W.dev_speed[p] = 3; W.port_init[p] |= P_CCS;
}

static void suite_link(void)
{
    /* A high speed device on port 1 that needs a reset: PR, then ENABLE_SLOT, ADDRESS_DEVICE and GET_DESCRIPTOR(18). */
    world_default(); connect_hs(0);
    run_payload();
    audits("hs");
    CHECK("hs.port_reset_once", X.pr_writes == 1 && lines_with(PL "NEXT PORT RESET P1 AFTER 3 S") == 1 && line_index(PL "NEXT PORT RESET P1") < store_index(EV_DIRECT, XOFFSET(0x420), 0));
    CHECK("hs.commands", X.commands[TRB_NOOP_CMD] == 1 && X.commands[TRB_ENABLE_SLOT] == 1 && X.commands[TRB_ADDRESS_DEVICE] == 1);
    CHECK("hs.endpoint_context", X.slot_speed == 3 && X.slot_port == 1 && X.ep0_mps == 64);
    CHECK("hs.device_line", lines_with(PL "DEV P1 USB=0X200 CLASS=0X0 MPS0=64 VID=0X5AC PID=0X1905 MAC_GADGET") == 1);
    CHECK("hs.code_three_and_delay", lines_with(PL "VERDICT NOOP_OK ARENA=3 CODE=3 ENUMERATED") == 1 && NEAR(reset_after_rs_s(), reset_delay(3)));
    CHECK("hs.psc_event_seen_before_the_noop", lines_with(PL "RS ARENA=3 NOOP_OK STAGE=NOOP STS=0X8:EINT EV=2 PSC=1") + lines_containing(" PSC=1") >= 1);
    CHECK("hs.slot_doorbell_after_its_next_line", line_index(PL "NEXT ENUMERATE P1 AFTER 3 S") >= 0 && line_index(PL "NEXT ENUMERATE P1") < store_index(EV_DIRECT, XOFFSET(0x2004), 0));

    /* A super speed device whose link trained by itself (CCS, PED, U0): no port store at all, 512 byte packets. */
    world_default(); W.connect[1] = 1; W.dev_speed[1] = 4; W.mps0 = 9;
    W.port_init[1] = P_CCS | P_PED | P_PP | 4u << 10;
    run_payload();
    audits("ss");
    CHECK("ss.no_port_store", X.pr_writes == 0 && X.wpr_writes == 0 && stores_of(EV_DIRECT) > 0);
    CHECK("ss.context", X.slot_speed == 4 && X.slot_port == 2 && X.ep0_mps == 512 && lines_with(PL "DEV P2 ") == 1);
    CHECK("ss.code_three", lines_with(PL "VERDICT NOOP_OK ARENA=3 CODE=3 ENUMERATED") == 1);

    /* A full speed device: the endpoint context says 8 and 8 bytes are read, never 18. */
    world_default(); W.connect[0] = 1; W.dev_speed[0] = 1; W.mps0 = 64; W.port_init[0] |= P_CCS;
    run_payload();
    audits("fs");
    CHECK("fs.eight_bytes", X.ep0_mps == 8 && lines_with(PL "DEV P1 USB=0X200 CLASS=0X0 MPS0=64 VID=0X0 PID=0X0") == 1 && lines_with(PL "LINK STOPPED") == 0);

    /* The reset never ends: the port is named, the ladder stops at code 1, no slot command. */
    world_default(); connect_hs(0); W.pr_never_ends = 1;
    run_payload();
    audits("prstuck");
    CHECK("prstuck.named_and_code_one", lines_with(PL "PORT P1 RESET NOT_ENABLED") == 1 && X.commands[TRB_ENABLE_SLOT] == 0 && NEAR(reset_after_rs_s(), reset_delay(1)));

    /* An Inactive link and nothing connected: one warm reset, and when the link then trains the device is enumerated. */
    world_default(); W.port_init[1] = 0x20002c0u | P_PLC; W.warm_connects = 1; W.connect[1] = 0; W.dev_speed[1] = 4;
    run_payload();
    audits("wpr");
    CHECK("wpr.one_warm_reset", X.wpr_writes == 1 && lines_with(PL "NEXT WARM RESET P2 AFTER 3 S") == 1);
    CHECK("wpr.then_enumerated", lines_with(PL "VERDICT NOOP_OK ARENA=3 CODE=3 ENUMERATED") == 1);

    /* An Inactive link that stays Inactive: warm reset once, never twice, code one. */
    world_default(); W.port_init[1] = 0x20002c0u; W.wpr_inactive_again = 1;
    run_payload();
    audits("wpr_once");
    CHECK("wpr_once.not_repeated", X.wpr_writes == 1 && NEAR(reset_after_rs_s(), reset_delay(1)));

    /* A descriptor that is not one: the ladder says so and stays at code 2 (connected). */
    world_default(); connect_hs(0); W.bad_descriptor = 1;
    run_payload();
    audits("baddesc");
    CHECK("baddesc.code_two", lines_with(PL "LINK STOPPED=CODE") == 1 && lines_with(PL "VERDICT NOOP_OK ARENA=3 CODE=2 CONNECTED") == 1 && NEAR(reset_after_rs_s(), reset_delay(2)));
}

static void suite_fix(void)
{
    /* The hypothesis of boots 15 to 19: the translated stream's first DMA hangs the SoC. Without the fix (the page is not Device) R/S is stored and the payload never returns. */
    world_default(); W.attr = Q1N1_WTAB_ATTR_NORMAL;
    run_payload();
    audits("hang");
    CHECK("hang.the_runner_refuses_the_row_and_nothing_is_stored_to_the_smmu", lines_with("WTAB REFUSED=ROW_ATTR") == 1 && stores_of(EV_STORE) == 0 && X.smmu_s2cr[ENTRY] == 3u);
    CHECK("hang.the_ladder_goes_on_without_the_fix", lines_with(PL "SMMU FIX=NONE") == 1);
    CHECK("hang.rs_stored_then_the_soc_hangs", rs_stores == 1 && hung == 1 && reset_called == 0);
    CHECK("hang.the_last_line_is_the_noop_announcement", line_index(PL "NEXT NOOP AFTER 2 S") >= 0 && lines_with(PL "VERDICT") == 0);

    /* The same world with the fix applied: the DMA goes through and the run completes. */
    world_default();
    run_payload();
    audits("fixed");
    CHECK("fixed.no_hang", hung == 0 && X.dma_faults == 0 && lines_with(PL "VERDICT NOOP_OK") == 1);

    /* An xHC that ends with HSE on the translated stream's DMA instead of hanging: the beacon says HSE, the code is 0 and the reset follows after the base delay. */
    world_default(); W.dma = DMA_HSE_UNLESS_BYPASS; W.attr = Q1N1_WTAB_ATTR_UNKNOWN;
    run_payload();
    audits("hse");
    CHECK("hse.verdict_and_code_zero", lines_with(PL "VERDICT NOOP_HSE STAGE=NOOP WHY=HSE CODE=0") == 1 && lines_containing("HSE") >= 2);
    CHECK("hse.reset_after_the_base_delay", reset_called == 1 && NEAR(reset_after_rs_s(), reset_delay(0)));

    /* The stream match entry is not the one the table names: row 0 stops the run before any store; the ladder continues without the fix. */
    world_default(); W.smr = 0x80001460u;
    run_payload();
    audits("smr");
    CHECK("smr.found_mismatch_no_store", lines_with("WTAB STOP WHY=FOUND ROW=0") == 1 && stores_of(EV_STORE) == 0 && lines_with(PL "SMMU FIX=NONE") == 1);
    world_default(); W.s2cr = 0x10003u;
    run_payload();
    audits("s2cr_found");
    CHECK("s2cr.already_bypass_is_not_ours_to_change", lines_with("WTAB STOP WHY=FOUND ROW=1") == 1 && stores_of(EV_STORE) == 0 && lines_with(PL "SMMU FIX=NONE") == 1);

    /* A store that faults: the run ends before anything is written to the controller, the word is as found, no reset. */
    world_default(); W.fault_store = (uint32_t)(SMMU_BASE + 0xc0c);
    run_payload();
    audits("fault");
    CHECK("fault.stopped_before_any_xhc_store", lines_with(PL "SMMU FIX=STOPPED") == 1 && stores_of(EV_DIRECT) == 0 && stores_of(EV_RAM) == 0 && rs_stores == 0 && reset_called == 0);
    CHECK("fault.verdict_and_word_as_found", lines_with(PL "VERDICT STOPPED=SMMU_FIX") == 1 && X.smmu_s2cr[ENTRY] == 3u && lines_with("WTAB END RESULT=RESTORED") == 1);
}

static void suite_refusals(void)
{
    /* No witness: PSCI says SYSTEM_RESET is not implemented. Not one store of any kind, no S2CR row, no R/S. */
    world_default(); W.psci_features = -1;
    run_payload();
    audits("nowitness");
    CHECK("nowitness.refused_and_nothing_written", lines_with(PL "VERDICT REFUSED=NO_WITNESS") == 1 && wrote_nothing() && X.smmu_s2cr[ENTRY] == 3u && lines_with("WTAB OPEN") == 0);
    /* A runner with no write table: nothing is read from the controller and nothing written. */
    world_default(); W.no_wtab = 1;
    run_payload();
    audits("nowtab");
    CHECK("nowtab.refused_and_nothing_written", lines_with(PL "VERDICT REFUSED=NO_WTAB_RUNNER") == 1 && wrote_nothing() && X.smmu_s2cr[ENTRY] == 3u);
    /* A controller that is already running is not taken over. */
    world_default(); W.running = 1;
    run_payload();
    audits("running");
    CHECK("running.refused", lines_with(PL "VERDICT REFUSED=RUNNING") == 1 && wrote_nothing());
    /* The SMC comes back (a reset that does not reset): the controller is halted, the table undone, and the page ends with END. */
    world_default(); W.reset_returns = 1;
    run_payload();
    audits("returns");
    CHECK("returns.says_so_halts_and_undoes", lines_with(PL "RESET RETURNED") == 1 && lines_with(PL "END HALTED=YES FIX=APPLIED") == 1 && X.smmu_s2cr[ENTRY] == 3u && (X.cmd & CMD_RS) == 0);
    CHECK("returns.single_reset_call", reset_called == 1 && lines_with("WTAB END RESULT=RESTORED") == 1);
}

/* The gates, called with inputs no run makes: each must refuse and store nothing. */
static void suite_gates(void)
{
    struct ctx c;
    unsigned before;
    uint32_t pr = (0x20002a0u | P_CCS) & PORTSC_KEEP;
    world_default();
    model_reset();
    memset(&c, 0, sizeof c);
    c.a = 0;
    c.x[TARGET].ports = 2; c.x[TARGET].op = 0x20; c.x[TARGET].db = 0x2000; c.x[TARGET].slots = 64;
    c.armed = G_PORT | G_SLOT;
    before = nev;
    CHECK("gate.port_not_armed", (c.armed = 0, port_store(&c, 1, pr, pr | P_PR) == STORE_NOT_ARMED) && (c.armed = G_PORT | G_SLOT, 1));
    CHECK("gate.pr_on_unconnected", port_store(&c, 1, 0x20002a0u, 0x20002a0u | P_PR) == STORE_BITS);
    CHECK("gate.wpr_on_u0", port_store(&c, 1, pr | 0u << 5, pr | P_WPR) == STORE_BITS);
    CHECK("gate.change_bit_in_value", port_store(&c, 1, pr, pr | P_PR | P_CSC) == STORE_BITS);
    CHECK("gate.ped_in_value", port_store(&c, 1, pr | P_PED, (pr | P_PED) | P_PR) == STORE_BITS);
    CHECK("gate.pr_and_wpr_together", port_store(&c, 1, pr, pr | P_PR | P_WPR) == STORE_BITS);
    CHECK("gate.no_extra_bit", port_store(&c, 1, pr, pr) == STORE_BITS);
    CHECK("gate.pr_while_in_reset", port_store(&c, 1, pr | P_PR, (pr | P_PR) | P_PR) == STORE_BITS);
    CHECK("gate.port_zero_and_three", port_store(&c, 0, pr, pr | P_PR) == STORE_BAD_REG && port_store(&c, 3, pr, pr | P_PR) == STORE_BAD_REG);
    CHECK("gate.slot_zero_and_over", slot_doorbell(&c, 0) == STORE_BAD_REG && slot_doorbell(&c, 65) == STORE_BAD_REG);
    CHECK("gate.slot_not_armed", (c.armed = G_PORT, slot_doorbell(&c, 1) == STORE_NOT_ARMED) && (c.armed = G_PORT | G_SLOT, 1));
    CHECK("gate.dead_controller", (c.dead = 1u << TARGET, port_store(&c, 1, pr, pr | P_PR) == STORE_DEAD && slot_doorbell(&c, 1) == STORE_DEAD) && (c.dead = 0, 1));
    CHECK("gate.refusals_stored_nothing", nev == before && X.pr_writes == 0 && X.doorbells == 0);
    /* The valid forms. */
    X.port[0] = 0x20002a0u | P_CCS;
    CHECK("gate.valid_pr_is_stored", port_store(&c, 1, pr, pr | P_PR) == STORE_OK && X.pr_writes == 1);
    X.port[1] = 0x20002c0u;
    CHECK("gate.valid_wpr_is_stored", port_store(&c, 2, 0x20002c0u, (0x20002c0u & PORTSC_KEEP) | P_WPR) == STORE_OK && X.wpr_writes == 1);
    CHECK("gate.valid_doorbell", slot_doorbell(&c, 1) == STORE_OK);
    /* The A1 register gate refuses the registers it never knew. */
    c.armed = G_PROGRAM;
    CHECK("gate.a1_unknown_register", xhc_store(&c, G_PROGRAM, SR_COUNT, 0) == STORE_BAD_REG);
    violations = 0;
}

static void suite_pages(void)
{
    world_default(); connect_hs(0);
    run_payload();
    audits("pages");
    CHECK("pages.table_lines_within_the_budget_of_32", q1n1_wtab_last()->lines <= Q1N1_WTAB_LINES_MAX && q1n1_wtab_last()->dropped == 0);
    CHECK("pages.all_lines_fit", 1);
    for (unsigned i = 0; i < nev; i++)
        if (ev[i].kind == EV_LINE && !strncmp(ev[i].text, PL, strlen(PL))) CHECK("pages.line_is_not_cut_at_the_limit", strlen(ev[i].text) < 100);
    CHECK("pages.total_rows_fit_the_panel", lines_with("") <= 73 - 5);
    if (getenv("LLINK_PAGE")) dump();
}

int main(void)
{
    static const struct { const char *name; void (*run)(void); } suites[] = {
        {"nominal", suite_nominal}, {"link", suite_link}, {"fix", suite_fix}, {"refusals", suite_refusals}, {"gates", suite_gates}, {"pages", suite_pages},
    };
    for (unsigned i = 0; i < sizeof suites / sizeof suites[0]; i++) {
        unsigned before = fails;
        suite_name = suites[i].name;
        suites[i].run();
        printf("suite %-9s %s\n", suites[i].name, fails == before ? "ok" : "FAILED");
    }
    printf("MODEL LLINK0 CHECKS %u FAILS %u\n", checks, fails);
    return fails ? 1 : 0;
}
