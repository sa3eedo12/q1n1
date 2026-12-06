<!-- SPDX-License-Identifier: MIT -->
# SP11 payload `linksnap1`: what the two USB controllers are, what the firmware left them in, and what the SMMU says about their streams (step L0 of the live-link study)

`payloads/linksnap1.c` is one payload of the stick payload runner described in [SP11-PAYLOAD.md](SP11-PAYLOAD.md): the manifest and the stick files, [the chain](SP11-PAYLOAD.md#the-chain-several-payloads-in-one-boot), ABI v1
and the [line catalogue](SP11-PAYLOAD.md#line-catalogue) are defined there and not repeated. Its relatives are the read-only survey payloads
[`tsnap`](SP11-PAYLOAD-TSNAP.md), [`gpusnap2`](SP11-PAYLOAD-GPUSNAP2.md) and [`inpsnap2`](SP11-PAYLOAD-INPSNAP2.md), whose guarded loads, `NEXT` lines, check digits and "every row at most once"
discipline it follows without a new runner ABI; [SP11-PAYLOAD-LINKSNAP1-EVIDENCE.md](SP11-PAYLOAD-LINKSNAP1-EVIDENCE.md) has every register with its pinned source, its risk class and the
evidence behind it. Labels as in the Snapintosh `AGENTS.md`: VERIFIED (a pinned public file or a host run says so; never a statement about the unit), OBSERVED (a boot on the unit; one unit), INFERRED,
EXPERIMENTAL (code that exists and has not run on the unit), UNKNOWN. **EXPERIMENTAL; hardware NOT RUN: this payload has never run on the unit, and this document authorises no run.**

## Why it exists

The live-link study (Snapintosh `F/live-link-study.md`, section 8, "the exact first experiment") ranks an EL2 xHCI host on the free USB-C port as the cheapest route to a live host link, and says why
no one should store to an xHC register again before two facts are read: **what the cores are** (DWC3 `GHWPARAMS0` and the rest, never measured; whether the core is dual-role matters to the link's
route) and **what the SMMU says about the controllers' streams** (the only unexplained difference between the boots that read and the boots that stored: the stores of boots 15 to 19 ended with
the screen off at the first `USBCMD.RS`, cause UNKNOWN; hypothesis (a) of that study is the nested context bank 3). Boots 5 and 18A read the controllers, the clocks and bank 3's words and found
nothing wrong; they did not read the capability words beyond the first, the device-tree-named hardware parameters of the DWC3 core, the neighbouring match entries and banks, or the SMMU's global
fault syndrome words. This payload reads those, **and stores nothing**. It is not a link and it proves nothing about one; it is the cheap boot that says what the next one is allowed to assume.

## What it reads, in this order, each word at most once

Four windows, all four read on the unit by earlier boots (OBSERVED): the clock controller (`0x00100000`, `dt:758-760`), `usb_1_ss0` (`0x0a600000`, `dt:5255-5256`), `usb_1_ss1` (`0x0a800000`,
`dt:5347`) and the apps SMMU (`0x15000000`, `dt:8436-8438`). A controller's rows are the **A** column (usb_1_ss0, gcc `usb30_prim`) and the **B** column (usb_1_ss1, `usb30_sec`).

| Block | Rows | What | Read before on the unit (OBSERVED) |
| --- | ---: | --- | --- |
| `GATE` | 8 | for each controller the power-domain word (GDSCR), the master, cfg-noc and aggre branch clock words | all of them, S0 and boot 18A: GDSC `0xF822F800` (powered), every clock `1` (running), both controllers |
| `XHC` | 26 | per controller: `CAPLENGTH/HCIVERSION`, `HCSPARAMS1` to `3`, `HCCPARAMS1`, `DBOFF`, `RTSOFF`, `HCCPARAMS2`; then, where the capability word says `CAPLENGTH` 0x20, `USBCMD`, `USBSTS`, the low half of `DCBAAP` and `PORTSC` of ports 1 and 2 | the first capability word, `USBCMD`, `USBSTS`, `DCBAAP` and `PORTSC` (S0, S0b, 18A); the other capability words are new |
| `DWC` | 28 | per controller: `GSNPSID`, `GCTL`, `GSTS`, `GBUSERRADDR0`, `GUID`, `GHWPARAMS0` to `7`, then (last, in a region of its own) `GHWPARAMS8` | `GSNPSID`, `GCTL`, `GSTS`, `GBUSERRADDR0` (S0, S0b, 18A); `GUID` and `GHWPARAMS0` to `8` are new |
| `SMMU` | 38 | `sCR0`, `sACR`, `ID0`, `ID1`, `ID2`, `ID7`, `sGFSR`, `sGFSYNR0` to `2`; the match entries and `S2CR` of streams 2 to 5; `CBAR` of banks 0 to 7 and `CBA2R` of bank 3; bank 3's `SCTLR`, `TCR`, `TCR2`, `TTBR0` (both halves), `MAIR0` and `1`, `FSR`, `FAR` (both halves), `FSYNR0` | `sCR0`, `sACR`, `ID0` to `2`, `sGFSR`, entries 3 and 4, `CBAR` and `CBA2R` of bank 3 and its words (S0, S0b, 18A); `ID7`, the syndrome words, entries 2 and 5, `CBAR` of the other banks and `MAIR1` are new |

100 loads, 26 data lines, 33 lines on the page: 2 header lines, 4 `NEXT` lines, 26 data lines, the end line. Which words are first reads, and how risky each is (R0 to R3), is in the evidence document.

**What it does not read, and why.** The three other DWC3 nodes of the Hamoa tree (`dt:5018`, `dt:5109`, `dt:5177`): the Denali tree does not enable them and nothing says the firmware powered them (S0 saw
their windows as firmware xHCI handles, which is not a statement about their clocks). The PCIe SMMU at `0x15400000`: boot 22 found its page unmapped at EL2. The DWC3 device registers (`DCFG`,
`DCTL`, `DSTS`): Linux does not touch them in host mode (`corec:322-333`), no boot read them, and `GHWPARAMS0` already answers whether the core can be a device. `sGFAR`: no pinned file names its
offset (UV4). The TCSR clock-reference words and the PHY, repeater and retimer state of the USB domains: no pinned source gives an offset the payload may read (UV8); the PHY clock and domain words
boot 18A read are not read again. **Not read means not known**: nothing in this payload's page says anything about them.

## What it will not do

It makes **no store of any kind**: no `USBCMD`, no `HCRST`, no port power or reset, no ring, no doorbell, no DMA, no write to an SMMU register, to the clock controller, to RAM through any pointer but
its own stack. It has no barrier, no `SMC`, no `HVC`, no counter and no wait: the only system register it reads is `CurrentEL`. These are checked, not promised: the binary against the `linksnap1`
policy of `tools/sp11_payload_testlib.py` and the memory check of `tools/sp11_payload_memcheck.py` (every store is through the payload's own stack), and the LLVM IR audit
(`tools/sp11_payload_linksnap1_audit.py`: no number is ever turned into a pointer; the base of every store is its own stack or a pointer parameter whose callers are held to the same rule). Neither
checks an offset: the IR audit and the memory check prove the base of every store, and ASan and UBSan bound an offset only where an access touches poisoned memory (4.1). **The PSCI reset and the
M10 retention probe are a different, later payload** (Snapintosh `docs/SP11-RETENTION-PROBE.md`, [`retprobe`](SP11-PAYLOAD-RETPROBE.md)); what it would need is listed at the end and none of it is here.

## Why it is as safe as a read can be made (and what is still unknown)

Every access is one `ops.load32` of the runner: a synchronous abort comes back as a code (`FAULT:6`), never as an exception. An SError is neither caught by it nor printed, and q1n1 keeps it masked:
**a load that stalls the bus is not recoverable by anything in this payload**. What the payload does instead is not to issue the loads that would do it:

1. **Controller gate.** A controller's DWC3 and xHCI words are read only while its GDSC word says the domain is powered (PWR_ON, bit 31: `gdsc:21`) and its master, cfg-noc and aggre branch clocks
   run (`CLK_OFF`, bit 31, clear, or the NoC FSM status, bits 30:28, equal to 2: `cbh:63-65`, `cbc:54-58`). Any other word, a word that did not read and a word of all ones close it: its rows print
   `GATED` and nothing is loaded from it. (A GDSC that polls `CFG_GDSCR` instead may read as unpowered while it is on: `gdsc:67-83`, UV6; that costs this page its words, it does not risk a hang. Both
   controllers' words read as powered and running in S0 and boot 18A.)
2. **Operational gate.** `USBCMD`, `USBSTS`, `DCBAAP` and `PORTSC` are read only while `CAPLENGTH` (the low byte of the first capability word: `caps:11-15`) is 0x20, the value the table's offsets assume
   and both controllers showed (UV3). A port row also needs `HCSPARAMS1`'s MaxPorts (`caps:18-24`) to cover it.
3. **SMMU geometry gate.** A match entry is read only if `ID0` (`NUMSMRG`, `smmu:57`) says it exists; a context-bank word only if `ID1` says 4 KiB pages, `NUMPAGENDXB` 6 and a bank count above the
   bank, which is what puts bank `n` at `0x80000 + n * 0x1000` (`smmu:59-63`, `smmu:479-482`, `smmu:516-518`, `smmuc:1845-1854`).
4. **Order.** The clock controller's words first (read on the unit), then the xHCI words (the capability block of a window that answered), then the DWC3 words, the earliest of which were read before
   and the first-ever ones last (`GHWPARAMS8`, the one word in a region of the window nobody read, comes after every other DWC3 word of both controllers), then the SMMU's.
5. **Stops.** The first abort in a window ends the reads of that window (whatever stopped one load would stop the next; nothing is retried). The first all-ones word of a row where all ones cannot be a
   value (identity, status and gate words: everything but addresses, table bases, syndromes and match entries) ends the page after its line: a bus-fault suspicion, print what was read, read no more.
6. **Announcements.** Every block is announced by a `NEXT <block>` line before its first load, and is not read at all if that line cannot be printed; a line is read whole and printed before the first
   load of the next. So the last line on the panel names what hung, and a hang keeps every line before it.

Still UNKNOWN, and the reason a first run of this file is a risk of its own kind: whether the first-ever reads answer (`GHWPARAMS0` to `8` and `GUID` in the DWC3 window; the capability words beyond the
first in the xHC window; `ID7`, the syndrome words and the neighbouring entries and banks in the SMMU). Each lies in a window or a register block that answered on this unit; none is a precedent
for itself. Boots 15 to 19 show that something about the **stores** stopped the unit; they show nothing about reads, and boot 18A's 334 loads did not. An outcome in which the unit stops at a
first-ever read is informative, not a failure (the note says so), and leaves the controllers as they were.

## The page

At most 34 lines of at most 100 characters; the shipped page is 33. Two header lines, then each block's `NEXT` line and its lines of at most four words, `KEY=VALUE` with a check `K=` of the line, then the
end line. A value below 10 is one digit, a larger one `0X` and the fewest upper-case hex digits. The words are **raw**: no verdict suffix, because four words with a suffix do not fit a line; the host
parser decodes them (`tools/sp11_linksnap1_parse.py` of the Snapintosh tree). `K=` is the CRC-16/CCITT-FALSE (polynomial 0x1021, initial value 0xFFFF, no reflection) of five bytes for each word of the
line, in order: its state (1 read, 2 abort, 3 skipped, 5 gated) and its value least significant byte first (zero for a word that was not read).

A word is one of: a number (it read), `FAULT:6` (the load aborted: the code `load32` returned), `SKIP` (not read, after an abort in its window or an all-ones word), `GATED` (not safe to read: its gate
was closed) and, only in a build with a smaller cap than shipped, `BUDGET` and `NA`. The page of the host test's unit-like fixture follows; **its words are made up except the ones boots 5 and 18A read (GDSC,
clocks, the first capability word, `GSNPSID`, `GCTL`, `GSTS`, `USBCMD`, `USBSTS`, `PORTSC`, the SMMU's `sCR0`, `ID0`, `ID1`, `ID2`, `sACR`, entries 3 and 4, `CBAR` and `CBA2R` of bank 3, its `SCTLR`, `TCR2`, `FSR` and
`FSYNR0`): NOT the unit's page.**

```text
PAYLOAD LINKSNAP1 READ ONLY EL=2 STAGE=L0 CAP=100/34
PAYLOAD LINKSNAP1 KEY=VALUE FAULT:6=ABORT SKIP=NOT READ GATED=NOT SAFE TO READ K=LINE CRC16
PAYLOAD LINKSNAP1 NEXT GATE
PAYLOAD LINKSNAP1 GATE GDSA=0XF822F800 MSTA=1 CFGA=1 AGGA=1 K=49DE
PAYLOAD LINKSNAP1 GATE GDSB=0XF822F800 MSTB=1 CFGB=1 AGGB=1 K=49DE
PAYLOAD LINKSNAP1 NEXT XHC
PAYLOAD LINKSNAP1 XHC CAPA=0X1100020 HS1A=0X2000840 HS2A=0XF0000054 HS3A=0X10004 K=069E
PAYLOAD LINKSNAP1 XHC HC1A=0X110FFC5 DBOA=0X2000 RTOA=0X1000 HC2A=0X1F K=1EF4
PAYLOAD LINKSNAP1 XHC CAPB=0X1100020 HS1B=0X2000840 HS2B=0XF0000054 HS3B=0X10004 K=069E
PAYLOAD LINKSNAP1 XHC HC1B=0X110FFC5 DBOB=0X2000 RTOB=0X1000 HC2B=0X1F K=1EF4
PAYLOAD LINKSNAP1 XHC CMDA=0 STSA=1 DCBA=0 PR1A=0X20002A0 K=77D6
PAYLOAD LINKSNAP1 XHC PR2A=0X20002A0 CMDB=0 STSB=0X11 DCBB=0 K=5267
PAYLOAD LINKSNAP1 XHC PR1B=0X20002A0 PR2B=0X24002C0 K=C8CF
PAYLOAD LINKSNAP1 NEXT DWC
PAYLOAD LINKSNAP1 DWC IDA=0X33313130 GCA=0X101005 GSA=0X7E800001 BE0A=0 K=9262
PAYLOAD LINKSNAP1 DWC IDB=0X33313130 GCB=0X101005 GSB=0X7E800001 BE0B=0 K=9262
PAYLOAD LINKSNAP1 DWC GUA=0X12345678 HW0A=0X20000001 HW1A=0X20000112 HW2A=0X20000223 K=72EB
PAYLOAD LINKSNAP1 DWC HW3A=0X20000334 HW4A=0X20000445 HW5A=0X20000556 HW6A=0X20000667 K=41F5
PAYLOAD LINKSNAP1 DWC HW7A=0X20000778 GUB=0X12345678 HW0B=0X20001001 HW1B=0X20001112 K=A3A7
PAYLOAD LINKSNAP1 DWC HW2B=0X20001223 HW3B=0X20001334 HW4B=0X20001445 HW5B=0X20001556 K=DA90
PAYLOAD LINKSNAP1 DWC HW6B=0X20001667 HW7B=0X20001778 HW8A=0X800108 HW8B=0X800108 K=06A9
PAYLOAD LINKSNAP1 NEXT SMMU
PAYLOAD LINKSNAP1 SMMU SCR0=0X230406 SACR=0X41C ID0=0X7C017E9A ID1=0X6000005F K=7250
PAYLOAD LINKSNAP1 SMMU ID2=0X5222 ID7=0X21 GFSR=0 GFY0=0 K=7BCB
PAYLOAD LINKSNAP1 SMMU GFY1=0 GFY2=0 SM2=0X80001400 SM3=0X80001420 K=777F
PAYLOAD LINKSNAP1 SMMU SM4=0X80001460 SM5=0X80001480 SC2=2 SC3=3 K=9372
PAYLOAD LINKSNAP1 SMMU SC4=3 SC5=5 CB0=0X10000 CB1=0X10001 K=A1C3
PAYLOAD LINKSNAP1 SMMU CB2=0X10002 CB3=0X35E03 CB4=0X10004 CB5=0X10005 K=FF8D
PAYLOAD LINKSNAP1 SMMU CB6=0X10006 CB7=0X10007 CA3=1 SCTL=0XE0 K=40BB
PAYLOAD LINKSNAP1 SMMU TCR=0 TCR2=0X60 TT0L=0 TT0H=0 K=1E93
PAYLOAD LINKSNAP1 SMMU MAI0=0 MAI1=0 FSR=0X400 FALO=0 K=A78E
PAYLOAD LINKSNAP1 SMMU FAHI=0 FSY0=0X460D5D K=8DAB
PAYLOAD LINKSNAP1 END LOADS=100 FAULTS=0 SKIPS=0 GATED=0 BLK=0 CUTS=0 LINES=33 STOP=NONE
```

The end line: `LOADS` (loads made), `FAULTS`, `SKIPS`, `GATED`, `BLK` (a mask, one bit per block, of the blocks in which a word was aborted, skipped or gated, and of every block from an
all-ones word on), `CUTS` (lines the cap left out: 0 on a shipped page), `LINES` (the page's lines, the end line included) and `STOP` (the key of the first all-ones word that ended the page, or `NONE`).
Key names: `A` and `B` end the keys of the two controllers; `GDS`, `MST`, `CFG`, `AGG` are the GDSCR and the master, cfg-noc and aggre clocks; `CAP`, `HS1` to `3`, `HC1`, `HC2`, `DBO`, `RTO` the xHCI
capability words; `CMD`, `STS`, `DCB`, `PR1`, `PR2` USBCMD, USBSTS, the low half of DCBAAP and the two PORTSC words; `ID`, `GC`, `GS`, `BE0`, `GU`, `HW0` to `8` GSNPSID, GCTL, GSTS,
GBUSERRADDR0, GUID and GHWPARAMS0 to 8; the SMMU keys are in the evidence document.

**The chain.** The page has 33 lines against a cap of 34, the line count of `tsnap`. The runner adds 9 rows to a chain of two payloads (a `LOADED` line per file, two before and one `READY`, and `VERIFY`,
`CALL` and `DONE` per payload), so a chain of `linksnap1` and `inpsnap2` (21 lines, 24 at its cap) is 64 rows, at most 67, against the 73 rows seen drawn in boot 29 (DERIVED from that boot's `END` and
`DONE` counts) and about 89 computed by the layout function. **Decision: run it alone, or first in a chain with `inpsnap2` (the same bound as the reviewed `tsnap` and `inpsnap2` chain); never with
`tsnap`, `gpusnap2` or `xhci*`** (34 + 34 lines and 9 runner rows are 77 against 73; the xHCI payloads store). The stick file is `LINKSNP1.BIN`: the stem `linksnap1` has nine letters and the manifest
tool refuses it (8.3 names), so the file is the build's `linksnap1.bin` copied under the shorter name, the same bytes (the stage kit does this).

## What each outcome means (all INFERRED until a run shows it)

| Outcome | What it says | What it does not say |
| --- | --- | --- |
| A full page, `STOP=NONE`, `GATED=0`, `FAULTS=0` | both controllers' identity, hardware parameters, xHCI and port state and the SMMU words around their streams, as the firmware left them | that the controller can be run, or that a DMA reaches RAM: nothing was written |
| `GHWPARAMS0` MODE (`core:356-359`) is 1 (host only) on both | the hardware configuration has no device mode: the A16's device-mode fallback does not exist on the SP11 (INFERRED: the study treats it as UNKNOWN today) | that a Type-C role swap is impossible; the role is the ADSP's |
| `GHWPARAMS0` MODE is 2 (dual role) on a controller | the core is DRD-capable; whether the Denali tree's `dr_mode = "host"` hides a device mode that firmware or the PD controller could grant is UNKNOWN | that device mode works |
| `GATED=n` with a controller's rows `GATED` | its GDSC or a bus clock did not read as running (or did not read): the answer is the gate words themselves, which print above it | whether the controller works; it was left alone on purpose |
| `FAULT:6` on a word, the rest of its window `SKIP` | the chip refused that read (a synchronous abort, the first guarded one on this unit if it happens): a result; the other windows were read | why it was refused |
| `STOP=<key>` (an all-ones word) | a bus-fault suspicion; nothing after it was read; send the film | which block is at fault, beyond the key |
| The page ends without its end line (hang, reset, a dark panel, a q1n1 exception page) | a first-ever read, or an SError that the guard does not catch (UNKNOWN which); the last `NEXT` line on the panel names the block | anything about the words after it |
| `SKIPPED_NOT_AT_EL2` or `REFUSED_NO_LOAD32` instead of a page | the runner did not give the payload the guarded load or EL2: nothing was read | |

What the decoded words tell the live-link study, once a page exists (each a reading of words, not a decision; the parser prints them as findings and labels them): whether each core is host-only or
dual role; whether `DCBAAP` is zero (nothing of the firmware's rings to adopt); each port's link state (a partner, an unpowered port, Inactive after a change); the xHC's own capability words (context size,
64-bit addressing, `xECP`, `MaxPorts`); whether the two USB stream ids sit in the match entries 3 and 4 as before and which banks the neighbours use; whether bank 3 is still nested with stage 1 off,
with what stage-2 words the page cannot say (UV5, and `NUMS2CB` 0).

## How to run it (not authorised by this document)

```sh
make -f platform/uefi/Makefile SP11=1 PAYLOAD=1 SP11_USB_TABLE_C=<table> SP11_STAGE_TABLE_C=<table> payload-runner payloads     # the runner is the pinned gate-off build: unchanged
cp $(OUT)/payloads/linksnap1.bin linksnp1.bin
python3 tools/sp11_payload_manifest.py --out-dir build/stick linksnp1.bin                                          # or: linksnp1.bin inpsnap2.bin
```

The Snapintosh stage kit (`stage-survey.sh` kind `linksnap1`) does the staging of a dry-run tree; a boot needs the operator's written approval of the note (Snapintosh `F/linksnap1-note-v1.md`).
After the boot, write the page's lines (lines that do not start with `PAYLOAD LINKSNAP1 ` are ignored) to a file and run `python3 tools/sp11_linksnap1_parse.py film.txt --json out.json` in the Snapintosh tree:
it refuses a page that does not add up (a missing, extra or reordered line, a wrong key, a bad check, a word in a state its gate does not allow, wrong counters) and names the line to read again from
the film; `--partial` reads a page that stops without its end line.

## Tests

```sh
python3 tools/test-q1n1-sp11-payload-linksnap1.py             # host test under ASan and UBSan at the shipped and smaller caps; IR audit, binary policy, determinism, Makefile; seeded bugs
python3 tools/test-q1n1-sp11-payload-linksnap1-doc.py         # the two documents against the header and the host model's page
LINKSNAP1_REFS_DIR=<dirs> python3 tools/test-q1n1-sp11-payload-linksnap1-refs.py      # the pinned files, by name
python3 tools/test-q1n1-sp11-payload-qemu-linksnap1.py        # behind the runner under QEMU's EDK2 (structure only)
```

**4.1 What the host evidence is.** `tools/test-q1n1-sp11-payload-linksnap1.c` builds the shipped source natively; its model of the four windows has its own list of rows (typed from the design), a
reference interpreter that says what the page and the loads must be for any fixture, and rules checked at every load and line (alignment, the load cap, an address outside the list, a row twice, a
load after an abort in its window or after an all-ones word, a load while its gate is closed by the file's own rule, the order of the blocks and lines, the page font and width). Ten suites (`table`,
`unit`, `decode`, `gate`, `stop`, `faults`, `hang`, `random`, `units`, `el`) and one for smaller caps. The seeded bugs (`tools/sp11_payload_linksnap1_mutants.py`, 370 and more: moved offsets, changed
gates, windows, blocks and flags of the table, and written-out bugs of the gates, the reads, the text and the guards) are each refused by the stage and for the reason they name; a few remove a defence
another one covers (an all-ones word of a gate row ends the page before the gate reads it) and are listed as equivalent: the host test must pass on them. The model's values are made up, the
reference and the payload share a design, not code, and a defect that both repeat is not found; the table is held to the pinned files by the register's name (the refs test). What none of it shows:
anything about the unit's words, an SError, the SoC's reaction to a first read, or the guard on Oryon.

## What a later reset payload would need (not built; nothing here depends on it)

The live-link study's L1 step is the PSCI `SYSTEM_RESET` of the M10 probe, so that a dark screen after the next RS boot can be told from a dead SoC. It is **a store-class action** (an SMC that may reset the
unit), so it is not part of a read-only survey and needs its own record, review and approval. It would need: the SMC conduit and function ids as `retprobe` already pins (PSCI_FEATURES 0x8400000A,
SYSTEM_RESET 0x84000009: Arm DEN0022); a RAM beacon and a timer-driven reset after a stated delay; the DRAM-retention question (UNKNOWN) answered by a canary page read after the restart; and
a decision, by the operator, on where the unit goes after a restart (the study's options A and D). Its host evidence would be the `retprobe` suites plus a model of the beacon. None of these is in
`linksnap1`; the payload has no SMC and its policy forbids one.

## Not verified (UNKNOWN)

UV1 to UV8 of `tools/sp11_payload_linksnap1_refs.py`, repeated in the evidence document: what GHWPARAMS1 to 8 mean beyond the fields core.h names; that the DWC3 register file of core.h is at window +
0xc100 on this SoC beyond the words boots read; the operational offset as `CAPLENGTH` 0x20; `sGFAR`; what stage 2 maps; the GDSC bit on a `POLL_CFG_GDSCR` domain; whether the new capability words
answer; the TCSR, PHY, repeater and retimer words. Also: whether any first-ever read of this payload answers, which only a run can say.
