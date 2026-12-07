<!-- SPDX-License-Identifier: MIT -->
# SP11 payload `llink`: one boot's ladder to a live USB link (instrumented R/S, the SMMU fix, a liveness witness, the port stage, one enumeration)

`payloads/llink.c`, `llink-xhc.c`, `llink-priv.h` and the two write tables `llink0.wtab.json` / `llink1.wtab.json` are one payload of the stick payload runner ([SP11-PAYLOAD.md](SP11-PAYLOAD.md)): the manifest, the
stick files, the chain, ABI v1 and the line catalogue are defined there. It is the next step after the survey [`linksnap1`](SP11-PAYLOAD-LINKSNAP1.md) (boot 38) and builds on the A1 payload
[`xhci`](SP11-PAYLOAD-XHCI.md) and the write table ([SP11-PAYLOAD-WTAB.md](SP11-PAYLOAD-WTAB.md)). Labels: VERIFIED (a pinned public file or a host run says so; never a statement about the unit), OBSERVED (a boot of
the unit; one unit), INFERRED, EXPERIMENTAL (code that has not run on the unit), UNKNOWN. **EXPERIMENTAL; hardware NOT RUN. This document authorises no run.** It needs the write-table runner (`WTAB=1`) and
refuses by name, with nothing written, on any other.

## Why one boot, and why this ladder

Boots 15 to 19 ended with the screen off at the first `USBCMD.RS` store (OBSERVED, both controllers, any arena). Boot 38 read both controllers: powered, clocked, halted, `DCBAAP` 0, DWC3 in host mode, and the apps SMMU: stream
match entry 3 = `0x1420` (usb_1_ss0), entry 4 = `0x1460` (usb_1_ss1), both with S2CR `0x3` (translate, context bank 3), bank 3 nested with stage 1 off (`SCTLR 0xE0`, `TTBR0` 0), `NUMS2CB` 0 (stage 2: UNKNOWN), a stale
fault word `FSR 0x400` (OBSERVED). The leading explanation of the stop is the xHC's first DMA meeting that translation (INFERRED: nothing proves it). Nothing can be learned about it by reading more, so the ladder
changes the one thing the hypothesis names, **before** R/S, in the same boot as the instrumented R/S:

| Option (the brief's B) | Verdict |
| --- | --- |
| S2CR `TYPE` of the controller's one stream-match entry (3 or 4) from translate to **bypass**, as a row of the runner's write table | **Chosen.** One 32-bit word, found-checked, read back, journaled, undone; only the controller under test; no page table, no cache, no TLB (INFERRED: S2CR is read when a stream next matches) |
| the runner's SMMUMAP step (a page-table descriptor for the PCIe SMMU's page, N2a) | Not usable: it maps a register page into EL2's stage 1 for another SMMU and is a different write class |
| an identity stage-1/stage-2 context of our own | Dropped: a page table in RAM, `CBAR`/`TCR`/`TTBR`/`SCTLR` of a bank other masters share (entries 3, 4 and 5 all name bank 3, OBSERVED) and a TLB invalidation: several new write classes and no model of the SMMU to test them |
| clear the stale fault, resume a stalled transaction | Not chosen: no evidence a fault is stalled (`FSR` has no stall bit set, OBSERVED); needs `RESUME` writes |
| warm port reset of an Inactive link | In the ladder, **after** a No Op (S6): the free port is not Inactive (`0x20002A0`, OBSERVED) |
| PHY, retimer, repeater, Type-C role | Cannot be ordered in one boot: no code, no pinned register meaning; if the ladder shows a live SoC and a working No Op but no connect, this is the next project |

**What cannot be known without a boot:** whether EL2 may write S2CR (a protection unit may refuse), whether the runner classifies the SMMU's page as Device (`WTAB ATTR` lines), whether bypass reaches RAM, whether the
stop was DMA at all, whether the SoC is alive after it, and whether a USB-C port will show a device with a Mac or a bridge.

## The stages (one boot, each announced by a `NEXT ... AFTER n S` line before its first store)

| Stage | What | Stores / SMCs | Page lines (prefix `PAYLOAD LLINK `) |
| --- | --- | --- | --- |
| S0 | identity and state of the controller (A1's reads: every word was read in boots 16, 17, 19 or 38), the SMMU stream and fault words, both ports | none | `U0 ID=..`, `U0 CMD=.. STS=.. DCBAAP=..`, `U0 PORTS P1=.. P2=..`, `SMMU STREAM=.. SMR=n TRANS CB=3`, `SMMU0 GFSR=.. FSR=..`; refusal: `VERDICT REFUSED=<name>` |
| S1 | witness: `PSCI_FEATURES(SYSTEM_RESET)` must answer 0 (OBSERVED once, boot 5) and the counter must run | SMC `0x8400000A` | `WITNESS PSCI_RESET=OK ARENA=n PAGES=n RESET_AFTER_RS=30..75 S`; else `VERDICT REFUSED=NO_WITNESS`, nothing written |
| S2 | the fix: write-table rows SMR check, S2CR TYPE to bypass (8 s pause by the runner) | one runner store | `NEXT SMMU S2CR3 BYPASS AFTER 8 S`, the runner's `WTAB ... C 0 / W 1 / R 1`, `SMMU FIX=APPLIED S2CR3=0X10003`; `FIX=NONE RC=n` (nothing stored, ladder goes on without it); `VERDICT STOPPED=SMMU_FIX` (a fault, an SError, a read-back that never matched: no R/S) |
| S3 | A1's ARENA, RESET (HCRST), PROGRAM, three seconds each (these stores were seen on the unit) | 1 + 1 + 10 register stores, arena words | `NEXT ARENA n .. AFTER 3 S`, `NEXT RESET`, `NEXT PROGRAM` |
| S4 | `USBCMD.RS`, after eight seconds; the time is taken here and the reset is owed from here | 1 | `NEXT RUN AFTER 8 S` |
| S5 | A1's No Op and the beacons: USBSTS, SMMU `GFSR`/`FSR`/`FAR`, DWC3 `GBUSERRADDR` | doorbell 0, ERDP, IMAN | `NEXT NOOP AFTER 2 S`, `RS ARENA=n NOOP_OK STAGE=NOOP CC=1 STS=.. EV=.. PSC=.. SMMU=SAME|CHANGED`, `BEACON GFSR=..` |
| S6 | only after `NOOP_OK`: the ports (10 s watch): a warm reset of an Inactive link (once), a reset of a connected port that is not enabled, then ENABLE_SLOT, ADDRESS_DEVICE, GET_DESCRIPTOR(DEVICE) on the control endpoint | PORTSC (PR or WPR), doorbells, arena words | `PORT Pn ..`, `NEXT PORT RESET Pn AFTER 3 S`, `NEXT WARM RESET Pn`, `NEXT ENUMERATE Pn`, `DEV Pn USB=.. CLASS=.. MPS0=.. VID=.. PID=..` (`MAC_GADGET` for `05AC:1905`) |
| S7 | verdict; if R/S was stored: wait on the counter only until R/S + `30 + 15 * code` s, then SMC SYSTEM_RESET; else the halt and the undo | SMC `0x84000009` | `VERDICT NOOP_OK ARENA=n CODE=k <name>`, `RESET CODE=k AFTER=n S ...`; if the SMC comes back: `RESET RETURNED`, halt, undo, `END HALTED=.. FIX=..` |

Everything after R/S must be finished 25 s after it (the ladder gives up a stage that cannot finish: it is then simply not reached), and the reset follows at `30 + 15 * code` s, **code** being how far the ladder got:
0 = R/S stored and the No Op did not complete, 1 = No Op completed, 2 = a port connected, 3 = a device descriptor read. The reset is the **witness**: a restart after a dark panel says the CPU was alive, and the time from
dark to restart (30, 45, 60, 75 s plus the firmware's own start-up time L, UNKNOWN, a few seconds INFERRED) says the code even when the page cannot be seen. The steps are 15 s apart so that an unknown L does not blur two
codes. No restart within a minute of the dark: the SoC, the CPU or a bus it waited on was dead (or the SMC did nothing: UNKNOWN). The wait before the reset reads only the counter; no device word is read after the verdict.

A full speed or low speed device is read for 8 bytes only (its packet size is in the eighth byte and the endpoint context says 8): the page then shows `VID=0X0 PID=0X0`. A high or super speed device (the Mac's `05AC:1905`
enumerated at high speed on the A16, OBSERVED there) is read for 18. No SET_CONFIGURATION, no endpoint but the control one.

## Stores and SMCs, for review (new write classes are marked **NEW**)

| # | Store / call | Address (provenance) | Value | Undo | Gate |
| --- | --- | --- | --- | --- | --- |
| 1 | **NEW** SMMU `S2CR[3]` (build 0) or `S2CR[4]` (build 1) `TYPE` bits 17:16 | `0x15000C0C` / `0x15000C10`: `0x15000000 + 0xC00 + 4n` (`hamoa.dtsi:8436-8438` apps_smmu; `arm-smmu.h:105` GR0_S2CR) | found `0x3`, new `0x10003` (TYPE = BYPASS: `arm-smmu.h:113-117`), INFERRED effect | the runner restores the read value and proves it (`restore`, same word) when the payload returns without a reset; a reset returns it to power-on | write table rows `SMR3`/`SMR4` (check: `0x1500080C`/`0x15000810` must read `0x80001420`/`0x80001460`, OBSERVED boot 38) then `S2CR3`/`S2CR4`; the runner refuses a row whose page is not Device (`ROW_ATTR`) |
| 2 | USBCMD `HCRST`, CONFIG, DCBAAP, CRCR, ERSTSZ, ERDP, ERSTBA, USBCMD `RS`, doorbell 0, ERDP/IMAN | A1's thirteen registers, `xhci-regs.h`, offsets from CAPLENGTH/RTSOFF/DBOFF (OBSERVED words, boot 38) | as A1 | halt (USBCMD RS clear) only on the no-reset path | A1's `xhc_store` (unchanged, included) |
| 3 | **NEW** PORTSC `PR` (bit 4) | `op + 0x400 + 0x10 * (n - 1)` (`xhci-port.h:5-12`, q1n1 `platform/uefi/xhci.c:39,354-370`, OBSERVED on the A16) | the word read, through q1n1's `PORTSC_RW` mask (change bits and PED never written as 1), plus `PR`; only on a connected port not in reset | none: a reset or the next HCRST | `port_store` (gate) + NEXT line + 3 s |
| 4 | **NEW** PORTSC `WPR` (bit 31) | same (`xhci-port.h:119`) | the same mask plus `WPR`; only on a link that reads Inactive (6) or compliance (10); once per port | none | `port_store` + NEXT line + 3 s |
| 5 | **NEW** doorbell of slot 1, target 1 | `db + 4 * slot` (DBOFF `0x2000`, OBSERVED) | 1 | none | `slot_doorbell` (gate) + NEXT line + 3 s |
| 6 | RAM: the arena (A1's), the enumeration pages after the scratchpad pages, the endpoint ring and contexts | the first arena that fits 1 + scratchpads + 2 pages (A1's list; on the unit arena 2, the runner's stack) | TRBs and contexts, `xhci` layouts | zeroed again after a halt on the no-reset path | A1's `ram_put` / `arena_range` |
| 7 | **NEW** SMC `PSCI_FEATURES(SYSTEM_RESET)` | `0x8400000A`, x1 `0x84000009` (`psci.h:50`, `:42`) | read only | none | one helper, allow-list by function id |
| 8 | **NEW** SMC `SYSTEM_RESET` | `0x84000009` | none | none (the call does not return; a return is handled) | only after R/S was stored, only after the wait, only with a witness |

Nothing else: no PORTSC change bit, no PED, no IMOD, no other controller, no DWC3/glue/clock/GDSC/PHY/repeater/retimer/GPIO/I2C/SPMI register, no storage, no firmware variable, no boot order. The payload's own binary
holds exactly two `smc` instructions and two store sinks, one for device words and one for RAM (`tools/test-q1n1-sp11-payload-llink.py`, Binary). A SoC watchdog is **not** armed: the public DT names an APSS watchdog (`hamoa.dtsi:8584-8590`,
"Reserved by Gunyah", enabled for EL2 by `x1-el2.dtso:10-12`), but no boot read it and its behaviour on a bite is UNKNOWN; the reset above is software and needs the CPU.

## What each outcome tells us, and the next boot

"Dark" = the panel goes off after `NEXT RUN`. Times are dark to first light of the restart (firmware logo or Shell), L included.

| Observed | Reading (INFERRED) | Next boot |
| --- | --- | --- |
| Page ends before `NEXT RUN` with a `VERDICT` line | a refusal by name (nothing written), or `STOPPED=SMMU_FIX`: EL2 may not write S2CR / the page is not Device / the unit differs | fix the named cause on the host; if `FIX=NONE WHY=ROW_ATTR` the SMMU page is not Device mapped: a mapping step (SMMUMAP-like) is the next write class, reviewed alone |
| Page ends on the `W` or `NEXT SMMU` line, panel lit, no restart | the SMMU page did not answer a store or its read-back: hang | power hold 20 s; the SMMU write is closed for this unit; next is the unfixed instrumented R/S (build with the table refused) |
| `FIX=NONE`, ladder continued, R/S, dark, **no restart** within 60 s | as boots 15 to 19 and nothing learned about the SoC beyond them | the fix did not run; repeat is pointless; resolve `FIX=NONE` first |
| `FIX=APPLIED`, R/S, dark, **no restart** within 60 s | the SoC (or the CPU) died at or after R/S **with the stream bypassed**: the stalled-DMA hypothesis is weakened | not DMA through S2CR: EC/PMIC or PHY/port state (hypotheses b, c of the study), or a Linux reference boot (route 3) for the facts |
| dark, restart at about 30 + L | alive, R/S done, No Op never completed: DMA or the controller (see the `HSE`/`FSR` lines if any were readable) | one boot with the other controller or the other arena; the S2CR change is not enough |
| dark, restart at about 45 + L | alive, **No Op completed (DMA works)**, dark panel is not the DMA, nothing connected | the cable/port; the display stall is a separate problem |
| dark, restart at about 60 + L | No Op completed and a port connected, no descriptor | the control transfer; PHY/retimer or device |
| dark, restart at about 75 + L | enumerated with a dark panel | the link is plausible; next is the Hello |
| panel stays lit, page complete, `VERDICT NOOP_OK ARENA=n CODE=k` | as the codes above, with the beacons readable | as the code; `DEV ... MAC_GADGET` or any descriptor = a link candidate |
| `RESET RETURNED` | PSCI does not reset from EL2 here | the witness is not available: the ladder cannot be run again without another witness |

**The Hello is not built.** A proxy datagram needs the class driver (SET_CONFIGURATION, endpoint contexts, bulk NTB framing) and q1n1's NCM and proxy loop, which run from the runner's own flow with a heap and a DMA arena
allocated before ExitBootServices; the `--el2` flow has neither, and a payload has no writable globals. That is a runner feature (a new gate, default off, byte-identical off) and its own review; it is not needed for the
next decision, which is whether a descriptor can be read at all. The ladder ends where it can be tested on the host: against QEMU's xHC with a USB device.

## Tests

`python3 tools/test-q1n1-sp11-payload-llink.py` (tables, the model under ASan and UBSan, nine seeded bugs, binary audit, default images); `python3 tools/test-q1n1-sp11-payload-qemu-llink.py` (a real EL2 under QEMU's EDK2,
QEMU's xHC and a USB device, PSCI reset timing). The model is `tools/test-q1n1-sp11-payload-llink-model.c` with its suites: the real runner loop and the real payload against an xHC with command and event rings, one slot and
one control endpoint, two ports, the SMMU's stream words and the counter; its audits are independent of the payload (device store whitelist, a NEXT line before every store, the S2CR stored only by the runner, no read outside
the model). Evidence: EXPERIMENTAL. A host or QEMU pass does not say anything about the unit's SMMU, protection units, PHY or ports.
