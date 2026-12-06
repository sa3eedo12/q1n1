<!-- SPDX-License-Identifier: MIT -->
# SP11 payload `linksnap1`: the registers, their pinned sources, their risk classes and the evidence behind them

The register table of `payloads/linksnap1-regs.h` row by row, with where each offset comes from, whether a boot of the unit ever read it, and how much a first read of it could cost. The payload,
its page and what each outcome means are in [SP11-PAYLOAD-LINKSNAP1.md](SP11-PAYLOAD-LINKSNAP1.md). Labels: VERIFIED (a pinned public file says so; never a statement about the unit), OBSERVED (a boot of
the unit read it: S0, S0b, boot 5 and boot 18A of Snapintosh `docs/SP11-STICK-LOG.md`, sections 12, 13 and 17; one unit), INFERRED, EXPERIMENTAL, UNKNOWN. **EXPERIMENTAL; hardware NOT RUN: this payload has
never read anything on the unit.**

## 1. The pinned sources

Everything is read at Linux `7475ea8b58616b33c04afb976cf0fbaad9dd63fb` (the revision Snapintosh `docs/SP11-STICK-LOG.md` section 10 pins). Each file is fetched from
`https://raw.githubusercontent.com/torvalds/linux/7475ea8b58616b33c04afb976cf0fbaad9dd63fb/<path>` and checked against its SHA-256 by `tools/sp11_payload_linksnap1_refs.py`; the first seven
are the files the fork's other payload tests pin, the last five are new to this payload (fetched on 2026-12-06, and each digest checked again against a second fetch for the first seven).
Citations in the documents are `prefix:line` or `prefix:first-last`; the ledger of that module holds each range to the text it must show, and
`tools/test-q1n1-sp11-payload-linksnap1-refs.py` holds the ledger, and the table by the registers' names, to the files.

| Prefix | File (under `drivers/` unless it says otherwise) | SHA-256 |
| --- | --- | --- |
| `dt` | `arch/arm64/boot/dts/qcom/hamoa.dtsi` | `d5bb1f7ce37c721d75fb5b4cffc8f58bed4d3ef9786a231a0deca05e917529e0` |
| `gcc` | `clk/qcom/gcc-x1e80100.c` | `f1c3779c7bc273dfe170ea2ff4d40f975083ee149e3b02a4f42d5939596eb775` |
| `cbh` | `clk/qcom/clk-branch.h` | `bac7dcf51a0da5b27eaa0d4dc276f540fec80013bd4862cfbbc115a50161ef72` |
| `cbc` | `clk/qcom/clk-branch.c` | `d29259eb77a5d1d6a07adf4aa835588f8e04d1fa3c14be2b7d4162cce737abfa` |
| `gdsc` | `clk/qcom/gdsc.c` | `a5a73fcc890f658b48a1e2dc015f3d47316d77b8c7853bbf999828f25a8c86b1` |
| `smmu` | `iommu/arm/arm-smmu/arm-smmu.h` | `b7221ee9b767594ba79cfc139fca838236f81ba949fb5e0be81e31ef42b1911c` |
| `core` | `usb/dwc3/core.h` | `525c1d5d8d0e501f4a92ddd6232961542b5c04521f29a50b8acf9ee86c41373c` |
| `smmuc` | `iommu/arm/arm-smmu/arm-smmu.c` | `f9b005c721371f2bf43aca2aca02dc95f42cff33bdd552f8957ec1c6a4f21cd8` |
| `xhci` | `usb/host/xhci.h` | `f09c284a3536386d134a5db109c33f8f5572ada39ab0de5348473d785c3ffaf8` |
| `caps` | `usb/host/xhci-caps.h` | `096eb25ef1cceefe6a54f0e661b585ac19fa102db9b9807c4073c660cd452b43` |
| `port` | `usb/host/xhci-port.h` | `e0ded637fe50ce571ec05596e6df24e500c882bebcac5c3346795f31d0ae4770` |
| `corec` | `usb/dwc3/core.c` | `e80512670d61d2408bfa3678687aab610f8eeed7845290f3ebfd005dfcb07bf8` |

The five new files are fetched with `curl -sSf -o <name> https://raw.githubusercontent.com/torvalds/linux/7475ea8b58616b33c04afb976cf0fbaad9dd63fb/drivers/<path>` into a directory named by
`LINKSNAP1_REFS_DIR`; the other seven are in the Snapintosh checkout's ignored `build/sp11-stick-log/refs/`. Nothing here is a vendor or locally reconstructed private input: all twelve are public
Linux files, and none is committed.

## 2. Where the base addresses come from

| Window | Base and size | Source | Read on the unit before (OBSERVED) |
| --- | --- | --- | --- |
| Clock controller (`GCC`) | `0x00100000`, `0x200000` | `dt:758-760` | S0 and boot 18A (the GDSC, clock and PHY-clock words), boots 29 to 31 (other words) |
| `usb_1_ss0` (A) | `0x0a600000`, `0xfc100` | `dt:5255-5256`; the node's stream is `dt:5307` | S0, S0b, 18A |
| `usb_1_ss1` (B) | `0x0a800000`, `0xfc100` | `dt:5347`; stream `dt:5398` | S0, S0b, 18A |
| Apps SMMU | `0x15000000`, `0x100000` | `dt:8436-8438` | S0, S0b, 18A |

`usb_1_ss0` is the top-port controller of Snapintosh `docs/SP11-STICK-LOG.md` 17.3 or the second-port one, INFERRED from boots 16 to 19 (the map line of the Shell, not this payload, says which holds the
stick). The Denali tree enables only these two DWC3 nodes and sets `dr_mode = "host"` on both (the pinned `x1-microsoft-denali.dtsi`, which is not part of this payload's ledger). Other base
addresses, not read: `dt:5018` (`0x0a000000`), `dt:5109` (`0x0a200000`), `dt:5177` (`0x0a400000`), and the PCIe SMMU `0x15400000` (boot 22: unmapped at EL2).

## 3. The registers

Risk classes. **R0**: the register was read on this unit before, in this window (a precedent for the read, not a proof that it is safe now). **R1**: not read before, but an adjacent register of the same
block or page was, and it is an identity, capability or status word of a standard register file. **R2**: not read before, in a part of the window no boot touched. **R3**: UNKNOWN. No row is R3 and
none was left out for being R3; the rows that cannot be placed from a pinned source are in section 6 and are not read. Offsets are the window's, the DWC3 ones from the window start (`core.h` has
them as `0xc100` and up).

| Keys | Window | Offset | Register | Pinned source | Before (OBSERVED) | Risk | Gate |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `GDSA` `GDSB` | GCC | `0x39004` `0xa1004` | `GCC_USB30_PRIM_GDSCR`, `GCC_USB30_SEC_GDSCR` | `gcc:6740`, `gcc:6752`; PWR_ON bit 31 `gdsc:21` | S0, 18A: `0xF822F800` both | R0 | none |
| `MSTA` `MSTB` | GCC | `0x39018` `0xa1018` | usb30 prim/sec master clock CBCR | `gcc:5369`, `gcc:5418`; `cbh:63-65` | S0, 18A: `1` | R0 | none |
| `CFGA` `CFGB` | GCC | `0x3908c` `0xa108c` | cfg_noc usb3 prim/sec axi clock CBCR | `gcc:2801`, `gcc:2821` | S0, 18A: `1` | R0 | none |
| `AGGA` `AGGB` | GCC | `0x39090` `0xa1090` | aggre usb3 prim/sec axi clock CBCR | `gcc:2493`, `gcc:2513` | S0, 18A: `1` | R0 | none |
| `CAPA` `CAPB` | U0 U1 | `0x00` | `CAPLENGTH` (7:0) and `HCIVERSION` (31:16) | `caps:11-15`; position `xhci:69-78` | S0, S0b, 18A: `0x1100020` | R0 | controller open |
| `HS1A` `HS1B` | U0 U1 | `0x04` | `HCSPARAMS1` (slots 7:0, interrupters 18:8, ports 31:24) | `caps:18-24`; `xhci:69-78` | S0 decoded xHCI 1.10, 64 slots, 2 ports; the word itself not on a page | R1 | controller open |
| `HS2A` `HS2B` `HS3A` `HS3B` | U0 U1 | `0x08`, `0x0c` | `HCSPARAMS2`, `HCSPARAMS3` | `xhci:69-78` | not read | R1 | controller open |
| `HC1A` `HC1B` | U0 U1 | `0x10` | `HCCPARAMS1` (AC64 bit 0, context size bit 2, PPC bit 3, xECP 31:16) | `caps:58-66`, `caps:85`; `xhci:69-78` | S0 decoded 64-byte contexts; the word not on a page | R1 | controller open |
| `DBOA` `DBOB` `RTOA` `RTOB` `HC2A` `HC2B` | U0 U1 | `0x14`, `0x18`, `0x1c` | `DBOFF`, `RTSOFF`, `HCCPARAMS2` | `xhci:69-78` | not read | R1 | controller open |
| `CMDA` `CMDB` | U0 U1 | `0x20` | `USBCMD` (CAPLENGTH + 0) | `xhci:108-123`; run bit `xhci:127` | S0, S0b, 18A: `0` | R0 | operational |
| `STSA` `STSB` | U0 U1 | `0x24` | `USBSTS` (CAPLENGTH + 4) | `xhci:108-123`; bits `xhci:160-177` | S0 `0x1019`, S0b `0x11`/`0x1`, 18A `1`/`0x11` | R0 | operational |
| `DCBA` `DCBB` | U0 U1 | `0x50` | `DCBAAP`, low half (CAPLENGTH + 0x30) | `xhci:108-123` | S0 `0xCF412000`, S0b `0` | R0 | operational |
| `PR1A` `PR1B` | U0 U1 | `0x420` | `PORTSC` of port 1 (CAPLENGTH + 0x400) | `xhci:108-123`, `xhci:88-93`; bits `port:5-7`, `port:17-30`, `port:33`, `port:42-47`, `port:71`, `port:79`, `port:97-99` | S0 `0xE03`, S0b/18A `0x20002A0` | R0 | port 1 exists |
| `PR2A` `PR2B` | U0 U1 | `0x430` | `PORTSC` of port 2 (+ 0x10) | as above | S0 `0x81203`, 18A `0x20002A0` / `0x24002C0` | R0 | port 2 exists |
| `IDA` `IDB` | U0 U1 | `0xc120` | `GSNPSID` | `core:106`; fields `core:81-83`, `core:1293-1295` | S0, S0b, 18A: `0x33313130` | R0 | controller open |
| `GCA` `GCB` | U0 U1 | `0xc110` | `GCTL` (PRTCAPDIR 13:12) | `core:102`; `core:263-267` | S0, S0b, 18A: `0x101005` | R0 | controller open |
| `GSA` `GSB` | U0 U1 | `0xc118` | `GSTS` (CURMOD 1:0, BUS_ERR_ADDR_VLD bit 4) | `core:104`; `core:294-297` | S0, S0b, 18A: `0x7E800001` | R0 | controller open |
| `BE0A` `BE0B` | U0 U1 | `0xc130` | `GBUSERRADDR0` | `core:110` | S0, 18A: `0` | R0 | controller open |
| `GUA` `GUB` | U0 U1 | `0xc128` | `GUID` | `core:108` | not read | R1 | controller open |
| `HW0A` to `HW7A`, `HW0B` to `HW7B` | U0 U1 | `0xc140` to `0xc15c` | `GHWPARAMS0` to `7` | `core:114-121`; `GHWPARAMS0` fields `core:356-364`, `GHWPARAMS1` `core:367-370`, `GHWPARAMS3` `core:376-384` | not read | R1 | controller open |
| `HW8A` `HW8B` | U0 U1 | `0xc600` | `GHWPARAMS8` | `core:153` | not read: no word from `0xc400` to `0xc6ff` was | R2 | controller open |
| `SCR0` | SMMU | `0x00` | `sCR0` | `smmu:27` | S0, S0b, 18A: `0x230406` | R0 | none |
| `SACR` | SMMU | `0x10` | `sACR` | `smmu:42` | 18A: `0x41C` | R0 | none |
| `ID0` | SMMU | `0x20` | `ID0` (NUMSMRG 7:0) | `smmu:45`, `smmu:57` | S0, 18A: `0x7C017E9A` | R0 | none |
| `ID1` | SMMU | `0x24` | `ID1` (PAGESIZE 31, NUMPAGENDXB 30:28, NUMS2CB 23:16, NUMCB 7:0) | `smmu:59-63` | S0b, 18A: `0x6000005F` | R0 | none |
| `ID2` | SMMU | `0x28` | `ID2` | `smmu:65` | S0b: `0x5222` | R0 | none |
| `ID7` | SMMU | `0x3c` | `ID7` (MAJOR 7:4, MINOR 3:0) | `smmu:79` | not read | R1 | none |
| `GFSR` | SMMU | `0x48` | `sGFSR` | `smmu:83` | S0b, 18A: `0` | R0 | none |
| `GFY0` `GFY1` `GFY2` | SMMU | `0x50`, `0x54`, `0x58` | `sGFSYNR0`, `1`, `2` | `smmu:86-88` | not read | R1 | none |
| `SM3` `SM4` | SMMU | `0x80c`, `0x810` | `SMR(3)`, `SMR(4)` | `smmu:100-103` | S0, S0b, 18A: `0x80001420`, `0x80001460` | R0 | NUMSMRG above the index |
| `SM2` `SM5` | SMMU | `0x808`, `0x814` | `SMR(2)`, `SMR(5)` | `smmu:100-103` | not read | R1 | as above |
| `SC3` `SC4` | SMMU | `0xc0c`, `0xc10` | `S2CR(3)`, `S2CR(4)` (TYPE 17:16, CBNDX 7:0) | `smmu:105`, `smmu:113-120` | S0, S0b, 18A: translate into bank 3 | R0 | as above |
| `SC2` `SC5` | SMMU | `0xc08`, `0xc14` | `S2CR(2)`, `S2CR(5)` | `smmu:105`, `smmu:113-120` | not read | R1 | as above |
| `CB3` | SMMU | `0x100c` | `CBAR(3)` (TYPE 17:16, VMID 7:0) | `smmu:123`, `smmu:125-130`, `smmu:136`; global space 1 is page 1 `smmu:516-518` | S0b, 18A: `0x35E03` | R0 | geometry |
| `CB0` `CB1` `CB2` `CB4` to `CB7` | SMMU | `0x1000` to `0x101c` | `CBAR(n)` of the other banks 0 to 7 | `smmu:123` | not read | R1 | geometry |
| `CA3` | SMMU | `0x180c` | `CBA2R(3)` | `smmu:141` | S0b, 18A: `1` | R0 | geometry |
| `SCTL` | SMMU | `0x83000` | bank 3 `SCTLR` (M bit 0) | `smmu:145`, `smmu:154`; bank page `smmu:479-482`, `smmu:516-518`, `smmuc:1845-1854` | S0b, 18A: `0xE0` | R0 | geometry |
| `TCR` | SMMU | `0x83030` | bank 3 `TCR` | `smmu:173` | S0b, 18A: `0` | R0 | geometry |
| `TCR2` | SMMU | `0x83010` | bank 3 `TCR2` | `smmu:163` | S0b: `0x60` | R0 | geometry |
| `TT0L` `TT0H` | SMMU | `0x83020`, `0x83024` | bank 3 `TTBR0`, low and high halves | `smmu:169-170` | S0b, 18A: `0` (read as two 32-bit loads) | R0 | geometry |
| `MAI0` | SMMU | `0x83038` | bank 3 `MAIR0` | `smmu:194-195` | S0b, 18A: `0` | R0 | geometry |
| `MAI1` | SMMU | `0x8303c` | bank 3 `MAIR1` | `smmu:194-195` | not read | R1 | geometry |
| `FSR` | SMMU | `0x83058` | bank 3 `FSR` (FORMAT 10:9, fault bits `smmu:218-224`) | `smmu:200-203` | S0b, 18A: `0x400` | R0 | geometry |
| `FALO` `FAHI` | SMMU | `0x83060`, `0x83064` | bank 3 `FAR`, low and high halves | `smmu:226` | S0b, 18A (two 32-bit loads) | R0 | geometry |
| `FSY0` | SMMU | `0x83068` | bank 3 `FSYNR0` | `smmu:228` | S0b, 18A: `0x46005D`, `0x460D5D` | R0 | geometry |

Counts: 100 rows; R0 50, R1 48, R2 2 (the document test recomputes them from this table). Where a precedent read the same offset through the usbsnap payload's `F_WIDE`
(two 32-bit loads), this payload reads the same two words the same way.

## 4. The gates, and what the pinned files say about them

| Gate | Rule in the payload | Source |
| --- | --- | --- |
| controller open | GDSC word read, not all ones, bit 31 set; master, cfg-noc and aggre words each read, not all ones, and (bit 31 clear or bits 30:28 equal 2) | PWR_ON `gdsc:21`; CLK_OFF and the NoC FSM status `cbh:63-65`; Linux counts FSM ON as running `cbc:54-58`; the polling exception `gdsc:67-83` (UV6) |
| operational | controller open, first capability word read and its low byte 0x20 | `caps:11-15`; UV3 |
| port `n` | operational and `HCSPARAMS1` bits 31:24 at least `n` | `caps:18-24` |
| match entry `i` | `ID0` read and its low byte above `i` | `smmu:57` |
| bank `n` | `ID1` read, bit 31 clear, bits 30:28 equal 6, low byte above `n` | `smmu:59-63`; the page arithmetic `smmu:479-482`, `smmu:516-518`, `smmuc:1845-1854` |

NUMPAGENDXB 6 and 4 KiB pages give `numpage = 1 << 7 = 128` pages of the global spaces, so bank `n` is page `128 + n` from the SMMU base: bank 3 is `0x83000`. S0b and boot 18A read bank 3 there and
the words were sane (OBSERVED); the gate keeps the payload from reading there on any other geometry.

## 5. What the evidence is, and is not

The payload's host test holds its page and its loads to a reference and a set of rules written apart from it, over the shipped source under ASan and UBSan, with the fixtures, faults, hangs and random worlds
the document names. The register table is held to the pinned files **by name** (a `#define`, the field order of a struct, a clock struct's field), not by line number, and every citation is held to a ledger range. Seeded bugs of
the table, the gates, the reads, the text and the guards must each be refused for their own reason; the equivalent ones (a defence another covers) are listed in
`tools/sp11_payload_linksnap1_mutants.py` under the stage `equivalent`. None of it shows how the unit answers a first-ever read.

## 6. What could not be verified (UNKNOWN)

The ids are those of `tools/sp11_payload_linksnap1_refs.py` (`UNVERIFIED`), and no offset or bit of the table rests on one except where it says so.

- **UV1** what GHWPARAMS1 to 8 and GUID mean beyond the fields core.h names (the page prints them raw; the decode names `GHWPARAMS0` MODE, MBUS, SBUS, AWIDTH, `GHWPARAMS1` EN_PWROPT and `GHWPARAMS3` PHY interfaces).
- **UV2** that the DWC3 register file of core.h is at window + 0xc100 on this SoC beyond the words boots read (GSNPSID, GCTL, GSTS, GBUSERRADDR0, GDBGLTSSM: OBSERVED); `GHWPARAMS0` to `8` and `GUID` were not.
- **UV3** the operational offset as CAPLENGTH 0x20: `caps:11-15` says the low byte is the length; the unit read 0x20 on both controllers (OBSERVED); the payload reads the operational words only while it still does.
- **UV4** that `sGFAR` (offset 0x40) is a register of this SMMU: arm-smmu.h does not name it, so the payload does not read it.
- **UV5** what stage 2 maps for the nested bank 3 (CBAR type 3, `NUMS2CB` 0): no pinned file says where the stage 2 context of a nested bank lives, and no word of this page decides it.
- **UV6** that GDSCR bit 31 reads 0 when a `POLL_CFG_GDSCR` domain is off (`gdsc:67-83`; both domains read it set in S0).
- **UV7** whether the new xHCI capability words are readable on this xHC: they lie in the capability block whose first word the unit answered.
- **UV8** the TCSR clock-reference words and the PHY and repeater state of the USB domains: no pinned source names an offset the payload may read, so it reads none (the device tree names the TCSR
  clock references the PHYs use, but names no offset or window for them in the files this payload pins).

Not a register fact but UNKNOWN too: whether any first-ever read answers; what the firmware's boot services did to the controllers before the bounce (S0 and S0b read different xHC states in the hub and
direct topologies, cause UNKNOWN); and which physical port each controller serves (INFERRED from the Shell's map line).
