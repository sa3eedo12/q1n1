# SPDX-License-Identifier: MIT
"""The pinned reference copies behind docs/SP11-PAYLOAD-LINKSNAP1.md, docs/SP11-PAYLOAD-LINKSNAP1-EVIDENCE.md and the table of payloads/linksnap1-regs.h, and how to read them from a test.

Every public file this payload leans on is read at one Linux revision (7475ea8b58616b33c04afb976cf0fbaad9dd63fb, from https://raw.githubusercontent.com/torvalds/linux/<revision>/<path>); the
digests below were checked against a fresh fetch of each file from that URL on 2026-12-06. Seven of the twelve are files the Snapintosh fork's other payload tests pin too (hamoa.dtsi,
gcc-x1e80100.c, clk-branch.h, clk-branch.c, gdsc.c, arm-smmu.h, core.h; Snapintosh docs/SP11-STICK-LOG.md section 10); the five others (arm-smmu.c, xhci.h, xhci-caps.h, xhci-port.h, core.c)
are new to this payload and are fetched with the command in docs/SP11-PAYLOAD-LINKSNAP1-EVIDENCE.md. This module finds the copies (LINKSNAP1_REFS_DIR, SNAPINTOSH_DIR/build/sp11-stick-log/refs, then
this tree's build/sp11-linksnap1/refs; each may hold several directories separated by os.pathsep), checks every digest, and offers:

  LEDGER      every file:line range the documents may cite, with the text that range must hold in the pinned copy. The document test holds each citation of the documents to this list;
              tools/test-q1n1-sp11-payload-linksnap1-refs.py holds each entry of it to the files.
  by name     the same registers read by NAME (a #define of core.h or arm-smmu.h, the field order of a struct of xhci.h, the clock or GDSC struct of gcc-x1e80100.c), so that a register
              table whose line numbers are right and whose offsets are not is still caught.
  parse_rows  the register table of payloads/linksnap1-regs.h.

VERIFIED in this module means: a pinned file says so. It never means that the unit does. Nothing here reads hardware."""
import hashlib
import os
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
LINUX_REVISION = '7475ea8b58616b33c04afb976cf0fbaad9dd63fb'

PINNED = {
    'hamoa.dtsi': 'd5bb1f7ce37c721d75fb5b4cffc8f58bed4d3ef9786a231a0deca05e917529e0',
    'gcc-x1e80100.c': 'f1c3779c7bc273dfe170ea2ff4d40f975083ee149e3b02a4f42d5939596eb775',
    'clk-branch.h': 'bac7dcf51a0da5b27eaa0d4dc276f540fec80013bd4862cfbbc115a50161ef72',
    'clk-branch.c': 'd29259eb77a5d1d6a07adf4aa835588f8e04d1fa3c14be2b7d4162cce737abfa',
    'gdsc.c': 'a5a73fcc890f658b48a1e2dc015f3d47316d77b8c7853bbf999828f25a8c86b1',
    'arm-smmu.h': 'b7221ee9b767594ba79cfc139fca838236f81ba949fb5e0be81e31ef42b1911c',
    'core.h': '525c1d5d8d0e501f4a92ddd6232961542b5c04521f29a50b8acf9ee86c41373c',
    'arm-smmu.c': 'f9b005c721371f2bf43aca2aca02dc95f42cff33bdd552f8957ec1c6a4f21cd8',
    'xhci.h': 'f09c284a3536386d134a5db109c33f8f5572ada39ab0de5348473d785c3ffaf8',
    'xhci-caps.h': '096eb25ef1cceefe6a54f0e661b585ac19fa102db9b9807c4073c660cd452b43',
    'xhci-port.h': 'e0ded637fe50ce571ec05596e6df24e500c882bebcac5c3346795f31d0ae4770',
    'core.c': 'e80512670d61d2408bfa3678687aab610f8eeed7845290f3ebfd005dfcb07bf8',
}
LINUX_PATH = {
    'hamoa.dtsi': 'arch/arm64/boot/dts/qcom/hamoa.dtsi', 'gcc-x1e80100.c': 'drivers/clk/qcom/gcc-x1e80100.c', 'clk-branch.h': 'drivers/clk/qcom/clk-branch.h',
    'clk-branch.c': 'drivers/clk/qcom/clk-branch.c', 'gdsc.c': 'drivers/clk/qcom/gdsc.c', 'arm-smmu.h': 'drivers/iommu/arm/arm-smmu/arm-smmu.h',
    'core.h': 'drivers/usb/dwc3/core.h', 'arm-smmu.c': 'drivers/iommu/arm/arm-smmu/arm-smmu.c', 'xhci.h': 'drivers/usb/host/xhci.h',
    'xhci-caps.h': 'drivers/usb/host/xhci-caps.h', 'xhci-port.h': 'drivers/usb/host/xhci-port.h', 'core.c': 'drivers/usb/dwc3/core.c',
}
PREFIX = {'dt': 'hamoa.dtsi', 'gcc': 'gcc-x1e80100.c', 'cbh': 'clk-branch.h', 'cbc': 'clk-branch.c', 'gdsc': 'gdsc.c', 'smmu': 'arm-smmu.h', 'core': 'core.h', 'smmuc': 'arm-smmu.c',
          'xhci': 'xhci.h', 'caps': 'xhci-caps.h', 'port': 'xhci-port.h', 'corec': 'core.c'}
CITATION = re.compile(r'\b(' + '|'.join(sorted(PREFIX, key=len, reverse=True)) + r'):(\d+)(?:-(\d+))?\b')

# What no pinned file says: the document's "What could not be verified" lists these ids and no others, and no register offset or bit position of the table or the code rests on an item of this
# list except where the item says so.
UNVERIFIED = {
    'UV1': 'what the DWC3 words GHWPARAMS1 to 8 and GUID mean beyond the fields core.h names (printed raw; the decode names only GHWPARAMS0 MODE, MBUS, SBUS, AWIDTH, GHWPARAMS1 EN_PWROPT '
           'and GHWPARAMS3 SSPHY_IFC and HSPHY_IFC)',
    'UV2': 'that the DWC3 core of this SoC has the register file of core.h at window + 0xc100 (S0, S0b and boot 18A read GSNPSID, GCTL, GSTS, GBUSERRADDR0, GDBGLTSSM there: OBSERVED; '
           'GHWPARAMS0 to 8 and GUID are not among them)',
    'UV3': 'the byte offset of the xHCI operational registers as CAPLENGTH 0x20: xhci-caps.h:12 says the low byte of the first capability word is the length, the unit read 0x20 on both '
           'controllers (OBSERVED), and the payload reads the operational words only while it still does',
    'UV4': 'that sGFAR (offset 0x40) is a register of this SMMU: arm-smmu.h does not name it, so the payload does not read it',
    'UV5': 'what stage 2 maps for the nested bank 3 (CBAR type 3 with NUMS2CB 0): no pinned file says where the stage 2 context of a nested bank lives; no word of this page decides it',
    'UV6': 'that GDSCR bit 31 reads 0 when a POLL_CFG_GDSCR domain is off (gdsc.c judges those by CFG_GDSCR; S0 read it set on both controllers: OBSERVED)',
    'UV7': 'whether the extra capability words (HCSPARAMS2 and 3, HCCPARAMS1 and 2, DBOFF, RTSOFF) are readable on this xHC: they lie in the capability block whose first word the unit answered '
           '(OBSERVED); they were not read before',
    'UV8': 'the TCSR clock-reference words and the PHY and repeater state of the USB domains: no pinned source names an offset the payload may read, so it reads none',
}


def refs_dirs():
    """The directories of the pinned copies that exist, in search order."""
    found = []
    for variable, sub in (('LINKSNAP1_REFS_DIR', None), ('SNAPINTOSH_DIR', Path('build') / 'sp11-stick-log' / 'refs')):
        value = os.environ.get(variable)
        if not value:
            continue
        for part in value.split(os.pathsep):
            path = Path(part) / sub if sub else Path(part)
            if path.is_dir():
                found.append(path)
    local = ROOT / 'build' / 'sp11-linksnap1' / 'refs'
    if local.is_dir():
        found.append(local)
    return found


def load(directories):
    """{file name: [lines]} of the pinned copies, each checked against its digest (ValueError on a mismatch: a changed file is not a reference; KeyError-free: a missing file is a ValueError)."""
    files = {}
    for name, digest in PINNED.items():
        for directory in directories:
            path = Path(directory) / name
            if path.is_file():
                data = path.read_bytes()
                if hashlib.sha256(data).hexdigest() != digest:
                    raise ValueError(f'{path} is not the pinned copy')
                files[name] = data.decode('utf-8').splitlines()
                break
        else:
            raise ValueError(f'{name} is in none of {[str(d) for d in directories]}')
    return files


def cited(text):
    """[(prefix, first line, last line)] of every file:line citation of `text`, in order."""
    return [(m.group(1), int(m.group(2)), int(m.group(3) or m.group(2))) for m in CITATION.finditer(text)]


def _clk(line, offset, what):
    return ('gcc', line, line, rf'\.halt_reg = {offset},', what)


# ---- The ledger ------------------------------------------------------------------------------------------------------------------------------------
# (prefix, first line, last line, pattern over the joined lines, what it shows). Every pattern was written from the lines as read in the pinned copies.
LEDGER = [
    # gcc-x1e80100.c: the controllers' GDSCs and bus clocks (usb30_prim is usb_1_ss0, usb30_sec usb_1_ss1)
    ('gcc', 6740, 6740, r'\.gdscr = 0x39004,', 'usb30_prim GDSCR'), ('gcc', 6752, 6752, r'\.gdscr = 0xa1004,', 'usb30_sec GDSCR'),
    _clk(5369, '0x39018', 'usb30_prim master clock'), _clk(5418, '0xa1018', 'usb30_sec master clock'),
    _clk(2801, '0x3908c', 'cfg_noc usb3_prim axi clock'), _clk(2821, '0xa108c', 'cfg_noc usb3_sec axi clock'),
    _clk(2493, '0x39090', 'aggre usb3_prim axi clock'), _clk(2513, '0xa1090', 'aggre usb3_sec axi clock'),
    ('gcc', 6748, 6748, r'POLL_CFG_GDSCR', 'usb30_prim GDSC polls CFG_GDSCR'), ('gcc', 6760, 6760, r'POLL_CFG_GDSCR', 'usb30_sec GDSC polls CFG_GDSCR'),
    # hamoa.dtsi
    ('dt', 758, 760, r'gcc: clock-controller@100000.*reg = <0 0x00100000 0 0x200000>;', 'the GCC window'),
    ('dt', 5255, 5256, r'"qcom,x1e80100-dwc3", "qcom,snps-dwc3".*reg = <0 0x0a600000 0 0xfc100>;', 'usb_1_ss0: compatible and window'),
    ('dt', 5347, 5347, r'reg = <0 0x0a800000 0 0xfc100>;', 'the usb_1_ss1 window'),
    ('dt', 5307, 5307, r'iommus = <&apps_smmu 0x1420 0x0>;', 'the stream of usb_1_ss0'), ('dt', 5398, 5398, r'iommus = <&apps_smmu 0x1460 0x0>;', 'the stream of usb_1_ss1'),
    ('dt', 5293, 5293, r'power-domains = <&gcc GCC_USB30_PRIM_GDSC>;', 'usb_1_ss0 power domain'), ('dt', 5384, 5384, r'power-domains = <&gcc GCC_USB30_SEC_GDSC>;', 'usb_1_ss1 power domain'),
    ('dt', 5018, 5018, r'reg = <0 0x0a000000 0 0xfc100>;', 'a third DWC3 window (usb_1_ss2), not read'), ('dt', 5109, 5109, r'reg = <0 0x0a200000 0 0xfc100>;', 'usb_2 window, not read'),
    ('dt', 5177, 5177, r'reg = <0 0x0a400000 0 0xfc100>;', 'usb_mp window, not read'), ('dt', 8436, 8438, r'apps_smmu: iommu@15000000.*reg = <0 0x15000000 0 0x100000>;', 'the SMMU window'),
    # core.h (dwc3)
    ('core', 81, 83, r'DWC3_GSNPSID_MASK\s+0xffff0000.*DWC3_GSNPS_ID\(p\)\s+\(\(\(p\) & DWC3_GSNPSID_MASK\) >> 16\)', 'GSNPSID mask and GSNPS_ID: the top half'),
    ('core', 102, 102, r'#define DWC3_GCTL\s+0xc110$', 'GCTL'), ('core', 104, 104, r'#define DWC3_GSTS\s+0xc118$', 'GSTS'), ('core', 106, 106, r'#define DWC3_GSNPSID\s+0xc120$', 'GSNPSID'),
    ('core', 108, 108, r'#define DWC3_GUID\s+0xc128$', 'GUID'), ('core', 110, 110, r'#define DWC3_GBUSERRADDR0\s+0xc130$', 'GBUSERRADDR0'),
    ('core', 114, 121, r'DWC3_GHWPARAMS0\s+0xc140.*DWC3_GHWPARAMS1\s+0xc144.*DWC3_GHWPARAMS2\s+0xc148.*DWC3_GHWPARAMS3\s+0xc14c.*DWC3_GHWPARAMS4\s+0xc150.*'
     r'DWC3_GHWPARAMS5\s+0xc154.*DWC3_GHWPARAMS6\s+0xc158.*DWC3_GHWPARAMS7\s+0xc15c', 'GHWPARAMS0 to 7'),
    ('core', 153, 153, r'#define DWC3_GHWPARAMS8\s+0xc600$', 'GHWPARAMS8'),
    ('core', 263, 267, r'DWC3_GCTL_PRTCAP\(n\)\s+\(\(\(n\) & \(3 << 12\)\) >> 12\).*PRTCAP_HOST\s+1.*PRTCAP_DEVICE\s+2.*PRTCAP_OTG\s+3', 'PRTCAPDIR is bits 13:12'),
    ('core', 294, 297, r'BUS_ERR_ADDR_VLD\s+BIT\(4\).*DWC3_GSTS_CURMOD\(n\)\s+\(\(n\) & 0x3\).*CURMOD_DEVICE\s+0.*CURMOD_HOST\s+1', 'GSTS fields'),
    ('core', 356, 364, r'DWC3_GHWPARAMS0_MODE\(n\)\s+\(\(n\) & 0x3\).*MODE_GADGET\s+0.*MODE_HOST\s+1.*MODE_DRD\s+2.*MBUS_TYPE\(n\).*>> 3\) & 0x7.*SBUS_TYPE\(n\).*>> 6\) & 0x3.*'
     r'AWIDTH\(n\).*>> 24\) & 0xff', 'GHWPARAMS0 fields'),
    ('core', 367, 370, r'EN_PWROPT\(n\).*>> 24.*PWROPT_NO\s+0.*PWROPT_CLK\s+1.*PWROPT_HIB\s+2', 'GHWPARAMS1 EN_PWROPT'),
    ('core', 376, 384, r'SSPHY_IFC\(n\).*SSPHY_IFC_DIS\s+0.*GEN1\s+1.*GEN2\s+2.*HSPHY_IFC\(n\).*HSPHY_IFC_DIS\s+0.*UTMI\s+1.*ULPI\s+2.*UTMI_ULPI\s+3', 'GHWPARAMS3 PHY interfaces'),
    ('core', 1293, 1295, r'DWC3_IP\s+0x5533.*DWC31_IP\s+0x3331', 'IP ids'),
    # core.c
    ('corec', 322, 333, r'dwc3_core_soft_reset.*We\'re resetting only the device side because, if we\'re in host mode.*host-only mode, then we can return early\.\s*\*/\s*if \(dwc->current_dr_role '
     r'== DWC3_GCTL_PRTCAP_HOST\)\s*return 0;', 'the soft reset does not touch the device registers in host mode'),
    # xhci-caps.h, xhci.h, xhci-port.h
    ('caps', 11, 15, r'bits 7:0 - Capability Registers Length.*HC_LENGTH\s+GENMASK\(7, 0\).*bits 31:16 - Host Controller Interface Version.*HC_VERSION\s+GENMASK\(31, 16\)', 'CAPLENGTH, HCIVERSION'),
    ('caps', 18, 24, r'HCS_SLOTS_MASK\s+GENMASK\(7, 0\).*HCS_MAX_INTRS\s+GENMASK\(18, 8\).*HCS_MAX_PORTS\s+GENMASK\(31, 24\)', 'HCSPARAMS1 fields'),
    ('caps', 58, 66, r'HCC_64BIT_ADDR\s+BIT\(0\).*HCC_64BYTE_CONTEXT\s+BIT\(2\).*CTX_SIZE.*HCC_PPC\s+BIT\(3\)', 'HCCPARAMS1 fields'),
    ('caps', 85, 85, r'HCC_EXT_CAPS\s+GENMASK\(31, 16\)', 'xECP'),
    ('xhci', 69, 78, r'struct xhci_cap_regs \{\s*__le32\s+hc_capbase;\s*__le32\s+hcs_params1;\s*__le32\s+hcs_params2;\s*__le32\s+hcs_params3;\s*__le32\s+hcc_params;\s*__le32\s+db_off;\s*'
     r'__le32\s+run_regs_off;\s*__le32\s+hcc_params2;', 'the capability registers, eight words in this order'),
    ('xhci', 88, 93, r'struct xhci_port_regs \{\s*__le32\s+portsc;\s*__le32\s+portpmsc;\s*__le32\s+portli;\s*__le32\s+porthlmpc;', 'a port register set is four words, PORTSC first'),
    ('xhci', 108, 123, r'struct xhci_op_regs \{\s*__le32\s+command;\s*__le32\s+status;\s*__le32\s+page_size;\s*__le32\s+reserved1;\s*__le32\s+reserved2;\s*__le32\s+dev_notification;\s*__le64\s+cmd_ring;\s*'
     r'/\* rsvd: offset 0x20-2F \*/\s*__le32\s+reserved3\[4\];\s*__le64\s+dcbaa_ptr;\s*__le32\s+config_reg;\s*/\* rsvd: offset 0x3C-3FF \*/\s*__le32\s+reserved4\[241\];\s*'
     r'struct xhci_port_regs port_regs\[\];', 'the operational registers: USBCMD +0, USBSTS +4, DCBAAP +0x30, the ports from +0x400'),
    ('xhci', 127, 127, r'CMD_RUN\s+XHCI_CMD_RUN', 'USBCMD run/stop'), ('xhci', 160, 177, r'STS_HALT\s+XHCI_STS_HALT.*STS_FATAL\s+BIT\(2\).*STS_EINT\s+BIT\(3\).*STS_PORT\s+BIT\(4\).*STS_CNR.*STS_HCE\s+BIT\(12\)',
     'USBSTS bits'),
    ('port', 5, 7, r'PORT_CONNECT\s+\(1 << 0\).*PORT_PE\s+\(1 << 1\)', 'PORTSC CCS and PED'), ('port', 17, 30, r'PORT_PLS_MASK\s+\(0xf << 5\).*XDEV_U0\s+\(0x0 << 5\).*XDEV_DISABLED\s+\(0x4 << 5\).*XDEV_RXDETECT\s+'
     r'\(0x5 << 5\).*XDEV_INACTIVE\s+\(0x6 << 5\).*XDEV_POLLING\s+\(0x7 << 5\)', 'PORTSC link states'),
    ('port', 33, 33, r'PORT_POWER\s+\(1 << 9\)', 'PORTSC PP'), ('port', 42, 47, r'DEV_SPEED_MASK\s+\(0xf << 10\).*XDEV_FS.*XDEV_LS.*XDEV_HS.*XDEV_SS.*XDEV_SSP', 'PORTSC port speed'),
    ('port', 71, 71, r'PORT_CSC\s+\(1 << 17\)', 'PORTSC CSC'), ('port', 79, 79, r'PORT_WRC\s+\(1 << 19\)', 'PORTSC WRC'), ('port', 97, 99, r'PORT_PLC\s+\(1 << 22\).*PORT_CEC\s+\(1 << 23\)', 'PORTSC PLC, CEC'),
    # arm-smmu.h, arm-smmu.c
    ('smmu', 27, 27, r'ARM_SMMU_GR0_sCR0\s+0x0$', 'sCR0'), ('smmu', 42, 42, r'ARM_SMMU_GR0_sACR\s+0x10$', 'sACR'), ('smmu', 45, 45, r'ARM_SMMU_GR0_ID0\s+0x20$', 'ID0'),
    ('smmu', 57, 57, r'ARM_SMMU_ID0_NUMSMRG\s+GENMASK\(7, 0\)', 'NUMSMRG is bits 7:0'), ('smmu', 59, 63, r'GR0_ID1\s+0x24.*ID1_PAGESIZE\s+BIT\(31\).*NUMPAGENDXB\s+GENMASK\(30, 28\).*'
     r'NUMS2CB\s+GENMASK\(23, 16\).*NUMCB\s+GENMASK\(7, 0\)', 'ID1 fields'), ('smmu', 65, 65, r'ARM_SMMU_GR0_ID2\s+0x28$', 'ID2'), ('smmu', 79, 79, r'ARM_SMMU_GR0_ID7\s+0x3c$', 'ID7'),
    ('smmu', 83, 83, r'ARM_SMMU_GR0_sGFSR\s+0x48$', 'sGFSR'), ('smmu', 86, 88, r'sGFSYNR0\s+0x50.*sGFSYNR1\s+0x54.*sGFSYNR2\s+0x58', 'sGFSYNR0 to 2'),
    ('smmu', 100, 103, r'GR0_SMR\(n\)\s+\(0x800 \+ \(\(n\) << 2\)\).*SMR_VALID\s+BIT\(31\).*SMR_MASK\s+GENMASK\(31, 16\).*SMR_ID\s+GENMASK\(15, 0\)', 'SMR(n) and its fields'),
    ('smmu', 105, 105, r'ARM_SMMU_GR0_S2CR\(n\)\s+\(0xc00 \+ \(\(n\) << 2\)\)', 'S2CR(n)'), ('smmu', 113, 120, r'S2CR_TYPE\s+GENMASK\(17, 16\).*S2CR_TYPE_TRANS.*S2CR_TYPE_BYPASS.*S2CR_TYPE_FAULT.*S2CR_CBNDX\s+GENMASK\(7, 0\)',
     'S2CR fields'),
    ('smmu', 123, 123, r'ARM_SMMU_GR1_CBAR\(n\)\s+\(0x0 \+ \(\(n\) << 2\)\)', 'CBAR(n)'), ('smmu', 125, 130, r'CBAR_TYPE\s+GENMASK\(17, 16\).*S2_TRANS.*S1_TRANS_S2_BYPASS.*S1_TRANS_S2_FAULT.*S1_TRANS_S2_TRANS',
     'CBAR.TYPE'), ('smmu', 136, 136, r'ARM_SMMU_CBAR_VMID\s+GENMASK\(7, 0\)', 'CBAR.VMID'), ('smmu', 141, 141, r'ARM_SMMU_GR1_CBA2R\(n\)\s+\(0x800 \+ \(\(n\) << 2\)\)', 'CBA2R(n)'),
    ('smmu', 145, 145, r'ARM_SMMU_CB_SCTLR\s+0x0$', 'SCTLR'), ('smmu', 154, 154, r'ARM_SMMU_SCTLR_M\s+BIT\(0\)', 'SCTLR.M'), ('smmu', 163, 163, r'ARM_SMMU_CB_TCR2\s+0x10$', 'TCR2'),
    ('smmu', 169, 170, r'CB_TTBR0\s+0x20.*CB_TTBR1\s+0x28', 'TTBR0, TTBR1'), ('smmu', 173, 173, r'ARM_SMMU_CB_TCR\s+0x30$', 'TCR'), ('smmu', 194, 195, r'S1_MAIR0\s+0x38.*S1_MAIR1\s+0x3c', 'MAIR0, MAIR1'),
    ('smmu', 200, 203, r'ARM_SMMU_CB_FSR\s+0x58.*FSR_MULTI\s+BIT\(31\).*FSR_SS\s+BIT\(30\).*FSR_FORMAT\s+GENMASK\(10, 9\)', 'FSR and FORMAT'),
    ('smmu', 218, 224, r'ARM_SMMU_CB_FSR_FAULT\s+\(ARM_SMMU_CB_FSR_MULTI \|.*ARM_SMMU_CB_FSR_SS \|.*ARM_SMMU_CB_FSR_UUT \|.*ARM_SMMU_CB_FSR_EF \|.*ARM_SMMU_CB_FSR_PF \|.*ARM_SMMU_CB_FSR_TF \|.*'
     r'ARM_SMMU_CB_FSR_IGN\)', 'the FSR fault bits, without FORMAT'), ('smmu', 226, 226, r'ARM_SMMU_CB_FAR\s+0x60$', 'FAR'), ('smmu', 228, 228, r'ARM_SMMU_CB_FSYNR0\s+0x68$', 'FSYNR0'),
    ('smmu', 479, 482, r'arm_smmu_page\(struct arm_smmu_device \*smmu, int n\).*return smmu->base \+ \(n << smmu->pgshift\);', 'page n of the SMMU is n << pgshift from its base'),
    ('smmu', 516, 518, r'ARM_SMMU_GR0\s+0\n.*ARM_SMMU_GR1\s+1\n.*ARM_SMMU_CB\(s, n\)\s+\(\(s\)->numpage \+ \(n\)\)', 'global space 1 is page 1, context bank n is page numpage + n'),
    ('smmuc', 1845, 1854, r'pgshift = \(id & ARM_SMMU_ID1_PAGESIZE\) \? 16 : 12;.*size = 1 << \(FIELD_GET\(ARM_SMMU_ID1_NUMPAGENDXB, id\) \+ 1\);.*smmu->numpage = size;',
     'NUMPAGE is 1 << (NUMPAGENDXB + 1) pages of the global spaces; 4 KiB pages unless PAGESIZE'),
    # clk-branch.h, clk-branch.c, gdsc.c
    ('cbh', 63, 65, r'CBCR_CLK_OFF\s+BIT\(31\).*CBCR_NOC_FSM_STATUS\s+GENMASK\(30, 28\).*FSM_STATUS_ON\s+BIT\(1\)', 'CLK_OFF is bit 31, the NoC FSM status bits 30:28'),
    ('cbc', 54, 58, r'CBCR_CLK_OFF.*CBCR_NOC_FSM_STATUS, val\) == FSM_STATUS_ON', 'Linux counts the NoC FSM status ON as the clock being on'),
    ('gdsc', 21, 21, r'PWR_ON_MASK\s+BIT\(31\)', 'PWR_ON is bit 31'), ('gdsc', 27, 27, r'SW_COLLAPSE_MASK\s+BIT\(0\)', 'SW_COLLAPSE is bit 0'),
    ('gdsc', 67, 83, r'POLL_CFG_GDSCR\).*CFG_GDSCR_OFFSET.*GDSC_POWER_UP_COMPLETE.*GDSC_POWER_DOWN_COMPLETE', 'a GDSC that polls CFG_GDSCR is judged by that register, not by PWR_ON'),
]


def ledger_problems(files):
    """[problem] for every ledger entry whose lines do not match in the pinned copy."""
    problems = []
    for prefix, first, last, pattern, what in LEDGER:
        lines = files[PREFIX[prefix]]
        if last > len(lines):
            problems.append(f'{prefix}:{first}-{last} is past the end of {PREFIX[prefix]}')
        elif not re.search(pattern, '\n'.join(lines[first - 1:last]), re.S):
            problems.append(f'{prefix}:{first}-{last} ({what}) does not show {pattern!r}: {lines[first - 1][:100]!r}')
    return problems


# ---- By name ---------------------------------------------------------------------------------------------------------------------------------------
def struct_field(lines, struct, field):
    """The value of `.field = value,` in `static struct <type> <struct> = {` of a Linux clock file (as text), or None."""
    for index, line in enumerate(lines):
        if re.match(rf'static struct \w+ {struct} = \{{', line):
            for body in lines[index + 1:index + 40]:
                found = re.match(rf'\s*\.{field} = (\S+?),$', body)
                if found:
                    return found.group(1)
                if body.startswith('}'):
                    break
    return None


def define(lines, name):
    """The text after `#define name` (a continuation joined, comments dropped), or None. `name` may be a function-like macro written with its (n)."""
    for index, line in enumerate(lines):
        found = re.match(rf'\s*#define\s+{re.escape(name)}(?=[\s(]|$)(.*)$', line) if '(' not in name else re.match(rf'\s*#define\s+{re.escape(name)}(.*)$', line)
        if found:
            text = found.group(1)
            while text.rstrip().endswith('\\'):
                index += 1
                text = text.rstrip()[:-1] + ' ' + lines[index].strip()
            return re.sub(r'/\*.*?\*/', '', text).strip()
    return None


def evaluate(lines, expression):
    """An integer macro expression of the pinned files: hex numbers, BIT(n), GENMASK(h, l), |, +, <<, >>, & and the names of other #defines."""
    expression = re.sub(r'BIT\((\d+)\)', r'(1<<\1)', expression)
    expression = re.sub(r'GENMASK\((\d+),\s*(\d+)\)', lambda m: f'(((1<<({int(m.group(1)) - int(m.group(2)) + 1}))-1)<<{m.group(2)})', expression)
    for name in set(re.findall(r'\b[A-Za-z_]\w*\b', expression)):
        if re.fullmatch(r'0x[0-9a-fA-F]+|\d+', name):
            continue
        body = define(lines, name)
        if body is None:
            raise ValueError(f'{name} is not a #define of the file')
        expression = re.sub(rf'\b{name}\b', f'({evaluate(lines, body)})', expression)
    if not re.fullmatch(r'[0-9a-fA-Fx()<>|+&\s-]+', expression):
        raise ValueError(f'not an integer expression: {expression!r}')
    return eval(expression, {'__builtins__': {}}, {})  # noqa: S307 (the text is one of the pinned files', checked above)


def call(lines, name, value):
    """The value of the function-like macro `name(n)` of the pinned file for n = `value`."""
    body = define(lines, f'{name}(n)')
    if body is None:
        raise ValueError(f'{name}(n) is not a #define of the file')
    return evaluate(lines, re.sub(r'\bn\b', str(value), body))


def struct_layout(lines, name):
    """{field: (offset, size)} of `struct <name> { ... };` of a Linux header whose fields are __le32, __le64 and arrays of them (the xHCI register blocks); the last flexible array has size 0."""
    start = next(i for i, line in enumerate(lines) if re.match(rf'struct {name} \{{', line))
    layout, offset = {}, 0
    for line in lines[start + 1:]:
        if line.startswith('};'):
            break
        found = re.match(r'\s*(__le32|__le64|struct (\w+))\s+(\w+)(?:\[(\d*)\])?;', line)
        if not found:
            continue
        unit = 4 if found.group(1) == '__le32' else 8 if found.group(1) == '__le64' else None
        if unit is None:
            unit = struct_layout(lines, found.group(2))['__size__'][0]
        count = int(found.group(4)) if found.group(4) else (0 if '[' in line else 1)
        layout[found.group(3)] = (offset, unit * count)
        offset += unit * count
    layout['__size__'] = (offset, 0)
    return layout


# ---- The table of payloads/linksnap1-regs.h --------------------------------------------------------------------------------------------------------
ROW = re.compile(r'^\s+X\((\w+), "(\w+)", (0x[0-9a-f]+), (WIN_\w+), (B_\w+), ([^,]+), (GT_\w+), (\d+)\)', re.M)


def parse_rows(text):
    """[(id, key, offset, window, block, flags, gate, arg)] of the register table of linksnap1-regs.h, in table order."""
    return [(r[0], r[1], int(r[2], 16), r[3], r[4], r[5], r[6], int(r[7])) for r in ROW.findall(text)]


def by_name(files):
    """{key: (window, offset)} of every row of the table, derived from the pinned files by the name of the register (never from the table)."""
    gcc, core, smmu, xhci, caps = (files[n] for n in ('gcc-x1e80100.c', 'core.h', 'arm-smmu.h', 'xhci.h', 'xhci-caps.h'))
    out = {}
    for c, k in (('A', 'prim'), ('B', 'sec')):
        out[f'GDS{c}'] = ('GCC', int(struct_field(gcc, f'gcc_usb30_{k}_gdsc', 'gdscr'), 16))
        for key, name in (('MST', f'gcc_usb30_{k}_master_clk'), ('CFG', f'gcc_cfg_noc_usb3_{k}_axi_clk'), ('AGG', f'gcc_aggre_usb3_{k}_axi_clk')):
            out[f'{key}{c}'] = ('GCC', int(struct_field(gcc, name, 'halt_reg'), 16))
    cap = struct_layout(xhci, 'xhci_cap_regs')
    op = struct_layout(xhci, 'xhci_op_regs')
    port = struct_layout(xhci, 'xhci_port_regs')
    length = 0x20                                                               # CAPLENGTH read on the unit (OBSERVED); the payload gates the operational rows on it
    for c in 'AB':
        win = 'U0' if c == 'A' else 'U1'
        for key, field in (('CAP', 'hc_capbase'), ('HS1', 'hcs_params1'), ('HS2', 'hcs_params2'), ('HS3', 'hcs_params3'), ('HC1', 'hcc_params'), ('DBO', 'db_off'), ('RTO', 'run_regs_off'),
                           ('HC2', 'hcc_params2')):
            out[f'{key}{c}'] = (win, cap[field][0])
        for key, field in (('CMD', 'command'), ('STS', 'status'), ('DCB', 'dcbaa_ptr')):
            out[f'{key}{c}'] = (win, length + op[field][0])
        out[f'PR1{c}'] = (win, length + op['port_regs'][0])
        out[f'PR2{c}'] = (win, length + op['port_regs'][0] + port['__size__'][0])
        for key, name in (('ID', 'DWC3_GSNPSID'), ('GC', 'DWC3_GCTL'), ('GS', 'DWC3_GSTS'), ('BE0', 'DWC3_GBUSERRADDR0'), ('GU', 'DWC3_GUID'), ('HW8', 'DWC3_GHWPARAMS8')):
            out[f'{key}{c}'] = (win, evaluate(core, name))
        for i in range(8):
            out[f'HW{i}{c}'] = (win, evaluate(core, f'DWC3_GHWPARAMS{i}'))
    page = 0x1000                                                               # 4 KiB pages (ID1.PAGESIZE clear), the geometry the payload gates on
    gr1 = page * evaluate(smmu, 'ARM_SMMU_GR1')
    cb3 = (128 + 3) * page                                                      # numpage = 1 << (NUMPAGENDXB + 1) with NUMPAGENDXB 6; bank n is page numpage + n
    for key, name in (('SCR0', 'ARM_SMMU_GR0_sCR0'), ('SACR', 'ARM_SMMU_GR0_sACR'), ('ID0', 'ARM_SMMU_GR0_ID0'), ('ID1', 'ARM_SMMU_GR0_ID1'), ('ID2', 'ARM_SMMU_GR0_ID2'),
                      ('ID7', 'ARM_SMMU_GR0_ID7'), ('GFSR', 'ARM_SMMU_GR0_sGFSR'), ('GFY0', 'ARM_SMMU_GR0_sGFSYNR0'), ('GFY1', 'ARM_SMMU_GR0_sGFSYNR1'), ('GFY2', 'ARM_SMMU_GR0_sGFSYNR2')):
        out[key] = ('SMMU', evaluate(smmu, name))
    for i in range(2, 6):
        out[f'SM{i}'] = ('SMMU', call(smmu, 'ARM_SMMU_GR0_SMR', i))
        out[f'SC{i}'] = ('SMMU', call(smmu, 'ARM_SMMU_GR0_S2CR', i))
    for i in range(8):
        out[f'CB{i}'] = ('SMMU', gr1 + call(smmu, 'ARM_SMMU_GR1_CBAR', i))
    out['CA3'] = ('SMMU', gr1 + call(smmu, 'ARM_SMMU_GR1_CBA2R', 3))
    for key, name, extra in (('SCTL', 'ARM_SMMU_CB_SCTLR', 0), ('TCR', 'ARM_SMMU_CB_TCR', 0), ('TCR2', 'ARM_SMMU_CB_TCR2', 0), ('TT0L', 'ARM_SMMU_CB_TTBR0', 0), ('TT0H', 'ARM_SMMU_CB_TTBR0', 4),
                             ('MAI0', 'ARM_SMMU_CB_S1_MAIR0', 0), ('MAI1', 'ARM_SMMU_CB_S1_MAIR1', 0), ('FSR', 'ARM_SMMU_CB_FSR', 0), ('FALO', 'ARM_SMMU_CB_FAR', 0), ('FAHI', 'ARM_SMMU_CB_FAR', 4),
                             ('FSY0', 'ARM_SMMU_CB_FSYNR0', 0)):
        out[key] = ('SMMU', cb3 + evaluate(smmu, name) + extra)
    return out
