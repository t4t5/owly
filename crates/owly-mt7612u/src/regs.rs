// SPDX-License-Identifier: BSD-3-Clause-Clear
//
// Copyright (C) 2016 Felix Fietkau <nbd@nbd.name>
// Copyright (C) 2018 Lorenzo Bianconi <lorenzo.bianconi83@gmail.com>
//
// Ported from Linux v7.0, drivers/net/wireless/mediatek/mt76: mt76x02_regs.h,
// mt76x02_mcu.h, mt76x2/mcu.h.

//! The chip's registers, by the kernel's names without their `MT_`. Those the
//! kernel gives only by number stand as numbers where they're used.

/// In an address: a register of the chip's configuration space, which has
/// requests of its own.
pub const CFG: u32 = 1 << 30;
/// In an address: a word of the EEPROM.
pub const EEPROM: u32 = 1 << 31;

/// Set `count` bits from bit `low`: the kernel's `GENMASK`.
pub const fn bits(low: u32, count: u32) -> u32 {
    ((1 << count) - 1) << low
}

pub const ASIC_VERSION: u32 = 0x0000;
pub const EFUSE_CTRL: u32 = 0x0024;
pub const COEXCFG0: u32 = 0x0040;
pub const COEX_EN: u32 = 1 << 0;
pub const WLAN_FUN_CTRL: u32 = 0x0080;
pub const WLAN_EN: u32 = 1 << 0;
pub const WLAN_CLK_EN: u32 = 1 << 1;
pub const WLAN_RESET_RF: u32 = 1 << 2;
pub const FRC_WL_ANT_SEL: u32 = 1 << 5;

pub const XO_CTRL5: u32 = CFG | 0x0114;
pub const XO_CTRL5_C2_VAL: u32 = bits(8, 7);
pub const XO_CTRL6: u32 = CFG | 0x0118;
pub const XO_CTRL6_C2_CTRL: u32 = bits(8, 7);
pub const XO_CTRL7: u32 = 0x011c;
pub const WLAN_MTC_CTRL: u32 = CFG | 0x0148;
pub const MTCMOS_PWR_UP: u32 = 1 << 0;
pub const MTCMOS_PWR_ACK: u32 = 1 << 12 | 1 << 13;
pub const MTCMOS_STATE_UP: u32 = 1 << 28;
pub const USB_U3DMA_CFG: u32 = CFG | 0x9018;
pub const RX_BULK_AGG_TOUT: u32 = bits(0, 8);
pub const RX_DROP_OR_PAD: u32 = 1 << 18;
pub const TX_CLR: u32 = 1 << 19;
pub const RX_BULK_AGG_EN: u32 = 1 << 21;
pub const RX_BULK_EN: u32 = 1 << 22;
pub const TX_BULK_EN: u32 = 1 << 23;
pub const TX_BUSY: u32 = 1 << 31;

pub const WPDMA_GLO_CFG: u32 = 0x0208;
pub const TX_DMA_BUSY: u32 = 1 << 1;
pub const RX_DMA_BUSY: u32 = 1 << 3;
pub const WPDMA_DELAY_INT_CFG: u32 = 0x0210;
pub const WMM_AIFSN: u32 = 0x0214;
pub const WMM_CWMIN: u32 = 0x0218;
pub const WMM_CWMAX: u32 = 0x021c;
/// Where a piece of firmware goes, and its length: written through the
/// FCE's own request.
pub const FCE_DMA_ADDR: u32 = 0x0230;
pub const FCE_DMA_LEN: u32 = 0x0234;
pub const TSO_CTRL: u32 = 0x0250;
pub const HEADER_TRANS_CTRL_REG: u32 = 0x0260;
pub const US_CYC_CFG: u32 = 0x02a4;
pub const US_CYC_CNT: u32 = bits(0, 8);

pub const PBF_SYS_CTRL: u32 = 0x0400;
pub const PBF_CFG: u32 = 0x0404;
pub const PBF_TX_MAX_PCNT: u32 = 0x0408;
pub const PBF_RX_MAX_PCNT: u32 = 0x040c;

pub const MCU_CLOCK_CTL: u32 = 0x0708;
pub const MCU_COM_REG0: u32 = 0x0730;
pub const FCE_PSE_CTRL: u32 = 0x0800;
pub const FCE_L2_STUFF: u32 = 0x080c;
pub const FCE_L2_STUFF_WR_MPDU_LEN_EN: u32 = 1 << 4;
pub const FCE_WLAN_FLOW_CONTROL1: u32 = 0x0824;
pub const TX_CPU_FROM_FCE_BASE_PTR: u32 = 0x09a0;
pub const TX_CPU_FROM_FCE_MAX_COUNT: u32 = 0x09a4;
pub const TX_CPU_FROM_FCE_CPU_DESC_IDX: u32 = 0x09a8;
pub const FCE_PDMA_GLOBAL_CONF: u32 = 0x09c4;
/// How much of the chip's memory frames to send take, with the bits that count.
/// The kernel has no names for them.
pub const TX_PAGES: [(u32, u32); 3] = [
    (0x0438, 0xffff_ffff),
    (0x0a30, 0x0000_00ff),
    (0x0a34, 0xff00_ff00),
];
pub const PAUSE_ENABLE_CONTROL1: u32 = 0x0a38;
pub const FCE_SKIP_FS: u32 = 0x0a6c;

pub const MAC_CSR0: u32 = 0x1000;
pub const MAC_SYS_CTRL: u32 = 0x1004;
pub const RESET_CSR: u32 = 1 << 0;
pub const RESET_BBP: u32 = 1 << 1;
pub const ENABLE_TX: u32 = 1 << 2;
pub const ENABLE_RX: u32 = 1 << 3;
pub const MAC_ADDR_DW0: u32 = 0x1008;
pub const MAC_ADDR_DW1: u32 = 0x100c;
pub const MAC_ADDR_DW1_U2ME_MASK: u32 = bits(16, 8);
pub const MAC_BSSID_DW0: u32 = 0x1010;
pub const MAC_BSSID_DW1: u32 = 0x1014;
pub const MBSS_MODE: u32 = bits(16, 2);
pub const MBEACON_N: u32 = bits(18, 3);
pub const MBSS_LOCAL_BIT: u32 = 1 << 21;
pub const MAX_LEN_CFG: u32 = 0x1018;
pub const AMPDU_MAX_LEN_20M1S: u32 = 0x1030;
pub const AMPDU_MAX_LEN_20M2S: u32 = 0x1034;
pub const BCN_BYPASS_MASK: u32 = 0x108c;
pub const MAC_APC_BSSID_BASE: u32 = 0x1090;
pub const XIFS_TIME_CFG: u32 = 0x1100;
pub const OFDM_SIFS: u32 = bits(8, 8);
pub const BKOFF_SLOT_CFG: u32 = 0x1104;
pub const CC_DELAY: u32 = bits(8, 4);
pub const BEACON_TIME_CFG: u32 = 0x1114;
pub const TIMER_EN: u32 = 1 << 16;
pub const SYNC_MODE: u32 = bits(17, 2);
pub const TBTT_EN: u32 = 1 << 19;
pub const BEACON_TX: u32 = 1 << 20;
pub const TBTT_SYNC_CFG: u32 = 0x1118;
pub const MAC_STATUS: u32 = 0x1200;
pub const MAC_STATUS_TX: u32 = 1 << 0;
pub const MAC_STATUS_RX: u32 = 1 << 1;
pub const PWR_PIN_CFG: u32 = 0x1204;
pub const AUX_CLK_CFG: u32 = 0x120c;
pub const BB_PA_MODE_CFG0: u32 = 0x1214;
pub const BB_PA_MODE_CFG1: u32 = 0x1218;
pub const RF_PA_MODE_CFG0: u32 = 0x121c;
pub const RF_PA_MODE_CFG1: u32 = 0x1220;
pub const RF_PA_MODE_ADJ0: u32 = 0x1228;
pub const RF_PA_MODE_ADJ1: u32 = 0x122c;
pub const DACCLK_EN_DLY_CFG: u32 = 0x1264;
pub const TX_PWR_CFG_0: u32 = 0x1314;
pub const TX_PWR_CFG_1: u32 = 0x1318;
pub const TX_PWR_CFG_2: u32 = 0x131c;
pub const TX_PWR_CFG_3: u32 = 0x1320;
pub const TX_PWR_CFG_4: u32 = 0x1324;
pub const TX_PIN_CFG: u32 = 0x1328;
pub const TX_BAND_CFG: u32 = 0x132c;
pub const TX_BAND_CFG_UPPER_40M: u32 = 1 << 0;
pub const TX_BAND_CFG_5G: u32 = 1 << 1;
pub const TX_BAND_CFG_2G: u32 = 1 << 2;
pub const TX_SW_CFG0: u32 = 0x1330;
pub const TX_SW_CFG1: u32 = 0x1334;
pub const TX_SW_CFG2: u32 = 0x1338;
pub const TXOP_CTRL_CFG: u32 = 0x1340;
pub const TX_RTS_CFG: u32 = 0x1344;
pub const TX_TIMEOUT_CFG: u32 = 0x1348;
pub const TX_RETRY_CFG: u32 = 0x134c;
pub const RETRY_LIMITS: u32 = bits(0, 16);
pub const TX_LINK_CFG: u32 = 0x1350;
pub const TX_CFACK_EN: u32 = 1 << 12;
pub const VHT_HT_FBK_CFG1: u32 = 0x1358;
pub const CCK_PROT_CFG: u32 = 0x1364;
pub const OFDM_PROT_CFG: u32 = 0x1368;
pub const MM20_PROT_CFG: u32 = 0x136c;
pub const MM40_PROT_CFG: u32 = 0x1370;
pub const GF20_PROT_CFG: u32 = 0x1374;
pub const GF40_PROT_CFG: u32 = 0x1378;
pub const EXP_ACK_TIME: u32 = 0x1380;
pub const HT_FBK_TO_LEGACY: u32 = 0x1384;
pub const TX0_RF_GAIN_CORR: u32 = 0x13a0;
pub const TX1_RF_GAIN_CORR: u32 = 0x13a4;
pub const TX_ALC_CFG_2: u32 = 0x13a8;
pub const TX_ALC_CFG_3: u32 = 0x13ac;
pub const TX_ALC_CFG_0: u32 = 0x13b0;
pub const TX_ALC_CFG_0_CH_INIT_0: u32 = bits(0, 6);
pub const TX_ALC_CFG_0_CH_INIT_1: u32 = bits(8, 6);
pub const TX_ALC_CFG_1: u32 = 0x13b4;
/// The same field in `TX_ALC_CFG_1` and `TX_ALC_CFG_2`, one for each chain.
pub const TX_ALC_TEMP_COMP: u32 = bits(0, 6);
pub const TX_ALC_CFG_4: u32 = 0x13c0;
pub const TX_ALC_VGA3: u32 = 0x13c8;
pub const TX_PWR_CFG_7: u32 = 0x13d4;
pub const TX_PWR_CFG_8: u32 = 0x13d8;
pub const TX_PWR_CFG_9: u32 = 0x13dc;
pub const TX_PROT_CFG6: u32 = 0x13e0;
pub const TX_PROT_CFG7: u32 = 0x13e4;
pub const TX_PROT_CFG8: u32 = 0x13e8;
pub const PIFS_TX_CFG: u32 = 0x13ec;
pub const RX_FILTR_CFG: u32 = 0x1400;
pub const AUTO_RSP_CFG: u32 = 0x1404;
pub const LEGACY_BASIC_RATE: u32 = 0x1408;
pub const HT_BASIC_RATE: u32 = 0x140c;
pub const HT_CTRL_CFG: u32 = 0x1410;
pub const EXT_CCA_CFG: u32 = 0x141c;
pub const TX_SW_CFG3: u32 = 0x1478;
pub const PN_PAD_MODE: u32 = 0x150c;
pub const TXOP_HLDR_ET: u32 = 0x1608;
pub const TXOP_HLDR_TX40M_BLK_EN: u32 = 1 << 1;
pub const PROT_AUTO_TX_CFG: u32 = 0x1648;

pub const WCID_ADDR_BASE: u32 = 0x1800;
pub const WCID_ATTR_BASE: u32 = 0xa800;
pub const SKEY_BASE_0: u32 = 0xac00;
pub const SKEY_MODE_BASE_0: u32 = 0xb000;
pub const SKEY_MODE_BASE_1: u32 = 0xb3f0;
pub const SKEY_BASE_1: u32 = 0xb400;

/// The baseband's registers come in blocks.
pub const fn core(n: u32) -> u32 {
    0x2000 + n * 4
}
pub const fn agc(n: u32) -> u32 {
    0x2300 + n * 4
}
pub const fn txo(n: u32) -> u32 {
    0x2600 + n * 4
}
pub const fn txbe(n: u32) -> u32 {
    0x2700 + n * 4
}
pub const fn rxo(n: u32) -> u32 {
    0x2900 + n * 4
}
/// In `core(1)`.
pub const CORE_R1_BW: u32 = bits(3, 2);
/// In `agc(0)`.
pub const AGC_R0_CTRL_CHAN: u32 = bits(8, 2);
pub const AGC_R0_BW: u32 = bits(12, 3);
/// In `agc(4)` and `agc(5)`.
pub const AGC_LNA_HIGH_GAIN: u32 = bits(16, 6);
/// In `agc(8)` and `agc(9)`.
pub const AGC_GAIN: u32 = bits(8, 7);
/// In `txbe(0)`.
pub const TXBE_R0_CTRL_CHAN: u32 = bits(0, 2);
