// SPDX-License-Identifier: BSD-3-Clause-Clear
//
// Copyright (C) 2016 Felix Fietkau <nbd@nbd.name>
// Copyright (C) 2018 Lorenzo Bianconi <lorenzo.bianconi83@gmail.com>
// Copyright (C) 2018 Stanislaw Gruszka <stf_xl@wp.pl>
//
// Ported from Linux v7.0, drivers/net/wireless/mediatek/mt76:
// mt76x2/usb_init.c, mt76x2/usb_mac.c, mt76x2/init.c, mt76x02_mac.c,
// mt76x02_mac.h, mt76x02_beacon.c, mt76x02_usb_core.c, mt76x02_phy.c,
// mt76x02_dma.h, mt76x02.h.

//! Bringing the chip up, and stopping it.
//!
//! A start takes the kernel's steps in the kernel's order, with its values:
//! here, in `mcu.rs` and in `phy.rs`. `start.txt` holds it to that. These
//! differences are meant:
//!
//! - A chip that still runs is stopped first, and emptied, see
//!   [`Chip::quiet`]. The kernel resets the USB device instead, which Windows
//!   has no way to ask for.
//! - What the kernel writes several times over gets its last value at once,
//!   such as the addresses, for which it begins with the EEPROM's, the tables
//!   of BSSIDs and keys, and the power.
//! - The MAC starts once, at the end. The kernel starts and stops it before
//!   the tuning as well. It stops it for the first time between
//!   [`Chip::load_settings`] and the tuning, and takes half a second over
//!   that. If a chip ever fails at its first calibration, try that wait.
//! - The offsets of beacons (0x041c to 0x0428) and the timer of the channel
//!   survey (0x110c) are left alone. Nobody uses either.
//! - Nothing goes on once a second. The kernel corrects the power it sends
//!   with, calibrates the predistortion, adapts the gain for receiving, and
//!   resets a MAC that hangs. See `phy.rs` for the power and the gain.
//! - An offset for a chain's power that was never written counts as 0, see
//!   `eeprom.rs`.

use std::time::Duration;

use owly_awdl::MacAddr;

use crate::Error;
use crate::chip::{Chip, ms, us};
use crate::eeprom::Eeprom;
use crate::regs::*;
use crate::usb::Usb;

/// Which frames the chip drops instead of handing them over, a bit for each
/// kind. The kernel has it drop the same when an active monitor is all there
/// is, and fewer with a passive one next to it, as owly-radio has:
///
/// - broken frames, frames of another version of 802.11, and repeated ones
///   (bits 0, 1, 4 and 7),
/// - unicast to others (bit 2),
/// - control frames, except Block Ack requests (bits 8 to 14 and 16).
///
/// Frames of another BSSID than the one the chip has pass (bit 3), since AWDL
/// has its own, and so do multicast and broadcast (bits 5 and 6), as AWDL's
/// action frames are. The filter has no say in what the chip answers by
/// itself: that's up to `AUTO_RSP_CFG` and its address.
const RX_FILTER: u32 = 0x0001_7f97;

/// How long a chip somebody left running may take to send what it holds. It has
/// room for some 80 long frames, which take 160 ms at 6 Mbit/s if the channel
/// is free.
const DRAIN_TIME: Duration = ms(600);

/// What the kernel says it copied from MediaTek's reference source.
const MAC_SETTINGS: &[(u32, u32)] = &[
    (PBF_SYS_CTRL, 0x0008_0c00),
    (PBF_CFG, 0x1efe_bcff),
    (FCE_PSE_CTRL, 0x0000_0001),
    (MAC_SYS_CTRL, 0x0000_0000),
    (MAX_LEN_CFG, 0x003e_3f00),
    (AMPDU_MAX_LEN_20M1S, 0xaaa9_9887),
    (AMPDU_MAX_LEN_20M2S, 0x0000_00aa),
    (XIFS_TIME_CFG, 0x33a4_0d0a),
    (BKOFF_SLOT_CFG, 0x0000_0209),
    (TBTT_SYNC_CFG, 0x0042_2010),
    (PWR_PIN_CFG, 0x0000_0000),
    (0x1238, 0x0017_00c8),
    (TX_SW_CFG0, 0x0010_1001),
    (TX_SW_CFG1, 0x0001_0000),
    (TX_SW_CFG2, 0x0000_0000),
    (TXOP_CTRL_CFG, 0x0400_583f),
    (TX_RTS_CFG, 0x00ff_ff20),
    (TX_TIMEOUT_CFG, 0x000a_2290),
    (TX_RETRY_CFG, 0x47f0_1f0f),
    (EXP_ACK_TIME, 0x002c_00dc),
    (TX_PROT_CFG6, 0xe3f4_2004),
    (TX_PROT_CFG7, 0xe3f4_2084),
    (TX_PROT_CFG8, 0xe3f4_2104),
    (PIFS_TX_CFG, 0x0006_0fff),
    (RX_FILTR_CFG, 0x0001_5f97),
    (LEGACY_BASIC_RATE, 0x0000_017f),
    (HT_BASIC_RATE, 0x0000_4003),
    (PN_PAD_MODE, 0x0000_0003),
    (TXOP_HLDR_ET, 0x0000_0002),
    (0x0a44, 0x0000_0000),
    (HEADER_TRANS_CTRL_REG, 0x0000_0000),
    (TSO_CTRL, 0x0000_0000),
    (AUX_CLK_CFG, 0x0000_0000),
    (DACCLK_EN_DLY_CFG, 0x0000_0000),
    (TX_ALC_CFG_4, 0x0000_0000),
    (TX_ALC_VGA3, 0x0000_0000),
    (TX_PWR_CFG_0, 0x3a3a_3a3a),
    (TX_PWR_CFG_1, 0x3a3a_3a3a),
    (TX_PWR_CFG_2, 0x3a3a_3a3a),
    (TX_PWR_CFG_3, 0x3a3a_3a3a),
    (TX_PWR_CFG_4, 0x3a3a_3a3a),
    (TX_PWR_CFG_7, 0x3a3a_3a3a),
    (TX_PWR_CFG_8, 0x0000_003a),
    (TX_PWR_CFG_9, 0x0000_003a),
    (EFUSE_CTRL, 0x0000_d000),
    (PAUSE_ENABLE_CONTROL1, 0x0000_000a),
    (FCE_WLAN_FLOW_CONTROL1, 0x6040_1c18),
    (WPDMA_DELAY_INT_CFG, 0x94ff_0000),
    (TX_SW_CFG3, 0x0000_0004),
    (HT_FBK_TO_LEGACY, 0x0000_1818),
    (VHT_HT_FBK_CFG1, 0xedcb_a980),
    (PROT_AUTO_TX_CFG, 0x0083_0083),
    (HT_CTRL_CFG, 0x0000_01ff),
    (TX_LINK_CFG, 0x0000_1020),
    (CCK_PROT_CFG, 0x07f4_0003),
    (OFDM_PROT_CFG, 0x07f4_2004),
    (MM20_PROT_CFG, 0x0175_2004),
    (MM40_PROT_CFG, 0x03f5_2084),
    (GF20_PROT_CFG, 0x0175_2004),
    (GF40_PROT_CFG, 0x03f5_2084),
];

impl<U: Usb> Chip<U> {
    /// Reads the chip's version, and refuses any but those this driver is
    /// for.
    pub fn check_version(&mut self) -> Result<(), Error> {
        self.step = "reading the chip's version";
        match self.read(ASIC_VERSION)? {
            // The low half is the revision. For ones before this the kernel
            // does some steps differently.
            0x7612_0033..=0x7612_ffff => Ok(()),
            other => Err(Error::Chip(Some(other))),
        }
    }

    /// Stops the chip if somebody left it running. The kernel's driver
    /// doesn't when the dongle is taken from it, and a chip that was reset
    /// while it received may not start again until it's unplugged. `take`
    /// takes the frames it still has.
    pub fn quiet(&mut self, mut take: impl FnMut()) -> Result<(), Error> {
        self.step = "stopping the chip";
        // Has an answer nobody waited for come in long before the first
        // command, which could otherwise take it for its own.
        self.answer(Duration::ZERO)?;
        // One that was just plugged in has no MAC yet that could be stopped.
        if self.read(WLAN_FUN_CTRL)? & WLAN_EN == 0 || !up(self.read(MAC_CSR0)?) {
            return Ok(());
        }
        // Whoever had it may have stopped it with frames in it, or have been
        // killed over them. They outlast the reset. The chip then takes no
        // firmware, or it starts and first sends them all, on whatever channel
        // it is by then, and hears next to nothing for seconds.
        if !self.holds_nothing()? {
            tracing::debug!("the MT7612U still has frames to send");
            self.set(MAC_SYS_CTRL, ENABLE_TX)?;
        }
        if !self.drain(DRAIN_TIME, || {
            take();
            false
        })? || !self.stop_mac(ms(100), &mut take)?
        {
            tracing::debug!("the MT7612U is still busy, and is reset all the same");
        }
        self.clear(USB_U3DMA_CFG, RX_BULK_EN)?;
        // Half a transfer may be left, whose other half never comes.
        self.set(USB_U3DMA_CFG, TX_CLR)?;
        self.usb.sleep(ms(5));
        self.clear(USB_U3DMA_CFG, TX_CLR)
    }

    /// Whether every frame the chip was given has been sent.
    pub fn holds_nothing(&self) -> Result<bool, Error> {
        for (register, counts) in TX_PAGES {
            if self.read(register)? & counts != 0 {
                return Ok(false);
            }
        }
        Ok(self.read(USB_U3DMA_CFG)? & TX_BUSY == 0)
    }

    /// Has the chip send what it holds, before it's stopped: each frame once,
    /// since 32 tries of a long one take 60 ms. A start sets the limits again.
    /// Says whether it was done within `limit`. `more` says whether some are
    /// still on their way to it, and takes the frames it has received.
    pub fn drain(&self, limit: Duration, mut more: impl FnMut() -> bool) -> Result<bool, Error> {
        self.clear(TX_RETRY_CFG, RETRY_LIMITS)?;
        let until = self.usb.now() + limit;
        loop {
            if !more() && self.holds_nothing()? {
                return Ok(true);
            }
            if self.usb.now() >= until {
                return Ok(false);
            }
            self.usb.sleep(ms(1));
        }
    }

    /// Stops sending and receiving. Says whether the chip was done with it
    /// within `limit`. Frames it still has may keep it busy, so `take` takes
    /// them meanwhile.
    pub fn stop_mac(&self, limit: Duration, mut take: impl FnMut()) -> Result<bool, Error> {
        self.clear(MAC_SYS_CTRL, ENABLE_TX | ENABLE_RX)?;
        let done = |status| {
            take();
            idle(status)
        };
        self.poll(MAC_STATUS, done, ms(1), limit)
    }

    /// Resets the chip's WLAN part and powers it up.
    pub fn power_on(&mut self) -> Result<(), Error> {
        self.step = "resetting the chip";
        let mut control = self.read(WLAN_FUN_CTRL)? & !FRC_WL_ANT_SEL;
        if control & WLAN_EN != 0 {
            self.write(WLAN_FUN_CTRL, control | WLAN_RESET_RF)?;
            self.usb.sleep(us(20));
            control &= !WLAN_RESET_RF;
        }
        self.write(WLAN_FUN_CTRL, control)?;
        self.usb.sleep(us(20));
        self.set(WLAN_FUN_CTRL, WLAN_EN | WLAN_CLK_EN)?;
        self.usb.sleep(us(20));

        self.step = "powering the chip up";
        self.set(WLAN_MTC_CTRL, MTCMOS_PWR_UP)?;
        let powered = MTCMOS_STATE_UP | MTCMOS_PWR_ACK;
        // The kernel goes on even if this never shows.
        self.poll(WLAN_MTC_CTRL, |v| v & powered == powered, us(10), ms(1))?;
        self.clear(WLAN_MTC_CTRL, bits(16, 7))?;
        self.usb.sleep(us(10));
        self.clear(WLAN_MTC_CTRL, bits(24, 4))?;
        self.usb.sleep(us(10));
        self.set(WLAN_MTC_CTRL, bits(24, 4))?;
        self.clear(WLAN_MTC_CTRL, bits(0, 12))?;
        // The converters, the WLAN part, and the baseband out of its reset.
        self.clear(CFG | 0x1204, 1 << 3)?;
        self.set(CFG | 0x0080, 1 << 0)?;
        self.clear(CFG | 0x0064, 1 << 18)?;

        // The radio, one chain after the other: its band gap, its supplies,
        // and from there on the internal one.
        const RF: u32 = CFG | 0x0130;
        for shift in [0, 8] {
            self.set(RF, (1 << 0) << shift)?;
            self.usb.sleep(us(10));
            self.set(RF, (1 << 1 | bits(3, 3)) << shift)?;
            self.usb.sleep(us(10));
            self.clear(RF, (1 << 2) << shift)?;
            self.usb.sleep(us(10));

            self.set(RF, 1 << 0 | 1 << 16)?;
            self.usb.sleep(us(1));
            self.clear(CFG | 0x001c, bits(0, 8))?;
            self.set(CFG | 0x001c, 0x30)?;
            self.write(CFG | 0x0014, 0x484f)?;
            self.usb.sleep(us(1));
            self.set(RF, 1 << 17)?;
            self.usb.sleep(us(150));
            self.clear(RF, 1 << 16)?;
            self.usb.sleep(us(50));
            self.set(CFG | 0x014c, 1 << 19 | 1 << 20)?;
            self.set(0x0530, 0xf)?;
        }
        self.wait_for_mac()
    }

    fn wait_for_mac(&self) -> Result<(), Error> {
        self.wait_for(MAC_CSR0, up, ms(5), ms(2500))
    }

    /// Has frames received go to USB, each in a transfer of its own, once
    /// the firmware runs.
    pub fn start_dma(&mut self) -> Result<(), Error> {
        self.step = "starting the DMA engine";
        self.wait_for_dma(ms(100))?;
        self.wait_for_mac()?;
        self.modify(
            USB_U3DMA_CFG,
            RX_BULK_AGG_EN,
            RX_DROP_OR_PAD | RX_BULK_EN | TX_BULK_EN,
        )
    }

    fn wait_for_dma(&self, limit: Duration) -> Result<(), Error> {
        let busy = TX_DMA_BUSY | RX_DMA_BUSY;
        self.wait_for(WPDMA_GLO_CFG, |v| v & busy == 0, ms(10), limit)
    }

    /// Gives the MAC its settings and `addr`, and clears what it could know
    /// of stations and keys.
    pub fn set_up_mac(&mut self, eeprom: &Eeprom, addr: MacAddr) -> Result<(), Error> {
        self.step = "setting up the MAC";
        self.write(WPDMA_GLO_CFG, 1 << 4 | 1 << 5)?;
        self.write(PBF_TX_MAX_PCNT, 0xefef_3f1f)?;
        self.write(PBF_RX_MAX_PCNT, 0xfebf)?;
        for &(register, value) in MAC_SETTINGS {
            self.write(register, value)?;
        }
        self.write(AUTO_RSP_CFG, 0x13)?;
        self.write(MAX_LEN_CFG, 0x2f00)?;
        self.write(WMM_AIFSN, 0x2273)?;
        self.write(WMM_CWMIN, 0x2344)?;
        self.write(WMM_CWMAX, 0x34aa)?;
        self.clear(MAC_SYS_CTRL, RESET_CSR | RESET_BBP)?;
        self.clear(COEXCFG0, COEX_EN)?;
        self.set(EXT_CCA_CFG, 0xf000)?;
        self.clear(TX_ALC_CFG_4, 1 << 31)?;

        self.set_field(XO_CTRL5, XO_CTRL5_C2_VAL, eeprom.crystal())?;
        self.set(XO_CTRL6, XO_CTRL6_C2_CTRL)?;
        self.write(0x0504, 0x0600_0000)?;
        self.write(0x050c, 0x0880_0000)?;
        self.usb.sleep(ms(5));
        self.write(0x0504, 0)?;
        // A SIFS of 13 us rather than 16.
        self.set_field(XIFS_TIME_CFG, OFDM_SIFS, 13)?;
        self.set_field(BKOFF_SLOT_CFG, CC_DELAY, 1)?;
        self.clear(FCE_L2_STUFF, FCE_L2_STUFF_WR_MPDU_LEN_EN)?;
        if let Some(value) = eeprom.crystal_option() {
            self.write(XO_CTRL7, value)?;
        }

        let [a, b, c, d, e, f] = addr.0;
        let low = u32::from_le_bytes([a, b, c, d]);
        let high = u32::from_le_bytes([e, f, 0, 0]);
        self.write(MAC_ADDR_DW0, low)?;
        self.write(MAC_ADDR_DW1, high | MAC_ADDR_DW1_U2ME_MASK)?;
        self.write(MAC_BSSID_DW0, low)?;
        self.write(MAC_BSSID_DW1, high | MBSS_MODE | MBEACON_N | MBSS_LOCAL_BIT)?;
        for i in 0..8 {
            self.write(MAC_APC_BSSID_BASE + 8 * i, 0)?;
            self.clear(MAC_APC_BSSID_BASE + 8 * i + 4, 0xffff)?;
        }
        self.wait_for(MAC_STATUS, idle, ms(10), ms(100))?;

        self.step = "clearing the key tables";
        for i in 0..256 {
            self.write(WCID_ATTR_BASE + 4 * i, 0)?;
            if i < 128 {
                self.zero::<8>(WCID_ADDR_BASE + 8 * i)?;
            }
        }
        for (modes, keys) in [
            (SKEY_MODE_BASE_0, SKEY_BASE_0),
            (SKEY_MODE_BASE_1, SKEY_BASE_1),
        ] {
            for i in 0..4 {
                self.write(modes + 4 * i, 0)?;
            }
            for i in 0..32 {
                self.zero::<32>(keys + 32 * i)?;
            }
        }

        self.step = "turning beacons off";
        self.modify(BEACON_TIME_CFG, TIMER_EN | TBTT_EN | BEACON_TX, SYNC_MODE)?;
        self.write(BCN_BYPASS_MASK, 0xffff)?;
        self.set_field(US_CYC_CFG, US_CYC_CNT, 30)
    }

    /// Lets frames through, in both directions.
    pub fn start_mac(&mut self) -> Result<(), Error> {
        self.step = "starting the MAC";
        self.write(MAC_SYS_CTRL, ENABLE_TX)?;
        self.wait_for_dma(ms(200))?;
        self.write(RX_FILTR_CFG, RX_FILTER)?;
        self.write(MAC_SYS_CTRL, ENABLE_TX | ENABLE_RX)
    }
}

/// `MAC_CSR0` holds the chip's version once the MAC is up.
fn up(version: u32) -> bool {
    version != 0 && version != !0
}

/// `MAC_STATUS` says that nothing is on its way.
fn idle(status: u32) -> bool {
    status & (MAC_STATUS_TX | MAC_STATUS_RX) == 0
}
