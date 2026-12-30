// SPDX-License-Identifier: BSD-3-Clause-Clear
//
// Copyright (C) 2016 Felix Fietkau <nbd@nbd.name>
// Copyright (C) 2018 Lorenzo Bianconi <lorenzo.bianconi83@gmail.com>
//
// Ported from Linux v7.0, drivers/net/wireless/mediatek/mt76: mt76x2/eeprom.c,
// mt76x2/eeprom.h, mt76x02_eeprom.c, mt76x02_eeprom.h, and the calculations in
// mt76x2/phy.c, mt76x02_phy.c, mt76x2/usb_mac.c and mt76x2/mcu.c.

//! The dongle's EEPROM: how the board is made, and what its maker measured on
//! it. The kernel has formulas for every channel; here is a table for the
//! three the driver knows.

use owly_awdl::Channel;

use crate::Error;
use crate::chip::Chip;
use crate::regs::*;
use crate::usb::Usb;

pub(crate) const SIZE: usize = 512;

pub(crate) struct Eeprom(pub [u8; SIZE]);

/// Bytes and words that hold for every channel.
const NIC_CONF_0: usize = 0x34;
const NIC_CONF_1: usize = 0x36;
const NIC_CONF_1_TEMP_TX_ALC: u16 = 1 << 1;
const NIC_CONF_1_TX_ALC_EN: u16 = 1 << 13;
const NIC_CONF_2: usize = 0x42;
const XTAL_TRIM_1: usize = 0x3a;
const XTAL_TRIM_2: usize = 0x9e;
/// The amplifier for received signals: 2.4 GHz, then three parts of 5 GHz.
const LNA_GAIN: [usize; 4] = [0x44, 0x45, 0x49, 0x4d];
const TX_POWER_BW40_5G: usize = 0x51;
const TX_POWER_EXT_PA_5G: usize = 0x54;
const TX_POWER_CCK: usize = 0xa0;
const TX_POWER_HT: usize = 0xa6;
const BT_RCAL_RESULT: usize = 0x138;

/// Where the EEPROM keeps what depends on the channel.
struct Layout {
    /// In `NIC_CONF_0`: the amplifier for sending is in the chip.
    internal_pa: u16,
    /// In `NIC_CONF_1`: the one for receiving isn't.
    external_lna: u16,
    /// Which of [`LNA_GAIN`] counts.
    lna: usize,
    /// For each chain, how it sends: two bytes about measuring its power, its
    /// target power, then what to add for parts of the band.
    chains: [usize; 2],
    /// Which byte from there is to be added on this channel.
    delta: usize,
    target_power: usize,
    /// What the OFDM rates add to it, four bytes for two rates each.
    ofdm: usize,
    /// The same for VHT MCS 8 and 9. Only 5 GHz has them.
    vht: Option<usize>,
    /// What a width of 40 MHz adds to all rates, where the radio has it.
    wide: Option<usize>,
    rssi_offset: usize,
    high_gain: usize,
}

/// 2.4 GHz has six bytes for each chain. The fifth is for channels 6 to 10.
const CHANNEL_6: Layout = Layout {
    internal_pa: 1 << 8,
    external_lna: 1 << 2,
    lna: 0,
    chains: [0x56, 0x5c],
    delta: 4,
    target_power: 0xf7,
    ofdm: 0xa2,
    vht: None,
    wide: None,
    rssi_offset: 0x46,
    high_gain: 0xf9,
};

/// 5 GHz has five for each chain in each of six groups of channels: 44 is in
/// the second and 149 in the last, one in its upper and one in its lower part.
const CHANNEL_44: Layout = Layout {
    internal_pa: 1 << 9,
    external_lna: 1 << 3,
    lna: 1,
    chains: [0x62 + 5, 0x80 + 5],
    delta: 4,
    target_power: 0xf8,
    ofdm: 0xb2,
    vht: Some(0xbf),
    wide: Some(TX_POWER_BW40_5G),
    rssi_offset: 0x4a,
    high_gain: 0xfb,
};

const CHANNEL_149: Layout = Layout {
    lna: 3,
    chains: [0x62 + 25, 0x80 + 25],
    delta: 3,
    high_gain: 0xff,
    ..CHANNEL_44
};

fn layout(channel: Channel) -> &'static Layout {
    match channel {
        Channel(6) => &CHANNEL_6,
        Channel(44) => &CHANNEL_44,
        _ => &CHANNEL_149,
    }
}

impl Eeprom {
    fn word(&self, at: usize) -> u16 {
        u16::from_le_bytes([self.0[at], self.0[at + 1]])
    }

    pub fn external_pa(&self, channel: Channel) -> bool {
        self.word(NIC_CONF_0) & layout(channel).internal_pa == 0
    }

    pub fn external_lna(&self, channel: Channel) -> bool {
        self.word(NIC_CONF_1) & layout(channel).external_lna != 0
    }

    /// The chip measures the power it sends with, rather than going by its
    /// temperature.
    pub fn measures_power(&self) -> bool {
        let by_temperature = self.word(TX_POWER_EXT_PA_5G) & 1 << 15 != 0
            && self.word(NIC_CONF_1) & NIC_CONF_1_TEMP_TX_ALC != 0;
        !by_temperature && self.word(NIC_CONF_1) & NIC_CONF_1_TX_ALC_EN != 0
    }

    /// Which board it is, for the MCU.
    pub fn board(&self) -> u16 {
        u16::from_le_bytes([self.0[NIC_CONF_0 + 1], self.0[NIC_CONF_1]])
    }

    /// Whether the MCU is to calibrate the board's resistor.
    pub fn calibrates_resistor(&self) -> bool {
        self.0[BT_RCAL_RESULT] != 0xff
    }

    /// How far to pull the crystal, for `XO_CTRL5`. The register takes the
    /// low seven bits.
    pub fn crystal(&self) -> u32 {
        let offset = match self.0[XTAL_TRIM_2] {
            0xff => 0,
            v if v & 0x80 != 0 => -i32::from(v & 0x7f),
            v => i32::from(v),
        };
        let trim = [self.0[XTAL_TRIM_2 + 1], self.0[XTAL_TRIM_1]]
            .into_iter()
            .find(|&v| valid(v))
            .unwrap_or(0x14);
        (i32::from(trim & 0x7f) + offset) as u32
    }

    /// What `XO_CTRL7` gets, if anything.
    pub fn crystal_option(&self) -> Option<u32> {
        match self.word(NIC_CONF_2) >> 9 & 3 {
            0 => Some(0x5c1f_ee80),
            1 => Some(0x5c1f_eed0),
            _ => None,
        }
    }

    /// The gain of the amplifiers for receiving, a byte for each band.
    pub fn lna_gain(&self) -> [u8; 4] {
        let mut gain = LNA_GAIN.map(|at| self.0[at]);
        for i in [2, 3] {
            if !valid(gain[i]) {
                gain[i] = gain[1];
            }
        }
        gain
    }

    /// How each chain's gain differs from the usual.
    pub fn high_gain(&self, channel: Channel) -> [i32; 2] {
        match self.0[layout(channel).high_gain] {
            v if valid(v) => [sign_extend(v, 4), sign_extend(v >> 4, 4)],
            _ => [0; 2],
        }
    }

    /// What to add to each chain's signal strength as the chip reports it, to
    /// get dBm.
    pub fn rssi_correction(&self, channel: Channel) -> [i8; 2] {
        let layout = layout(channel);
        let lna = match self.lna_gain()[layout.lna] {
            0xff => 0,
            _ if self.external_lna(channel) => 0,
            v => sign_extend(v, 8),
        };
        [0, 1].map(|chain| (delta(self.0[layout.rssi_offset + chain]) - lna) as i8)
    }

    /// The power to send with on a channel: what the maker aimed at, but at
    /// most `max_dbm` from both chains together.
    pub fn tx_power(&self, channel: Channel, max_dbm: u8) -> TxPower {
        let layout = layout(channel);
        let chain = layout.chains.map(|at| {
            let target = i32::from(self.0[at + 2] as i8);
            (target, delta(self.0[at + layout.delta]))
        });
        let mut target = i32::from(self.0[layout.target_power]);
        if self.measures_power() || !valid(self.0[layout.target_power]) {
            target = i32::from(self.0[layout.chains[0] + 2]);
        }

        // In half decibels, for one chain of two.
        let limit = i32::from(max_dbm) * 2 - 6;
        let wide = layout.wide.map_or(0, |at| delta(self.0[at]));
        let mut rates = [0; 30];
        for (rates, power) in rates.chunks_mut(2).zip(self.rate_powers(layout)) {
            rates.fill(i32::from((power + target + wide) as i8).min(limit));
        }

        // The rate with the least power sets the chains' own, and the others
        // add to it.
        let mut base = rates.into_iter().filter(|&p| p != 0).min().unwrap_or(0);
        let mut chains = chain.map(|(of_chain, delta)| of_chain + delta + base - target);
        let least = chains[0].min(chains[1]);
        if least < 0 {
            base -= least;
            chains = chains.map(|p| p - least);
        } else if least > 0x2f {
            base -= least - 0x2f;
            chains = [0x2f; 2];
        }
        TxPower {
            chains: chains.map(|p| p as u32),
            rates: rates.map(|p| (p - base) as u8 & 0x3f),
        }
    }

    /// What the rates add to the target power, two at a time: CCK, OFDM, HT
    /// MCS 0 to 15, VHT MCS 8 and 9.
    fn rate_powers(&self, layout: &Layout) -> [i32; 15] {
        let mut powers = [0; 15];
        let places = [TX_POWER_CCK, TX_POWER_CCK + 1]
            .into_iter()
            .chain(layout.ofdm..layout.ofdm + 4)
            .chain(TX_POWER_HT..TX_POWER_HT + 8)
            .chain(layout.vht);
        for (power, at) in powers.iter_mut().zip(places) {
            *power = delta(self.0[at]);
        }
        powers
    }
}

/// How much power to send with, in half decibels.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TxPower {
    /// For each chain.
    pub chains: [u32; 2],
    /// What to add for each rate: CCK 1 to 11 Mbit/s, OFDM 6 to 54 Mbit/s, HT
    /// MCS 0 to 15, VHT MCS 8 and 9. Six bits, signed.
    rates: [u8; 30],
}

impl TxPower {
    /// The registers for the rates, with what goes in them.
    pub fn registers(&self) -> [(u32, u32); 8] {
        let cck = |i: usize| self.rates[i];
        let ofdm = |i: usize| self.rates[4 + i];
        let ht = |i: usize| self.rates[12 + i];
        let vht = |i: usize| self.rates[28 + i];
        [
            (TX_PWR_CFG_0, [cck(0), cck(2), ofdm(0), ofdm(2)]),
            (TX_PWR_CFG_1, [ofdm(4), ofdm(6), ht(0), ht(2)]),
            (TX_PWR_CFG_2, [ht(4), ht(6), ht(8), ht(10)]),
            (TX_PWR_CFG_3, [ht(12), ht(14), ht(0), ht(2)]),
            (TX_PWR_CFG_4, [ht(4), ht(6), 0, 0]),
            (TX_PWR_CFG_7, [ofdm(7), vht(0), ht(7), vht(1)]),
            (TX_PWR_CFG_8, [ht(14), 0, vht(0), vht(1)]),
            (TX_PWR_CFG_9, [ht(7), 0, vht(0), vht(1)]),
        ]
        .map(|(register, rates)| (register, u32::from_le_bytes(rates)))
    }
}

/// Whether a byte was ever written. A blank one is 0xff, or 0.
fn valid(v: u8) -> bool {
    v != 0 && v != 0xff
}

/// A number of `size` bits. The highest one is set when it's positive.
fn sign_extend(v: u8, size: u32) -> i32 {
    let sign = 1 << (size - 1);
    let magnitude = i32::from(v) & (sign - 1);
    if i32::from(v) & sign != 0 {
        magnitude
    } else {
        -magnitude
    }
}

/// A number of seven bits that only counts with the eighth set. A blank byte
/// is 0. The kernel takes one for +31.5 dB where it's about a chain's own
/// power, which would lift that over any limit.
fn delta(v: u8) -> i32 {
    if valid(v) && v & 0x80 != 0 {
        sign_extend(v, 7)
    } else {
        0
    }
}

impl<U: Usb> Chip<U> {
    pub fn read_eeprom(&mut self) -> Result<Eeprom, Error> {
        self.step = "reading the EEPROM";
        let mut eeprom = Eeprom([0; SIZE]);
        for (addr, word) in (EEPROM..).step_by(4).zip(eeprom.0.chunks_mut(4)) {
            word.copy_from_slice(&self.read(addr)?.to_le_bytes());
        }
        Ok(eeprom)
    }
}
