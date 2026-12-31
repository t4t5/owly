// SPDX-License-Identifier: BSD-3-Clause-Clear
//
// Copyright (C) 2016 Felix Fietkau <nbd@nbd.name>
// Copyright (C) 2018 Lorenzo Bianconi <lorenzo.bianconi83@gmail.com>
// Copyright (C) 2018 Stanislaw Gruszka <stf_xl@wp.pl>
//
// Ported from Linux v7.0, drivers/net/wireless/mediatek/mt76:
// mt76x2/usb_phy.c, mt76x2/phy.c, mt76x02_phy.c, mt76x02_phy.h, mt76x02_mac.c.

//! Tuning the radio. The kernel can go from channel to channel; this is its
//! first tuning after a start, for 20 MHz on 2.4 GHz and 40 MHz on 5 GHz.

use owly_awdl::Channel;

use crate::Error;
use crate::chip::Chip;
use crate::eeprom::Eeprom;
use crate::mcu::Calibration;
use crate::regs::*;
use crate::usb::Usb;

impl<U: Usb> Chip<U> {
    /// Tunes to `channel`, and sets the power to send with to at most
    /// `max_dbm`. The MAC has to be stopped, and is on for sending then.
    ///
    /// On 5 GHz it takes the 20 MHz above as well. owly announces that a node
    /// hears frames of 40 MHz, and an iPhone sends them there. Of those a
    /// radio 20 MHz wide only gets the last tries, at the lowest rates.
    pub fn set_channel(
        &mut self,
        eeprom: &Eeprom,
        channel: Channel,
        max_dbm: u8,
    ) -> Result<(), Error> {
        self.step = "loading the radio's settings";
        self.load_settings(eeprom.board())?;
        // Both chains, in and out.
        self.modify(agc(0), 1 << 4, 1 << 3)?;
        self.set(txbe(5), 3)?;

        self.step = "setting the power to send with";
        self.set_amplifier(eeprom, channel)?;
        self.set_tx_power(eeprom, channel, max_dbm)?;

        self.step = "setting the channel";
        let is_5ghz = is_5ghz(channel);
        let band = if is_5ghz {
            TX_BAND_CFG_5G
        } else {
            TX_BAND_CFG_2G
        };
        self.modify(
            TX_BAND_CFG,
            TX_BAND_CFG_5G | TX_BAND_CFG_2G | TX_BAND_CFG_UPPER_40M,
            band,
        )?;
        // The width, for each its own way, and which part is `channel`: the
        // lowest.
        let (core_width, agc_width) = if is_5ghz { (2, 3) } else { (0, 1) };
        self.set_field(core(1), CORE_R1_BW, core_width)?;
        let agc_width = agc_width << AGC_R0_BW.trailing_zeros();
        self.modify(agc(0), AGC_R0_BW | AGC_R0_CTRL_CHAN, agc_width)?;
        self.set_field(txbe(0), TXBE_R0_CTRL_CHAN, 0)?;
        self.set_field(EXT_CCA_CFG, bits(0, 12), 0x1e4)?;
        // For the MCU a wide channel has the number of its middle.
        let middle = if is_5ghz { channel.0 + 2 } else { channel.0 };
        self.switch_channel(middle, is_5ghz)?;
        self.init_gain(middle, u32::from_le_bytes(eeprom.lna_gain()))?;
        // LDPC, for receiving.
        self.set(rxo(13), 1 << 10)?;

        self.step = "calibrating the radio";
        if eeprom.calibrates_resistor() {
            self.calibrate(Calibration::R, 0)?;
        }
        self.calibrate(Calibration::RxDcOffset, middle.into())?;
        self.calibrate(Calibration::Rc, 0)?;
        self.write(agc(61), 0xff64_a4e2)?;
        self.write(agc(7), 0x0808_1010)?;
        self.write(agc(11), 0x0000_0404)?;
        self.write(agc(2), 0x0000_7070)?;
        self.write(TXOP_CTRL_CFG, 0x0400_1b3f)?;
        self.set(txo(4), 1 << 25)?;
        self.set(rxo(13), 1 << 8)?;
        if is_5ghz {
            self.calibrate(Calibration::Lc, 0)?;
        }
        self.calibrate(Calibration::TxLoft, is_5ghz.into())?;
        self.calibrate(Calibration::TxIq, is_5ghz.into())?;
        self.calibrate(Calibration::RxIqFi, is_5ghz.into())?;
        self.calibrate(Calibration::TempSensor, 0)?;
        self.calibrate(Calibration::TxShaping, 0)?;

        self.set_rx_gain(eeprom, channel)?;
        self.set(TX_LINK_CFG, TX_CFACK_EN)?;
        self.set(TXOP_HLDR_ET, TXOP_HLDR_TX40M_BLK_EN)?;
        // Sending, as the kernel has it on for the calibration below.
        self.set(MAC_SYS_CTRL, ENABLE_TX)?;
        self.set(TX_PIN_CFG, 0x0005_0f0f)?;

        if eeprom.measures_power() {
            // The kernel starts 4 dB low (-8 in half decibels, in six bits),
            // then has the MCU measure frames as they go out, once a second,
            // and correct this by what it finds. That isn't ported: it takes
            // the MCU 60 ms each time, and on a dongle here it ended up 0.5 to
            // 2.5 dB below the start, where a MacBook heard it 1 or 2 dB less.
            self.set_field(TX_ALC_CFG_1, TX_ALC_TEMP_COMP, 0x38)?;
            self.set_field(TX_ALC_CFG_2, TX_ALC_TEMP_COMP, 0x38)?;
            let external_pa = u32::from(eeprom.external_pa(channel));
            self.calibrate(Calibration::Tssi, external_pa << 8 | u32::from(is_5ghz))?;
        }
        Ok(())
    }

    /// Sets up the amplifiers for sending, in the chip or outside of it.
    fn set_amplifier(&self, eeprom: &Eeprom, channel: Channel) -> Result<(), Error> {
        let external_pa = eeprom.external_pa(channel);
        let (alc, adjust, mode) = match (is_5ghz(channel), external_pa) {
            (false, true) => (
                [0x3516_0a00, 0x3516_0a06],
                [0x0000_ec00, 0x0000_ec00],
                [0x0100_55ff, 0x0055_0055],
            ),
            (false, false) => (
                [0x3516_0a00, 0x3516_0a06],
                [0xf400_0200, 0xfa00_0200],
                [0x0100_55ff, 0x0055_0055],
            ),
            (true, true) => (
                [0x2f0f_0400, 0x2f0f_0476],
                [0x0400_0000, 0x0400_0000],
                [0x0000_ffff, 0x00ff_00ff],
            ),
            (true, false) => (
                [0x1b0f_0400, 0x1b0f_0476],
                [0x0000_0000, 0x0000_0000],
                [0x0000_ffff, 0x00ff_00ff],
            ),
        };
        let (gain, alc_4) = match (is_5ghz(channel), external_pa) {
            (false, true) => ([0x3c3c_023c, 0x3c3c_023c], 0x0000_1818),
            (true, true) => ([0x363c_023c, 0x363c_023c], 0x0000_1818),
            (false, false) => ([0x0f3c_3c3c, 0x0f3c_3c3c], 0x0000_0606),
            (true, false) => ([0x383c_023c, 0x2428_2e28], 0x0000_0000),
        };
        self.write(TX_ALC_CFG_2, alc[0])?;
        self.write(TX_ALC_CFG_3, alc[1])?;
        self.write(RF_PA_MODE_ADJ0, adjust[0])?;
        self.write(RF_PA_MODE_ADJ1, adjust[1])?;
        self.write(BB_PA_MODE_CFG0, mode[0])?;
        self.write(BB_PA_MODE_CFG1, mode[1])?;
        self.write(RF_PA_MODE_CFG0, mode[0])?;
        self.write(RF_PA_MODE_CFG1, mode[1])?;
        self.write(TX0_RF_GAIN_CORR, gain[0])?;
        self.write(TX1_RF_GAIN_CORR, gain[1])?;
        self.write(TX_ALC_CFG_4, alc_4)?;

        // How long the chip gives them to come up. The first of these goes by
        // the width, too.
        let delays = match (is_5ghz(channel), external_pa) {
            (false, true) => [0x0010_1101, 0x0001_1414],
            (true, true) => [0x000b_0c01, 0x0001_1414],
            (false, false) => [0x0010_1001, 0x0002_1414],
            (true, false) => [0x000b_0b01, 0x0002_1414],
        };
        self.write(TX_SW_CFG0, delays[0])?;
        self.write(TX_SW_CFG1, delays[1])?;
        self.set_field(XIFS_TIME_CFG, OFDM_SIFS, 15)
    }

    fn set_tx_power(&self, eeprom: &Eeprom, channel: Channel, max_dbm: u8) -> Result<(), Error> {
        let power = eeprom.tx_power(channel, max_dbm);
        self.set_field(TX_ALC_CFG_0, TX_ALC_CFG_0_CH_INIT_0, power.chains[0])?;
        self.set_field(TX_ALC_CFG_0, TX_ALC_CFG_0_CH_INIT_1, power.chains[1])?;
        for (register, value) in power.registers() {
            self.write(register, value)?;
        }
        Ok(())
    }

    /// Sets the gain for receiving: what the MCU came up with, adapted to the
    /// board, then lowered as the kernel lowers it a second after tuning.
    ///
    /// The kernel then follows the noise, once a second, and on a quiet
    /// channel goes back up. This stays: AWDL's peers are close by.
    fn set_rx_gain(&self, eeprom: &Eeprom, channel: Channel) -> Result<(), Error> {
        let board = eeprom.high_gain(channel);
        let mut gain = [0; 2];
        for (i, high) in (0..).zip(board) {
            self.add(agc(4 + i), AGC_LNA_HIGH_GAIN, -(high / 2))?;
            gain[i as usize] = self.add(agc(8 + i), AGC_GAIN, high)?;
        }

        self.write(rxo(14), 0x0056_0423)?;
        self.write(rxo(18), 0xf000_a991)?;
        let is_5ghz = is_5ghz(channel);
        self.write(agc(35), if is_5ghz { 0x1111_1116 } else { 0x1111_1516 })?;
        self.write(agc(37), 0x2121_262c)?;
        let external_lna = eeprom.external_lna(channel);
        let (settings, less) = match (external_lna, is_5ghz) {
            (true, false) => (0x0f36_00f8, 10),
            (true, true) => (0x1836_00f8, 10),
            (false, false) => (0x1836_00f8, 14),
            (false, true) => (0x1e42_00f8, 14),
        };
        for (i, gain) in (0..).zip(gain) {
            let gain = gain.wrapping_sub(less) << AGC_GAIN.trailing_zeros() & AGC_GAIN;
            self.write(agc(8 + i), settings | gain)?;
        }
        Ok(())
    }

    /// Adds to the field `mask` covers. Returns what's in it then.
    fn add(&self, addr: u32, mask: u32, by: i32) -> Result<u32, Error> {
        let value = self.read(addr)?;
        let field = (value & mask) >> mask.trailing_zeros();
        let field = field.wrapping_add_signed(by) << mask.trailing_zeros() & mask;
        self.write(addr, value & !mask | field)?;
        Ok(field >> mask.trailing_zeros())
    }
}

fn is_5ghz(channel: Channel) -> bool {
    channel.0 > 14
}
