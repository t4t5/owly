// SPDX-License-Identifier: BSD-3-Clause-Clear
//
// Copyright (C) 2016 Felix Fietkau <nbd@nbd.name>
// Copyright (C) 2018 Lorenzo Bianconi <lorenzo.bianconi83@gmail.com>
//
// Ported from Linux v7.0, drivers/net/wireless/mediatek/mt76: mt76x2/usb_mcu.c,
// mt76x2/mcu.c, mt76x2/mcu.h, mt76x02_usb_mcu.c, mt76x02_mcu.c, mt76x02_mcu.h,
// mt76x02_dma.h.

//! The chip's microcontroller: its firmware, and the commands it takes.

use std::time::Duration;

use nusb::transfer::{Buffer, ControlType};

use crate::Error;
use crate::chip::{Chip, ms};
use crate::packet::transfer;
use crate::regs::*;
use crate::usb::{Pipe, Usb};

/// The chip's firmware. linux-firmware ships it as `mediatek/mt7662.bin` and
/// `mediatek/mt7662_rom_patch.bin`, the files the Linux driver loads.
/// Distributions install them compressed in `/lib/firmware`.
#[derive(Clone)]
pub struct Firmware {
    rom_patch: Vec<u8>,
    /// Instructions and data, for one memory each.
    ilm: Vec<u8>,
    dlm: Vec<u8>,
}

const ROM_PATCH_HEADER: usize = 30;
const FIRMWARE_HEADER: usize = 32;

impl Firmware {
    /// Checks the two files, `mt7662_rom_patch.bin` and `mt7662.bin`, as they
    /// are once decompressed.
    pub fn parse(rom_patch: &[u8], firmware: &[u8]) -> Result<Firmware, Error> {
        for file in [rom_patch, firmware] {
            // zstd and xz, as distributions compress them.
            if file.starts_with(b"\x28\xb5\x2f\xfd") || file.starts_with(b"\xfd7zXZ") {
                return Err(Error::Firmware("a file is still compressed"));
            }
        }
        // The kernel only checks the length. The platform's name after the
        // build time tells the patch from the other file.
        if rom_patch.len() <= ROM_PATCH_HEADER || &rom_patch[16..20] != b"ALPS" {
            return Err(Error::Firmware("not a ROM patch"));
        }
        let Some((header, image)) = firmware.split_at_checked(FIRMWARE_HEADER) else {
            return Err(Error::Firmware("the firmware is cut short"));
        };
        let length = |at: usize| u32::from_le_bytes(header[at..at + 4].try_into().unwrap());
        let (ilm, dlm) = (length(0), length(4));
        if u64::from(ilm) + u64::from(dlm) != image.len() as u64 {
            return Err(Error::Firmware(
                "the firmware's length isn't what its header says",
            ));
        }
        let (ilm, dlm) = image.split_at(ilm as usize);
        Ok(Firmware {
            rom_patch: rom_patch[ROM_PATCH_HEADER..].to_vec(),
            ilm: ilm.to_vec(),
            dlm: dlm.to_vec(),
        })
    }
}

/// Where each part goes, and how much of it at once.
const ROM_PATCH_ADDR: u32 = 0x9_0000;
const ILM_ADDR: u32 = 0x8_0000;
const DLM_ADDR: u32 = 0x11_0800;
const ROM_PATCH_PIECE: usize = 2048 - 8;
const FIRMWARE_PIECE: usize = 0x3900 - 8;

/// The chip's modes.
const RESET: u16 = 0x01;
const RUN: u16 = 0x12;

/// Commands, and what they're given.
const FUN_SET_OP: u8 = 1;
const Q_SELECT: u32 = 1;
const LOAD_CR: u8 = 2;
const RF_BBP_CR: u8 = 2;
const INIT_GAIN_OP: u8 = 3;
const POWER_SAVING_OP: u8 = 20;
const RADIO_ON: u32 = 0x31;
const SWITCH_CHANNEL_OP: u8 = 30;
const CALIBRATION_OP: u8 = 31;

/// What the MCU can calibrate.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Calibration {
    R = 1,
    TempSensor = 2,
    RxDcOffset = 3,
    Rc = 4,
    Lc = 6,
    TxLoft = 7,
    TxIq = 8,
    Tssi = 9,
    RxIqFi = 12,
    TxShaping = 15,
}

/// The port of the frame engine that leads to the MCU, and the kind of
/// message it takes there.
const TO_MCU: u32 = 1 << 30 | 2 << 27;

/// How long the MCU may take over a command, and to take it.
const ANSWER_TIME: Duration = ms(1500);
const COMMAND_TIME: Duration = ms(500);
const UPLOAD_TIME: Duration = ms(1000);

impl<U: Usb> Chip<U> {
    /// Loads and starts the firmware, over whatever ran before.
    pub fn load_firmware(&mut self, firmware: &Firmware) -> Result<(), Error> {
        let bulk = RX_BULK_EN | TX_BULK_EN | 0x20 & RX_BULK_AGG_TOUT;

        self.step = "uploading the ROM patch";
        self.write(USB_U3DMA_CFG, bulk)?;
        self.device_mode(ControlType::Vendor, RESET, &[])?;
        self.usb.sleep(ms(5));
        self.prepare_upload()?;
        self.upload(&firmware.rom_patch, ROM_PATCH_ADDR, ROM_PATCH_PIECE)?;

        self.step = "applying the ROM patch";
        let enable = [
            0x6f, 0xfc, 0x08, 0x01, 0x20, 0x04, 0x00, 0x00, 0x00, 0x09, 0x00,
        ];
        self.device_mode(ControlType::Class, RUN, &enable)?;
        let reset = [0x6f, 0xfc, 0x05, 0x01, 0x07, 0x01, 0x00, 0x04];
        self.device_mode(ControlType::Class, RUN, &reset)?;
        self.usb.sleep(ms(20));
        self.wait_for(MCU_CLOCK_CTL, runs, ms(10), ms(100))?;

        self.step = "uploading the firmware";
        self.device_mode(ControlType::Vendor, RESET, &[])?;
        self.usb.sleep(ms(5));
        self.write(USB_U3DMA_CFG, bulk)?;
        self.prepare_upload()?;
        self.upload(&firmware.ilm, ILM_ADDR, FIRMWARE_PIECE)?;
        self.upload(&firmware.dlm, DLM_ADDR, FIRMWARE_PIECE)?;

        self.step = "starting the firmware";
        self.device_mode(ControlType::Vendor, RUN, &[])?;
        self.wait_for(MCU_COM_REG0, runs, ms(10), ms(100))?;
        self.set(MCU_COM_REG0, 1 << 1)?;
        // The frame engine passes commands on from here.
        self.write(FCE_PSE_CTRL, 1)
    }

    fn prepare_upload(&self) -> Result<(), Error> {
        self.write(FCE_PSE_CTRL, 1)?;
        self.write(TX_CPU_FROM_FCE_BASE_PTR, 0x40_0230)?;
        self.write(TX_CPU_FROM_FCE_MAX_COUNT, 1)?;
        self.write(FCE_PDMA_GLOBAL_CONF, 0x44)?;
        self.write(FCE_SKIP_FS, 3)
    }

    fn upload(&mut self, image: &[u8], addr: u32, piece: usize) -> Result<(), Error> {
        for (i, bytes) in image.chunks(piece).enumerate() {
            self.write_fce(FCE_DMA_ADDR, addr + (i * piece) as u32)?;
            let len = bytes.len().next_multiple_of(4) as u32;
            self.write_fce(FCE_DMA_LEN, len << 16)?;
            self.send(transfer(TO_MCU, &[bytes]), UPLOAD_TIME)?;
            let index = self.read(TX_CPU_FROM_FCE_CPU_DESC_IDX)?;
            self.write(TX_CPU_FROM_FCE_CPU_DESC_IDX, index.wrapping_add(1))?;
            self.usb.sleep(ms(5));
        }
        Ok(())
    }

    /// Turns the radio on. The MCU answers neither command.
    pub fn radio_on(&mut self) -> Result<(), Error> {
        self.step = "turning the radio on";
        self.command(0, FUN_SET_OP, words(Q_SELECT, 1))?;
        self.command(0, POWER_SAVING_OP, words(RADIO_ON, 0))
    }

    /// Loads the radio's settings for the board, which `board` tells apart.
    pub fn load_settings(&mut self, board: u16) -> Result<(), Error> {
        self.ask(
            LOAD_CR,
            words(u32::from(RF_BBP_CR), 1 << 31 | u32::from(board)),
        )
    }

    /// Tunes to a channel with both chains, 20 MHz or, if it's `wide`, 40 MHz
    /// with `channel` in its middle. As the kernel does: once without the byte
    /// for the part of it that comes first, and once with it.
    pub fn switch_channel(&mut self, channel: u8, wide: bool) -> Result<(), Error> {
        let wide = u32::from(wide);
        let channel = wide << 16 | u32::from(channel);
        self.ask(SWITCH_CHANNEL_OP, words(channel, 0x0202))?;
        self.usb.sleep(ms(5));
        let first = 0xe0 + wide;
        self.ask(SWITCH_CHANNEL_OP, words(channel, first << 16 | 0x0202))
    }

    pub fn init_gain(&mut self, channel: u8, gain: u32) -> Result<(), Error> {
        self.ask(INIT_GAIN_OP, words(1 << 31 | u32::from(channel), gain))
    }

    pub fn calibrate(&mut self, what: Calibration, parameter: u32) -> Result<(), Error> {
        self.ask(CALIBRATION_OP, words(what as u32, parameter))
    }

    /// Gives the MCU a command and waits until it says it's done.
    fn ask(&mut self, command: u8, payload: [u8; 8]) -> Result<(), Error> {
        // 0 is for commands without an answer.
        self.seq = self.seq % 15 + 1;
        // One that is there before the command was for whoever used the chip
        // last.
        while self.answer(Duration::ZERO)?.is_some() {}
        self.command(self.seq, command, payload)?;

        let until = self.usb.now() + ANSWER_TIME.min(self.left());
        // Its number, and that it's about a command that is done. The kernel
        // takes any answer once enough others came.
        let expected = u32::from(self.seq) << 16;
        while let Some(answer) = self.answer(until.saturating_duration_since(self.usb.now()))? {
            if answer & 0x00ff_0000 == expected {
                return Ok(());
            }
            tracing::debug!("the MT7612U answered {answer:08x} to command {}", self.seq);
        }
        Err(Error::TimedOut { step: self.step })
    }

    /// The first word of the MCU's next answer, if one comes within `limit`.
    pub fn answer(&mut self, limit: Duration) -> Result<Option<u32>, Error> {
        if self.answers.pending() == 0 {
            self.answers.submit(Buffer::new(1024));
        }
        let Some(answer) = self.answers.wait_next_complete(limit) else {
            return Ok(None);
        };
        answer.status.map_err(|e| self.failed(e))?;
        let word = answer.buffer.first_chunk().copied();
        Ok(Some(u32::from_le_bytes(word.unwrap_or([0xff; 4]))))
    }

    fn command(&mut self, seq: u8, command: u8, payload: [u8; 8]) -> Result<(), Error> {
        let kind = TO_MCU | u32::from(command) << 20 | u32::from(seq) << 16;
        self.send(transfer(kind, &[&payload]), COMMAND_TIME)
    }

    fn send(&mut self, message: Vec<u8>, limit: Duration) -> Result<(), Error> {
        self.commands.submit(message.into());
        match self.commands.wait_next_complete(limit.min(self.left())) {
            Some(sent) => sent.status.map_err(|e| self.failed(e)),
            None => Err(Error::TimedOut { step: self.step }),
        }
    }
}

fn words(a: u32, b: u32) -> [u8; 8] {
    (u64::from(b) << 32 | u64::from(a)).to_le_bytes()
}

/// Bit 0 says so, of the ROM patch and of the firmware in a register each.
fn runs(status: u32) -> bool {
    status & 1 != 0
}
