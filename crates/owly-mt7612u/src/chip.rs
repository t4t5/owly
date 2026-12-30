// SPDX-License-Identifier: BSD-3-Clause-Clear
//
// Copyright (C) 2018 Lorenzo Bianconi <lorenzo.bianconi83@gmail.com>
// Copyright (C) 2016 Felix Fietkau <nbd@nbd.name>
//
// Ported from Linux v7.0, drivers/net/wireless/mediatek/mt76: usb.c, util.c,
// mt76.h, mt76x2/usb.c.

//! The dongles that have the chip, and access to its registers over USB.

use std::time::{Duration, Instant};

use nusb::descriptors::TransferType;
use nusb::transfer::{ControlIn, ControlOut, ControlType, Direction, Recipient, TransferError};

use crate::Error;
use crate::regs::{CFG, EEPROM};
use crate::usb::Usb;

/// The dongles with this chip, as the kernel's driver has them, by vendor and
/// product.
#[cfg(not(target_os = "android"))]
pub(crate) const DONGLES: [(u16, u16); 14] = [
    (0x0b05, 0x1833), // Asus USB-AC54
    (0x0b05, 0x17eb), // Asus USB-AC55
    (0x0b05, 0x180b), // Asus USB-N53 B1
    (0x0e8d, 0x7612), // Alfa AWUS036ACM, Aukey USBAC1200
    (0x057c, 0x8503), // Avm FRITZ!WLAN AC860
    (0x7392, 0xb711), // Edimax EW 7722 UAC
    (0x0471, 0x2126), // LiteOn WN4516R
    (0x0471, 0x7600), // LiteOn WN4519R
    (0x2c4e, 0x0103), // Mercury UD13
    (0x0846, 0x9014), // Netgear WNDA3100v3
    (0x0846, 0x9053), // Netgear A6210
    (0x045e, 0x02e6), // Xbox One Wireless Adapter
    (0x045e, 0x02fe), // Xbox One Wireless Adapter
    (0x2357, 0x0137), // TP-Link TL-WDN6200
];

/// The dongle has one interface.
pub(crate) const INTERFACE: u8 = 0;

/// The addresses of the endpoints in [`Pipes`](crate::usb::Pipes), in its order. The chip has two
/// bulk endpoints in and six out, and their place among the descriptors says
/// what each is for.
pub(crate) fn endpoints(device: &nusb::Device) -> Option<[u8; 5]> {
    let configuration = device.active_configuration().ok()?;
    let interface = configuration
        .interface_alt_settings()
        .find(|i| i.interface_number() == INTERFACE)?;
    let bulk = |direction| -> Vec<u8> {
        interface
            .endpoints()
            .filter(|e| e.transfer_type() == TransferType::Bulk && e.direction() == direction)
            .map(|e| e.address())
            .collect()
    };
    match (
        bulk(Direction::In).as_slice(),
        bulk(Direction::Out).as_slice(),
    ) {
        (&[rx, answers], &[commands, best_effort, _, _, voice, _]) => {
            Some([rx, answers, commands, best_effort, voice])
        }
        _ => None,
    }
}

/// The chip's requests on the control endpoint.
mod request {
    pub const DEV_MODE: u8 = 0x01;
    pub const MULTI_WRITE: u8 = 0x06;
    pub const MULTI_READ: u8 = 0x07;
    pub const READ_EEPROM: u8 = 0x09;
    pub const WRITE_FCE: u8 = 0x42;
    pub const WRITE_CFG: u8 = 0x46;
    pub const READ_CFG: u8 = 0x47;
}

/// How often a request is made before it counts as failed, for how long it's
/// waited for, and the pause between two tries.
const TRIES: u32 = 10;
const TIMEOUT: Duration = ms(300);
const PAUSE: Duration = ms(5);

pub(crate) const fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

pub(crate) const fn us(n: u64) -> Duration {
    Duration::from_micros(n)
}

/// The chip while it's being set up, or stopped.
pub(crate) struct Chip<U: Usb> {
    pub usb: U,
    /// The MCU's endpoints.
    pub commands: U::Out,
    pub answers: U::In,
    /// The number of the last command that wants an answer.
    pub seq: u8,
    /// What's being done, for the error should it fail.
    pub step: &'static str,
    /// When all of it has to be done. No wait goes on past this.
    pub deadline: Instant,
}

impl<U: Usb> Chip<U> {
    pub fn read(&self, addr: u32) -> Result<u32, Error> {
        let request = match addr & (CFG | EEPROM) {
            0 => request::MULTI_READ,
            CFG => request::READ_CFG,
            _ => request::READ_EEPROM,
        };
        let addr = addr & !(CFG | EEPROM);
        self.retry(|timeout| {
            let bytes = self.usb.control_in(
                ControlIn {
                    control_type: ControlType::Vendor,
                    recipient: Recipient::Device,
                    request,
                    value: (addr >> 16) as u16,
                    index: addr as u16,
                    length: 4,
                },
                timeout,
            )?;
            let bytes = bytes.try_into().map_err(|_| TransferError::Fault)?;
            Ok(u32::from_le_bytes(bytes))
        })
    }

    pub fn write(&self, addr: u32, value: u32) -> Result<(), Error> {
        let request = match addr & CFG {
            0 => request::MULTI_WRITE,
            _ => request::WRITE_CFG,
        };
        let addr = addr & !CFG;
        let (high, low) = ((addr >> 16) as u16, addr as u16);
        self.control(
            ControlType::Vendor,
            request,
            high,
            low,
            &value.to_le_bytes(),
        )
    }

    /// Writes a register of the frame engine, which takes the firmware: each
    /// half goes in a request's value.
    pub fn write_fce(&self, addr: u32, value: u32) -> Result<(), Error> {
        for (addr, half) in [(addr, value), (addr + 2, value >> 16)] {
            let (value, index) = (half as u16, addr as u16);
            self.control(ControlType::Vendor, request::WRITE_FCE, value, index, &[])?;
        }
        Ok(())
    }

    /// Writes zeros to `N` bytes of the chip's memory in one request, so at
    /// most the 64 its control endpoint takes at once.
    pub fn zero<const N: usize>(&self, addr: u32) -> Result<(), Error> {
        let (vendor, index) = (ControlType::Vendor, addr as u16);
        self.control(vendor, request::MULTI_WRITE, 0, index, &[0; N])
    }

    /// Asks for one of the chip's modes: a reset, or running what was
    /// uploaded.
    pub fn device_mode(
        &self,
        control_type: ControlType,
        mode: u16,
        data: &[u8],
    ) -> Result<(), Error> {
        self.control(control_type, request::DEV_MODE, mode, 0, data)
    }

    /// Changes the bits in `mask` to those in `value`.
    pub fn modify(&self, addr: u32, mask: u32, value: u32) -> Result<(), Error> {
        self.write(addr, self.read(addr)? & !mask | value)
    }

    pub fn set(&self, addr: u32, bits: u32) -> Result<(), Error> {
        self.modify(addr, 0, bits)
    }

    pub fn clear(&self, addr: u32, bits: u32) -> Result<(), Error> {
        self.modify(addr, bits, 0)
    }

    /// Sets the field `mask` covers. A value too large for it loses its high
    /// bits.
    pub fn set_field(&self, addr: u32, mask: u32, value: u32) -> Result<(), Error> {
        self.modify(addr, mask, value << mask.trailing_zeros() & mask)
    }

    /// Reads a register until it's `done`, for at most `limit`, and says
    /// whether it was.
    pub fn poll(
        &self,
        addr: u32,
        mut done: impl FnMut(u32) -> bool,
        every: Duration,
        limit: Duration,
    ) -> Result<bool, Error> {
        let until = self.usb.now() + limit;
        loop {
            if done(self.read(addr)?) {
                return Ok(true);
            }
            if self.usb.now() >= until {
                return Ok(false);
            }
            self.usb.sleep(every);
        }
    }

    /// The same for a register the start can't go on without.
    pub fn wait_for(
        &self,
        addr: u32,
        done: impl Fn(u32) -> bool,
        every: Duration,
        limit: Duration,
    ) -> Result<(), Error> {
        match self.poll(addr, done, every, limit)? {
            true => Ok(()),
            false => Err(Error::TimedOut { step: self.step }),
        }
    }

    /// The time left for everything.
    pub fn left(&self) -> Duration {
        self.deadline.saturating_duration_since(self.usb.now())
    }

    /// The error for a step that failed this way.
    pub fn failed(&self, source: TransferError) -> Error {
        let step = self.step;
        match source {
            TransferError::Cancelled => Error::TimedOut { step },
            source => Error::Start { step, source },
        }
    }

    fn control(
        &self,
        control_type: ControlType,
        request: u8,
        value: u16,
        index: u16,
        data: &[u8],
    ) -> Result<(), Error> {
        self.retry(|timeout| {
            self.usb.control_out(
                ControlOut {
                    control_type,
                    recipient: Recipient::Device,
                    request,
                    value,
                    index,
                    data,
                },
                timeout,
            )
        })
    }

    fn retry<T>(&self, request: impl Fn(Duration) -> Result<T, TransferError>) -> Result<T, Error> {
        let mut failure = TransferError::Cancelled;
        for _ in 0..TRIES {
            let left = self.left();
            // macOS counts whole milliseconds, and takes 0 for no limit.
            if left < ms(1) {
                break;
            }
            match request(left.min(TIMEOUT)) {
                Ok(done) => return Ok(done),
                // The dongle is gone, or was just pulled.
                Err(e @ (TransferError::Disconnected | TransferError::Fault)) => {
                    return Err(self.failed(e));
                }
                Err(e) => failure = e,
            }
            self.usb.sleep(PAUSE);
        }
        Err(self.failed(failure))
    }
}
