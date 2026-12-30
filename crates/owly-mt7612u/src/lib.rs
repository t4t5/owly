//! A userspace USB driver for the MediaTek MT7612U, the Wi-Fi chip in dongles
//! like the Alfa AWUS036ACM, as a radio for [`owly_awdl::driver`].

#![forbid(unsafe_code)]
// The radio on top, which uses all this, comes with the next commit.
#![allow(dead_code)]

mod chip;
mod eeprom;
mod error;
mod init;
mod mcu;
mod packet;
mod phy;
mod regs;
mod usb;

pub use error::Error;
pub use mcu::Firmware;
