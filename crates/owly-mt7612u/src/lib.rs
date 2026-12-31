//! A userspace USB driver for the MediaTek MT7612U, the Wi-Fi chip in dongles
//! like the Alfa AWUS036ACM, as a radio for [`owly_awdl::driver`].
//!
//! [`Mt7612u`] is an [`Air`]: it keeps the chip on one of AWDL's social
//! channels (AWDL-11), sends the node's frames and hands over those of its
//! peers. It needs neither a kernel driver for the chip nor root. It has been
//! run on Linux, Windows, macOS and Android.
//!
//! It's a port of what AWDL needs of the Linux driver, mt76x2u. That one
//! should hear further: on a quiet channel it raises the gain for receiving.
//! How far this one is heard depends on [`Options::max_power_dbm`], whose
//! default is low on channel 149.
//!
//! The node on top has the channel to itself ([`Presence::Fixed`], AWDL-12).
//! Two of its settings make it several times as fast, and neither is on by
//! default: the chip acknowledges A-MPDUs on its own, so the node may take
//! Block Ack sessions ([`Config::accept_addba`], AWDL-15), and MCS 4 did best
//! for sending to iPhones under the kernel's driver. owly-radio's
//! `drivers.toml` has the measurements.
//!
//! [`Presence::Fixed`]: owly_awdl::Presence::Fixed
//! [`Config::accept_addba`]: owly_awdl::Config::accept_addba
//!
//! # Firmware
//!
//! The chip has to be given its firmware at every start. The files are
//! MediaTek's and not in this crate: [linux-firmware] has them as
//! `mediatek/mt7662_rom_patch.bin` and `mediatek/mt7662.bin`, and so do
//! distributions, compressed, in `/lib/firmware`. [`Firmware::parse`] takes
//! what's in them.
//!
//! [linux-firmware]: https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git
//!
//! # The dongle on Linux
//!
//! The kernel's driver takes the dongle when it's plugged in.
//! [`Mt7612u::open`] takes it away, and the network interface goes with it.
//! It doesn't come back by itself, because the kernel's driver may hang on a
//! chip that has run already: unplug the dongle and plug it in again.
//!
//! The user needs write access to the USB device. A udev rule gives it to
//! whoever is logged in, for example in `/etc/udev/rules.d/70-mt7612u.rules`:
//!
//! ```text
//! SUBSYSTEM=="usb", ATTR{idVendor}=="0e8d", ATTR{idProduct}=="7612", TAG+="uaccess"
//! ```
//!
//! What other systems ask for is in [nusb's documentation](nusb#platform-support).
//!
//! # The dongle on Android
//!
//! An app asks the system's `UsbManager` for the dongle, and
//! [`nusb::Device::from_fd`] takes a copy of its connection's file descriptor.
//!
//! A phone's own port may not do for the dongle. Plugged straight into a
//! Solana Seeker it started once or twice, and then its transfers failed as
//! long as the radio was on. Behind a powered hub none did.
//!
//! # Example
//!
//! ```no_run
//! use nusb::MaybeFuture;
//! use owly_awdl::driver::{Netif, Running, spawn};
//! use owly_awdl::{Channel, Config, MacAddr, Presence, RadioConstraints, TxRate};
//! use owly_mt7612u::{Firmware, Mt7612u, Options, find};
//!
//! /// Runs a node on the first dongle, with `netif` for its packets.
//! fn start(netif: impl Netif + Send + 'static) -> Result<Running, Box<dyn std::error::Error>> {
//!     let firmware = Firmware::parse(
//!         &std::fs::read("mt7662_rom_patch.bin")?,
//!         &std::fs::read("mt7662.bin")?,
//!     )?;
//!     let device = find()?.first().ok_or("no dongle")?.open().wait()?;
//!     let addr: MacAddr = "02:00:00:00:00:01".parse()?;
//!     let options = Options::new(Channel(149), addr);
//!
//!     let radio = RadioConstraints {
//!         channel: options.channel,
//!         presence: Presence::Fixed,
//!     };
//!     let mut config = Config::new(addr, "owly", radio);
//!     config.accept_addba = true;
//!     config.rate = TxRate::Ht { mcs: 4, sgi: false };
//!     let (peers, _) = tokio::sync::watch::channel(Vec::new());
//!     let open = move || Ok((Mt7612u::open(device, &firmware, &options)?, netif));
//!     Ok(spawn(config, open, peers)?)
//! }
//! ```

#![forbid(unsafe_code)]

use std::io;

use owly_awdl::driver::{Air, Received};
use owly_awdl::frame::Frame;
use owly_awdl::{Channel, MacAddr};

mod chip;
mod eeprom;
mod error;
mod init;
mod mcu;
mod packet;
mod phy;
mod radio;
mod regs;
#[cfg(test)]
mod sim;
#[cfg(test)]
mod tests;
mod usb;

pub use error::Error;
pub use mcu::Firmware;

use radio::Radio;
use usb::Dongle;

/// The attached dongles this driver knows.
///
/// Android has no such list for an app: there a dongle comes as a file
/// descriptor from the system's USB manager, and [`nusb::Device::from_fd`]
/// makes a device of it.
#[cfg(not(target_os = "android"))]
pub fn find() -> Result<Vec<nusb::DeviceInfo>, Error> {
    use nusb::MaybeFuture;

    let devices = nusb::list_devices().wait().map_err(|source| Error::Usb {
        step: "listing USB devices",
        source,
    })?;
    Ok(devices
        .filter(|d| chip::DONGLES.contains(&(d.vendor_id(), d.product_id())))
        .collect())
}

/// How the radio is to run.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Options {
    /// The channel to stay on, one of AWDL's social channels: 6, 44 or 149.
    /// On 44 and 149 the radio hears the 20 MHz above as well: owly-awdl
    /// announces that a node takes 40 MHz, and iPhones then use it. It sends
    /// 20 MHz wide itself.
    pub channel: Channel,
    /// The node's address (AWDL-2). The chip acknowledges what is sent to it.
    pub addr: MacAddr,
    /// The most power to send with, in dBm, from both antennas together and
    /// not counting what they add. The chip uses less where its board isn't
    /// made for as much. With a board that has it measure its power, it can be
    /// 1 or 2 dB more: the kernel's driver keeps correcting that, which this
    /// one doesn't.
    ///
    /// The default suits a client in the US, the EU and Japan alike, with two
    /// exceptions no power changes: channel 149 isn't open to Wi-Fi in Japan,
    /// and channel 44 is only for indoors in the EU. It's 15 dBm, but only 9
    /// on channel 149, where the EU has a stricter limit.
    ///
    /// Where more is allowed, set more. Apple's devices drop a peer that they
    /// hear at less than about -65 dBm for 13 seconds, also in the middle of
    /// an upload, which then fails. A MacBook that heard 20 dBm at -54 heard
    /// 9 dBm at -63 to -66.
    pub max_power_dbm: u8,
}

impl Options {
    /// Options with a limit on the power that is right for the channel.
    pub fn new(channel: Channel, addr: MacAddr) -> Options {
        // The strictest limit on what leaves the antennas, less 5 dB for
        // what those of a dongle add.
        //
        // - Channel 6: 20 dBm in the EU and Japan. The US has 1 W before an
        //   antenna of up to 6 dBi, 47 CFR 15.247(b)(3).
        // - Channel 44: 20 dBm in Japan, 23 dBm in the EU. The US has 250 mW
        //   before the antenna for clients, 47 CFR 15.407(a)(1)(iv).
        // - Channel 149: 14 dBm in the EU. The US has 1 W before the antenna,
        //   47 CFR 15.407(a)(3)(i).
        //
        // For the EU (Germany, France and Italy) and Japan this goes by
        // wireless-regdb 2026.05.30, as Linux does.
        let limit = if channel == Channel(149) { 14 } else { 20 };
        Options {
            channel,
            addr,
            max_power_dbm: limit - 5,
        }
    }

    fn check(&self) -> Result<(), Error> {
        if !Channel::SOCIAL.contains(&self.channel) {
            return Err(Error::Channel(self.channel));
        }
        if self.addr.is_multicast() || self.addr == MacAddr([0; 6]) {
            return Err(Error::Address(self.addr));
        }
        Ok(())
    }
}

/// A dongle that's running.
///
/// Dropping it stops the chip. A program that is killed doesn't get to that,
/// and its chip goes on acknowledging frames until it's opened again or
/// unplugged.
///
/// The longest frame it sends has 3840 bytes ([`Config::max_frame`]). It drops
/// longer ones.
///
/// When [`Air::recv`] fails, that's for good. The [`io::Error`] has an
/// [`Error`] in it, which says whether the dongle was unplugged. It needs a
/// tokio runtime with a timer, as [`owly_awdl::driver::spawn`] has.
///
/// [`Config::max_frame`]: owly_awdl::Config::max_frame
pub struct Mt7612u(Radio<Dongle>);

impl Mt7612u {
    /// Takes the dongle from the kernel's driver, loads the firmware and tunes
    /// to the channel. It blocks for about a second, and for up to six with a
    /// dongle that doesn't start.
    ///
    /// Drop an `Mt7612u` before opening its dongle again, on another channel
    /// for example. On Linux a new one can take the dongle from it, as from
    /// another program, but if both have clones of the same `device`, the old
    /// one's end is the new one's too.
    pub fn open(
        device: nusb::Device,
        firmware: &Firmware,
        options: &Options,
    ) -> Result<Mt7612u, Error> {
        options.check()?;
        let (usb, pipes) = Dongle::claim(&device)?;
        Radio::start(usb, pipes, firmware, options).map(Mt7612u)
    }
}

impl Air for Mt7612u {
    async fn recv(&mut self) -> io::Result<Received> {
        Ok(self.0.recv().await?)
    }

    fn send(&mut self, frame: Frame) -> Result<(), Frame> {
        self.0.send(frame)
    }
}
