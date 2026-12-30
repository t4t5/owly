use std::{fmt, io};

use nusb::transfer::TransferError;
use owly_awdl::{Channel, MacAddr};

/// Why the dongle can't be used, didn't start, or stopped.
///
/// The variants that name a step come from [`Mt7612u::open`]: the step says
/// how far the start got.
///
/// [`Mt7612u::open`]: crate::Mt7612u::open
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Error {
    /// A firmware file isn't what it should be: the wrong one, cut short, or
    /// still compressed.
    Firmware(&'static str),
    /// Not one of AWDL's social channels (AWDL-11), the only ones this driver
    /// knows a legal transmit power for.
    Channel(Channel),
    /// Not an address a station can have: all zeros, or a group address.
    Address(MacAddr),
    /// Another device, or a revision of the chip this driver doesn't know.
    /// Holds its version register, if it got as far as reading it.
    Chip(Option<u32>),
    /// The operating system refused the device. [`nusb::Error::kind`] tells a
    /// missing permission from a device another program holds.
    Usb {
        step: &'static str,
        source: nusb::Error,
    },
    /// A USB transfer failed while the chip started.
    Start {
        step: &'static str,
        source: TransferError,
    },
    /// The chip didn't do what the step asks for in time.
    TimedOut { step: &'static str },
    /// The dongle was unplugged while it ran.
    Unplugged,
    /// While the dongle ran, transfers for `what`, receiving or sending,
    /// kept failing. [`TransferError::Disconnected`] means that somebody else
    /// took the dongle, which Linux lets them, or that the system slept. Then
    /// opening it again helps.
    Failed {
        what: &'static str,
        source: TransferError,
    },
    /// The dongle is there, but takes no more frames to send.
    Stuck,
}

/// What to do about a chip that doesn't start. Neither closing the device nor
/// a USB reset brings one back that hangs.
const REPLUG: &str = "unplugging the dongle and plugging it in again usually helps";

/// What else to say about a failed transfer, if anything.
fn advice(source: TransferError, otherwise: &str) -> &str {
    // ENOMEM. The limit is for the transfers of all devices together.
    let linux = cfg!(any(target_os = "linux", target_os = "android"));
    if linux && source == TransferError::Unknown(12) {
        "; the memory for USB transfers is used up, see usbcore's usbfs_memory_mb"
    } else {
        otherwise
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Firmware(why) => write!(f, "bad MT7612U firmware: {why}"),
            Error::Channel(Channel(n)) => {
                write!(f, "channel {n} isn't one of AWDL's: 6, 44 or 149")
            }
            Error::Address(addr) => write!(f, "{addr} isn't an address a station can have"),
            Error::Chip(None) => f.write_str("the USB device isn't an MT7612U"),
            Error::Chip(Some(version)) => {
                write!(f, "not an MT7612U this driver knows: version {version:08x}")
            }
            Error::Usb { step, source } => write!(f, "MT7612U: {step}: {source}"),
            Error::Start { step, source } => {
                write!(f, "the MT7612U didn't start: {step}: {source}")?;
                f.write_str(advice(*source, &format!("; {REPLUG}")))
            }
            Error::TimedOut { step } => {
                write!(f, "the MT7612U didn't start: {step}: timed out; {REPLUG}")
            }
            Error::Unplugged => f.write_str("the MT7612U was unplugged"),
            Error::Failed { what, source } => {
                write!(f, "the MT7612U stopped {what}: {source}")?;
                f.write_str(advice(*source, ""))
            }
            Error::Stuck => write!(f, "the MT7612U takes no more frames to send; {REPLUG}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Usb { source, .. } => Some(source),
            Error::Start { source, .. } | Error::Failed { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl From<Error> for io::Error {
    fn from(e: Error) -> io::Error {
        let kind = match &e {
            Error::Firmware(_) => io::ErrorKind::InvalidData,
            Error::Channel(_) | Error::Address(_) => io::ErrorKind::InvalidInput,
            Error::Chip(_) => io::ErrorKind::Unsupported,
            Error::Usb { source, .. } => io::Error::from(source.clone()).kind(),
            Error::Start {
                source: TransferError::Disconnected,
                ..
            }
            | Error::Unplugged => io::ErrorKind::NotConnected,
            Error::TimedOut { .. } => io::ErrorKind::TimedOut,
            Error::Start { .. } | Error::Failed { .. } | Error::Stuck => io::ErrorKind::Other,
        };
        io::Error::new(kind, e)
    }
}
