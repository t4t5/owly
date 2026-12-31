//! Prints the AWDL action frames a dongle hears, to see whether it works:
//!
//! ```sh
//! cargo run -p owly-mt7612u --example listen -- FIRMWARE_DIRECTORY [CHANNEL]
//! ```
//!
//! The directory holds `mt7662_rom_patch.bin` and `mt7662.bin`, decompressed.

use std::error::Error;
use std::path::PathBuf;
use std::pin::pin;

use nusb::MaybeFuture;
use owly_awdl::driver::Air;
use owly_awdl::frame::{self, Received};
use owly_awdl::{Channel, MacAddr};
use owly_mt7612u::{Firmware, Mt7612u, Options, find};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let directory = PathBuf::from(args.next().ok_or("which directory has the firmware?")?);
    let channel = Channel(args.next().as_deref().unwrap_or("149").parse()?);

    let firmware = Firmware::parse(
        &std::fs::read(directory.join("mt7662_rom_patch.bin"))?,
        &std::fs::read(directory.join("mt7662.bin"))?,
    )?;
    let device = find()?.first().ok_or("no dongle found")?.open().wait()?;
    // Locally administered, and nobody's.
    let options = Options::new(channel, MacAddr([0x02, 0, 0, 0, 0, 0x01]));
    let mut radio = Mt7612u::open(device, &firmware, &options)?;
    println!("listening on channel {}", channel.0);
    // Ending here drops the radio, which stops the chip.
    let mut quit = pin!(tokio::signal::ctrl_c());
    loop {
        let heard = tokio::select! {
            heard = radio.recv() => heard?,
            _ = &mut quit => return Ok(()),
        };
        if let Ok(Received::Action {
            header, subtype, ..
        }) = frame::parse(&heard.bytes)
        {
            let kind = match subtype {
                frame::subtype::PSF => "PSF",
                frame::subtype::MIF => "MIF",
                _ => "action frame",
            };
            let rssi = heard.rssi.map_or("?".into(), |rssi| rssi.to_string());
            println!("{} {rssi} dBm {kind}", header.src);
        }
    }
}
