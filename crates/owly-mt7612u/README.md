# owly-mt7612u

A userspace USB driver for the MediaTek MT7612U, the Wi-Fi chip in dongles like the Alfa AWUS036ACM, as a radio for [owly-awdl](https://crates.io/crates/owly-awdl). With it a node runs without the kernel's driver and without root. It's part of [Owly](https://github.com/t4t5/owly), which runs AirDrop on ordinary Linux Wi-Fi cards.

- `Mt7612u::open` takes an opened [nusb](https://crates.io/crates/nusb) device, starts the chip and tunes it to one of AWDL's social channels, 6, 44 or 149. On 5 GHz it hears 40 MHz, the most owly-awdl says a node can take. The result is an `owly_awdl::driver::Air`.
- `Options` says which channel, with which address, and how much power to send with at most. The default limit suits the US, the EU and Japan. Where a channel may be used is for the caller to know: 149 isn't open to Wi-Fi in Japan.
- `find` lists the attached dongles. On Android, pass the file descriptor from the system's USB manager to `nusb::Device::from_fd` instead.
- `Firmware::parse` takes the chip's two firmware files. They're MediaTek's and not in the crate: [linux-firmware](https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git) has them as `mediatek/mt7662_rom_patch.bin` and `mediatek/mt7662.bin`.

On Linux it takes the dongle from the kernel's driver. Unplug the dongle and plug it in again to give it back. A user can open it without root if a udev rule says so, for example in `/etc/udev/rules.d/70-mt7612u.rules`:

```text
SUBSYSTEM=="usb", ATTR{idVendor}=="0e8d", ATTR{idProduct}=="7612", TAG+="uaccess"
```

`cargo run -p owly-mt7612u --example listen -- FIRMWARE_DIRECTORY` prints the AWDL frames a dongle hears.

## Status

Tested with two `0e8d:7612` dongles and an iPhone 15 Pro Max on iOS 27.2.1. The phone sent files to it on channel 149 on Linux and macOS 27, and on channel 6 on Linux. On Windows 11 it sent files to the phone on 149. On Android 16, on a Solana Seeker, it received files from a MacBook and sent some to another dongle, on 149. Not tried yet: a phone on 44, and the other dongles `find` lists.

On 0.x until Owly 1.0: the API can change between minor versions.

## License

MIT AND BSD-3-Clause-Clear. The files with a BSD-3-Clause-Clear header are ported from the Linux driver mt76, whose license and copyright notices are in `LICENSE-BSD-3-Clause-Clear`. The rest is MIT.
