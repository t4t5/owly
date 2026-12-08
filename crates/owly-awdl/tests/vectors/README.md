# C-OWL frame vectors

Two AWDL action frames recorded from C-OWL. The tests that read them check that owly-awdl agrees with OWL on these frames: it decodes the TLVs OWL wrote, and a node takes their sender as a peer. They don't show agreement with Apple devices. Frames from those are in `tests/captures/`.

- `psf_owl.bin` (262 bytes): raw radiotap-stripped 802.11 AWDL Action frame (PSF) captured from C-OWL running on channel 6 (`02:00:00:00:01:00`, election metric 60, version `0x34`, country `X0`).
- `mif_owl.bin` (304 bytes): raw radiotap-stripped 802.11 AWDL Action frame (MIF) from the same C-OWL run (`02:00:00:00:01:00`, channel 6, election metric 60, version `0x34`, country `X0`), with the 24-byte ARPA hostname anonymized in-place to `x`s (`xxxxxxxxxxxxxxxxxxxxxxxx`) to preserve frame and TLV lengths.

These single-frame raw `.bin` vectors live under `crates/owly-awdl/tests/vectors/` rather than `tests/captures/` because `tests/captures/` is reserved for anonymized radiotap `.pcap` + `.toml` Apple session captures consumed by `crates/owly-radio/tests/replay.rs`.

## What's in them, and what isn't

Each file is one frame as OWL built it: the 24-byte 802.11 header, the AWDL action header and the TLVs, with no radiotap header and no FCS. The two were sent one after the other (802.11 sequence numbers 86 and 87).

- Addresses: the sender is `02:00:00:00:01:00`, a locally administered address, not the address of an adapter. The same address is the master in Sync Parameters, the master and sync addresses in both Election Parameters, and the AWDL address in Data Path State. The only other addresses are the broadcast destination and the AWDL BSSID.
- Host name: the MIF's ARPA TLV held the host name of the computer OWL ran on. Its 24 bytes are now `x`, as in `tests/captures/`, and the length is kept so the TLV and the frame are as long as they were. It is the only field that was replaced. The PSF carries no name.
- Times: the two transmit times in the action header are OWL's monotonic clock in microseconds, cut to 32 bits. They wrap every 72 minutes and give no date.
- Country `X0`, version 3.4 with device class 1 (macOS), the HT capabilities and the Data Path State flags are constants in OWL's source, the same for every OWL node.
- The Service Parameters TLV is all zeros, and there's no Service Response, Sync Tree or other TLV that could carry a name or another device's address.
