# C-OWL frame vectors

- `psf_owl.bin` (262 bytes): raw radiotap-stripped 802.11 AWDL Action frame (PSF) captured from C-OWL running on channel 6 (`02:00:00:00:01:00`, election metric 60, version `0x34`, country `X0`).
- `mif_owl.bin` (304 bytes): raw radiotap-stripped 802.11 AWDL Action frame (MIF) from the same C-OWL run (`02:00:00:00:01:00`, channel 6, election metric 60, version `0x34`, country `X0`), with the 24-byte ARPA hostname anonymized in-place to `x`s (`xxxxxxxxxxxxxxxxxxxxxxxx`) to preserve frame and TLV lengths.

These single-frame raw `.bin` vectors live under `crates/owly-awdl/tests/vectors/` rather than `tests/captures/` because `tests/captures/` is reserved for anonymized radiotap `.pcap` + `.toml` Apple session captures consumed by `crates/owly-radio/tests/replay.rs`.
