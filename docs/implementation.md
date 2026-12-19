# Implementation notes

What Owly does where [the spec](SPEC.md) leaves a choice, and what it does to work with Apple devices from radios and an OS that AirDrop wasn't built for. None of it is part of the protocol: another implementation can choose differently and still conform.

Requirements here have IDs with the prefix `OWLY` and follow the spec's conventions (§0.1). Tests cite them the same way, and `cargo xtask coverage` reads them along with the spec's.

## Choices

- **Receiver port (MDNS-1):** Owly's receiver listens on TCP `8771`, the port omdrop's firewall rule opens on `awdl0`, and publishes it in SRV. The sender's probe under DISC-5 goes to `8770`, the port Apple devices listen on.
- **TXT flags (MDNS-5):** `0x089`. DVZip isn't advertised, so Apple senders upload gzip.
- **Decline (ASK-2):** a declined or timed-out `/Ask` gets `403`, then the connection is closed.
- **AWDL values:** Owly announces AWDL version 3.4; HT capability info `0x11ce`, A-MPDU parameters `0x1b` and RX MCS mask `0xff` (one stream); and Data Path State flags `0x8f24`, with country code `X0\0`, its master channel in the social channel map, its AWDL address and 2 bytes of extended flags.
- **A-MSDU (AWDL-14):** at most 16 subframes are unpacked from a frame, and a frame with more is dropped.
- **Identity (§7):** `owly-airdrop` doesn't implement Contacts Only. On Omarchy, omdrop-core does, with an identity extracted from the user's Mac by `seemoo-lab/airdrop-keychain-extractor`, since Linux has no way to get one of its own. `omdrop-plugin/docs/identity-contract.md` says how it's stored and presented.

## Radio placement

A Linux Wi-Fi card can't hop channels the way an Apple device does, so `owly-radio` runs AWDL in one of two placements:

- **Shared:** the radio stays on the access point's channel and advertises only the slots where a peer's sequence names that channel (AWDL-12). Multicast goes in AWDL's multicast slots, where the peer is on that channel.
- **Fixed:** the radio stays on one channel and advertises it in every slot. A peer visits it for a slot or two in sixteen, so multicast goes in any slot, with the 3 TU guard (AWDL-16).

Accepting Block Ack (AWDL-15) only helps where the hardware answers A-MPDUs itself: `rx_ampdu` in `crates/owly-radio/drivers.toml` says which cards do.

## Workarounds

**OWLY-1** (receiver, SHOULD) Owly's radio carries the AirDrop receiver's records in the Service Response TLV (MDNS-2) only for as long as it hears the receiver announce them: `owly-awdl` reads them from the host's own mDNS responses, and drops each at its TTL or 15 s after its last announcement, whichever comes first. So the receiver announces in bursts all the same (MDNS-7), which also reach peers that don't read the TLV. The burst depends on the placement, so the radio layer chooses it, and it SHOULD be:

| Placement | Copies | Apart | Pause between bursts |
|---|---|---|---|
| Shared | 3 | 50 ms | 3 s |
| Fixed | 64 | 16.4 ms (16 TU, one AW, for a whole 16-slot period) | 3 s |

**OWLY-2** (SHOULD) A node SHOULD send each valid peer an ICMPv6 echo request, link-local to link-local, every 3 s, which makes Apple peers learn its neighbor entry. Its replies need not reach the IP stack.

- **Finding a receiving iPhone (DISC-5):** an iPhone's mDNS doesn't reach a Linux node's `awdl0`, so Owly's sender also tries `/Discover` at each AWDL peer while it advertises over BLE, and keeps trying until the phone wakes. `owly browse` does the same when owlyd has the radio up.
- **Records in action frames (MDNS-2):** By default, `owly-awdl` carries only AirDrop records, at most six. It learns records from the host's multicast and unicast mDNS responses. Each record expires separately. A goodbye withdraws it immediately. An SRV replacement whose target cannot be encoded as one label under `.local` (including the root `.`) withdraws the old endpoint. A TXT larger than 255 bytes replaces any old value without being carried.
- **Optional AirPlay discovery (open question 11):** Applications running a separate receiver can set `owly_awdl::Config::advertise_airplay` to carry the host's `_airplay._tcp.local` and `_raop._tcp.local` records too. Refresh each before its TTL or 120 seconds, whichever comes first. Only a live AirPlay SRV with a nonzero port sets the experimental sink bit. All services should use the same `.local` target because ARPA names only one host. AirDrop takes priority. In this mode the node carries up to nine records including at most three TXTs, reserving room for one AirDrop receiver.
- **Frame budget:** The complete encoded MIF must fit the radio’s `max_frame`. When space is tight, the node omits non-AirDrop records first, starting with the largest TXT. Both kinds of action frame describe only the selected records. Omitted records can return while still live if space opens up.
- **Early SYNs (AWDL-18):** `owly-awdl` hands packets to the kernel's IP stack, whose SYN-ACK would wait on neighbor discovery, which AWDL doesn't carry. So it holds the SYN until the peer's neighbor entry exists.
- **MAC address (AWDL-2):** if udev or NetworkManager rewrites `awdl0`'s MAC address, peers connect to an address the interface doesn't have. `owly-radio` pins it for the session.
- **Firewall (NET-4):** host firewalls must let TCP `8771` in from `fe80::/10` on `awdl0`. `owly-radio`'s probe warns when ufw is on, `omdrop firewall install` adds the rule, and the NixOS module opens the port.
- **Unflagged FCS:** some drivers, such as ath12k on the Qualcomm WCN7850, append the FCS to captured frames without setting radiotap's FCS flag, so every frame ends in four bytes that don't parse. When the flag is missing, `owly-radio` strips the last four bytes if they are the CRC-32 of the rest.

## Testing

- Fuzzing and robustness tools are never pointed at Apple devices we don't own. Current iOS and macOS `sharingd` hits a `fatalError` on an unknown HTTP path (HTTP-6), and has crashed on deeply nested XML plists and malformed HTTP framing. That takes down AirDrop, AirPlay, Handoff, Universal Clipboard and Continuity Camera on the target until `launchd` restarts it.
- [conformance.md](conformance.md) lists the conformance tests, and [open-questions.md](open-questions.md) what still needs a capture.
