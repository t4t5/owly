// SPDX-License-Identifier: BSD-3-Clause-Clear
//
// Copyright (C) 2016 Felix Fietkau <nbd@nbd.name>
// Copyright (C) 2018 Lorenzo Bianconi <lorenzo.bianconi83@gmail.com>
// Copyright (C) 2018 Stanislaw Gruszka <stf_xl@wp.pl>
//
// Ported from Linux v7.0, drivers/net/wireless/mediatek/mt76: mt76x02_mac.c,
// mt76x02_mac.h, mt76x02_dma.h, mt76x02_usb_core.c, mt76x02_util.c, usb.c,
// mac80211.c, mt76.h.

//! What goes over the bulk endpoints: a frame with the chip's descriptor
//! before it, in both directions.

use owly_awdl::TxRate;
use owly_awdl::driver::Received;
use owly_awdl::frame::Frame;

/// In the word before a frame to send: it's an 802.11 frame, its descriptor
/// says how to encrypt it (not at all), and its endpoint's queue is where it
/// goes.
const INFO_80211: u32 = 1 << 19;
const INFO_WIV: u32 = 1 << 24;
const INFO_QUEUE: u32 = 2 << 25;

/// Rates, in both descriptors: the modulation, short guard interval, and
/// which of the modulation's rates.
const RATE_OFDM: u16 = 1 << 13;
const RATE_HT: u16 = 2 << 13;
const RATE_SGI: u16 = 1 << 9;
/// The OFDM rates in the chip's order, in units of 500 kbit/s.
const OFDM: [u8; 8] = [12, 18, 24, 36, 48, 72, 96, 108];

/// The longest frame the MAC takes, as `MAX_LEN_CFG` is set.
const MAX_FRAME: usize = 0xf00;

/// How long the air is taken after a frame, in us: by its ACK, which comes
/// 16 us later and takes 44 us at 6 Mbit/s, the slowest answer to our rates.
const ACK_TIME: u16 = 60;

/// What a transfer to the chip looks like, whatever is in it: a word with its
/// `kind` and length, its `parts` with zeros up to a multiple of four bytes,
/// and four more zeros.
pub(crate) fn transfer(kind: u32, parts: &[&[u8]]) -> Vec<u8> {
    let len: usize = parts.iter().map(|part| part.len()).sum();
    let len = len.next_multiple_of(4);
    let mut transfer = Vec::with_capacity(4 + len + 4);
    transfer.extend_from_slice(&(kind | len as u32).to_le_bytes());
    for part in parts {
        transfer.extend_from_slice(part);
    }
    transfer.resize(4 + len + 4, 0);
    transfer
}

/// The transfer that has the chip send a frame. `None` when it can't.
///
/// The frame goes out as the kernel sends one injected through a monitor
/// interface: at its rate, with an ACK unless it says not to or goes to a
/// group. What the chip does without one is the same for all frames
/// (`TX_RETRY_CFG`): it repeats them, and falls back to lower rates.
pub(crate) fn transmission(frame: &Frame) -> Option<Vec<u8>> {
    let rate = match frame.rate {
        TxRate::Legacy(rate) => RATE_OFDM | OFDM.iter().position(|&r| r == rate)? as u16,
        TxRate::Ht { mcs, sgi } if mcs < 16 => {
            RATE_HT | if sgi { RATE_SGI } else { 0 } | u16::from(mcs)
        }
        TxRate::Ht { .. } => return None,
    };
    let bytes = &frame.bytes;
    if bytes.len() > MAX_FRAME {
        return None;
    }
    let (header, body) = bytes.split_at_checked(header_len(bytes)?)?;

    // The header's second field. Linux fills it in for any driver, whatever
    // it was, so frames come without. One with `no_ack` needs it as well: we
    // don't wait for its ACK, but the receiver sends one.
    let to_group = frame.to.is_multicast();
    let duration = if to_group { 0 } else { ACK_TIME };

    let mut descriptor = [0; 20];
    descriptor[2..4].copy_from_slice(&rate.to_le_bytes());
    descriptor[4] = u8::from(!frame.no_ack && !to_group);
    // For no station the chip knows of. The kernel has the number of its
    // interface here, which the chip doesn't know either.
    descriptor[5] = 0xff;
    descriptor[6..8].copy_from_slice(&(bytes.len() as u16).to_le_bytes());
    // Both chains.
    descriptor[17] = 0x13;
    // The last byte would number the frame for the chip's report on what became
    // of it. The kernel does that for frames that want an ACK, but nobody reads
    // the reports here.

    // The chip wants the body at a multiple of four bytes.
    let pad = &[0; 2][..header.len() % 4];
    Some(transfer(
        INFO_80211 | INFO_WIV | INFO_QUEUE,
        &[
            &descriptor,
            &header[..2],
            &duration.to_le_bytes(),
            &header[4..],
            pad,
            body,
        ],
    ))
}

/// What the descriptor of a received frame says about it.
const RX_CRC_ERROR: u32 = 1 << 8;
const RX_HAS_RSSI: u32 = 1 << 13;
const RX_PADDED: u32 = 1 << 14;
const RX_AMPDU: u32 = 1 << 15;

/// The frame in a transfer from the chip, if it's whole. `rssi_correction` is
/// what to add to the signal strength of each chain.
///
/// The kernel also hands on broken frames, marked as such, and has a signal
/// strength for each part of an A-MPDU, whether or not the chip measured one.
pub(crate) fn receive(transfer: &[u8], rssi_correction: [i8; 2]) -> Option<Received> {
    // A length, the descriptor, the frame, and four bytes nobody needs.
    let len = usize::from(u16::from_le_bytes(*transfer.first_chunk()?));
    if len % 4 != 0 {
        return None;
    }
    let (descriptor, frame) = transfer.get(4..4 + len)?.split_first_chunk::<32>()?;
    let word = |at: usize| u32::from_le_bytes([0, 1, 2, 3].map(|i| descriptor[at + i]));
    let info = word(0);
    if info & RX_CRC_ERROR != 0 {
        return None;
    }

    let len = (word(4) >> 16 & 0x3fff) as usize;
    let mut bytes;
    if info & RX_PADDED != 0 {
        // As the chip wants it for sending.
        let header = header_len(frame)?;
        bytes = frame.get(..header)?.to_vec();
        bytes.extend_from_slice(frame.get(header + 2..len + 2)?);
    } else {
        bytes = frame.get(..len)?.to_vec();
    }

    // Of an A-MPDU only the last frame has it.
    let has_rssi = info & RX_AMPDU == 0 || info & RX_HAS_RSSI != 0;
    let chain = |i: usize| (descriptor[12 + i] as i8).wrapping_add(rssi_correction[i]);
    Some(Received {
        bytes,
        rssi: if has_rssi {
            signal([chain(0), chain(1)])
        } else {
            None
        },
    })
}

/// One signal strength for two chains: the stronger one's, and up to 3 dB
/// more the closer the other is. One above 0 dBm isn't to be believed.
fn signal(chains: [i8; 2]) -> Option<i8> {
    let mut signal = i8::MIN;
    for chain in chains {
        if chain > 0 {
            continue;
        }
        let more = match signal.abs_diff(chain) {
            0 => 3,
            1..=2 => 2,
            3..=6 => 1,
            _ => 0,
        };
        signal = signal.max(chain) + more;
    }
    (signal != i8::MIN).then_some(signal)
}

/// How long the MAC header of a management or data frame is. AWDL has no other
/// frames.
fn header_len(frame: &[u8]) -> Option<usize> {
    let &[kind, flags, ..] = frame else {
        return None;
    };
    let ht_control = if flags & 1 << 7 != 0 { 4 } else { 0 };
    match kind >> 2 & 3 {
        0 => Some(24 + ht_control),
        2 => {
            let fourth_address = if flags & 3 == 3 { 6 } else { 0 };
            let qos = if kind & 1 << 7 != 0 {
                2 + ht_control
            } else {
                0
            };
            Some(24 + fourth_address + qos)
        }
        _ => None,
    }
}
