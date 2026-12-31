//! Puts the frames of a peer's Block Ack session back in order (OWLY-3).

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::{Ipv6Packet, Time};

/// How long a frame waits for the ones before it. In recordings of an iPhone
/// a missing one came again within 5 ms, or after the phone had been away from
/// the channel for a quarter of a second, which is too long to wait. mac80211
/// waits 100 ms.
pub(crate) const PATIENCE_US: u64 = 20_000;
/// Sequence numbers have 12 bits.
const NUMBERS: u16 = 0x1000;
/// One this far ahead or more is behind.
const HALF: usize = 0x800;

/// One session: a peer's frames with one TID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reorder {
    /// The sequence number to hand on next.
    next: u16,
    /// How many sequence numbers from there on the peer may use.
    window: usize,
    /// Which of the 64 numbers before `next` have come, the last in bit 0.
    came: u64,
    /// The number after one from too far back, which a peer that has begun to
    /// count anew sends next.
    anew: Option<u16>,
    /// What came early, from `next` on, each frame as the packets in it and
    /// when it came. The first is a gap.
    early: VecDeque<Option<(Vec<Ipv6Packet>, Time)>>,
}

/// What became of a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Taken {
    /// Handed on, along with those that waited for it.
    HandedOn,
    /// Waits for the ones before it.
    Early,
    /// Dropped: it has come before.
    Again,
}

impl Reorder {
    /// A session as it was agreed: the first sequence number in it, and the
    /// size of its window, up to 64.
    pub fn new(start: u16, window: u16) -> Reorder {
        Reorder {
            next: start % NUMBERS,
            window: window.min(64).into(),
            came: 0,
            anew: None,
            early: VecDeque::new(),
        }
    }

    /// Takes a frame, and adds the packets whose turn it is to `out`.
    pub fn receive(
        &mut self,
        seq: u16,
        packets: Vec<Ipv6Packet>,
        now: Time,
        out: &mut Vec<Ipv6Packet>,
    ) -> Taken {
        let ahead = self.ahead(seq);
        if ahead >= HALF {
            let back = usize::from(NUMBERS) - ahead;
            if back <= self.window {
                let bit = 1 << (back - 1);
                if self.came & bit != 0 {
                    return Taken::Again;
                }
                // The rest went on without it, or it's from before the
                // session. TCP can still use it.
                self.came |= bit;
                out.extend(packets);
                return Taken::HandedOn;
            }
            // Further back than a peer can repeat a frame. It has begun to
            // count anew if the next number follows. A single one may be
            // stray, or somebody else's.
            if self.anew != Some(seq) {
                self.anew = Some((seq + 1) % NUMBERS);
                out.extend(packets);
                return Taken::HandedOn;
            }
            self.end(out);
            self.next = seq;
            self.came = 1;
        }
        self.anew = None;
        // A frame past the window becomes the last one in it.
        self.advance((self.ahead(seq) + 1).saturating_sub(self.window), out);
        let place = self.ahead(seq);
        if self.early.len() <= place {
            self.early.resize(place + 1, None);
        }
        if self.early[place].is_some() {
            return Taken::Again;
        }
        self.early[place] = Some((packets, now));
        self.advance(0, out);
        if place == 0 {
            Taken::HandedOn
        } else {
            Taken::Early
        }
    }

    /// The peer won't send anything before `start` again.
    pub fn skip_to(&mut self, start: u16, out: &mut Vec<Ipv6Packet>) {
        let ahead = self.ahead(start);
        if ahead < HALF {
            self.advance(ahead, out);
        }
    }

    /// Hands on what has waited long enough, whatever is missing before it.
    /// Returns whether anything had.
    pub fn expire(&mut self, now: Time, out: &mut Vec<Ipv6Packet>) -> bool {
        let late =
            |f: &Option<(_, Time)>| matches!(f, Some((_, at)) if now.since(*at) >= PATIENCE_US);
        let Some(last) = self.early.iter().rposition(late) else {
            return false;
        };
        self.advance(last + 1, out);
        true
    }

    /// Hands on all that waits, since the session is over.
    pub fn end(&mut self, out: &mut Vec<Ipv6Packet>) {
        self.advance(self.early.len(), out);
    }

    /// When to call [`Reorder::expire`], if anything waits.
    pub fn due(&self) -> Option<Time> {
        let came = self.early.iter().flatten().map(|(_, at)| *at).min()?;
        Some(came.plus(PATIENCE_US))
    }

    /// How many sequence numbers `seq` is ahead of the next one, up to 4095
    /// for the one before it.
    fn ahead(&self, seq: u16) -> usize {
        (seq.wrapping_sub(self.next) % NUMBERS).into()
    }

    /// Moves on by `count` sequence numbers, and by those after them that
    /// are there.
    fn advance(&mut self, count: usize, out: &mut Vec<Ipv6Packet>) {
        let mut left = count;
        while left > 0 || matches!(self.early.front(), Some(Some(_))) {
            self.came <<= 1;
            if let Some(Some((packets, _))) = self.early.pop_front() {
                out.extend(packets);
                self.came |= 1;
            }
            self.next = (self.next + 1) % NUMBERS;
            left = left.saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;
    use crate::MacAddr;

    const T: Time = Time(5_000_000);

    /// A frame's packets: one, that carries a number.
    fn packets(n: u16) -> Vec<Ipv6Packet> {
        vec![Ipv6Packet {
            dst: MacAddr([2, 0, 0, 0, 0, 1]),
            src: MacAddr([2, 0, 0, 0, 0, 2]),
            data: n.to_be_bytes().to_vec(),
        }]
    }

    fn numbers(out: &mut Vec<Ipv6Packet>) -> Vec<u16> {
        out.drain(..)
            .map(|p| u16::from_be_bytes([p.data[0], p.data[1]]))
            .collect()
    }

    /// The frame with sequence number `seq` comes, a microsecond after the
    /// start for each.
    fn take(r: &mut Reorder, seq: u16) -> (Taken, Vec<u16>) {
        let mut out = Vec::new();
        let taken = r.receive(seq, packets(seq), T.plus(seq.into()), &mut out);
        (taken, numbers(&mut out))
    }

    // spec: OWLY-3
    #[test]
    fn what_comes_after_a_gap_waits_for_it() {
        let mut r = Reorder::new(100, 64);
        assert_eq!(take(&mut r, 100), (Taken::HandedOn, vec![100]));
        assert_eq!(take(&mut r, 102), (Taken::Early, vec![]));
        assert_eq!(take(&mut r, 105), (Taken::Early, vec![]));
        assert_eq!(take(&mut r, 103), (Taken::Early, vec![]));
        assert_eq!(take(&mut r, 101), (Taken::HandedOn, vec![101, 102, 103]));
        assert_eq!(take(&mut r, 104), (Taken::HandedOn, vec![104, 105]));
        assert_eq!(r.due(), None);
        // And what comes again is dropped, handed on or not.
        assert_eq!(take(&mut r, 105), (Taken::Again, vec![]));
        assert_eq!(take(&mut r, 107), (Taken::Early, vec![]));
        assert_eq!(take(&mut r, 107), (Taken::Again, vec![]));
        assert_eq!(take(&mut r, 106), (Taken::HandedOn, vec![106, 107]));
    }

    // spec: OWLY-3
    #[test]
    fn a_frame_past_the_window_moves_it() {
        let mut r = Reorder::new(0, 4);
        assert_eq!(take(&mut r, 1), (Taken::Early, vec![]));
        assert_eq!(take(&mut r, 3), (Taken::Early, vec![]));
        // The window is now 1 to 4, which are there but for 2.
        assert_eq!(take(&mut r, 4), (Taken::Early, vec![1]));
        assert_eq!(take(&mut r, 2), (Taken::HandedOn, vec![2, 3, 4]));
        // Far past it, all that waited goes on.
        assert_eq!(take(&mut r, 6), (Taken::Early, vec![]));
        assert_eq!(take(&mut r, 1000), (Taken::Early, vec![6]));
        assert_eq!(take(&mut r, 997), (Taken::HandedOn, vec![997]));
    }

    // spec: OWLY-3
    #[test]
    fn a_frame_that_was_given_up_on_still_goes_on() {
        let mut r = Reorder::new(100, 64);
        let mut out = Vec::new();
        for seq in [101, 103] {
            take(&mut r, seq);
        }
        assert!(r.expire(T.plus(PATIENCE_US + 103), &mut out));
        assert_eq!(numbers(&mut out), [101, 103]);
        assert_eq!(take(&mut r, 102), (Taken::HandedOn, vec![102]));
        assert_eq!(take(&mut r, 104), (Taken::HandedOn, vec![104]));
        assert_eq!(take(&mut r, 100), (Taken::HandedOn, vec![100]));
        for seq in 100..105 {
            assert_eq!(take(&mut r, seq), (Taken::Again, vec![]));
        }
        // The window moved on without 106, and a request without 200.
        take(&mut r, 105);
        assert_eq!(take(&mut r, 106 + 64), (Taken::Early, vec![]));
        assert_eq!(take(&mut r, 106), (Taken::HandedOn, vec![106]));
        r.skip_to(201, &mut out);
        assert_eq!(numbers(&mut out), [170]);
        assert_eq!(take(&mut r, 200), (Taken::HandedOn, vec![200]));
    }

    /// Anybody can send a frame in the peer's name. It may take the place of
    /// one, but not of more.
    #[test]
    fn a_forged_number_costs_one_frame_at_most() {
        for forged in [0, 20, 101, 163, 164, 227, 1000, 2147, 2148, 4000] {
            let mut r = Reorder::new(0, 64);
            for seq in 0..100 {
                take(&mut r, seq);
            }
            let mut out = Vec::new();
            r.receive(forged, vec![], T, &mut out);
            for seq in 100..400 {
                r.receive(seq, packets(seq), T, &mut out);
            }
            r.end(&mut out);
            let mut got = numbers(&mut out);
            got.sort();
            let rest = (100..400).filter(|n| *n != forged);
            assert!(got.into_iter().eq(rest), "{forged}");
            // And a request in its name costs nothing.
            r.skip_to((forged + 400) % NUMBERS, &mut out);
            for seq in 400..700 {
                r.receive(seq, packets(seq), T, &mut out);
            }
            r.end(&mut out);
            assert_eq!(out.len(), 300, "{forged}");
        }
    }

    // spec: OWLY-3
    #[test]
    fn a_block_ack_request_ends_the_wait() {
        let mut r = Reorder::new(10, 64);
        for seq in [11, 13, 15, 16] {
            take(&mut r, seq);
        }
        let mut out = Vec::new();
        r.skip_to(14, &mut out);
        assert_eq!(numbers(&mut out), [11, 13]);
        r.skip_to(12, &mut out);
        assert_eq!(numbers(&mut out), []);
        r.skip_to(15, &mut out);
        assert_eq!(numbers(&mut out), [15, 16]);
        assert_eq!(take(&mut r, 17), (Taken::HandedOn, vec![17]));
    }

    // spec: OWLY-3
    #[test]
    fn nothing_waits_for_longer_than_a_fiftieth_of_a_second() {
        let mut r = Reorder::new(0, 64);
        for seq in [1, 5, 3] {
            take(&mut r, seq);
        }
        let mut out = Vec::new();
        assert_eq!(r.due(), Some(T.plus(20_001)));
        assert!(!r.expire(T.plus(20_000), &mut out));
        assert!(r.expire(T.plus(20_001), &mut out));
        assert_eq!(numbers(&mut out), [1]);
        // 3 came last, but 5 can't go before it.
        assert_eq!(r.due(), Some(T.plus(20_003)));
        assert!(r.expire(T.plus(20_005), &mut out));
        assert_eq!(numbers(&mut out), [3, 5]);
        assert_eq!(r.due(), None);
        assert_eq!(take(&mut r, 6), (Taken::HandedOn, vec![6]));
    }

    #[test]
    fn frames_from_before_the_session_go_on() {
        let mut r = Reorder::new(2, 64);
        assert_eq!(take(&mut r, 1), (Taken::HandedOn, vec![1]));
        assert_eq!(take(&mut r, 3000), (Taken::HandedOn, vec![3000]));
        assert_eq!(take(&mut r, 3), (Taken::Early, vec![]));
        assert_eq!(take(&mut r, 0), (Taken::HandedOn, vec![0]));
        assert_eq!(take(&mut r, 1), (Taken::Again, vec![]));
        assert_eq!(take(&mut r, 2), (Taken::HandedOn, vec![2, 3]));
    }

    #[test]
    fn a_peer_that_counts_anew_is_followed() {
        let mut r = Reorder::new(1000, 64);
        take(&mut r, 1000);
        take(&mut r, 1002);
        // One alone changes nothing, nor do two that don't follow each other.
        for old in [500, 502, 500] {
            assert_eq!(take(&mut r, old), (Taken::HandedOn, vec![old]));
        }
        assert_eq!(take(&mut r, 1003), (Taken::Early, vec![]));
        assert_eq!(take(&mut r, 501), (Taken::HandedOn, vec![501]));
        assert_eq!(take(&mut r, 502), (Taken::HandedOn, vec![1002, 1003, 502]));
        assert_eq!(take(&mut r, 501), (Taken::Again, vec![]));
        assert_eq!(take(&mut r, 504), (Taken::Early, vec![]));
        assert_eq!(take(&mut r, 503), (Taken::HandedOn, vec![503, 504]));
    }

    /// A sender with a window of 64 whose radio loses every third frame, over
    /// twice around the sequence numbers. It repeats what was lost, in bursts
    /// that begin with it, and gives up on some frames, which it says.
    #[test]
    fn a_lossy_sender_comes_out_in_order() {
        let mut state = 1u32;
        let mut chance = move |one_in: u32| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (state >> 16).is_multiple_of(one_in)
        };
        let start = 4000u32;
        let mut r = Reorder::new(start as u16, 64);
        let mut out = Vec::new();
        let mut given_up = Vec::new();
        let mut missing: Vec<u32> = Vec::new();
        let (mut next, end) = (start, start + 10_000);
        while next < end || !missing.is_empty() {
            let first = missing.first().copied().unwrap_or(next);
            let new = next..end.min(first + 64);
            next = new.end;
            let burst: Vec<u32> = missing.drain(..).chain(new).collect();
            for n in burst {
                if chance(3) {
                    missing.push(n);
                } else {
                    r.receive(n as u16 % NUMBERS, packets(n as u16), T, &mut out);
                }
            }
            if chance(20) && !missing.is_empty() {
                given_up.push(missing.remove(0) as u16);
                let from = missing.first().copied().unwrap_or(next);
                r.skip_to(from as u16 % NUMBERS, &mut out);
            }
        }
        assert!(given_up.len() > 10);
        let all = (start..end).map(|n| n as u16);
        let rest: Vec<u16> = all.filter(|n| !given_up.contains(n)).collect();
        assert_eq!(numbers(&mut out), rest);
        assert_eq!(r.due(), None);
    }
}
