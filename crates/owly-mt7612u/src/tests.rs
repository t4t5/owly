//! The driver against the simulated chip: starts, frames, and what can go
//! wrong with both.

use std::io;
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use nusb::transfer::TransferError;
use owly_awdl::driver::Received;
use owly_awdl::frame::Frame;
use owly_awdl::{BSSID, Channel, MacAddr, TxRate};
use tokio::time::timeout;

use crate::packet::receive;
use crate::radio::Radio;
use crate::sim::{ANSWERS, BEST_EFFORT, RX, Sim, VOICE, answer, answers};
use crate::{Error, Firmware, Options};

const ADDR: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x01]);
const PEER: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x02]);

/// The most a start may take, and what comes after a failed one.
const LONGEST: Duration = Duration::from_secs(11);

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// Two files that look like the chip's firmware, with more in them than goes
/// in one piece.
fn files() -> [Vec<u8>; 2] {
    let file = |len| (0..len).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    let mut rom_patch = file(30 + 2_100);
    rom_patch[16..20].copy_from_slice(b"ALPS");
    let mut firmware = file(32 + 15_000 + 100);
    firmware[..4].copy_from_slice(&15_000u32.to_le_bytes());
    firmware[4..8].copy_from_slice(&100u32.to_le_bytes());
    [rom_patch, firmware]
}

fn start_with(sim: &Sim, options: &Options) -> Result<Radio<Sim>, Error> {
    let [rom_patch, firmware] = files();
    let firmware = Firmware::parse(&rom_patch, &firmware).unwrap();
    Radio::start(sim.clone(), sim.pipes(), &firmware, options)
}

fn start(sim: &Sim) -> Result<Radio<Sim>, Error> {
    start_with(sim, &Options::new(Channel(149), ADDR))
}

fn running() -> (Sim, Radio<Sim>) {
    let sim = Sim::new();
    let radio = start(&sim).ok().unwrap();
    (sim, radio)
}

/// The step at which a start fails that should.
fn failure(sim: &Sim) -> &'static str {
    let before = sim.state().now;
    let e = start(sim).err().expect("it started");
    assert!(sim.state().now - before < LONGEST);
    match e {
        Error::Start { step, .. } | Error::TimedOut { step } => step,
        other => panic!("no step in {other:?}"),
    }
}

/// Polls for a frame once, and drops the future.
fn poll_with(radio: &mut Radio<Sim>, waker: &Waker) -> Poll<Result<Received, Error>> {
    radio.poll_recv(&mut Context::from_waker(waker))
}

fn poll(radio: &mut Radio<Sim>) -> Poll<Result<Received, Error>> {
    poll_with(radio, Waker::noop())
}

/// Frame number `n` from the peer, and the transfer it comes in.
fn heard(n: u32) -> (Vec<u8>, Vec<u8>) {
    let mut frame = vec![0xd0, 0, 0, 0];
    for addr in [ADDR, PEER, BSSID] {
        frame.extend_from_slice(&addr.0);
    }
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&n.to_le_bytes());
    let transfer = received(0, &frame);
    (frame, transfer)
}

/// A frame as the chip hands it over, with what its descriptor says about it
/// and a signal of -48 and -50.
fn received(info: u32, frame: &[u8]) -> Vec<u8> {
    let mut transfer = vec![0; 4 + 32];
    transfer[4..8].copy_from_slice(&info.to_le_bytes());
    transfer[4 + 6..4 + 8].copy_from_slice(&(frame.len() as u16).to_le_bytes());
    transfer[4 + 12..4 + 14].copy_from_slice(&[0xd0, 0xce]);
    transfer.extend_from_slice(frame);
    transfer.resize(transfer.len().next_multiple_of(4), 0);
    transfer[0] = (transfer.len() - 4) as u8;
    transfer.extend_from_slice(&[0; 4]);
    transfer
}

/// Frame number `n` to the peer, an action frame or data.
fn frame(action: bool, n: u32) -> Frame {
    let mut bytes = vec![if action { 0xd0 } else { 0x88 }, 0, 0, 0];
    for addr in [PEER, ADDR, BSSID] {
        bytes.extend_from_slice(&addr.0);
    }
    bytes.extend_from_slice(if action { &[0; 2] } else { &[0; 4] });
    bytes.extend_from_slice(&n.to_le_bytes());
    Frame {
        bytes,
        to: PEER,
        rate: TxRate::BASIC,
        no_ack: false,
    }
}

/// Numbers that look random, the same in every run.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

#[test]
fn it_starts_on_each_channel() {
    for channel in Channel::SOCIAL {
        let sim = Sim::new();
        let before = sim.state().now;
        let radio = start_with(&sim, &Options::new(channel, ADDR)).ok().unwrap();
        let state = sim.state();
        assert!(state.now - before < ms(1000));
        assert!(state.patch_runs && state.firmware_runs);
        // 40 MHz wide on 5 GHz, where the MCU gets the middle.
        let tuned = match channel.0 {
            6 => "060000000202e000",
            44 => "2e0001000202e100",
            _ => "970001000202e100",
        };
        assert!(state.trace.iter().any(|line| line.ends_with(tuned)));
        // It sends and receives, for our address, and has room for frames.
        assert_eq!(state.registers[&0x1004], 0xc);
        assert_eq!(state.registers[&0x1400], 0x0001_7f97);
        assert_eq!(state.registers[&0x1008], 0x0000_0002);
        assert_eq!(state.registers[&0x100c], 0x00ff_0100);
        assert_eq!(state.endpoints[&RX].queue.len(), 256);
        drop(state);
        drop(radio);
    }
}

#[test]
fn a_running_chip_is_stopped_first() {
    let sim = Sim::new();
    sim.state().registers.insert(0x0080, 1);
    sim.state().registers.insert(0x1004, 0xc);
    // Its last user left it with more frames than there are transfers, and
    // one comes after it was stopped.
    for n in 0..300 {
        sim.sends(Ok(heard(n).1));
    }
    let late = sim.state().now + ms(150);
    let frame = (late, Ok(heard(300).1));
    sim.state().endpoint(RX).chip.push_back(frame);
    let mut radio = start(&sim).ok().unwrap();
    let state = sim.state();
    let line = |start| state.trace.iter().position(|line| line.starts_with(start));
    let stopped = line("wr 00001004 00000000").unwrap();
    let idle = line("rr 00001200 00000000").unwrap();
    let reset = line("wr 00000080").unwrap();
    assert!(stopped < idle && idle < reset);
    drop(state);
    // Nobody wants those frames now.
    assert!(poll(&mut radio).is_pending());
}

#[test]
fn a_chip_with_something_left_to_send_is_emptied() {
    // It may still be sending, or have been stopped in the middle of it.
    for control in [0, 0xc] {
        for (holds, half) in [(9, false), (0, true), (9, true)] {
            let sim = Sim::new();
            sim.state().registers.insert(0x0080, 1);
            sim.state().registers.insert(0x1004, control);
            sim.state().holds = holds;
            sim.state().half = half;
            assert!(start(&sim).is_ok(), "{control:x}, {holds}, {half}");
            assert_eq!(sim.state().holds, 0);
        }
    }
    // One that never gets rid of them is reset all the same.
    let sim = Sim::new();
    sim.state().registers.insert(0x0080, 1);
    sim.state().stuck.insert(0x0438, 0x00ed_0000);
    assert!(start(&sim).is_ok());
}

/// Has a start fail from each of its transfers on.
fn fails_from_each_transfer_on(e: TransferError) {
    let (sim, _radio) = running();
    let transfers = sim.state().transfers;
    let mut steps = Vec::new();
    for n in 0..transfers {
        let sim = Sim::new();
        sim.state().fail = Some((n, usize::MAX, e));
        steps.push(failure(&sim));
    }
    steps.dedup();
    assert_eq!(
        steps,
        [
            "reading the chip's version",
            "stopping the chip",
            "reading the EEPROM",
            "resetting the chip",
            "powering the chip up",
            "uploading the ROM patch",
            "applying the ROM patch",
            "uploading the firmware",
            "starting the firmware",
            "starting the DMA engine",
            "turning the radio on",
            "setting up the MAC",
            "clearing the key tables",
            "turning beacons off",
            "loading the radio's settings",
            "setting the power to send with",
            "setting the channel",
            "calibrating the radio",
            "starting the MAC",
        ]
    );
}

#[test]
fn a_start_fails_when_the_dongle_is_pulled() {
    fails_from_each_transfer_on(TransferError::Disconnected);
}

#[test]
fn a_start_fails_when_transfers_do() {
    fails_from_each_transfer_on(TransferError::Fault);
}

#[test]
fn a_start_fails_when_the_dongle_refuses() {
    fails_from_each_transfer_on(TransferError::Stall);
}

#[test]
fn a_start_fails_when_transfers_never_end() {
    fails_from_each_transfer_on(TransferError::Cancelled);
}

#[test]
fn a_refused_request_is_made_again() {
    for n in (0..900).step_by(50) {
        let sim = Sim::new();
        sim.state().fail = Some((n, 9, TransferError::Stall));
        assert!(start(&sim).is_ok(), "from transfer {n} on");
    }
}

#[test]
fn a_chip_that_is_never_ready_doesnt_start() {
    for (register, value, step) in [
        (0x1000, 0, "powering the chip up"),
        (0x0708, 0, "applying the ROM patch"),
        (0x0730, 0, "starting the firmware"),
        (0x0208, 2, "starting the DMA engine"),
        (0x1200, 2, "setting up the MAC"),
    ] {
        // One that was plugged in just now, and one that's running.
        for runs in [0, 1] {
            let sim = Sim::new();
            sim.state().registers.insert(0x0080, runs);
            sim.state().stuck.insert(register, value);
            assert_eq!(failure(&sim), step);
        }
    }
}

#[test]
fn another_chip_is_refused() {
    let sim = Sim::new();
    sim.state().stuck.insert(0, 0x7632_0044);
    let e = start(&sim).err().unwrap();
    assert!(matches!(e, Error::Chip(Some(0x7632_0044))));
    // Before anything was written to it.
    assert_eq!(sim.state().trace.len(), 1);
}

#[test]
fn the_mcu_has_to_answer_each_command() {
    type Mcu = fn(u32) -> Vec<(Duration, Vec<u8>)>;
    let cases: [(Mcu, Result<(), &str>); 7] = [
        // It never does.
        (|_| vec![], Err("loading the radio's settings")),
        // It stops at the third.
        (
            |seq| if seq < 3 { answers(seq) } else { vec![] },
            Err("setting the channel"),
        ),
        // It takes its time over one, and too much.
        (
            |seq| vec![(ms(if seq == 3 { 1400 } else { 1 }), answer(seq, 0))],
            Ok(()),
        ),
        (
            |seq| vec![(ms(if seq == 3 { 1600 } else { 1 }), answer(seq, 0))],
            Err("setting the channel"),
        ),
        // It's slow with all of them. The time for a start is over then.
        (
            |seq| vec![(ms(1000), answer(seq, 0))],
            Err("calibrating the radio"),
        ),
        // It answers another command, or says something else about ours.
        (
            |seq| vec![(ms(1), answer(seq % 15 + 1, 0)), (ms(2), answer(seq, 4))],
            Err("loading the radio's settings"),
        ),
        // The same before it answers ours.
        (
            |seq| vec![(ms(1), answer(seq % 15 + 1, 0)), (ms(2), answer(seq, 0))],
            Ok(()),
        ),
    ];
    for (mcu, expected) in cases {
        let sim = Sim::new();
        sim.state().mcu = mcu;
        match expected {
            Ok(()) => assert!(start(&sim).is_ok()),
            Err(step) => assert_eq!(failure(&sim), step),
        }
    }
}

#[test]
fn an_answer_from_before_doesnt_count() {
    let sim = Sim::new();
    let now = sim.state().now;
    // They have the number our first command will have.
    let stale = || (now, Ok(answer(1, 0)));
    let two = [stale(), stale()];
    sim.state().endpoint(ANSWERS).chip.extend(two);
    sim.state().mcu = |_| vec![];
    assert_eq!(failure(&sim), "loading the radio's settings");
}

/// Two boards, by what the EEPROM has at 0x34: one with external amplifiers on
/// 2.4 GHz, whose chip measures the power it sends with, and one with external
/// ones on 5 GHz, whose chip goes by its temperature.
const BOARDS: [[u8; 4]; 2] = [[0, 2, 4, 0x20], [0, 1, 8, 0]];

/// An EEPROM made up so that a mix-up shows.
fn eeprom(board: [u8; 4]) -> [u8; 512] {
    let mut eeprom = [0; 512];
    let mut put = |at: usize, bytes: &[u8]| eeprom[at..][..bytes.len()].copy_from_slice(bytes);
    put(0x34, &board);
    // For receiving.
    put(
        0x44,
        &[0x91, 0x93, 0xc3, 0xc4, 0, 0x95, 0xc5, 0xc6, 0, 0x97],
    );
    put(0xf9, &[0x9a, 0, 0x2b, 0, 0, 0, 0x37]);
    // What 40 MHz adds on 2.4 GHz, which has none, and on 5 GHz.
    put(0x50, &[0xc7, 0x82]);
    // Each chain's power, on channels 6, 44 and 149.
    put(0x56, &[1, 2, 0x36, 0x81, 0xc2, 0xc3]);
    put(0x5c, &[1, 2, 0x38, 0x84, 0xc5, 0xc6]);
    put(0x67, &[1, 2, 0x1e, 0xc1, 0x83]);
    put(0x85, &[1, 2, 0x1c, 0xc5, 0xc2]);
    put(0x7b, &[1, 2, 0x1a, 0x84, 0xc3]);
    put(0x99, &[1, 2, 0x1d, 0xc6, 0xc7]);
    put(0xf7, &[0x2a, 0x21]);
    // What the rates add.
    put(0xa0, &[0xc6, 0xc5, 0xc4, 0xc3, 0xc2, 0xc1]);
    put(0xa6, &[0xc4, 0xc2, 0x81, 0x82, 0xc3, 0xc1, 0x83, 0x84]);
    put(0xb2, &[0xc5, 0xc3, 0xc1, 0x81]);
    put(0xbf, &[0x86]);
    eeprom
}

/// The tables of stations and keys.
const TABLES: [Range<u32>; 3] = [0x1800..0x1c00, 0xa800..0xb010, 0xb3f0..0xb800];

/// What start number `n` in `start.txt` does.
fn expected(n: usize) -> Vec<String> {
    let mut steps = Vec::new();
    for line in include_str!("start.txt").lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (kind, items) = line.trim_start_matches('+').split_once(' ').unwrap();
        for item in items.split(' ') {
            let (what, values) = item.split_once('=').unwrap();
            let values: Vec<_> = values.split('|').collect();
            let value = values[n % values.len()];
            if !value.is_empty() {
                steps.push(format!("{kind} {what}={value}"));
            }
        }
    }
    steps
}

/// The same from what the simulated chip saw.
fn steps(trace: &[String]) -> Vec<String> {
    let mut steps = Vec::new();
    for line in trace {
        let words: Vec<_> = line.split(' ').collect();
        let addr = || u32::from_str_radix(words[1], 16).unwrap();
        let (what, value) = match words[..] {
            ["wr", ..] if TABLES.iter().any(|table| table.contains(&addr())) => continue,
            ["wr" | "cw" | "fw", _, value] => (format!("{:04x}", addr()), value),
            ["up", addr, _, header, crc] => (format!("{addr}:{header}"), crc),
            ["ct", kind, _, mode, _, data] => (format!("{kind}:{mode}"), data),
            ["mc", command, .., payload] => (command.to_string(), payload),
            _ => continue,
        };
        steps.push(format!("{} {what}={value}", words[0]));
    }
    steps
}

#[test]
fn a_start_does_what_the_kernel_does() {
    let boards = BOARDS.into_iter();
    let starts = boards.flat_map(|board| Channel::SOCIAL.map(|channel| (board, channel)));
    for (n, (board, channel)) in starts.enumerate() {
        let sim = Sim::new();
        sim.state().eeprom = eeprom(board);
        // So that it shows which bits of a register are left as they were.
        sim.state().pattern = true;
        let radio = start_with(&sim, &Options::new(channel, ADDR)).ok().unwrap();
        let state = sim.state();
        let steps = steps(&state.trace);
        for (step, expected) in steps.iter().zip(&expected(n)) {
            assert_eq!(step, expected, "on {channel:?} with board {board:?}");
        }
        assert_eq!(steps.len(), expected(n).len());
        for addr in TABLES.into_iter().flat_map(|table| table.step_by(4)) {
            assert_eq!(state.registers[&addr], 0, "{addr:04x}");
        }
        drop(state);
        drop(radio);
    }
}

/// What the kernel's own code makes of the same EEPROMs, run against a
/// simulated chip: the power of the chains, the eight registers for the rates,
/// and the signal strength of a frame.
#[test]
fn power_and_signal_are_the_kernels() {
    #[rustfmt::skip]
    let cases = [
        (BOARDS[0], 6, 33, 0x2f2f, [0x0c0d_0e0f, 0x0b0d_0a0b, 0x0a0c_0708, 0x0b0d_0506,
            0x0708, 0x0907_090a, 0x0909_0005, 0x0909_0007], [-45, -46]),
        (BOARDS[0], 44, 21, 0x1613, [0x090b_0b0c, 0x080a_0507, 0x0709_0405, 0x080a_0203,
            0x0405, 0x0004_0005, 0x0002, 0x0004], [-62, -63]),
        (BOARDS[0], 149, 15, 0x1b0e, [0x0606_0606, 0x0606_0506, 0x0606_0405, 0x0606_0203,
            0x0405, 0x0004_0005, 0x0002, 0x0004], [-66, -67]),
        (BOARDS[1], 6, 6, 0x1914, [0; 8], [-62, -63]),
        (BOARDS[1], 44, 15, 0x1512, [0; 8], [-43, -44]),
        (BOARDS[1], 149, 6, 0x0d00, [0x3b3b_3b3b, 0x3b3b_3b3b, 0x3b3b_3b3b, 0x3b3b_3b3b,
            0x3b3b, 0x3b3b_3b3b, 0x3b3b_003b, 0x3b3b_003b], [-43, -44]),
    ];
    for (board, channel, dbm, chains, rates, signal) in cases {
        let sim = Sim::new();
        sim.state().eeprom = eeprom(board);
        let mut options = Options::new(Channel(channel), ADDR);
        options.max_power_dbm = dbm;
        let mut radio = start_with(&sim, &options).ok().unwrap();
        let written = |register| sim.state().registers[&register];
        assert_eq!(written(0x13b0) & 0x3f3f, chains);
        let registers = [
            0x1314, 0x1318, 0x131c, 0x1320, 0x1324, 0x13d4, 0x13d8, 0x13dc,
        ];
        assert_eq!(registers.map(written), rates);
        // The two chains' as one: these are 1 dB apart.
        sim.sends(Ok(heard(0).1));
        let Poll::Ready(Ok(frame)) = poll(&mut radio) else {
            panic!("no frame");
        };
        assert_eq!(frame.rssi, Some(signal[0].max(signal[1]) + 2));
    }
}

#[test]
fn no_frame_is_lost_or_out_of_order() {
    let (sim, mut radio) = running();
    let mut random = Random(1);
    let (mut sent, mut got) = (0, 0);
    while got < 5_000 {
        // At times more than there are transfers waiting.
        for _ in 0..random.below(200) {
            sim.sends(Ok(heard(sent).1));
            sent += 1;
        }
        // It may stop in between, or send what is no frame.
        match random.below(4) {
            0 => sim.sends(Err(TransferError::Stall)),
            1 => sim.sends(Ok(heard(sent).1[..random.below(60)].to_vec())),
            _ => {}
        }
        // Each poll is a future of its own.
        for _ in 0..random.below(200) {
            match poll(&mut radio) {
                Poll::Ready(Ok(frame)) => {
                    assert_eq!(frame.bytes, heard(got).0);
                    got += 1;
                }
                Poll::Ready(Err(e)) => panic!("{e}"),
                Poll::Pending => assert!(sim.state().endpoint(RX).chip.is_empty()),
            }
        }
    }
}

#[derive(Default)]
struct Woken(AtomicUsize);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn a_frame_wakes_whoever_waits() {
    let (sim, mut radio) = running();
    let woken = Arc::new(Woken::default());
    assert!(poll_with(&mut radio, &woken.clone().into()).is_pending());
    // Sending has endpoints of its own, and leaves that alone.
    radio.send(frame(false, 0)).unwrap();
    assert_eq!(woken.0.load(Ordering::Relaxed), 0);
    sim.sends(Ok(heard(0).1));
    assert_eq!(woken.0.load(Ordering::Relaxed), 1);
}

#[test]
fn malformed_transfers_are_no_frames() {
    let (bytes, whole) = heard(0);
    assert_eq!(receive(&whole, [0; 2]).unwrap().bytes, bytes);
    // Nobody needs its last four bytes. Without any of the others it's cut.
    for len in 0..whole.len() - 4 {
        assert_eq!(receive(&whole[..len], [0; 2]), None);
    }
    let mut random = Random(2);
    for _ in 0..50_000 {
        let mut transfer = whole.clone();
        for _ in 0..random.below(6) {
            let at = random.below(transfer.len());
            transfer[at] = random.below(256) as u8;
        }
        transfer.truncate(random.below(2 * whole.len()));
        if let Some(frame) = receive(&transfer, [random.below(256) as i8; 2]) {
            assert!(frame.bytes.len() <= transfer.len() - 36);
        }
    }

    // One that doesn't fit in a transfer goes on in the next.
    let (sim, mut radio) = running();
    sim.sends(Ok(vec![0; 4096]));
    sim.sends(Ok(heard(1).1));
    sim.sends(Ok(heard(2).1));
    assert!(matches!(poll(&mut radio), Poll::Ready(Ok(f)) if f.bytes == heard(2).0));
}

#[test]
fn a_frame_comes_as_it_was_on_the_air() {
    // The chip pads a header of 26 bytes, and says so.
    let data = frame(false, 0x0403_0201).bytes;
    let padded = [&data[..26], &[0, 0], &data[26..]].concat();
    let mut transfer = received(1 << 14, &padded);
    transfer[4 + 6] -= 2;
    let frame = receive(&transfer, [0; 2]).unwrap();
    assert_eq!((frame.bytes, frame.rssi), (data.clone(), Some(-46)));
    // In an A-MPDU the last frame has a signal strength.
    let rssi = |info| receive(&received(info, &data), [0; 2]).map(|frame| frame.rssi);
    assert_eq!(rssi(1 << 15), Some(None));
    assert_eq!(rssi(1 << 15 | 1 << 13), Some(Some(-46)));
    // One with a wrong checksum is no frame.
    assert_eq!(rssi(1 << 8), None);
    // A chain without a signal says something above 0.
    let one = |correction| receive(&received(0, &data), correction).unwrap().rssi;
    assert_eq!(one([0, 60]), Some(-48));
    assert_eq!(one([60, 60]), None);
}

#[test]
fn frames_go_out_as_the_kernel_sends_them() {
    let (sim, mut radio) = running();
    let mut group = frame(true, 1);
    group.to = MacAddr::BROADCAST;
    let mut fast = frame(false, 2);
    fast.rate = TxRate::Ht { mcs: 4, sgi: true };
    let mut once = frame(false, 3);
    once.no_ack = true;
    for frame in [&group, &fast, &once] {
        radio.send(frame.clone()).unwrap();
    }
    // The word before it, then what its descriptor says: rate, whether it
    // wants an ACK, no station, its length, and both chains.
    let head = |word: [u8; 4], rate: [u8; 2], ack, len| {
        let mut head = [0; 24];
        head[..4].copy_from_slice(&word);
        head[6..12].copy_from_slice(&[rate[0], rate[1], ack, 0xff, len, 0]);
        head[21] = 0x13;
        head
    };
    // Data gets the time its ACK takes, 60 us, and padding after 26 bytes.
    let data = |frame: &Frame| {
        let (header, body) = frame.bytes.split_at(26);
        [&header[..2], &[60, 0], &header[4..], &[0; 2], body, &[0; 4]].concat()
    };
    let expected = [
        (
            VOICE,
            head([48, 0, 8, 5], [0x02, 0x20], 0, 28),
            [&group.bytes[..], &[0; 4]].concat(),
        ),
        (
            BEST_EFFORT,
            head([52, 0, 8, 5], [0x04, 0x42], 1, 30),
            data(&fast),
        ),
        (
            BEST_EFFORT,
            head([52, 0, 8, 5], [0x02, 0x20], 0, 30),
            data(&once),
        ),
    ];
    let expected = expected.map(|(endpoint, head, rest)| (endpoint, [&head[..], &rest].concat()));
    // Those of one endpoint are in order, the endpoints among each other not.
    let mut sent = sim.state().sent.clone();
    sent.sort_by_key(|&(endpoint, _)| endpoint != VOICE);
    assert_eq!(sent, expected);
}

#[test]
fn a_frame_the_chip_cant_send_is_dropped() {
    let (sim, mut radio) = running();
    let mut slow = frame(false, 0);
    slow.rate = TxRate::Legacy(2);
    let mut long = frame(false, 0);
    long.bytes.resize(3841, 0);
    let mut cut = frame(false, 0);
    cut.bytes.truncate(25);
    for frame in [slow, long, cut] {
        radio.send(frame).unwrap();
    }
    assert!(sim.state().sent.is_empty());
}

#[test]
fn a_full_queue_gives_the_frame_back() {
    let (sim, mut radio) = running();
    let before = sim.state().now;
    sim.state().takes = 0;
    for n in 0..6 {
        radio.send(frame(false, n)).unwrap();
    }
    let back = radio.send(frame(false, 6)).unwrap_err();
    assert_eq!(back, frame(false, 6));
    // Action frames have another queue.
    radio.send(frame(true, 7)).unwrap();
    // Once the chip took one there's room for one.
    sim.state().takes = 1;
    radio.send(back).unwrap();
    radio.send(frame(false, 8)).unwrap_err();
    // None of this waited.
    assert_eq!(sim.state().now, before);

    sim.state().takes = usize::MAX;
    radio.send(frame(false, 8)).unwrap();
    let state = sim.state();
    let data = state.sent.iter().filter(|(e, _)| *e == BEST_EFFORT);
    let sent: Vec<_> = data.map(|(_, frame)| frame[frame.len() - 8]).collect();
    assert_eq!(sent, [0, 1, 2, 3, 4, 5, 6, 8]);
}

#[test]
fn a_stall_is_cleared_a_few_times_at_most() {
    let (sim, mut radio) = running();
    let stalls = |radio: &mut Radio<Sim>, times| {
        for _ in 0..times {
            sim.sends(Err(TransferError::Stall));
            assert!(poll(radio).is_pending());
        }
    };
    stalls(&mut radio, 3);
    sim.sends(Ok(heard(0).1));
    assert!(matches!(poll(&mut radio), Poll::Ready(Ok(_))));
    stalls(&mut radio, 3);
    assert_eq!(sim.state().endpoint(RX).cleared, 6);

    sim.sends(Err(TransferError::Stall));
    for _ in 0..2 {
        let Poll::Ready(Err(e)) = poll(&mut radio) else {
            panic!("it goes on");
        };
        assert_eq!(
            e.to_string(),
            "the MT7612U stopped receiving: endpoint stalled"
        );
    }
}

#[test]
fn a_queue_that_failed_takes_frames_once_mended() {
    let (sim, mut radio) = running();
    for failures in 1.. {
        let failed = (sim.state().now, Err(TransferError::Stall));
        sim.state().endpoint(BEST_EFFORT).chip.push_back(failed);
        radio.send(frame(false, 0)).unwrap();
        // It isn't the one to clear the endpoint, which takes a moment.
        radio.send(frame(false, 1)).unwrap_err();
        match poll(&mut radio) {
            Poll::Pending => assert!(failures <= 3),
            Poll::Ready(Err(Error::Failed { what, .. })) => {
                assert_eq!((failures, what), (4, "sending"));
                break;
            }
            other => panic!("{other:?}"),
        }
    }
    radio.send(frame(false, 1)).unwrap_err();
}

#[test]
fn a_chip_that_takes_no_frames_is_stuck() {
    let (sim, mut radio) = running();
    // The time it had nothing to send doesn't count.
    sim.state().now += ms(10_000);
    sim.state().takes = 0;
    radio.send(frame(false, 0)).unwrap();
    assert!(poll(&mut radio).is_pending());
    sim.state().now += ms(4900);
    assert!(poll(&mut radio).is_pending());
    sim.state().now += ms(200);
    assert!(matches!(poll(&mut radio), Poll::Ready(Err(Error::Stuck))));
}

#[test]
fn a_pulled_dongle_is_unplugged() {
    // Until they notice, Linux, Windows and macOS each say something else.
    let first = [
        TransferError::Fault,
        TransferError::Stall,
        TransferError::Unknown(0xe000_02ed),
    ];
    for (unnoticed, sending) in first.into_iter().flat_map(|e| [(e, false), (e, true)]) {
        let (sim, mut radio) = running();
        if sending {
            sim.state().takes = 0;
            radio.send(frame(false, 0)).unwrap();
        }
        sim.state().unnoticed = unnoticed;
        let now = sim.state().now;
        sim.state().pulled = Some(now);
        for _ in 0..2 {
            let failed = poll(&mut radio);
            assert!(matches!(failed, Poll::Ready(Err(Error::Unplugged))));
            radio.send(frame(false, 1)).unwrap_err();
        }
        drop(radio);
        assert!(sim.state().now - now < ms(700));
    }
}

#[tokio::test(start_paused = true)]
async fn a_quiet_dongle_is_looked_for() {
    // Whether or not a transfer that failed says that something is wrong.
    for returns in [0, 1] {
        let (sim, mut radio) = running();
        assert!(timeout(ms(10_000), radio.recv()).await.is_err());
        let now = sim.state().now;
        sim.state().returns = returns;
        sim.state().pulled = Some(now);
        let failed = timeout(ms(1500), radio.recv()).await;
        assert!(matches!(failed, Ok(Err(Error::Unplugged))));
        drop(radio);
        assert!(sim.state().now - now < ms(700));
    }
}

#[test]
fn dropping_it_stops_the_chip() {
    // One that does as it's told, one that stays busy, and one that's gone.
    for (busy, pulled) in [(false, false), (true, false), (false, true)] {
        let (sim, mut radio) = running();
        sim.state().takes = 0;
        for n in 0..6 {
            radio.send(frame(false, n)).unwrap();
            radio.send(frame(true, n)).unwrap();
        }
        let now = sim.state().now;
        let done = sim.state().trace.len();
        if busy {
            sim.state().stuck.insert(0x1200, 3);
        }
        if pulled {
            sim.state().pulled = Some(now);
        }
        drop(radio);
        let state = sim.state();
        assert!(state.now - now < ms(400));
        assert!(state.sent.is_empty());
        if !pulled {
            assert_eq!(state.registers[&0x1004] & 0xc, 0);
            // That's all: the firmware goes on.
            let written = |line: &&String| !["rr", "cr"].contains(&&line[..2]);
            let written: Vec<_> = state.trace[done..].iter().filter(written).collect();
            assert_eq!(written, ["wr 0000134c 47f00000", "wr 00001004 00000000"]);
        }
    }
}

#[test]
fn what_it_was_given_is_sent_before_it_stops() {
    let (sim, mut radio) = running();
    for n in 0..6 {
        radio.send(frame(false, n)).unwrap();
        radio.send(frame(true, n)).unwrap();
    }
    sim.state().holds = 12;
    let now = sim.state().now;
    drop(radio);
    let state = sim.state();
    assert_eq!((state.sent.len(), state.holds), (12, 0));
    assert_eq!(state.registers[&0x1004] & 0xc, 0);
    assert!(state.now - now < ms(50));
}

#[test]
fn a_chip_somebody_else_has_is_left_alone() {
    // Whether it still worked until then or had failed already.
    for failures in [0, 4] {
        let (sim, mut radio) = running();
        for n in 1..=failures {
            sim.sends(Err(TransferError::Stall));
            assert_eq!(poll(&mut radio).is_ready(), n == failures);
        }
        sim.is_taken();
        drop(radio);
        assert_eq!(sim.state().registers[&0x1004], 0xc);
    }
}

#[test]
fn a_failed_start_leaves_the_chip_stopped() {
    let sim = Sim::new();
    sim.state().registers.insert(0x1004, 0xc);
    sim.state().stuck.insert(0x0730, 0);
    assert_eq!(failure(&sim), "starting the firmware");
    assert_eq!(sim.state().registers[&0x1004] & 0xc, 0);
}

#[test]
fn only_the_chips_firmware_is_taken() {
    let [rom_patch, firmware] = files();
    let refused = |a: &[u8], b: &[u8]| matches!(Firmware::parse(a, b), Err(Error::Firmware(_)));
    assert!(!refused(&rom_patch, &firmware));
    // The wrong way around, cut short, with something after it, or empty.
    assert!(refused(&firmware, &rom_patch));
    assert!(refused(&rom_patch[..30], &firmware));
    for len in [0, 31, 32, firmware.len() - 1] {
        assert!(refused(&rom_patch, &firmware[..len]));
    }
    assert!(refused(&rom_patch, &[&firmware[..], &[0]].concat()));
    assert!(refused(&[], &firmware));
    // Compressed, which gets a message of its own.
    let e = Firmware::parse(b"\x28\xb5\x2f\xfd and so on", &firmware);
    assert!(e.err().unwrap().to_string().contains("compressed"));
}

#[test]
fn options_have_to_make_sense() {
    let limits = Channel::SOCIAL.map(|channel| {
        let options = Options::new(channel, ADDR);
        options.check().unwrap();
        options.max_power_dbm
    });
    assert_eq!(limits, [15, 15, 9]);
    for n in [0, 1, 11, 36, 48, 153] {
        let e = Options::new(Channel(n), ADDR).check();
        assert!(matches!(e, Err(Error::Channel(Channel(m))) if m == n));
    }
    for addr in [
        MacAddr([0; 6]),
        MacAddr::BROADCAST,
        MacAddr([1, 0, 0, 0, 0, 1]),
    ] {
        let e = Options::new(Channel(6), addr).check();
        assert!(matches!(e, Err(Error::Address(a)) if a == addr));
    }
}

#[test]
fn an_error_says_what_kind_it_is() {
    let e = Error::Start {
        step: "resetting the chip",
        source: TransferError::Disconnected,
    };
    assert!(e.to_string().contains("resetting the chip"));
    assert_eq!(io::Error::from(e).kind(), io::ErrorKind::NotConnected);
    let e = io::Error::from(Error::Unplugged);
    assert_eq!(e.kind(), io::ErrorKind::NotConnected);
    // Plugging it in again doesn't help against ENOMEM.
    if cfg!(target_os = "linux") {
        for (n, memory) in [(12, true), (5, false)] {
            let source = TransferError::Unknown(n);
            let [start, what] = ["stopping the chip", "sending"];
            let start = Error::Start {
                step: start,
                source,
            }
            .to_string();
            assert_eq!(start.contains("usbfs_memory_mb"), memory);
            assert_eq!(start.contains("plugging"), !memory);
            let failed = Error::Failed { what, source }.to_string();
            assert_eq!(failed.contains("usbfs_memory_mb"), memory);
        }
    }
    assert!(matches!(e.downcast(), Ok(Error::Unplugged)));
}
