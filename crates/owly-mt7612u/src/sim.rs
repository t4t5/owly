//! A simulated MT7612U in the dongle's place, with a clock of its own. It
//! keeps what's written to its registers, loads its firmware and answers the
//! MCU's commands. The tests say what else it does, and look at what the
//! driver did.

use std::cell::{RefCell, RefMut};
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use nusb::transfer::{Buffer, Completion, ControlIn, ControlOut, ControlType, TransferError};

use crate::usb::{Pipe, Pipes, Usb};

/// How long a system may take to notice that a device is gone.
const NOTICED: Duration = Duration::from_millis(260);

/// The addresses of its endpoints.
pub const RX: u8 = 0x84;
pub const ANSWERS: u8 = 0x85;
pub const COMMANDS: u8 = 0x08;
pub const BEST_EFFORT: u8 = 0x04;
pub const VOICE: u8 = 0x07;

#[derive(Clone)]
pub struct Sim(Rc<RefCell<State>>);

pub struct State {
    pub now: Instant,
    pub eeprom: [u8; 512],
    /// Registers nobody wrote read as a pattern of their address, not as 0.
    pub pattern: bool,
    pub registers: HashMap<u32, u32>,
    pub config: HashMap<u32, u32>,
    /// Registers that read as this, whatever was written.
    pub stuck: HashMap<u32, u32>,
    pub patch_runs: bool,
    pub firmware_runs: bool,
    /// The frames the chip still has to send. While it may, one is gone each
    /// time somebody asks.
    pub holds: u32,
    /// It got the first half of a transfer only. It takes no firmware with
    /// that in it, nor with frames.
    pub half: bool,

    /// Everything the driver did but wait, a line each.
    pub trace: Vec<String>,
    /// How many transfers it made, not counting those with frames.
    pub transfers: usize,
    /// The first of them that fails, how many do, and how. `Cancelled` stands
    /// for one that never ends.
    pub fail: Option<(usize, usize, TransferError)>,
    /// When the dongle was pulled, and how transfers fail until the system
    /// has noticed.
    pub pulled: Option<Instant>,
    pub unnoticed: TransferError,
    /// How many transfers of each endpoint come back then. Cancelling doesn't
    /// help with the others, as when nusb loses sight of them.
    pub returns: usize,
    /// Somebody else has it now.
    taken: bool,
    /// What the MCU says to the command with this number, and when.
    pub mcu: fn(u32) -> Vec<(Duration, Vec<u8>)>,
    /// How many more frames it takes, and those it took, with the endpoint.
    pub takes: usize,
    pub sent: Vec<(u8, Vec<u8>)>,

    pub endpoints: HashMap<u8, Endpoint>,
    /// The halves of a word come one by one.
    fce: HashMap<u16, u32>,
}

#[derive(Default)]
pub struct Endpoint {
    /// What the driver queued, and how it went once it's done.
    pub queue: VecDeque<(Buffer, Option<Result<(), TransferError>>)>,
    /// What the chip has for the driver, or how its next transfers fail, and
    /// from when on.
    pub chip: VecDeque<(Instant, Result<Vec<u8>, TransferError>)>,
    pub halted: bool,
    /// How often the driver cleared it.
    pub cleared: usize,
    /// How many transfers came back since the dongle was pulled.
    returned: usize,
    waker: Option<Waker>,
}

impl Endpoint {
    fn has_something(&self, now: Instant) -> bool {
        self.chip.front().is_some_and(|(due, _)| *due <= now)
    }
}

/// An MCU that does what it should.
pub fn answers(seq: u32) -> Vec<(Duration, Vec<u8>)> {
    vec![(Duration::from_micros(500), answer(seq, 0))]
}

pub fn answer(seq: u32, event: u32) -> Vec<u8> {
    let mut answer = vec![0; 8];
    answer[..4].copy_from_slice(&(event << 20 | seq << 16 | 4).to_le_bytes());
    answer
}

impl Sim {
    pub fn new() -> Sim {
        Sim(Rc::new(RefCell::new(State {
            now: Instant::now(),
            eeprom: [0; 512],
            pattern: false,
            registers: HashMap::new(),
            config: HashMap::new(),
            stuck: HashMap::new(),
            patch_runs: false,
            firmware_runs: false,
            holds: 0,
            half: false,
            trace: Vec::new(),
            transfers: 0,
            fail: None,
            pulled: None,
            unnoticed: TransferError::Fault,
            returns: usize::MAX,
            taken: false,
            mcu: answers,
            takes: usize::MAX,
            sent: Vec::new(),
            endpoints: HashMap::new(),
            fce: HashMap::new(),
        })))
    }

    pub fn state(&self) -> RefMut<'_, State> {
        self.0.borrow_mut()
    }

    pub fn pipes(&self) -> Pipes<Sim> {
        let pipe = |endpoint| SimPipe(self.clone(), endpoint);
        Pipes {
            rx: pipe(RX),
            answers: pipe(ANSWERS),
            commands: pipe(COMMANDS),
            best_effort: pipe(BEST_EFFORT),
            voice: pipe(VOICE),
        }
    }

    /// Has the chip send something, or fail to.
    pub fn sends(&self, transfer: Result<Vec<u8>, TransferError>) {
        let mut state = self.state();
        let now = state.now;
        state.endpoint(RX).chip.push_back((now, transfer));
        state.run();
    }

    /// Has somebody else take the dongle, as Linux lets them: the transfers
    /// come back, and there can't be new ones. Requests still get through.
    pub fn is_taken(&self) {
        let mut state = self.state();
        state.taken = true;
        for (_, done) in state.endpoints.values_mut().flat_map(|e| &mut e.queue) {
            done.get_or_insert(Err(TransferError::Disconnected));
        }
    }
}

impl State {
    pub fn endpoint(&mut self, address: u8) -> &mut Endpoint {
        self.endpoints.entry(address).or_default()
    }

    /// A request to the control endpoint.
    fn request(&mut self, timeout: Duration) -> Result<(), TransferError> {
        assert!(timeout.as_millis() > 0, "macOS would wait for good");
        self.transfer(timeout)
    }

    /// A transfer takes a moment, and may fail.
    fn transfer(&mut self, timeout: Duration) -> Result<(), TransferError> {
        let n = self.transfers;
        self.transfers += 1;
        self.now += Duration::from_micros(100);
        if let Some((first, count, e)) = self.fail
            && (first..first.saturating_add(count)).contains(&n)
        {
            if e == TransferError::Cancelled {
                self.now += timeout;
            }
            return Err(e);
        }
        self.gone().map_or(Ok(()), Err)
    }

    /// How transfers fail once the dongle was pulled.
    fn gone(&self) -> Option<TransferError> {
        Some(if self.now - self.pulled? < NOTICED {
            self.unnoticed
        } else {
            TransferError::Disconnected
        })
    }

    /// Does what can be done with the transfers queued.
    pub fn run(&mut self) {
        for address in [RX, ANSWERS, COMMANDS, BEST_EFFORT, VOICE] {
            let mut done = false;
            while let Some((n, result)) = self.exchange(address) {
                self.endpoint(address).queue[n].1 = Some(result);
                done = true;
            }
            if done && let Some(waker) = self.endpoint(address).waker.take() {
                waker.wake();
            }
        }
    }

    /// Does the next transfer of an endpoint, if there's one and it can. Says
    /// which it was, and how it went.
    fn exchange(&mut self, address: u8) -> Option<(usize, Result<(), TransferError>)> {
        let (now, mut gone) = (self.now, self.gone());
        if self.taken {
            // EBUSY.
            gone = Some(TransferError::Unknown(16));
        }
        let returns = self.returns;
        let jammed = !self.firmware_runs && (self.holds > 0 || self.half);
        let endpoint = self.endpoint(address);
        let next = endpoint.queue.iter().position(|(_, done)| done.is_none())?;
        if let Some(e) = gone {
            if endpoint.returned == returns {
                return None;
            }
            endpoint.returned += 1;
            return Some((next, Err(e)));
        }
        if endpoint.halted {
            return None;
        }
        let chip = if endpoint.has_something(now) {
            endpoint.chip.pop_front()
        } else {
            None
        };
        if let Some((_, Err(e))) = chip {
            endpoint.halted = e == TransferError::Stall;
            return Some((next, Err(e)));
        }
        let buffer = &mut endpoint.queue[next].0;
        match address {
            RX | ANSWERS => {
                let (_, content) = chip?;
                buffer.extend_from_slice(&content.unwrap());
            }
            COMMANDS if jammed => return None,
            COMMANDS => {
                let message = buffer.to_vec();
                match self.transfer(Duration::ZERO) {
                    Err(TransferError::Cancelled) => return None,
                    Err(e) => return Some((next, Err(e))),
                    Ok(()) => self.message(&message),
                }
            }
            _ => {
                let frame = buffer.to_vec();
                self.takes = self.takes.checked_sub(1)?;
                let (len, content) = (frame.len(), hex(&frame));
                self.trace
                    .push(format!("tx {address:02x} {len:08x} {content}"));
                self.sent.push((address, frame));
            }
        }
        Some((next, Ok(())))
    }

    fn read(&mut self, addr: u32) -> u32 {
        let now = self.now;
        let value = match self.registers.get(&addr) {
            Some(&value) => value,
            None => match addr {
                // The gain, which the MCU sets up.
                0x2310 => 0x1fed_a049,
                0x2314 => 0x1fec_b04a,
                0x2320 => 0x1634_4ef0,
                0x2324 => 0x1634_4cf0,
                _ => self.untouched(addr),
            },
        };
        let value = match addr {
            0x0000 | 0x1000 => 0x7612_0044,
            // The DMA engine is never busy.
            0x0208 => value & !0xa,
            0x0438 => {
                if self.registers.get(&0x1004).is_some_and(|v| v & 4 != 0) {
                    self.holds = self.holds.saturating_sub(1);
                }
                self.holds << 16
            }
            0x0a30 => value & !0xff,
            0x0a34 => value & !0xff00_ff00,
            0x0708 => value & !1 | u32::from(self.patch_runs),
            0x0730 => value & !1 | u32::from(self.firmware_runs),
            // The MAC is, until it's rid of its frames.
            0x1200 => u32::from(self.endpoint(RX).has_something(now)) << 1,
            _ => value,
        };
        self.stuck.get(&addr).copied().unwrap_or(value)
    }

    fn read_config(&self, addr: u32) -> u32 {
        let value = match self.config.get(&addr) {
            Some(&value) => value,
            None => self.untouched(1 << 30 | addr),
        };
        match addr {
            // Its power comes with the bit that asks for it.
            0x0148 if value & 1 != 0 => value | 0x1000_3000,
            0x0148 => value & !0x1000_3000,
            0x9018 => value & !0xc000_0000,
            _ => value,
        }
    }

    fn untouched(&self, addr: u32) -> u32 {
        if !self.pattern {
            return 0;
        }
        let x = addr.wrapping_mul(0x9e37_79b1);
        let x = (x ^ x >> 15).wrapping_mul(0x85eb_ca77);
        x ^ x >> 13
    }

    /// The chip gets a piece of firmware, if one was announced, or else a
    /// command for its MCU.
    fn message(&mut self, message: &[u8]) {
        let header = u32::from_le_bytes(*message.first_chunk().unwrap());
        let (content, end) = message[4..].split_last_chunk::<4>().unwrap();
        assert_eq!(*end, [0; 4], "no zeros at the end");
        assert_eq!(header & 0xffff, content.len() as u32);
        if let Some(len) = self.fce.remove(&0x0234) {
            assert_eq!(len >> 16, content.len() as u32);
            assert!(!self.firmware_runs, "it can't be written over");
            let addr = self.fce[&0x0230];
            self.trace.push(format!(
                "up {addr:08x} {:08x} {header:08x} {:08x}",
                content.len(),
                crc32(content)
            ));
            return;
        }
        assert!(self.firmware_runs, "nobody is there to take a command");
        let (command, seq) = (header >> 20 & 0x7f, header >> 16 & 0xf);
        self.trace.push(format!(
            "mc {command:02x} {seq:x} {header:08x} {}",
            hex(content)
        ));
        if seq != 0 {
            let now = self.now;
            let answers = (self.mcu)(seq).into_iter();
            self.endpoint(ANSWERS)
                .chip
                .extend(answers.map(|(after, answer)| (now + after, Ok(answer))));
        }
    }
}

impl Usb for Sim {
    type In = SimPipe;
    type Out = SimPipe;

    fn control_in(&self, request: ControlIn, timeout: Duration) -> Result<Vec<u8>, TransferError> {
        let mut state = self.state();
        state.request(timeout)?;
        state.run();
        assert_eq!(
            (request.control_type, request.length),
            (ControlType::Vendor, 4)
        );
        let addr = u32::from(request.value) << 16 | u32::from(request.index);
        let (kind, value) = match request.request {
            0x07 => ("rr", state.read(addr)),
            0x47 => ("cr", state.read_config(addr)),
            0x09 => {
                let word = state.eeprom[addr as usize..].first_chunk().unwrap();
                ("er", u32::from_le_bytes(*word))
            }
            other => panic!("no such request: {other:02x}"),
        };
        state.trace.push(format!("{kind} {addr:08x} {value:08x}"));
        Ok(value.to_le_bytes().to_vec())
    }

    fn control_out(&self, request: ControlOut, timeout: Duration) -> Result<(), TransferError> {
        let mut state = self.state();
        state.request(timeout)?;
        let (value, index, data) = (request.value, request.index, request.data);
        assert!(data.len() <= 64, "more than the control endpoint takes");
        let addr = u32::from(value) << 16 | u32::from(index);
        match request.request {
            0x06 => {
                for (i, word) in data.chunks(4).enumerate() {
                    let word = u32::from_le_bytes(word.try_into().unwrap());
                    let addr = addr + 4 * i as u32;
                    let more = if i > 0 { " +" } else { "" };
                    state.trace.push(format!("wr {addr:08x} {word:08x}{more}"));
                    state.registers.insert(addr, word);
                }
            }
            0x46 => {
                let word = u32::from_le_bytes(data.try_into().unwrap());
                state.trace.push(format!("cw {addr:08x} {word:08x}"));
                state.config.insert(addr, word);
                if addr == 0x9018 && word & 1 << 19 != 0 && state.holds == 0 {
                    state.half = false;
                }
            }
            0x42 if index & 2 == 0 => {
                state.fce.insert(index, value.into());
            }
            0x42 => {
                let word = state.fce[&(index - 2)] | u32::from(value) << 16;
                state.trace.push(format!("fw {:08x} {word:08x}", index - 2));
                state.fce.insert(index - 2, word);
            }
            0x01 => {
                let vendor = request.control_type == ControlType::Vendor;
                match (vendor, value, data.len()) {
                    (true, 0x01, 0) => state.firmware_runs = false,
                    (true, 0x12, 0) => state.firmware_runs = true,
                    (false, 0x12, 8) => state.patch_runs = true,
                    (false, 0x12, 11) => {}
                    other => panic!("no such mode: {other:?}"),
                }
                let kind = if vendor { 0x40 } else { 0x20 };
                let data = if data.is_empty() {
                    "-".into()
                } else {
                    hex(data)
                };
                let line = format!("ct {kind:02x} 01 {value:04x} {index:04x} {data}");
                state.trace.push(line);
            }
            other => panic!("no such request: {other:02x}"),
        }
        Ok(())
    }

    fn now(&self) -> Instant {
        self.state().now
    }

    fn sleep(&self, time: Duration) {
        self.state().now += time;
    }
}

pub struct SimPipe(Sim, u8);

impl SimPipe {
    fn next(&mut self) -> Option<Completion> {
        let mut state = self.0.state();
        state.run();
        let queue = &mut state.endpoint(self.1).queue;
        assert!(!queue.is_empty(), "nusb would panic");
        let status = queue.front()?.1?;
        let (buffer, _) = queue.pop_front()?;
        Some(Completion {
            actual_len: buffer.len(),
            buffer,
            status,
        })
    }
}

impl Pipe for SimPipe {
    fn submit(&mut self, buffer: Buffer) {
        let mut state = self.0.state();
        if self.1 & 0x80 != 0 {
            // Whole packets, also of the 1024 bytes SuperSpeed has.
            let len = buffer.requested_len();
            assert!(buffer.is_empty() && len > 0 && len.is_multiple_of(1024));
        }
        state.endpoint(self.1).queue.push_back((buffer, None));
        state.run();
    }

    fn pending(&self) -> usize {
        self.0.state().endpoint(self.1).queue.len()
    }

    fn poll_next_complete(&mut self, cx: &mut Context<'_>) -> Poll<Completion> {
        match self.next() {
            Some(done) => Poll::Ready(done),
            None => {
                self.0.state().endpoint(self.1).waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    fn wait_next_complete(&mut self, timeout: Duration) -> Option<Completion> {
        let until = self.0.now() + timeout;
        loop {
            if let Some(done) = self.next() {
                return Some(done);
            }
            let mut state = self.0.state();
            let due = state.endpoint(self.1).chip.front().map(|(due, _)| *due);
            match due.filter(|&due| state.now < due && due <= until) {
                Some(due) => state.now = due,
                None => {
                    state.now = until;
                    return None;
                }
            }
        }
    }

    fn cancel_all(&mut self) {
        let mut state = self.0.state();
        state.run();
        if state.pulled.is_some() && state.returns < usize::MAX {
            return;
        }
        for (_, done) in &mut state.endpoint(self.1).queue {
            done.get_or_insert(Err(TransferError::Cancelled));
        }
    }

    fn clear_halt(&mut self) -> bool {
        let mut state = self.0.state();
        let gone = state.gone();
        let endpoint = state.endpoint(self.1);
        assert!(endpoint.queue.is_empty(), "the system would refuse");
        endpoint.halted = false;
        endpoint.cleared += 1;
        gone.is_none()
    }
}

impl Drop for SimPipe {
    fn drop(&mut self) {
        self.0.state().endpoint(self.1).queue.clear();
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn crc32(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(!0, |crc, &b| {
        (0..8).fold(crc ^ u32::from(b), |crc, _| {
            crc >> 1 ^ if crc & 1 != 0 { 0xedb8_8320 } else { 0 }
        })
    })
}
