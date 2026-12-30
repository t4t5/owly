//! The radio: its start, frames in both directions, and its end.

use std::future::poll_fn;
use std::task::{Context, Poll, Waker, ready};
use std::time::{Duration, Instant};

use nusb::transfer::{Buffer, TransferError};
use owly_awdl::driver::Received;
use owly_awdl::frame::Frame;
use tokio::time::timeout;

use crate::chip::{Chip, ms};
use crate::mcu::Firmware;
use crate::packet::{receive, transmission};
use crate::regs::ASIC_VERSION;
use crate::usb::{Pipe, Pipes, Usb};
use crate::{Error, Options};

/// The longest a start may take, whatever goes wrong. A good one takes about a
/// second, but on Windows a few with the dongle at a USB 2 port, where every
/// request takes milliseconds.
const START_TIME: Duration = ms(10_000);
/// The longest it may take to stop the chip, and how much of that it has to
/// send what it holds.
const STOP_TIME: Duration = ms(300);
const DRAIN_TIME: Duration = ms(200);

/// How many transfers wait for frames, each for one. The fastest a peer sends
/// is 150 Mbit/s, one stream being all that owly announces: in 20 ms, which
/// the thread may well be held up, that's 250 frames of 1500 bytes. On a busy
/// machine a thread can wait for much longer, and what the chip's own buffers
/// don't hold then is for the peer to send again.
const RX_TRANSFERS: usize = 256;
/// Room for the longest frame the chip takes, 3840 bytes, and what comes
/// around it. A multiple of the size of any USB packet.
const RX_BYTES: usize = 4096;

/// How many frames each endpoint for sending has under way before it takes no
/// more. They can't be taken back, so they have to be on the air before the
/// slot they're for ends: owly stops 3 ms before that, which is how long six
/// of 1500 bytes and their ACKs take at MCS 4, the rate the kernel's driver
/// does best with. Fewer would run out before owly comes with the next, 1 to
/// 2 ms after it was turned away: six last 2 ms at MCS 7. The chip has a queue
/// of its own on top of this, and doesn't say how long it is.
const TX_TRANSFERS: usize = 6;

/// How often in a row an endpoint may fail before it's given up.
const FAILURES: u32 = 3;
/// How long the chip may leave the frames it's given lying before it's given
/// up. On a busy channel they wait some milliseconds.
const STUCK: Duration = ms(5000);
/// How long it may be quiet before the dongle is looked for.
const QUIET: Duration = ms(1000);
/// How long it may take the system to notice that the dongle was pulled.
/// Until then its transfers just fail.
const UNPLUGGED: Duration = ms(500);

pub(crate) struct Radio<U: Usb> {
    chip: Chip<U>,
    rx: Queue<U::In>,
    /// A frame too long for one transfer goes on in the next.
    rx_goes_on: bool,
    rssi_correction: [i8; 2],
    best_effort: Queue<U::Out>,
    voice: Queue<U::Out>,
    /// Why there are no more frames.
    failed: Option<Error>,
}

impl<U: Usb> Radio<U> {
    pub fn start(
        usb: U,
        pipes: Pipes<U>,
        firmware: &Firmware,
        options: &Options,
    ) -> Result<Radio<U>, Error> {
        let now = usb.now();
        let mut chip = Chip {
            usb,
            commands: pipes.commands,
            answers: pipes.answers,
            seq: 0,
            step: "",
            deadline: now + START_TIME,
        };
        chip.check_version()?;

        // From here on dropping it stops the chip, also after half a start.
        let mut radio = Radio {
            chip,
            rx: Queue::new(pipes.rx, "receiving", now),
            rx_goes_on: false,
            rssi_correction: [0; 2],
            best_effort: Queue::new(pipes.best_effort, "sending", now),
            voice: Queue::new(pipes.voice, "sending", now),
            failed: None,
        };
        // Already now, for the frames a chip has that still runs.
        radio.fill();

        let Radio { chip, rx, .. } = &mut radio;
        chip.quiet(|| rx.discard())?;
        let eeprom = chip.read_eeprom()?;
        chip.power_on()?;
        chip.load_firmware(firmware)?;
        chip.start_dma()?;
        chip.radio_on()?;
        chip.set_up_mac(&eeprom, options.addr)?;
        chip.set_channel(&eeprom, options.channel, options.max_power_dbm)?;
        // What came until now may be from another channel.
        rx.discard();
        chip.start_mac()?;
        radio.rssi_correction = eeprom.rssi_correction(options.channel);
        Ok(radio)
    }

    /// The next frame. What there is to remember between two polls is all in
    /// `self`, so nothing is lost with the future.
    pub async fn recv(&mut self) -> Result<Received, Error> {
        loop {
            match timeout(QUIET, poll_fn(|cx| self.poll_recv(cx))).await {
                Ok(received) => return received,
                // On Linux the transfers of a dongle that was pulled may never
                // come back: nusb stops looking for them when it hears that
                // it's gone, and the system may not have returned them all by
                // then. A node notices when it sends. Who only listens
                // wouldn't.
                Err(_) => self.look(),
            }
        }
    }

    /// Has `recv` fail if the dongle is gone.
    fn look(&mut self) {
        if self.failed.is_none() && self.unplugged() {
            self.failed = Some(Error::Unplugged);
        }
    }

    pub fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<Received, Error>> {
        loop {
            if self.failed.is_none()
                && let Err(e) = self.tend()
            {
                self.failed = Some(if self.unplugged() {
                    Error::Unplugged
                } else {
                    e
                });
            }
            if let Some(e) = &self.failed {
                return Poll::Ready(Err(e.clone()));
            }

            let done = ready!(self.rx.pipe.poll_next_complete(cx));
            if let Err(e) = done.status {
                self.rx.fail(e);
                continue;
            }
            let mut buffer = done.buffer;
            let full = buffer.len() == RX_BYTES;
            let whole = !full && !self.rx_goes_on;
            self.rx_goes_on = full;
            let received = if whole {
                receive(&buffer, self.rssi_correction)
            } else {
                None
            };
            if self.rx.failure.is_none() {
                self.rx.failures = 0;
                buffer.clear();
                self.rx.pipe.submit(buffer);
            }
            match received {
                Some(received) => return Poll::Ready(Ok(received)),
                None => tracing::debug!("the MT7612U sent something that is no frame"),
            }
        }
    }

    /// Hands a frame to the chip, or gives it back when enough are under way.
    pub fn send(&mut self, frame: Frame) -> Result<(), Frame> {
        // The kernel sorts these frames the same way: data goes by its TID,
        // and owly's is 0. Action frames, which have their time, get past it.
        let queue = if frame.is_action() {
            &mut self.voice
        } else {
            &mut self.best_effort
        };
        let now = self.chip.usb.now();
        queue.collect(now);
        let broken = self.failed.is_some() || queue.failure.is_some();
        if broken || queue.pipe.pending() >= TX_TRANSFERS {
            return Err(frame);
        }
        let Some(transfer) = transmission(&frame) else {
            let (len, rate) = (frame.bytes.len(), frame.rate);
            tracing::debug!("the MT7612U can't send a frame of {len} bytes at {rate:?}");
            return Ok(());
        };
        if queue.pipe.pending() == 0 {
            queue.progress = now;
        }
        queue.pipe.submit(transfer.into());
        Ok(())
    }

    /// Looks after the endpoints. An error means that one is beyond help.
    fn tend(&mut self) -> Result<(), Error> {
        let now = self.chip.usb.now();
        for queue in [&mut self.best_effort, &mut self.voice] {
            queue.collect(now);
            queue.mend()?;
            if queue.pipe.pending() > 0 && now - queue.progress > STUCK {
                return Err(Error::Stuck);
            }
        }
        if self.rx.mend()? {
            self.fill();
        }
        Ok(())
    }

    fn fill(&mut self) {
        while self.rx.pipe.pending() < RX_TRANSFERS {
            self.rx.pipe.submit(Buffer::new(RX_BYTES));
        }
    }

    /// Whether the dongle is gone.
    fn unplugged(&mut self) -> bool {
        self.chip.deadline = self.chip.usb.now() + UNPLUGGED;
        loop {
            match self.chip.read(ASIC_VERSION) {
                Ok(_) | Err(Error::TimedOut { .. }) => return false,
                Err(Error::Start {
                    source: TransferError::Disconnected,
                    ..
                }) => return true,
                // Each system has other errors for a dongle it still looks
                // for.
                Err(_) => self.chip.usb.sleep(ms(20)),
            }
        }
    }
}

impl<U: Usb> Drop for Radio<U> {
    /// Stops the chip, which would go on acknowledging frames otherwise. Its
    /// firmware keeps running. Frames under way still go out: any that are left
    /// in the chip are in the way of its next start.
    fn drop(&mut self) {
        let Radio {
            chip,
            rx,
            best_effort,
            voice,
            ..
        } = self;
        chip.deadline = chip.usb.now() + STOP_TIME;
        // Somebody else may have the dongle by now, another `Radio` in this
        // one's place for example. Our requests would still get through and
        // stop it for them. Transfers don't, so one of those tells.
        if chip.answer(Duration::ZERO).is_err() {
            return;
        }
        let now = chip.usb.now();
        let empty = chip.drain(DRAIN_TIME, || {
            rx.discard();
            best_effort.collect(now);
            voice.collect(now);
            best_effort.pipe.pending() + voice.pipe.pending() > 0
        });
        best_effort.pipe.cancel_all();
        voice.pipe.cancel_all();
        if !matches!(empty, Ok(true)) {
            tracing::debug!("the MT7612U still has frames to send");
        }
        match chip.stop_mac(STOP_TIME - DRAIN_TIME, || rx.discard()) {
            Ok(true) => {}
            Err(Error::Start { source, .. }) => {
                tracing::debug!("couldn't stop the MT7612U: {source}");
            }
            _ => tracing::debug!("the MT7612U was still busy when it was left"),
        }
    }
}

/// An endpoint for frames, and how it's doing.
struct Queue<P> {
    pipe: P,
    what: &'static str,
    /// What went wrong on it. It takes no transfers until that's mended.
    failure: Option<TransferError>,
    /// How often in a row something did.
    failures: u32,
    /// When a transfer last went through, or was queued as the first.
    progress: Instant,
}

impl<P: Pipe> Queue<P> {
    fn new(pipe: P, what: &'static str, now: Instant) -> Queue<P> {
        Queue {
            pipe,
            what,
            failure: None,
            failures: 0,
            progress: now,
        }
    }

    /// Takes back the transfers that are done, without waiting for any.
    fn collect(&mut self, now: Instant) {
        let mut cx = Context::from_waker(Waker::noop());
        while self.pipe.pending() > 0
            && let Poll::Ready(done) = self.pipe.poll_next_complete(&mut cx)
        {
            match done.status {
                Ok(()) => {
                    self.failures = 0;
                    self.progress = now;
                }
                Err(e) => self.fail(e),
            }
        }
    }

    /// Takes the frames that are there, for nobody, and makes room for more.
    fn discard(&mut self) {
        let mut cx = Context::from_waker(Waker::noop());
        while self.pipe.pending() > 0
            && let Poll::Ready(done) = self.pipe.poll_next_complete(&mut cx)
        {
            match done.status {
                Ok(()) => self.pipe.submit(Buffer::new(RX_BYTES)),
                Err(e) => self.fail(e),
            }
        }
    }

    /// Notes a failed transfer, and has all others come back.
    fn fail(&mut self, e: TransferError) {
        // Those that come back failed too.
        if self.failure.is_none() {
            tracing::debug!("the MT7612U failed at {}: {e}", self.what);
            self.failure = Some(e);
            self.failures += 1;
            self.pipe.cancel_all();
        }
    }

    /// After a failure, clears the endpoint once all transfers are back. Says
    /// whether it did.
    fn mend(&mut self) -> Result<bool, Error> {
        let Some(source) = self.failure else {
            return Ok(false);
        };
        let failed = Error::Failed {
            what: self.what,
            source,
        };
        if source == TransferError::Disconnected || self.failures > FAILURES {
            return Err(failed);
        }
        if self.pipe.pending() > 0 {
            return Ok(false);
        }
        if !self.pipe.clear_halt() {
            return Err(failed);
        }
        self.failure = None;
        Ok(true)
    }
}
