//! What the driver needs from USB, as two traits, so that the tests can put a
//! simulated chip in the dongle's place. They keep to nusb's own types and
//! methods.

use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use nusb::transfer::{
    Buffer, Bulk, Completion, ControlIn, ControlOut, EndpointDirection, In, Out, TransferError,
};
use nusb::{Endpoint, Interface, MaybeFuture};

use crate::Error;
use crate::chip::{INTERFACE, endpoints};

/// The dongle's control endpoint, and the time.
pub(crate) trait Usb {
    type In: Pipe;
    type Out: Pipe;

    /// Reads from the dongle. Out of time counts as
    /// [`TransferError::Cancelled`].
    fn control_in(&self, request: ControlIn, timeout: Duration) -> Result<Vec<u8>, TransferError>;
    fn control_out(&self, request: ControlOut, timeout: Duration) -> Result<(), TransferError>;
    fn now(&self) -> Instant;
    fn sleep(&self, time: Duration);
}

/// A bulk endpoint with the transfers queued on it, oldest first.
pub(crate) trait Pipe {
    fn submit(&mut self, buffer: Buffer);
    fn pending(&self) -> usize;
    /// The oldest transfer, once it's done. There has to be one.
    fn poll_next_complete(&mut self, cx: &mut Context<'_>) -> Poll<Completion>;
    /// The same, blocking for at most `timeout`.
    fn wait_next_complete(&mut self, timeout: Duration) -> Option<Completion>;
    /// Asks for every transfer back. They still complete one by one.
    fn cancel_all(&mut self);
    /// Clears a stall, and says whether that worked. No transfer may be
    /// queued.
    fn clear_halt(&mut self) -> bool;
}

/// The bulk endpoints the driver uses, by what goes through them.
pub(crate) struct Pipes<U: Usb> {
    /// Frames received.
    pub rx: U::In,
    /// The MCU's answers.
    pub answers: U::In,
    /// Firmware and commands for the MCU.
    pub commands: U::Out,
    /// Frames to send, with the medium access of best effort traffic.
    pub best_effort: U::Out,
    /// Frames to send, with that of voice, the most eager.
    pub voice: U::Out,
}

/// A real dongle.
pub(crate) struct Dongle(Interface);

impl Dongle {
    /// Takes the dongle from the kernel's driver and opens its endpoints.
    pub fn claim(device: &nusb::Device) -> Result<(Dongle, Pipes<Dongle>), Error> {
        let failed = |step| move |source| Error::Usb { step, source };

        // macOS leaves a device alone that it has no driver for.
        if device.active_configuration().is_err() {
            device
                .set_configuration(1)
                .wait()
                .map_err(failed("configuring the device"))?;
        }
        let [rx, answers, commands, best_effort, voice] =
            endpoints(device).ok_or(Error::Chip(None))?;

        // Not nusb's call that detaches and claims in one: that one gives the
        // interface back when it's dropped. The kernel's driver then starts
        // a chip that may just have failed to start, and can hang for good
        // over it, this process with it.
        if let Err(e) = device.detach_kernel_driver(INTERFACE) {
            // ENODATA: there's none.
            if e.os_error() != Some(61) {
                return Err(failed("detaching the kernel's driver")(e));
            }
        }
        let interface = device
            .claim_interface(INTERFACE)
            .wait()
            .map_err(failed("claiming the interface"))?;

        let opening = failed("opening an endpoint");
        let input = |address| interface.endpoint(address).map_err(opening);
        let output = |address| interface.endpoint(address).map_err(opening);
        let pipes = Pipes {
            rx: input(rx)?,
            answers: input(answers)?,
            commands: output(commands)?,
            best_effort: output(best_effort)?,
            voice: output(voice)?,
        };
        Ok((Dongle(interface), pipes))
    }
}

impl Usb for Dongle {
    type In = Endpoint<Bulk, In>;
    type Out = Endpoint<Bulk, Out>;

    fn control_in(&self, request: ControlIn, timeout: Duration) -> Result<Vec<u8>, TransferError> {
        self.0.control_in(request, timeout).wait()
    }

    fn control_out(&self, request: ControlOut, timeout: Duration) -> Result<(), TransferError> {
        self.0.control_out(request, timeout).wait()
    }

    fn now(&self) -> Instant {
        Instant::now()
    }

    fn sleep(&self, time: Duration) {
        std::thread::sleep(time);
    }
}

impl<D: EndpointDirection> Pipe for Endpoint<Bulk, D> {
    fn submit(&mut self, buffer: Buffer) {
        self.submit(buffer);
    }

    fn pending(&self) -> usize {
        self.pending()
    }

    fn poll_next_complete(&mut self, cx: &mut Context<'_>) -> Poll<Completion> {
        self.poll_next_complete(cx)
    }

    fn wait_next_complete(&mut self, timeout: Duration) -> Option<Completion> {
        self.wait_next_complete(timeout)
    }

    fn cancel_all(&mut self) {
        self.cancel_all();
    }

    fn clear_halt(&mut self) -> bool {
        Endpoint::clear_halt(self).wait().is_ok()
    }
}
