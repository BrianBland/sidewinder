use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::Condvar;
use std::sync::Mutex;
use std::thread::JoinHandle;
use std::time::Duration;

use beaconnet::service::apply;
use beaconnet::service::Do;
use beaconnet::service::Outbox;
use beaconnet::service::View;
use beaconnet::service::MOST_COMMANDS;
use beaconnet::BeaconNetOf;
use beaconnet::Note;
use beaconnet::Out;
use clnet::reactor::Wires;
use keyops::KeyOps;
use sys::numbers::EFD_CLOEXEC;
use sys::numbers::EFD_NONBLOCK;
use sys::Errno;

#[cfg(test)]
mod tests;

const POLL_MS: i32 = 20;
const FAREWELL_STEPS: usize = 20;

struct Shared {
    commands: Mutex<VecDeque<Do>>,
    outbox: Mutex<Outbox>,
    ready: Condvar,
    waker: i32,
}

pub struct Handle {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

fn hand_over<K: KeyOps>(shared: &Shared, wires: &mut Wires<BeaconNetOf<K>>, stopped: bool) {
    let fresh = match shared.outbox.lock() {
        Ok(mut outbox) => outbox.take_in(wires, stopped),
        Err(_) => {
            wires.node_mut().take_outs();
            wires.node_mut().take_notes();
            false
        }
    };
    if fresh {
        shared.ready.notify_all();
    }
}

fn run<K: KeyOps>(shared: Arc<Shared>, wires: Wires<BeaconNetOf<K>>) {
    let mut wires = wires;
    let mut going = true;
    while going {
        let mut commands: VecDeque<Do> = match shared.commands.lock() {
            Ok(mut queue) => core::mem::take(&mut *queue),
            Err(_) => VecDeque::new(),
        };
        while let Some(command) = commands.pop_front() {
            if !apply(wires.node_mut(), command) {
                going = false;
            }
        }
        wires.node_mut().flush();
        wires.run_once(POLL_MS);
        hand_over(&shared, &mut wires, false);
    }
    let mut step: usize = 0;
    while step < FAREWELL_STEPS {
        wires.run_once(POLL_MS);
        step += 1;
    }
    wires.shutdown();
    hand_over(&shared, &mut wires, true);
    let _ = sys::file::close(shared.waker);
}

impl Handle {
    pub fn start<K: KeyOps + Send + 'static>(net: BeaconNetOf<K>, udp: ([u8; 4], u16), tcp: Option<([u8; 4], u16)>, most_unread: usize, most_unread_bytes: usize) -> Result<Handle, Errno> {
        let mut wires = Wires::new(net, udp, tcp)?;
        let waker = sys::file::eventfd2(0, EFD_CLOEXEC | EFD_NONBLOCK)?;
        wires.set_waker(waker);
        let shared = Arc::new(Shared {
            commands: Mutex::new(VecDeque::new()),
            outbox: Mutex::new(Outbox::new(most_unread, most_unread_bytes)),
            ready: Condvar::new(),
            waker: waker,
        });
        let theirs = shared.clone();
        let spawned = std::thread::Builder::new().name("beacon-net".to_string()).spawn(move || run(theirs, wires));
        match spawned {
            Ok(thread) => Ok(Handle { shared: shared, thread: Some(thread) }),
            Err(_) => {
                let _ = sys::file::close(waker);
                Err(Errno(sys::numbers::EAGAIN))
            }
        }
    }

    pub fn send(&self, command: Do) -> bool {
        match self.shared.commands.lock() {
            Ok(mut queue) => {
                if queue.len() >= MOST_COMMANDS {
                    return false;
                }
                queue.push_back(command);
            }
            Err(_) => return false,
        }
        let _ = sys::file::write(self.shared.waker, 1u64.to_le_bytes().as_slice());
        true
    }

    pub fn take(&self, most: usize) -> Vec<Out> {
        let mut taken: Vec<Out> = Vec::new();
        if let Ok(mut outbox) = self.shared.outbox.lock() {
            outbox.drain(most, &mut taken);
        }
        taken
    }

    pub fn wait(&self, most: usize, timeout_ms: u64) -> Vec<Out> {
        let mut taken: Vec<Out> = Vec::new();
        let outbox = match self.shared.outbox.lock() {
            Ok(outbox) => outbox,
            Err(_) => return taken,
        };
        let mut outbox = outbox;
        if outbox.is_waiting() {
            outbox = match self.shared.ready.wait_timeout(outbox, Duration::from_millis(timeout_ms)) {
                Ok((outbox, _)) => outbox,
                Err(_) => return taken,
            };
        }
        outbox.drain(most, &mut taken);
        taken
    }

    pub fn take_notes(&self) -> Vec<Note> {
        match self.shared.outbox.lock() {
            Ok(mut outbox) => outbox.take_notes(),
            Err(_) => Vec::new(),
        }
    }

    pub fn view(&self) -> Option<View> {
        match self.shared.outbox.lock() {
            Ok(outbox) => outbox.view(),
            Err(_) => None,
        }
    }

    pub fn stop(&mut self) {
        self.send(Do::Stop);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
