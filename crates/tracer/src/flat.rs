use evm::Address;
use evm::FrameKind;
use evm::B256;
use json::Writer;

use crate::frames::End;
use crate::frames::Frame;
use crate::frames::Frames;
use crate::run::Settled;
use crate::run::Trouble;
use crate::texts::low_kind_name;
use crate::texts::parity_text;
use crate::texts::put_converted;
use crate::texts::put_end;
use crate::words::quantity;
use crate::words::signed_quantity;

#[derive(Clone, Copy)]
pub struct Location {
    pub block: Option<(B256, u64)>,
    pub transaction: Option<(B256, u64)>,
}

struct Place {
    subtraces: u32,
    sibling: u32,
    hidden: bool,
}

fn walk<F: Fn(&Frame) -> bool>(frames: &Frames, hides: F) -> Result<Vec<Place>, Trouble> {
    let mut places: Vec<Place> = Vec::with_capacity(frames.all.len());
    for frame in frames.all.iter() {
        if places.is_empty() {
            if frame.parent != 0 {
                return Err(Trouble::BadFrame);
            }
            places.push(Place { subtraces: 0, sibling: 0, hidden: false });
            continue;
        }
        let parent = places.get_mut(frame.parent).ok_or(Trouble::BadFrame)?;
        let sibling = parent.subtraces;
        let hidden = hides(frame);
        if !hidden {
            parent.subtraces = sibling.saturating_add(1);
        }
        places.push(Place { subtraces: 0, sibling, hidden });
    }
    Ok(places)
}

fn write_path(writer: &mut Writer, path: &[u32]) {
    writer.begin_array();
    for step in path.iter() {
        writer.number_u64(*step as u64);
    }
    writer.end_array();
}

fn write_action(writer: &mut Writer, frames: &Frames, frame: &Frame, gas: u64, amsterdam: bool) -> Result<(), Trouble> {
    writer.begin_object();
    if frame.kind == FrameKind::SelfDestruct {
        writer.key(b"address");
        writer.hex_bytes(&frame.from);
        writer.key(b"balance");
        quantity(writer, &frame.value);
        writer.key(b"refundAddress");
        writer.hex_bytes(&frame.to);
        writer.end_object();
        return Ok(());
    }
    writer.key(if frame.creates() { b"creationMethod" } else { b"callType" });
    writer.string(low_kind_name(frame.kind));
    writer.key(b"from");
    writer.hex_bytes(&frame.from);
    writer.key(b"gas");
    writer.quantity_u64(gas);
    if amsterdam {
        writer.key(b"stateGasReservoir");
        writer.quantity_u64(frame.reservoir);
    }
    writer.key(if frame.creates() { b"init" } else { b"input" });
    writer.hex_bytes(frames.slice(frame.input)?);
    if !frame.creates() {
        writer.key(b"to");
        writer.hex_bytes(&frame.to);
    }
    writer.key(b"value");
    quantity(writer, &frame.value);
    writer.end_object();
    Ok(())
}

fn write_output(writer: &mut Writer, frames: &Frames, frame: &Frame, used: u64, state: Option<i64>, address: Option<&Address>, creates: bool) -> Result<(), Trouble> {
    let output = frames.slice(frame.output)?;
    writer.begin_object();
    if let Some(address) = address {
        writer.key(b"address");
        writer.hex_bytes(address);
    }
    if creates {
        writer.key(b"code");
        writer.hex_bytes(output);
    }
    writer.key(b"gasUsed");
    writer.quantity_u64(used);
    if let Some(state) = state {
        writer.key(b"stateGasUsed");
        signed_quantity(writer, state);
    }
    if !creates {
        writer.key(b"output");
        writer.hex_bytes(output);
    }
    writer.end_object();
    Ok(())
}

fn type_name(frame: &Frame) -> &'static [u8] {
    if frame.creates() {
        b"create"
    } else if frame.kind == FrameKind::SelfDestruct {
        b"suicide"
    } else {
        b"call"
    }
}

fn write_block(writer: &mut Writer, location: &Location) {
    if let Some((hash, number)) = &location.block {
        writer.key(b"blockHash");
        writer.hex_bytes(hash);
        writer.key(b"blockNumber");
        writer.number_u64(*number);
    }
}

fn write_transaction(writer: &mut Writer, location: &Location) {
    if let Some((hash, position)) = &location.transaction {
        writer.key(b"transactionHash");
        writer.hex_bytes(hash);
        writer.key(b"transactionPosition");
        writer.number_u64(*position);
    }
}

pub fn write_flat(writer: &mut Writer, frames: &Frames, natives: bool, convert: bool, settled: &Settled, location: &Location) -> Result<(), Trouble> {
    let places = walk(frames, |frame| !natives && frame.native && matches!(frame.kind, FrameKind::Call | FrameKind::StaticCall))?;
    let mut path: Vec<u32> = Vec::new();
    writer.begin_array();
    for (at, (frame, place)) in frames.all.iter().zip(places.iter()).enumerate() {
        if place.hidden {
            continue;
        }
        path.truncate(frame.depth.saturating_sub(1));
        if at != 0 {
            path.push(place.sibling);
        }
        let (gas, used) = if at == 0 { (settled.gas_limit, settled.gas_used) } else { (frame.gas, frame.used) };
        writer.begin_object();
        writer.key(b"action");
        write_action(writer, frames, frame, gas, false)?;
        match &location.block {
            Some(_) => write_block(writer, location),
            None => {
                writer.key(b"blockHash");
                writer.null();
                writer.key(b"blockNumber");
                writer.number_u64(0);
            }
        }
        if frame.end != End::Success {
            let mut text = Vec::new();
            if convert {
                put_converted(&mut text, &frame.end);
            } else {
                put_end(&mut text, &frame.end);
            }
            writer.key(b"error");
            writer.string(text.as_slice());
        }
        if frame.kind != FrameKind::SelfDestruct && !matches!(frame.end, End::Halt(_)) {
            writer.key(b"result");
            let address = if frame.creates() && frame.end == End::Success { Some(&frame.to) } else { None };
            write_output(writer, frames, frame, used, None, address, frame.creates())?;
        }
        writer.key(b"subtraces");
        writer.number_u64(place.subtraces as u64);
        writer.key(b"traceAddress");
        write_path(writer, path.as_slice());
        match &location.transaction {
            Some(_) => write_transaction(writer, location),
            None => {
                writer.key(b"transactionHash");
                writer.null();
                writer.key(b"transactionPosition");
                writer.number_u64(0);
            }
        }
        writer.key(b"type");
        writer.string(type_name(frame));
        writer.end_object();
        if writer.buf.len() > frames.most_bytes {
            return Ok(());
        }
    }
    writer.end_array();
    Ok(())
}

pub struct Wanted<'a> {
    pub from: &'a [Address],
    pub to: &'a [Address],
    pub both: bool,
    pub path: Option<&'a [u64]>,
}

impl Wanted<'_> {
    pub fn all() -> Wanted<'static> {
        Wanted { from: &[], to: &[], both: true, path: None }
    }

    fn takes(&self, frame: &Frame, path: &[u32]) -> bool {
        if let Some(wanted) = self.path {
            if wanted.len() != path.len() || wanted.iter().zip(path.iter()).any(|(left, right)| *left != *right as u64) {
                return false;
            }
        }
        let sends = self.from.contains(&frame.from);
        let created = !frame.creates() || frame.end == End::Success;
        let receives = created && self.to.contains(&frame.to);
        if self.both || self.from.is_empty() || self.to.is_empty() {
            return (sends || self.from.is_empty()) && (receives || self.to.is_empty());
        }
        sends || receives
    }
}

pub fn write_frames(writer: &mut Writer, frames: &Frames, wanted: &Wanted, settled: &Settled, location: &Location, ends: &mut Vec<usize>) -> Result<(), Trouble> {
    let places = walk(frames, |frame| frame.native && frame.value.is_zero())?;
    let mut path: Vec<u32> = Vec::new();
    for (at, (frame, place)) in frames.all.iter().zip(places.iter()).enumerate() {
        if place.hidden {
            continue;
        }
        path.truncate(frame.depth.saturating_sub(1));
        if at != 0 {
            path.push(place.sibling);
        }
        if !wanted.takes(frame, path.as_slice()) {
            continue;
        }
        writer.begin_object();
        writer.key(b"action");
        write_action(writer, frames, frame, frame.gas, settled.amsterdam)?;
        write_block(writer, location);
        let failed = frame.end != End::Success;
        if failed {
            writer.key(b"error");
            writer.string(parity_text(&frame.end));
        }
        writer.key(b"result");
        if frame.kind == FrameKind::SelfDestruct || matches!(frame.end, End::Halt(_)) {
            writer.null();
        } else {
            let creates = frame.creates() && !failed;
            let address = if creates { Some(&frame.to) } else { None };
            let (used, state) = if settled.amsterdam { (frame.execution, Some(frame.state)) } else { (frame.used, None) };
            write_output(writer, frames, frame, used, state, address, creates)?;
        }
        writer.key(b"subtraces");
        writer.number_u64(place.subtraces as u64);
        writer.key(b"traceAddress");
        write_path(writer, path.as_slice());
        write_transaction(writer, location);
        writer.key(b"type");
        writer.string(type_name(frame));
        writer.end_object();
        ends.push(writer.buf.len());
        if writer.buf.len() > frames.most_bytes {
            return Ok(());
        }
    }
    Ok(())
}
