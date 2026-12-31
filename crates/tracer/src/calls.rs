use evm::Log;
use json::Writer;

use crate::frames::End;
use crate::frames::Frame;
use crate::frames::Frames;
use crate::reasons::revert_reason;
use crate::run::Settled;
use crate::run::Trouble;
use crate::texts::kind_name;
use crate::texts::put_end;
use crate::words::quantity;
use crate::words::signed_quantity;

struct Placed {
    frame: usize,
    log: usize,
    position: u32,
}

fn by_frame(frames: &Frames) -> Vec<Placed> {
    let mut placed = Vec::with_capacity(frames.logs.len());
    for (log, owned) in frames.logs.iter().enumerate() {
        placed.push(Placed { frame: owned.frame, log, position: owned.position });
    }
    placed.sort_by_key(|entry| entry.frame);
    placed
}

fn write_logs(writer: &mut Writer, placed: &[Placed], frame: usize, logs: &[Log], first_log: u64) {
    let start = placed.partition_point(|entry| entry.frame < frame);
    if start == placed.len() || placed[start].frame != frame {
        return;
    }
    writer.key(b"logs");
    writer.begin_array();
    for entry in placed[start..].iter() {
        if entry.frame != frame {
            break;
        }
        let Some(log) = logs.get(entry.log) else {
            break;
        };
        writer.begin_object();
        writer.key(b"address");
        writer.hex_bytes(&log.address);
        writer.key(b"topics");
        writer.begin_array();
        for topic in log.topics().iter() {
            writer.hex_bytes(topic);
        }
        writer.end_array();
        writer.key(b"data");
        writer.hex_bytes(log.data.as_slice());
        writer.key(b"index");
        writer.quantity_u64(first_log.saturating_add(entry.log as u64));
        writer.key(b"position");
        writer.quantity_u64(entry.position as u64);
        writer.end_object();
    }
    writer.end_array();
}

fn open_frame(writer: &mut Writer, frames: &Frames, frame: &Frame, gas: u64, used: u64, nests: bool) -> Result<(), Trouble> {
    writer.begin_object();
    writer.key(b"from");
    writer.hex_bytes(&frame.from);
    writer.key(b"gas");
    writer.quantity_u64(gas);
    writer.key(b"gasUsed");
    writer.quantity_u64(used);
    if frame.end == End::Success || !frame.creates() {
        writer.key(b"to");
        writer.hex_bytes(&frame.to);
    }
    writer.key(b"input");
    writer.hex_bytes(frames.slice(frame.input)?);
    let output = frames.slice(frame.output)?;
    if !output.is_empty() {
        writer.key(b"output");
        writer.hex_bytes(output);
    }
    if frame.end != End::Success {
        let mut text = Vec::new();
        put_end(&mut text, &frame.end);
        writer.key(b"error");
        writer.string(text.as_slice());
    }
    if frame.end == End::Revert {
        let reason = revert_reason(output);
        if !reason.is_empty() {
            writer.key(b"revertReason");
            writer.string(reason.as_slice());
        }
    }
    if frame.calls != 0 && nests {
        writer.key(b"calls");
        writer.begin_array();
    }
    Ok(())
}

fn close_frame(writer: &mut Writer, frames: &Frames, place: usize, placed: &[Placed], logs: &[Log], settled: &Settled, nests: bool) {
    let Some(frame) = frames.all.get(place) else {
        return;
    };
    if frame.calls != 0 && nests {
        writer.end_array();
    }
    write_logs(writer, placed, place, logs, settled.first_log);
    if frame.moves_value() {
        writer.key(b"value");
        quantity(writer, &frame.value);
    }
    if settled.amsterdam {
        let root = place == 0;
        writer.key(b"regularGasUsed");
        writer.quantity_u64(if root { settled.block_execution } else { frame.execution });
        writer.key(b"stateGasUsed");
        signed_quantity(writer, if root { settled.block_state as i64 } else { frame.state });
        if root {
            writer.key(b"gasRefund");
            writer.quantity_u64(settled.refund);
        }
        writer.key(b"stateGasReservoir");
        writer.quantity_u64(frame.reservoir);
    }
    writer.key(b"type");
    writer.string(kind_name(frame.kind));
    writer.end_object();
}

pub fn write_calls(writer: &mut Writer, frames: &Frames, logs: &[Log], with_log: bool, top_only: bool, settled: &Settled) -> Result<(), Trouble> {
    if frames.all.is_empty() {
        writer.null();
        return Ok(());
    }
    let placed = if with_log { by_frame(frames) } else { Vec::new() };
    let mut open: Vec<usize> = Vec::new();
    for (place, frame) in frames.all.iter().enumerate() {
        while let Some(top) = open.last().copied() {
            if top == frame.parent {
                break;
            }
            close_frame(writer, frames, top, placed.as_slice(), logs, settled, !top_only);
            open.pop();
        }
        if place == 0 {
            if frame.parent != 0 {
                return Err(Trouble::BadFrame);
            }
            open_frame(writer, frames, frame, settled.gas_limit, settled.gas_used, !top_only)?;
        } else {
            if open.last().copied() != Some(frame.parent) {
                return Err(Trouble::BadFrame);
            }
            open_frame(writer, frames, frame, frame.gas, frame.used, true)?;
        }
        open.push(place);
        if writer.buf.len() > frames.most_bytes {
            return Ok(());
        }
        if top_only {
            break;
        }
    }
    while let Some(top) = open.pop() {
        close_frame(writer, frames, top, placed.as_slice(), logs, settled, !top_only);
    }
    Ok(())
}

pub fn write_selectors(writer: &mut Writer, frames: &Frames) -> Result<(), Trouble> {
    let mut found: Vec<([u8; 4], usize)> = Vec::new();
    for frame in frames.all.iter() {
        let input = frames.slice(frame.input)?;
        if frame.creates() || frame.native || input.len() < 4 {
            continue;
        }
        found.push(([input[0], input[1], input[2], input[3]], input.len() - 4));
    }
    found.sort_unstable();
    writer.begin_object();
    let mut at = 0;
    while at < found.len() {
        let mut next = at + 1;
        while next < found.len() && found[next] == found[at] {
            next += 1;
        }
        let mut name = Vec::with_capacity(32);
        hex::encode_prefixed(&found[at].0, &mut name);
        name.push(b'-');
        crate::words::put_decimal(&mut name, found[at].1 as u64);
        writer.key(name.as_slice());
        writer.number_u64(next.saturating_sub(at) as u64);
        at = next;
    }
    writer.end_object();
    Ok(())
}
