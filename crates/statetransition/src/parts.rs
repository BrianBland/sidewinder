pub const LEAST_PER_LANE: usize = 64;

pub fn lanes(threads: usize, count: usize, least: usize) -> usize {
    let most = if least == 0 { count } else { count / least };
    let wanted = if threads < most { threads } else { most };
    if wanted < 1 { 1 } else { wanted }
}

pub fn in_parts<T: Send, F: Fn(usize, usize) -> T + Sync>(count: usize, lanes: usize, work: F) -> Vec<T> {
    if lanes < 2 || count < 2 {
        return vec![work(0, count)];
    }
    let each = count.div_ceil(lanes);
    let work = &work;
    std::thread::scope(|scope| {
        let mut running = Vec::with_capacity(lanes);
        let mut start: usize = 0;
        while start < count {
            let end = if count - start > each { start + each } else { count };
            running.push(scope.spawn(move || work(start, end)));
            start = end;
        }
        let mut out: Vec<T> = Vec::with_capacity(running.len());
        for lane in running {
            out.push(lane.join().expect("a thread of a pass over the state has stopped"));
        }
        out
    })
}

pub fn in_parts_into<O: Send, T: Send, F: Fn(usize, &mut [O]) -> T + Sync>(out: &mut [O], lanes: usize, work: F) -> Vec<T> {
    let count = out.len();
    if lanes < 2 || count < 2 {
        return vec![work(0, out)];
    }
    let each = count.div_ceil(lanes);
    let work = &work;
    std::thread::scope(|scope| {
        let mut running = Vec::with_capacity(lanes);
        for (lane, part) in out.chunks_mut(each).enumerate() {
            running.push(scope.spawn(move || work(lane * each, part)));
        }
        let mut made: Vec<T> = Vec::with_capacity(running.len());
        for lane in running {
            made.push(lane.join().expect("a thread of a pass over the state has stopped"));
        }
        made
    })
}

pub fn joined<T: Copy>(mut parts: Vec<Vec<T>>) -> Vec<T> {
    if parts.len() == 1 {
        return parts.pop().unwrap_or_default();
    }
    let mut total: usize = 0;
    for part in parts.iter() {
        total += part.len();
    }
    let mut out: Vec<T> = Vec::with_capacity(total);
    for part in parts.iter() {
        out.extend_from_slice(part.as_slice());
    }
    out
}
