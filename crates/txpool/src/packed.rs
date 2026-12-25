use std::sync::Arc;

use kzg::BYTES_PER_BLOB;
use rlp::encode_list_header;
use rlp::encoded_len_list_header;

use crate::vetted::Vetted;

const BLOB_HEADER: [u8; 4] = [0xba, 0x02, 0x00, 0x00];
const EMPTY_LIST: [u8; 1] = [0xc0];
const POINT: usize = 48;
const POINT_HEADER: u8 = 0x80 + 48;

pub struct Packed {
    tx: Arc<Vetted>,
    front: Vec<u8>,
    elided_front: Vec<u8>,
    blobs: Vec<u8>,
    tail: Vec<u8>,
}

fn points(out: &mut Vec<u8>, bytes: &[u8]) {
    encode_list_header(out, bytes.len() / POINT * (POINT + 1));
    for point in bytes.chunks(POINT) {
        out.push(POINT_HEADER);
        out.extend_from_slice(point);
    }
}

fn front(kind: u8, payload: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(8);
    out.push(kind);
    encode_list_header(&mut out, payload);
    out
}

impl Packed {
    pub(crate) fn new(tx: Arc<Vetted>) -> Packed {
        let mut packed = Packed { tx, front: Vec::new(), elided_front: Vec::new(), blobs: Vec::new(), tail: Vec::new() };
        let Some(sidecar) = packed.tx.sidecar.clone() else { return packed };
        points(&mut packed.tail, sidecar.commitments.as_slice());
        points(&mut packed.tail, sidecar.proofs.as_slice());
        let blobs = sidecar.count() * (BYTES_PER_BLOB + BLOB_HEADER.len());
        if sidecar.version != 0 {
            packed.blobs.push(sidecar.version);
        }
        let fixed = packed.tx.raw.len() - 1 + packed.blobs.len() + packed.tail.len();
        encode_list_header(&mut packed.blobs, blobs);
        packed.front = front(packed.tx.raw[0], fixed + encoded_len_list_header(blobs) + blobs);
        packed.elided_front = front(packed.tx.raw[0], fixed + 1);
        packed
    }

    pub fn tx(&self) -> &Arc<Vetted> {
        &self.tx
    }

    pub fn kind(&self) -> u8 {
        self.tx.kind.type_byte()
    }

    pub fn whole(&self) -> bool {
        self.tx.sidecar.as_ref().is_none_or(|sidecar| sidecar.whole())
    }

    pub fn parts(&self) -> Vec<&[u8]> {
        let Some(sidecar) = self.tx.sidecar.as_ref() else { return vec![self.tx.raw.as_slice()] };
        if !sidecar.whole() {
            return self.elided();
        }
        let mut parts: Vec<&[u8]> = Vec::with_capacity(4 + 2 * sidecar.count());
        parts.push(self.front.as_slice());
        parts.push(&self.tx.raw[1..]);
        parts.push(self.blobs.as_slice());
        for index in 0..sidecar.count() {
            if let Some(blob) = sidecar.blob(index) {
                parts.push(BLOB_HEADER.as_slice());
                parts.push(blob);
            }
        }
        parts.push(self.tail.as_slice());
        parts
    }

    fn elided(&self) -> Vec<&[u8]> {
        match self.tx.sidecar.as_ref() {
            None => vec![self.tx.raw.as_slice()],
            Some(sidecar) => {
                let version = if sidecar.version != 0 { &self.blobs[..1] } else { &self.blobs[..0] };
                vec![self.elided_front.as_slice(), &self.tx.raw[1..], version, EMPTY_LIST.as_slice(), self.tail.as_slice()]
            }
        }
    }

    pub fn whole_len(&self) -> usize {
        match self.tx.sidecar.as_ref() {
            None => self.tx.raw.len(),
            Some(sidecar) => {
                let blobs = sidecar.count() * (BLOB_HEADER.len() + BYTES_PER_BLOB);
                self.front.len() + self.tx.raw.len() - 1 + self.blobs.len() + blobs + self.tail.len()
            }
        }
    }

    pub fn len(&self) -> usize {
        self.parts().iter().map(|part| part.len()).sum()
    }

    pub fn elided_len(&self) -> usize {
        self.elided().iter().map(|part| part.len()).sum()
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        for part in self.parts() {
            out.extend_from_slice(part);
        }
    }

    pub fn write_elided(&self, out: &mut Vec<u8>) {
        for part in self.elided() {
            out.extend_from_slice(part);
        }
    }
}
