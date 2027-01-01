mod calls;
mod calls_vectors;
mod engine;
mod engine_ethereum;
mod engine_ethereum_vectors;
mod engine_vectors;
mod eth;
mod eth_vectors;
mod ethereum;
mod ethereum_vectors;
mod proof;
mod proof_vectors;
mod trace;
mod vectors;
mod wire;
mod ws;

use http::{Chunk, Scope};
use crate::{decode_body, Call, Request};

fn text(chunks: Vec<Chunk>) -> Vec<u8> {
    chunks.iter().flat_map(|chunk| chunk.bytes().iter().copied()).collect()
}

fn code_in(answer: &[u8]) -> Option<i32> {
    let document = json::Document::parse(answer).unwrap();
    let code = document.root().get(b"error")?.get(b"code")?.as_number_raw()?;
    std::str::from_utf8(code).unwrap().parse().ok()
}

fn asked(scope: Scope, body: &[u8]) -> Result<Request, i32> {
    match decode_body(scope, body, 1).calls.pop().unwrap() {
        Call::Open { request, .. } => Ok(request),
        Call::Settled(chunks) => Err(code_in(&text(chunks)).unwrap()),
    }
}

fn asked_with(scope: Scope, method: &str, params: &str) -> Result<Request, i32> {
    asked(scope, format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{method}\",\"params\":{params}}}").as_bytes())
}

fn write_transaction(writer: &mut json::Writer, raw: &[u8], sender: &[u8; 20], placement: Option<&crate::Placement>, deposit: Option<&crate::DepositFacts>) -> bool {
    crate::write_transaction_named(writer, raw, &keccak::keccak256(raw), sender, placement, deposit)
}
