use json::Document;
use json::Kind;
use json::Value;

use crate::answer::{join, length, render, Answer, Refusal, INVALID_PARAMS, INVALID_REQUEST, LIMIT_EXCEEDED, METHOD_NOT_FOUND, NULL_ID, PARSE_ERROR};
use crate::engine::{CAPABILITIES, ETHEREUM_CAPABILITIES};
use crate::params::{arguments, fixed, list, object, text, Wrong};
use crate::request::{decode, Request};
use http::Chunk;
use http::Scope;

pub const MAX_BATCH_CALLS: usize = 1024;
pub const PUBLIC_MAX_BATCH_CALLS: usize = 100;
const DEEPEST: usize = 64;
const CLIENT: &[u8] = b"sidewinder";

pub enum Call {
    Settled(Vec<Chunk>),
    Open { id: Option<Vec<u8>>, request: Request },
}

pub struct Calls {
    pub batch: bool,
    pub calls: Vec<Call>,
}

pub fn answer(id: Option<&[u8]>, answer: Answer) -> Vec<Chunk> {
    match id {
        Some(id) => render(id, answer),
        None => Vec::new(),
    }
}

impl Calls {
    fn single(call: Call) -> Calls {
        let mut calls: Vec<Call> = Vec::with_capacity(1);
        calls.push(call);
        Calls { batch: false, calls }
    }

    pub fn answered(self, most: usize, mut decide: impl FnMut(Request) -> Answer) -> Vec<Chunk> {
        let mut total: usize = 0;
        let mut answers: Vec<Vec<Chunk>> = Vec::with_capacity(self.calls.len());
        for call in self.calls {
            let answered = match call {
                Call::Settled(chunks) => chunks,
                Call::Open { id, request } => {
                    let id = id.as_deref();
                    let chunks = if total > most { Vec::new() } else { answer(id, decide(request)) };
                    total = total.saturating_add(length(chunks.as_slice()));
                    if total > most { answer(id, Answer::Refused(Refusal::new(LIMIT_EXCEEDED, "response too large"))) } else { chunks }
                }
            };
            answers.push(answered);
        }
        join(answers, self.batch)
    }
}

fn known(scope: Scope, method: &[u8], params: Option<Value>) -> Option<Result<Answer, Wrong>> {
    Some(match method {
        b"web3_clientVersion" => arguments::<0>(params, 0).map(|_| Answer::Text(CLIENT.to_vec())),
        b"engine_exchangeCapabilities" if scope.is_engine() => {
            let offered = arguments::<1>(params, 1).and_then(|[names]| list(names, usize::MAX, text));
            offered.map(|_| Answer::Json(if scope.is_ethereum() { ETHEREUM_CAPABILITIES.to_vec() } else { CAPABILITIES.to_vec() }))
        }
        b"engine_getClientVersionV1" if scope.is_engine() => arguments::<1>(params, 1).and_then(|[theirs]| client_version(theirs)),
        _ => return None,
    })
}

fn client_version(theirs: Option<Value>) -> Result<Answer, Wrong> {
    let theirs = object(theirs)?;
    for name in [b"code".as_slice(), b"name", b"version"] {
        text(theirs.get(name))?;
    }
    fixed::<4>(theirs.get(b"commit"))?;
    Ok(Answer::Json(b"[{\"code\":\"SW\",\"name\":\"sidewinder\",\"version\":\"0\",\"commit\":\"0x00000000\"}]".to_vec()))
}

fn valid_params(params: Option<Value>) -> bool {
    params.is_none_or(|params| matches!(params.kind(), Kind::Null | Kind::Array | Kind::Object))
}

fn decode_call(scope: Scope, value: Value) -> Call {
    let id = value.get(b"id");
    let sound = value.kind() == Kind::Object && id.is_none_or(|id| matches!(id.kind(), Kind::Number | Kind::String | Kind::Null));
    if !sound {
        return Call::Settled(render(NULL_ID, Answer::Refused(Refusal::of(INVALID_REQUEST))));
    }
    let params = value.get(b"params");
    let mut method: Vec<u8> = Vec::new();
    let named = value.get(b"method").is_some_and(|name| name.unescape_into(&mut method));
    if !named || !value.get(b"jsonrpc").is_some_and(|version| version.str_equals(b"2.0")) || !valid_params(params) {
        return Call::Settled(render(id.map_or(NULL_ID, |id| id.raw()), Answer::Refused(Refusal::of(INVALID_REQUEST))));
    }
    let params = params.filter(|params| !params.is_null());
    let id = id.map(|id| id.raw());
    let settled = match known(scope, method.as_slice(), params) {
        Some(told) => told,
        None => match decode(scope, method.as_slice(), params) {
            Ok(request) => return Call::Open { id: id.map(|id| id.to_vec()), request },
            Err(wrong) => Err(wrong),
        },
    };
    let told = match settled {
        Ok(told) => told,
        Err(Wrong::Method) => Answer::Refused(Refusal::of(METHOD_NOT_FOUND)),
        Err(Wrong::Params) => Answer::Refused(Refusal::of(INVALID_PARAMS)),
    };
    Call::Settled(answer(id, told))
}

pub fn decode_body(scope: Scope, body: &[u8], most: usize) -> Calls {
    let refused = |code: i32| Calls::single(Call::Settled(render(NULL_ID, Answer::Refused(Refusal::of(code)))));
    let Ok(document) = Document::parse_with_max_depth(body, DEEPEST) else { return refused(PARSE_ERROR) };
    let root = document.root();
    let most = if most == 0 { MAX_BATCH_CALLS } else { most.min(MAX_BATCH_CALLS) };
    if root.kind() != Kind::Array {
        return Calls::single(decode_call(scope, root));
    }
    if root.len() == 0 || root.len() > most {
        return refused(INVALID_REQUEST);
    }
    let mut calls: Vec<Call> = Vec::with_capacity(root.len());
    let mut items = root.iter_array();
    while let Some(item) = items.next() {
        calls.push(decode_call(scope, item));
    }
    Calls { batch: true, calls }
}
