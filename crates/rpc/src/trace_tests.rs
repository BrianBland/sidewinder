use json::Document;

use crate::{decode_request, BlockTag, Request, Scope, TraceFilter, TraceRequest};

fn decoded(method: &str, params: &str) -> Result<TraceRequest, i32> {
    let body = ["{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"", method, "\",\"params\":", params, "}"].concat();
    let document = Document::parse(body.as_bytes()).unwrap();
    let call = jsonrpc::parse_call(document.root()).unwrap();
    match decode_request(Scope::Public, &call) {
        Ok(Request::Trace(request)) => Ok(request),
        Ok(_) => Err(0),
        Err(code) => Err(code),
    }
}

fn hash() -> String {
    ["\"0x", "ab".repeat(32).as_str(), "\""].concat()
}

#[test]
fn debug_traces_keep_their_options_as_they_came() {
    let hash = hash();
    let plain = decoded("debug_traceTransaction", &format!("[{hash}]")).unwrap();
    assert!(plain == TraceRequest::Transaction { hash: [0xab; 32], options: b"null".to_vec() });
    let named = decoded("debug_traceTransaction", &format!("[{hash}, {{\"tracer\": \"callTracer\"}}]")).unwrap();
    assert!(named == TraceRequest::Transaction { hash: [0xab; 32], options: b"{\"tracer\": \"callTracer\"}".to_vec() });
    let number = decoded("debug_traceBlockByNumber", "[\"0x10\", null]").unwrap();
    assert!(number == TraceRequest::Block { tag: BlockTag::Number(16), options: b"null".to_vec() });
    let block = decoded("debug_traceBlockByHash", &format!("[{hash}]")).unwrap();
    assert!(block == TraceRequest::Block { tag: BlockTag::Hash([0xab; 32]), options: b"null".to_vec() });
    let raw = decoded("debug_traceBlock", "[\"0xc0de\", {}]").unwrap();
    assert!(raw == TraceRequest::RawBlock { raw: vec![0xc0, 0xde], options: b"{}".to_vec() });
    for (method, params) in [
        ("debug_traceTransaction", "[]"),
        ("debug_traceTransaction", "[\"0x12\"]"),
        ("debug_traceTransaction", "[1, {}]"),
        ("debug_traceBlockByNumber", "[\"0x10\", []]"),
        ("debug_traceBlockByNumber", "[\"0x10\", {}, {}]"),
        ("debug_traceBlockByHash", "[\"latest\"]"),
        ("debug_traceBlock", "[\"c0de\"]"),
        ("debug_traceBlock", "[\"0xc0d\"]"),
        ("debug_traceCall", "[\"0x12\"]"),
    ] {
        assert!(decoded(method, params) == Err(jsonrpc::INVALID_PARAMS), "{method} {params}");
    }
}

#[test]
fn calls_bring_their_access_lists() {
    let account = ["0x", "11".repeat(20).as_str()].concat();
    let object = format!("{{\"to\":\"{account}\",\"accessList\":[{{\"address\":\"{account}\",\"storageKeys\":[\"0x{}\"]}},{{\"address\":\"{account}\"}}]}}", "02".repeat(32));
    let list = vec![([0x11; 20], vec![[2; 32]]), ([0x11; 20], Vec::new())];
    match decoded("debug_traceCall", &format!("[{object}, \"latest\", {{\"txIndex\":\"0x1\"}}]")).unwrap() {
        TraceRequest::Call { request, list: held, tag, options } => {
            assert!(request.to == Some([0x11; 20]) && held == list && tag == BlockTag::Latest);
            assert!(options == b"{\"txIndex\":\"0x1\"}".to_vec());
        }
        _ => panic!("not a call"),
    }
    match decoded("trace_call", &format!("[{object}, [\"trace\"], \"0x5\"]")).unwrap() {
        TraceRequest::ParityCalls { calls, tag, many } => {
            assert!(calls.len() == 1 && calls[0].1 == list && calls[0].2 == b"[\"trace\"]".to_vec());
            assert!(tag == BlockTag::Number(5) && !many);
        }
        _ => panic!("not a parity call"),
    }
    match decoded("trace_callMany", &format!("[[[{object}, [\"vmTrace\"]], [{{}}, []]]]")).unwrap() {
        TraceRequest::ParityCalls { calls, tag, many } => assert!(calls.len() == 2 && calls[1].1.is_empty() && tag == BlockTag::Latest && many),
        _ => panic!("not parity calls"),
    }
    assert!(matches!(decoded("eth_createAccessList", &format!("[{object}, \"0x5\"]")), Ok(TraceRequest::AccessList { tag: BlockTag::Number(5), .. })));
    let many = ["[[", vec!["[{},[]]"; crate::MOST_CALLS_IN_ONE + 1].join(",").as_str(), "]]"].concat();
    let long = format!("[{{\"accessList\":[{}]}}]", vec![format!("{{\"address\":\"{account}\"}}"); 4097].join(","));
    for (method, params) in [
        ("trace_call", "[{}]"),
        ("trace_call", "[{}, {}]"),
        ("trace_callMany", "[[[{}]]]"),
        ("trace_callMany", many.as_str()),
        ("eth_createAccessList", "[{\"accessList\":{}}]"),
        ("eth_createAccessList", "[{\"accessList\":[{\"storageKeys\":[]}]}]"),
        ("eth_createAccessList", long.as_str()),
    ] {
        assert!(decoded(method, params) == Err(jsonrpc::INVALID_PARAMS), "{method}");
    }
}

#[test]
fn frames_are_found_by_block_transaction_path_and_filter() {
    let hash = hash();
    assert!(decoded("trace_block", "[\"finalized\"]").unwrap() == TraceRequest::FramesOfBlock(BlockTag::Finalized));
    assert!(decoded("trace_block", &format!("[{hash}]")).unwrap() == TraceRequest::FramesOfBlock(BlockTag::Hash([0xab; 32])));
    assert!(decoded("trace_transaction", &format!("[{hash}]")).unwrap() == TraceRequest::FramesOfTransaction { hash: [0xab; 32], path: None });
    assert!(decoded("trace_get", &format!("[{hash}, [\"0x0\", 3]]")).unwrap() == TraceRequest::FramesOfTransaction { hash: [0xab; 32], path: Some(vec![0, 3]) });
    assert!(decoded("trace_replayTransaction", &format!("[{hash}, [\"trace\"]]")).unwrap() == TraceRequest::ReplayTransaction { hash: [0xab; 32], kinds: b"[\"trace\"]".to_vec() });
    assert!(decoded("trace_replayBlockTransactions", "[\"0x7\", []]").unwrap() == TraceRequest::ReplayBlock { tag: BlockTag::Number(7), kinds: b"[]".to_vec() });
    let every = TraceFilter { from_block: None, to_block: None, from: Vec::new(), to: Vec::new(), both: false, after: 0, count: None };
    assert!(decoded("trace_filter", "[{}]").unwrap() == TraceRequest::Filter(every.clone()));
    let account = ["0x", "11".repeat(20).as_str()].concat();
    let some = format!("[{{\"fromBlock\":\"0x1\",\"toBlock\":\"0x2\",\"fromAddress\":[\"{account}\"],\"toAddress\":null,\"after\":4,\"count\":\"0x9\",\"mode\":\"intersection\"}}]");
    let wanted = TraceFilter { from_block: Some(BlockTag::Number(1)), to_block: Some(BlockTag::Number(2)), from: vec![[0x11; 20]], both: true, after: 4, count: Some(9), ..every };
    assert!(decoded("trace_filter", &some).unwrap() == TraceRequest::Filter(wanted));
    for (method, params) in [("trace_filter", "[]"), ("trace_filter", "[{\"mode\":\"xor\"}]"), ("trace_filter", "[{\"fromAddress\":\"0x11\"}]"), ("trace_get", "[\"0x1\", []]")] {
        assert!(decoded(method, params) == Err(jsonrpc::INVALID_PARAMS), "{method} {params}");
    }
}
