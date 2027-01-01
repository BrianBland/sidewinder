use super::asked_with;
use http::Scope;
use crate::{BlockTag, Request, TraceRequest};

fn decoded(method: &str, params: &str) -> Result<TraceRequest, i32> {
    match asked_with(Scope::Public, method, params) {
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
        assert!(decoded(method, params) == Err(crate::INVALID_PARAMS), "{method} {params}");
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
    assert!(matches!(decoded("eth_createAccessList", &format!("[{object}, \"0x5\"]")), Ok(TraceRequest::AccessList { tag: BlockTag::Number(5), .. })));
    let long = format!("[{{\"accessList\":[{}]}}]", vec![format!("{{\"address\":\"{account}\"}}"); 4097].join(","));
    for (method, params) in [
        ("eth_createAccessList", "[{\"accessList\":{}}]"),
        ("eth_createAccessList", "[{\"accessList\":[{\"storageKeys\":[]}]}]"),
        ("eth_createAccessList", long.as_str()),
    ] {
        assert!(decoded(method, params) == Err(crate::INVALID_PARAMS), "{method}");
    }
}
