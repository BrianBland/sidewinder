use rpcconnection::Asked;
use rpcconnection::Chunk;
use rpcconnection::Desk;
use rpcconnection::Policy;
use rpcconnection::Step;
use rpcconnection::Submitted;

use crate::dispatch::handle_body;
use crate::dispatch::Handler;
use crate::dispatch::Scope;

pub struct Direct<'a, H> {
    pub handler: &'a mut H,
}

impl<'a, H: Handler> Desk for Direct<'a, H> {
    fn submit(&mut self, _client: u64, scope: Scope, body: &[u8]) -> Submitted {
        let mut out: Vec<u8> = Vec::new();
        handle_body(self.handler, scope, body, &mut out);
        let mut chunks: Vec<Chunk> = Vec::with_capacity(1);
        chunks.push(Chunk::Owned(out));
        Submitted::Now(chunks)
    }
}

pub fn handle_http<H: Handler>(handler: &mut H, policy: &Policy, now_seconds: u64, input: &[u8], out: &mut Vec<u8>) -> Step {
    match rpcconnection::ask_http(policy, now_seconds, input, out) {
        Asked::NeedMore => Step::NeedMore,
        Asked::Replied { consumed, close } => Step::Replied { consumed, close },
        Asked::Body { start, end, ticket } => {
            let mut body: Vec<u8> = Vec::new();
            handle_body(handler, policy.scope, &input[start..end], &mut body);
            rpcconnection::answer_http(policy, ticket, body.as_slice(), out)
        }
    }
}
