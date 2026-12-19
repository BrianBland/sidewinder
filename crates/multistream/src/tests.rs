use crate::vectors::{
    EMPTY_MESSAGE, HEADER_MESSAGE, LARGEST_MESSAGE, MISSING_NEWLINE_MESSAGE, NEGOTIATIONS, NOT_AVAILABLE_MESSAGE, OVERSIZED_MESSAGE,
    UNKNOWN_PROPOSAL_MESSAGE, WRONG_HEADER_MESSAGE,
};
use crate::{Dialer, Error, Listener, Step, MAX_PROPOSALS};

fn run(dialer_names: &[&[u8]], listener_names: &[&[u8]], chunk: usize) -> (Vec<u8>, Vec<u8>, Result<Step, Error>, Option<usize>) {
    let mut dialer = Dialer::new(dialer_names);
    let mut listener = Listener::new(listener_names);
    let mut to_listener_log = Vec::new();
    let mut to_dialer_log = Vec::new();
    let mut to_listener = Vec::new();
    let mut to_dialer = Vec::new();
    dialer.start(&mut to_listener).unwrap();
    let mut listener_selected = None;
    let mut listener_pending: Vec<u8> = Vec::new();
    let mut dialer_pending: Vec<u8> = Vec::new();
    let mut dialer_result = Ok(Step { consumed: 0, selected: None });
    for _ in 0..100000 {
        let mut progressed = false;
        if !to_listener.is_empty() {
            let take = if chunk < to_listener.len() { chunk } else { to_listener.len() };
            to_listener_log.extend_from_slice(&to_listener[0..take]);
            listener_pending.extend_from_slice(&to_listener[0..take]);
            to_listener = to_listener.split_off(take);
            if listener_selected.is_none() {
                let step = listener.receive(&listener_pending, &mut to_dialer).unwrap();
                listener_pending = listener_pending.split_off(step.consumed);
                listener_selected = step.selected;
            }
            progressed = true;
        }
        if !to_dialer.is_empty() {
            let take = if chunk < to_dialer.len() { chunk } else { to_dialer.len() };
            to_dialer_log.extend_from_slice(&to_dialer[0..take]);
            dialer_pending.extend_from_slice(&to_dialer[0..take]);
            to_dialer = to_dialer.split_off(take);
            match dialer.receive(&dialer_pending, &mut to_listener) {
                Ok(step) => {
                    dialer_pending = dialer_pending.split_off(step.consumed);
                    if step.selected.is_some() {
                        dialer_result = Ok(step);
                    }
                }
                Err(error) => {
                    dialer_result = Err(error);
                    assert!(to_dialer.is_empty());
                }
            }
            progressed = true;
        }
        if !progressed {
            break;
        }
    }
    assert!(listener_pending.is_empty());
    (to_listener_log, to_dialer_log, dialer_result, listener_selected)
}

#[test]
fn negotiations_produce_the_oracle_transcripts() {
    for case in NEGOTIATIONS {
        for chunk in [1usize, 2, 7, 4096] {
            let (to_listener, to_dialer, dialer_result, listener_selected) = run(case.0, case.1, chunk);
            assert_eq!(to_listener.as_slice(), case.2);
            assert_eq!(to_dialer.as_slice(), case.3);
            if case.4 < 0 {
                assert_eq!(dialer_result, Err(Error::NoProtocolAccepted));
                assert_eq!(listener_selected, None);
            } else {
                assert_eq!(dialer_result.unwrap().selected, Some(case.4 as usize));
                assert_eq!(listener_selected, Some(case.5 as usize));
            }
        }
    }
}

#[test]
fn bytes_after_the_selection_are_left_for_the_protocol() {
    let case = &NEGOTIATIONS[0];
    let mut inbound = Vec::new();
    inbound.extend_from_slice(case.2);
    inbound.extend_from_slice(&[0x00, 0x20, 0xaa]);
    let mut listener = Listener::new(case.1);
    let mut out = Vec::new();
    let step = listener.receive(&inbound, &mut out).unwrap();
    assert_eq!(step, Step { consumed: case.2.len(), selected: Some(0) });
    assert_eq!(out.as_slice(), case.3);
    assert_eq!(listener.receive(&inbound[step.consumed..], &mut out), Err(Error::Finished));

    let mut reply = Vec::new();
    reply.extend_from_slice(case.3);
    reply.extend_from_slice(&[0x01, 0x02]);
    let mut dialer = Dialer::new(case.0);
    let mut sent = Vec::new();
    dialer.start(&mut sent).unwrap();
    let step = dialer.receive(&reply, &mut sent).unwrap();
    assert_eq!(step, Step { consumed: case.3.len(), selected: Some(0) });
}

#[test]
fn malformed_messages_fail_both_roles() {
    let rejected: &[(&[u8], Error)] = &[
        (OVERSIZED_MESSAGE, Error::MessageTooLarge),
        (WRONG_HEADER_MESSAGE, Error::UnexpectedHeader),
        (MISSING_NEWLINE_MESSAGE, Error::MissingNewline),
        (EMPTY_MESSAGE, Error::MissingNewline),
        (&[0x80, 0x00], Error::InvalidLength),
        (LARGEST_MESSAGE, Error::UnexpectedHeader),
    ];
    for case in rejected {
        let mut out = Vec::new();
        let mut listener = Listener::new(&[b"/a"]);
        assert_eq!(listener.receive(case.0, &mut out), Err(case.1));
        assert!(out.is_empty());
        let mut dialer = Dialer::new(&[b"/a"]);
        dialer.start(&mut out).unwrap();
        assert_eq!(dialer.receive(case.0, &mut out), Err(case.1));
    }
}

#[test]
fn dialer_rejects_an_answer_it_did_not_propose() {
    let mut out = Vec::new();
    let mut dialer = Dialer::new(&[b"/a", b"/b"]);
    assert_eq!(dialer.receive(HEADER_MESSAGE, &mut out), Err(Error::NotStarted));
    dialer.start(&mut out).unwrap();
    let mut reply = Vec::new();
    reply.extend_from_slice(HEADER_MESSAGE);
    reply.extend_from_slice(UNKNOWN_PROPOSAL_MESSAGE);
    assert_eq!(dialer.receive(&reply, &mut out), Err(Error::UnexpectedResponse));
}

#[test]
fn listener_bounds_the_number_of_refused_proposals() {
    let mut listener = Listener::new(&[b"/a"]);
    let mut out = Vec::new();
    assert_eq!(listener.receive(HEADER_MESSAGE, &mut out), Ok(Step { consumed: HEADER_MESSAGE.len(), selected: None }));
    for _ in 0..MAX_PROPOSALS {
        out.clear();
        let step = listener.receive(UNKNOWN_PROPOSAL_MESSAGE, &mut out).unwrap();
        assert_eq!(step.selected, None);
        assert_eq!(out.as_slice(), NOT_AVAILABLE_MESSAGE);
    }
    assert_eq!(listener.receive(UNKNOWN_PROPOSAL_MESSAGE, &mut out), Err(Error::TooManyProposals));
}
