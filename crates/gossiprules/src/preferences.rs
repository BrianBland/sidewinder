use crate::chain::Chain;
use crate::chain::Status;
use crate::claim::Claim;
use crate::claim::Look;
use crate::claim::claimed;
use crate::claim::Mark;
use crate::claim::SignatureSet;
use crate::roots;
use crate::rules::DOMAIN_PROPOSER_PREFERENCES;
use crate::seen::Preference;
use crate::verdict::Awaited;
use crate::verdict::MALFORMED;
use crate::verdict::TOO_OLD;
use crate::verdict::Verdict;
use crate::view::View;
use crate::view::key_of;
use crate::wire;

pub const MESSAGE_BYTES: usize = 76;
pub const SIGNED_BYTES: usize = 172;

pub fn look_preferences<C: Chain>(view: &View<C>, bytes: &[u8]) -> Look {
    let rules = view.rules;
    let clock = &rules.clock;
    if bytes.len() != SIGNED_BYTES {
        return Look::Done(Verdict::Reject(MALFORMED));
    }
    let message = &bytes[0..MESSAGE_BYTES];
    let dependent = wire::root(message, 0);
    let slot = wire::number(message, 32);
    let validator = wire::number(message, 40);
    let mut fee_recipient = [0u8; 20];
    fee_recipient.copy_from_slice(&message[48..68]);
    let wish = Preference { slot: slot, dependent: dependent, fee_recipient: fee_recipient, gas_limit: wire::number(message, 68) };
    if view.seen.preference(slot, &dependent).is_some() {
        return Look::Done(Verdict::Ignore("already seen preferences for this dependent root and proposal slot"));
    }
    let epoch = clock.epoch_of(slot);
    if epoch < rules.config.gloas_fork_epoch {
        return Look::Done(Verdict::Ignore("proposal epoch is pre-gloas"));
    }
    if clock.is_past_slot(slot, view.now_ms) {
        return Look::Done(Verdict::Ignore("proposal slot has already started"));
    }
    if view.seen.slot_forgotten(slot) {
        return Look::Done(Verdict::Ignore(TOO_OLD));
    }
    let lookahead_start = clock.first_slot_capped(epoch.saturating_sub(1));
    if clock.is_future_slot(lookahead_start, view.now_ms) {
        return Look::Done(Verdict::Ignore("proposer for the proposal slot is not yet known"));
    }
    let unseen = "dependent block has not been seen";
    match view.chain.status(&dependent) {
        Status::Unknown => return Look::Done(Verdict::Wait(unseen, Awaited::Block(dependent))),
        Status::Pending => return Look::Done(Verdict::Wait("dependent block failed validation", Awaited::Import(dependent))),
        Status::Failed => return Look::Done(Verdict::Ignore("dependent block failed validation")),
        Status::Imported => {}
    }
    let dependent_slot = clock.decision_slot(epoch);
    match view.chain.slot(&dependent) {
        Some(held) => {
            if held > dependent_slot {
                return Look::Done(Verdict::Reject("dependent block is after the shuffling dependent slot"));
            }
        }
        None => return Look::Done(Verdict::Wait(unseen, Awaited::Block(dependent))),
    }
    if dependent != view.chain.head() && !view.chain.child_after(&dependent, dependent_slot) {
        return Look::Done(Verdict::Ignore("dependent block is not a possible dependent block"));
    }
    let proposer = match view.known.proposer(clock.slots_per_epoch, slot, &dependent) {
        Some(proposer) => proposer,
        None => return Look::Done(Verdict::Wait("the proposers of the epoch are not known", Awaited::Shuffling(epoch, dependent))),
    };
    if proposer != validator {
        return Look::Done(Verdict::Reject("validator is not the proposer for the given slot"));
    }
    let reason = "invalid proposer preferences signature";
    let head = &view.known.head;
    let key = match key_of(head, validator) {
        Some(key) => key,
        None => return Look::Done(Verdict::Reject(reason)),
    };
    let form = match rules.proposer_preferences {
        Some(form) => form,
        None => return Look::Done(Verdict::Reject(MALFORMED)),
    };
    let object = match rules.forms.schema.root(form, message) {
        Some(object) => object,
        None => return Look::Done(Verdict::Reject(MALFORMED)),
    };
    let domain = head.domain_with(&DOMAIN_PROPOSER_PREFERENCES, &rules.fork_version(epoch));
    let mut sets: Vec<SignatureSet> = Vec::with_capacity(1);
    sets.push(SignatureSet { key: key, message: roots::signing_root(&object, &domain), signature: wire::signature(&bytes[MESSAGE_BYTES..SIGNED_BYTES], 0), reason: reason });
    claimed(Claim { sets: sets, cells: None, after_signatures: Verdict::Accept, after_cells: Verdict::Accept, mark: Mark::Preferences { wish: wish } })
}
