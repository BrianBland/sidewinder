use chainspec::ChainConfig;
use chainspec::Fork;

use crate::attributes::prepare_payload_attributes;
use crate::attributes::AttributesError;
use crate::attributes::L1Epoch;
use crate::attributes::PayloadAttributes;
use crate::batch::Batch;
use crate::batch::SingleBatch;
use crate::channel::Channel;
use crate::config::channel_timeout;
use crate::config::l2_block_timestamp;
use crate::config::max_rlp_bytes_per_channel;
use crate::config::SUBSECOND_BLOCKS_PER_SECOND;
use crate::deposits::DepositError;
use crate::frame::parse_frames;
use crate::frame::prune_frame_queue;
use crate::frame::Frame;
use crate::l1info::L1BlobSchedule;
use crate::reader::BatchReader;
use crate::source::InboxData;
use crate::source::InboxKind;
use crate::span::SpanBatch;
use crate::sysconfig::SystemConfig;
use crate::validity::check_single_batch;
use crate::validity::check_span_batch_prefix;
use crate::validity::find_l2_block_by_hash;
use crate::validity::span_batch_to_singular;
use crate::validity::BatchValidity;
use crate::validity::L1BlockRef;
use crate::validity::L2BlockRef;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ResetReason {
    ReorgDetected,
    HoloceneActivation,
    BlobNotFound,
    L1OriginMismatch,
    BadParentHash,
    BlockMismatchEpochReset,
    BlockMismatch,
    BrokenTimeInvariant,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CriticalReason {
    MissingOrigin,
    MissingL1Blocks,
    MissingEpoch,
    InvalidBatchValidity,
    InvalidBatchType,
    PreHoloceneUnsupported,
    DepositDecode(DepositError),
    BaseTimeUpdate,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StepError {
    Eof,
    NotEnoughData,
    MissingL2Block,
    Reset(ResetReason),
    Critical(CriticalReason),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct L1BlockInput {
    pub epoch: L1Epoch,
    pub inbox: Vec<InboxData>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DerivedAttributes {
    pub attributes: PayloadAttributes,
    pub batch_transaction_count: usize,
    pub is_last_in_span: bool,
}

pub struct Pipeline<'a> {
    cfg: &'a ChainConfig,
    blob_schedule: L1BlobSchedule,
    origin: Option<L1Epoch>,
    origin_inbox: Vec<InboxData>,
    traversal_done: bool,
    l1_system_config: SystemConfig,
    retrieval_block: Option<L1BlockRef>,
    retrieval_open: bool,
    retrieval_data: Vec<Vec<u8>>,
    frame_queue: Vec<Frame>,
    channel: Option<Channel>,
    reader: Option<BatchReader>,
    span: Option<SpanBatch>,
    span_buffer: Vec<SingleBatch>,
    validator_origin: Option<L1BlockRef>,
    l1_blocks: Vec<L1Epoch>,
    pending_batch: Option<(SingleBatch, L1BlockRef)>,
    attributes_batch: Option<SingleBatch>,
    attributes_last_in_span: bool,
}

fn lacks_ancestor(cfg: &ChainConfig, span: &SpanBatch, next_timestamp: u64, l2_chain: &[L2BlockRef]) -> bool {
    if span.batches.is_empty() || span.starting_timestamp() >= next_timestamp || span.final_timestamp() < next_timestamp {
        return false;
    }
    l2_chain.is_empty() || l2_block_timestamp(cfg, l2_chain[0].number) >= span.starting_timestamp()
}

impl<'a> Pipeline<'a> {
    pub fn new(cfg: &'a ChainConfig, blob_schedule: L1BlobSchedule) -> Pipeline<'a> {
        Pipeline {
            cfg: cfg,
            blob_schedule: blob_schedule,
            origin: None,
            origin_inbox: Vec::new(),
            traversal_done: false,
            l1_system_config: SystemConfig::genesis(cfg),
            retrieval_block: None,
            retrieval_open: false,
            retrieval_data: Vec::new(),
            frame_queue: Vec::new(),
            channel: None,
            reader: None,
            span: None,
            span_buffer: Vec::new(),
            validator_origin: None,
            l1_blocks: Vec::new(),
            pending_batch: None,
            attributes_batch: None,
            attributes_last_in_span: false,
        }
    }

    pub fn origin(&self) -> Option<L1BlockRef> {
        match &self.origin {
            Some(epoch) => Some(epoch.block_ref()),
            None => None,
        }
    }

    pub fn l1_system_config(&self) -> SystemConfig {
        self.l1_system_config
    }

    pub fn buffered_frame_count(&self) -> usize {
        self.frame_queue.len()
    }

    pub fn open_channel_id(&self) -> Option<[u8; 16]> {
        match &self.channel {
            Some(channel) => Some(channel.id),
            None => None,
        }
    }

    pub fn epoch_window(&self) -> &[L1Epoch] {
        self.l1_blocks.as_slice()
    }

    pub fn reset(&mut self, origin: L1BlockInput, system_config: SystemConfig) {
        let block = origin.epoch.block_ref();
        self.l1_blocks.clear();
        self.l1_blocks.push(origin.epoch.clone());
        self.origin = Some(origin.epoch);
        self.origin_inbox = origin.inbox;
        self.traversal_done = false;
        self.l1_system_config = system_config;
        self.retrieval_block = Some(block);
        self.retrieval_open = false;
        self.retrieval_data.clear();
        self.frame_queue.clear();
        self.channel = None;
        self.reader = None;
        self.span = None;
        self.span_buffer.clear();
        self.validator_origin = Some(block);
        self.pending_batch = None;
        self.attributes_batch = None;
        self.attributes_last_in_span = false;
    }

    pub fn activate_holocene(&mut self) {
        self.retrieval_block = self.origin();
        self.retrieval_open = false;
        self.retrieval_data.clear();
        self.frame_queue.clear();
        self.channel = None;
        self.reader = None;
        self.span = None;
        self.span_buffer.clear();
        self.attributes_batch = None;
        self.attributes_last_in_span = false;
    }

    pub fn flush_channel(&mut self) {
        self.attributes_batch = None;
        self.pending_batch = None;
        self.span = None;
        self.span_buffer.clear();
        self.reader = None;
    }

    pub fn advance_origin(&mut self, next: L1BlockInput) -> Result<(), StepError> {
        let current = match &self.origin {
            Some(epoch) => epoch.block_ref(),
            None => return Err(StepError::Eof),
        };
        let header = next.epoch.header;
        if header.parent_hash != current.hash || header.number != current.number + 1 {
            return Err(StepError::Reset(ResetReason::ReorgDetected));
        }
        let ecotone_active = self.cfg.is_active(Fork::Ecotone, header.timestamp);
        self.l1_system_config.apply_update_logs(next.epoch.config_logs.as_slice(), ecotone_active);
        let parent_active = self.cfg.is_active(Fork::Holocene, current.timestamp);
        let next_active = self.cfg.is_active(Fork::Holocene, header.timestamp);
        self.origin = Some(next.epoch);
        self.origin_inbox = next.inbox;
        self.traversal_done = false;
        if !parent_active && next_active {
            return Err(StepError::Reset(ResetReason::HoloceneActivation));
        }
        Ok(())
    }

    fn origin_ref(&self) -> Result<L1BlockRef, StepError> {
        match self.origin() {
            Some(origin) => Ok(origin),
            None => Err(StepError::Critical(CriticalReason::MissingOrigin)),
        }
    }

    fn next_l1_block(&mut self) -> Result<L1BlockRef, StepError> {
        if self.traversal_done {
            return Err(StepError::Eof);
        }
        self.traversal_done = true;
        self.origin_ref()
    }

    fn next_data(&mut self) -> Result<Vec<u8>, StepError> {
        if self.retrieval_block.is_none() {
            self.retrieval_block = Some(self.next_l1_block()?);
        }
        if !self.retrieval_open {
            let batcher = self.l1_system_config.batcher_address;
            let mut data: Vec<Vec<u8>> = Vec::new();
            let mut index = 0;
            while index < self.origin_inbox.len() {
                let item = &self.origin_inbox[index];
                index += 1;
                if item.sender != batcher {
                    continue;
                }
                match item.kind {
                    InboxKind::Calldata | InboxKind::Blob => data.push(item.data.clone()),
                    InboxKind::UndecodableBlob => {}
                    InboxKind::MissingBlob => return Err(StepError::Reset(ResetReason::BlobNotFound)),
                }
            }
            self.retrieval_data = data;
            self.retrieval_open = true;
        }
        if self.retrieval_data.is_empty() {
            self.retrieval_block = None;
            self.retrieval_open = false;
            return Err(StepError::Eof);
        }
        Ok(self.retrieval_data.remove(0))
    }

    fn next_frame(&mut self) -> Result<Frame, StepError> {
        if self.frame_queue.is_empty() {
            let data = self.next_data()?;
            match parse_frames(data.as_slice()) {
                Ok(frames) => {
                    let mut index = 0;
                    while index < frames.len() {
                        self.frame_queue.push(frames[index].clone());
                        index += 1;
                    }
                    let origin = self.origin_ref()?;
                    if self.cfg.is_active(Fork::Holocene, origin.timestamp) {
                        prune_frame_queue(&mut self.frame_queue);
                    }
                }
                Err(_) => {}
            }
        }
        if self.frame_queue.is_empty() {
            return Err(StepError::NotEnoughData);
        }
        Ok(self.frame_queue.remove(0))
    }

    fn next_channel_data(&mut self) -> Result<Vec<u8>, StepError> {
        let origin = self.origin_ref()?;
        let timeout = channel_timeout(self.cfg, origin.timestamp);
        let timed_out = match &self.channel {
            Some(channel) => channel.open_block_number + timeout < origin.number,
            None => false,
        };
        if timed_out {
            self.channel = None;
        }
        let frame = self.next_frame()?;
        if frame.number == 0 {
            self.channel = Some(Channel::new(frame.id, origin.number));
        }
        let max_rlp_bytes = max_rlp_bytes_per_channel(self.cfg, origin.timestamp) as usize;
        let mut drop_channel = false;
        let mut ready: Option<Vec<u8>> = None;
        match &mut self.channel {
            Some(channel) => {
                if frame.number as usize != channel.frame_count() {
                    return Err(StepError::NotEnoughData);
                }
                if channel.add_frame(frame, origin.number).is_err() {
                    return Err(StepError::NotEnoughData);
                }
                if channel.size() > max_rlp_bytes {
                    drop_channel = true;
                } else if channel.is_ready() {
                    ready = channel.frame_data();
                    drop_channel = true;
                }
            }
            None => {}
        }
        if drop_channel {
            self.channel = None;
        }
        match ready {
            Some(data) => Ok(data),
            None => Err(StepError::NotEnoughData),
        }
    }

    fn read_batch(&mut self) -> Result<Batch, StepError> {
        if self.reader.is_none() {
            let data = match self.next_channel_data() {
                Ok(data) => data,
                Err(error) => {
                    self.reader = None;
                    return Err(error);
                }
            };
            let origin = self.origin_ref()?;
            let brotli_supported = self.cfg.is_active(Fork::Fjord, origin.timestamp);
            let max_rlp_bytes = max_rlp_bytes_per_channel(self.cfg, origin.timestamp) as usize;
            match BatchReader::new(data.as_slice(), max_rlp_bytes, brotli_supported) {
                Ok(reader) => self.reader = Some(reader),
                Err(_) => return Err(StepError::NotEnoughData),
            }
        }
        let cfg = self.cfg;
        let next = match &mut self.reader {
            Some(reader) => reader.next_batch(cfg),
            None => None,
        };
        match next {
            Some(batch) => Ok(batch),
            None => {
                self.reader = None;
                Err(StepError::NotEnoughData)
            }
        }
    }

    fn flush_batch_stream(&mut self) {
        self.reader = None;
        self.span = None;
        self.span_buffer.clear();
    }

    fn next_stream_batch(&mut self, parent: &L2BlockRef, l1_origins: &[L1BlockRef], l2_chain: &[L2BlockRef]) -> Result<SingleBatch, StepError> {
        let origin = self.origin_ref()?;
        if !self.cfg.is_active(Fork::Holocene, origin.timestamp) {
            return Err(StepError::Critical(CriticalReason::PreHoloceneUnsupported));
        }
        let next_timestamp = l2_block_timestamp(self.cfg, parent.number + 1);
        if self.cfg.is_active(Fork::Denim, next_timestamp) && (self.span.is_some() || !self.span_buffer.is_empty()) {
            self.flush_batch_stream();
            return Err(StepError::NotEnoughData);
        }
        if self.span_buffer.is_empty() {
            match self.read_batch()? {
                Batch::Single(single) => return Ok(single),
                Batch::Span(span) => {
                    let (validity, _) = check_span_batch_prefix(self.cfg, &span, l1_origins, parent, &origin, l2_chain);
                    match validity {
                        BatchValidity::Accept => self.span = Some(span),
                        BatchValidity::Drop(_) => {
                            self.flush_batch_stream();
                            return Err(StepError::NotEnoughData);
                        }
                        _ => {
                            if lacks_ancestor(self.cfg, &span, next_timestamp, l2_chain) {
                                return Err(StepError::MissingL2Block);
                            }
                            return Err(StepError::NotEnoughData);
                        }
                    }
                }
            }
        }
        match self.span.take() {
            Some(span) => match span_batch_to_singular(&span, l1_origins, parent) {
                Ok(singles) => {
                    let mut index = 0;
                    while index < singles.len() {
                        self.span_buffer.push(singles[index].clone());
                        index += 1;
                    }
                }
                Err(_) => {
                    self.flush_batch_stream();
                    return Err(StepError::NotEnoughData);
                }
            },
            None => {}
        }
        if self.span_buffer.is_empty() {
            return Err(StepError::NotEnoughData);
        }
        let mut single = self.span_buffer.remove(0);
        single.parent_hash = parent.hash;
        Ok(single)
    }

    fn origin_behind(&self, parent: &L2BlockRef) -> bool {
        match self.origin() {
            Some(origin) => origin.number < parent.l1_origin_number,
            None => true,
        }
    }

    fn update_origins(&mut self, parent: &L2BlockRef) -> Result<(), StepError> {
        let origin_behind = self.origin_behind(parent);
        let pipeline_origin = self.origin();
        if self.validator_origin != pipeline_origin {
            self.validator_origin = pipeline_origin;
            if !origin_behind {
                match &self.origin {
                    Some(epoch) => self.l1_blocks.push(epoch.clone()),
                    None => return Err(StepError::Critical(CriticalReason::MissingOrigin)),
                }
            } else {
                self.l1_blocks.clear();
            }
        }
        if !self.l1_blocks.is_empty() && parent.l1_origin_number > self.l1_blocks[0].header.number {
            let mut index = 0;
            while index < self.l1_blocks.len() {
                if parent.l1_origin_number == self.l1_blocks[index].header.number {
                    let mut removed = 0;
                    while removed < index {
                        self.l1_blocks.remove(0);
                        removed += 1;
                    }
                    break;
                }
                index += 1;
            }
        }
        Ok(())
    }

    fn l1_block_refs(&self) -> Vec<L1BlockRef> {
        let mut refs: Vec<L1BlockRef> = Vec::with_capacity(self.l1_blocks.len());
        let mut index = 0;
        while index < self.l1_blocks.len() {
            refs.push(self.l1_blocks[index].block_ref());
            index += 1;
        }
        refs
    }

    fn try_derive_empty_batch(&mut self, parent: &L2BlockRef) -> Result<SingleBatch, StepError> {
        let epoch = self.l1_blocks[0].block_ref();
        let stage_origin = match self.validator_origin {
            Some(origin) => origin,
            None => return Err(StepError::Critical(CriticalReason::MissingOrigin)),
        };
        let expiry_epoch = epoch.number + self.cfg.seq_window_size;
        let force_empty_batches = expiry_epoch <= stage_origin.number;
        let first_of_epoch = epoch.number == parent.l1_origin_number + 1;
        let next_timestamp = l2_block_timestamp(self.cfg, parent.number + 1);
        let same_second = self.cfg.is_active(Fork::Denim, next_timestamp) && next_timestamp == parent.timestamp;
        if !force_empty_batches {
            return Err(StepError::Eof);
        }
        if self.l1_blocks.len() < 2 {
            return Err(StepError::Eof);
        }
        let next_epoch = self.l1_blocks[1].block_ref();
        if next_timestamp < next_epoch.timestamp || first_of_epoch || same_second {
            return Ok(SingleBatch {
                parent_hash: parent.hash,
                epoch_num: epoch.number,
                epoch_hash: epoch.hash,
                timestamp: next_timestamp,
                transactions: Vec::new(),
            });
        }
        self.l1_blocks.remove(0);
        Err(StepError::Eof)
    }

    pub fn next_batch(&mut self, parent: &L2BlockRef, l2_chain: &[L2BlockRef]) -> Result<SingleBatch, StepError> {
        self.update_origins(parent)?;
        let stage_origin = match self.validator_origin {
            Some(origin) => origin,
            None => return Err(StepError::Critical(CriticalReason::MissingOrigin)),
        };
        let refs = self.l1_block_refs();
        if self.origin_behind(parent) || parent.l1_origin_number == stage_origin.number {
            self.next_stream_batch(parent, refs.as_slice(), l2_chain)?;
            return Err(StepError::NotEnoughData);
        }
        if refs.len() < 2 {
            return Err(StepError::Critical(CriticalReason::MissingL1Blocks));
        }
        let epoch = refs[0];
        let parent_on_epoch = parent.l1_origin_number == epoch.number && parent.l1_origin_hash == epoch.hash;
        if !parent_on_epoch && parent.l1_origin_number + 1 != epoch.number {
            return Err(StepError::Reset(ResetReason::L1OriginMismatch));
        }
        let (next_batch, inclusion_block) = match self.pending_batch.take() {
            Some(pending) => pending,
            None => match self.next_stream_batch(parent, refs.as_slice(), l2_chain) {
                Ok(batch) => (batch, stage_origin),
                Err(StepError::Eof) => return self.try_derive_empty_batch(parent),
                Err(error) => return Err(error),
            },
        };
        let next_timestamp = l2_block_timestamp(self.cfg, parent.number.saturating_add(1));
        let needs_ancestry_check = self.cfg.is_active(Fork::Denim, next_timestamp)
            && next_batch.timestamp == next_timestamp
            && next_batch.parent_hash != parent.hash;
        if needs_ancestry_check {
            let mut first = parent.number.saturating_sub(SUBSECOND_BLOCKS_PER_SECOND);
            if first < self.cfg.genesis_l2_number {
                first = self.cfg.genesis_l2_number;
            }
            let mut ancestor_hash = parent.parent_hash;
            let mut number = parent.number;
            while number > first {
                number -= 1;
                if l2_block_timestamp(self.cfg, number.saturating_add(1)) != next_batch.timestamp {
                    break;
                }
                if ancestor_hash == next_batch.parent_hash {
                    return Err(StepError::NotEnoughData);
                }
                if number == first || l2_block_timestamp(self.cfg, number) != next_batch.timestamp {
                    break;
                }
                match find_l2_block_by_hash(l2_chain, &ancestor_hash) {
                    Some(ancestor) => ancestor_hash = ancestor.parent_hash,
                    None => {
                        self.pending_batch = Some((next_batch, inclusion_block));
                        return Err(StepError::MissingL2Block);
                    }
                }
            }
        }
        match check_single_batch(self.cfg, &next_batch, refs.as_slice(), parent, &inclusion_block) {
            BatchValidity::Accept => Ok(next_batch),
            BatchValidity::Past => Err(StepError::NotEnoughData),
            BatchValidity::Drop(_) => {
                self.flush_batch_stream();
                Err(StepError::NotEnoughData)
            }
            BatchValidity::Undecided => Err(StepError::NotEnoughData),
            BatchValidity::Future => Err(StepError::Critical(CriticalReason::InvalidBatchValidity)),
        }
    }

    fn find_epoch(&self, number: u64, hash: &[u8; 32]) -> Option<usize> {
        let mut index = 0;
        while index < self.l1_blocks.len() {
            if self.l1_blocks[index].header.number == number && self.l1_blocks[index].header.hash == *hash {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    pub fn next_attributes(&mut self, parent: &L2BlockRef, parent_system_config: &SystemConfig, l2_chain: &[L2BlockRef]) -> Result<DerivedAttributes, StepError> {
        if self.attributes_batch.is_none() {
            let batch = self.next_batch(parent, l2_chain)?;
            self.attributes_batch = Some(batch);
            self.attributes_last_in_span = self.span_buffer.is_empty();
        }
        let batch = match &self.attributes_batch {
            Some(batch) => batch.clone(),
            None => return Err(StepError::Eof),
        };
        if batch.parent_hash != parent.hash {
            return Err(StepError::Reset(ResetReason::BadParentHash));
        }
        let epoch_index = match self.find_epoch(batch.epoch_num, &batch.epoch_hash) {
            Some(index) => index,
            None => return Err(StepError::Critical(CriticalReason::MissingEpoch)),
        };
        let mut attributes = match prepare_payload_attributes(self.cfg, &self.blob_schedule, parent, parent_system_config, &self.l1_blocks[epoch_index]) {
            Ok(attributes) => attributes,
            Err(AttributesError::BlockMismatchEpochReset) => return Err(StepError::Reset(ResetReason::BlockMismatchEpochReset)),
            Err(AttributesError::BlockMismatch) => return Err(StepError::Reset(ResetReason::BlockMismatch)),
            Err(AttributesError::BrokenTimeInvariant) => return Err(StepError::Reset(ResetReason::BrokenTimeInvariant)),
            Err(AttributesError::DepositDecode(error)) => return Err(StepError::Critical(CriticalReason::DepositDecode(error))),
            Err(AttributesError::BaseTimeUpdate) => return Err(StepError::Critical(CriticalReason::BaseTimeUpdate)),
        };
        let mut index = 0;
        while index < batch.transactions.len() {
            attributes.transactions.push(batch.transactions[index].clone());
            index += 1;
        }
        let is_last_in_span = self.attributes_last_in_span;
        self.attributes_batch = None;
        self.attributes_last_in_span = false;
        Ok(DerivedAttributes { attributes: attributes, batch_transaction_count: batch.transactions.len(), is_last_in_span: is_last_in_span })
    }
}
