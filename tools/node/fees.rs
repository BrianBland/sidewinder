use json::Writer;
use ledger::Depth;

use crate::history::{Held, Pages, Refusal};
use crate::network::Network;

pub fn render_fee_history(network: &Network, blocks: &[Held], req: &rpc::FeeHistoryRequest, pages: &mut Pages, out: &mut Writer) -> Result<(), Refusal> {
    if blocks.is_empty() {
        out.raw(b"{\"oldestBlock\":\"0x0\",\"gasUsedRatio\":[]}");
        return Ok(());
    }
    let depth = if req.reward_percentiles.is_empty() { Depth::Header } else { Depth::Whole };
    let mut base_fees: Vec<u256::U256> = Vec::with_capacity(blocks.len() + 1);
    let mut gas_ratios: Vec<f64> = Vec::with_capacity(blocks.len());
    let mut blob_base_fees: Vec<u256::U256> = Vec::with_capacity(blocks.len() + 1);
    let mut blob_ratios: Vec<f64> = Vec::with_capacity(blocks.len());
    let mut rewards: Vec<Vec<u128>> = Vec::new();
    let mut last_next_base_fee = u256::U256::ZERO;
    let mut last_blob_base_fee = u256::U256::ZERO;
    for (position, held) in blocks.iter().enumerate() {
        let entry = pages.fetch(held, depth)?;
        let header = entry.header();
        let base_fee = header.base_fee.unwrap_or(u256::U256::ZERO);
        base_fees.push(base_fee);
        let ratio = if header.gas_limit == 0 { 0.0 } else { header.gas_used as f64 / header.gas_limit as f64 };
        gas_ratios.push(ratio);
        let (blob_price, blob_ratio) = match network.blob_fees(&header) {
            Some(fees) => (fees.price, header.blob_gas_used.unwrap_or(0) as f64 / fees.most_gas as f64),
            None => (u256::U256::ZERO, 0.0),
        };
        blob_base_fees.push(blob_price);
        blob_ratios.push(blob_ratio);
        if position + 1 == blocks.len() {
            last_next_base_fee = network.next_base_fee(&header);
            last_blob_base_fee = network.next_blob_price(&header);
        }
        if !req.reward_percentiles.is_empty() {
            let tips = entry.tips(base_fee);
            let mut block_rewards: Vec<u128> = Vec::with_capacity(req.reward_percentiles.len());
            let total_gas = if network.is_ethereum() { tips.iter().map(|item| item.1 as u128).sum() } else { header.gas_used as u128 };
            for &p_scaled in req.reward_percentiles.iter() {
                if tips.is_empty() || total_gas == 0 {
                    block_rewards.push(0);
                    continue;
                }
                let threshold = if network.is_ethereum() {
                    (total_gas as f64 * (p_scaled as f64 / rpc::PERCENTILE_SCALE as f64) / 100.0) as u128
                } else {
                    total_gas.saturating_mul(p_scaled as u128) / (100 * rpc::PERCENTILE_SCALE as u128)
                };
                let mut cumulative: u128 = 0;
                let mut chosen = tips.last().map_or(0, |last| last.0);
                for &(tip, gas_used) in tips.iter() {
                    cumulative += gas_used as u128;
                    if cumulative >= threshold {
                        chosen = tip;
                        break;
                    }
                }
                block_rewards.push(chosen);
            }
            rewards.push(block_rewards);
        } else if network.is_ethereum() {
            rewards.push(Vec::new());
        }
    }
    base_fees.push(last_next_base_fee);
    blob_base_fees.push(last_blob_base_fee);
    out.begin_object();
    out.key(b"oldestBlock");
    out.quantity_u64(blocks.first().map_or(0, |held| held.number()));
    out.key(b"baseFeePerGas");
    out.begin_array();
    for fee in base_fees.iter() {
        rpc::write_quantity_word(out, &fee.to_be_bytes());
    }
    out.end_array();
    out.key(b"gasUsedRatio");
    out.begin_array();
    for ratio in gas_ratios.iter() {
        let formatted = format!("{}", ratio);
        out.raw(formatted.as_bytes());
    }
    out.end_array();
    out.key(b"baseFeePerBlobGas");
    out.begin_array();
    for fee in blob_base_fees.iter() {
        rpc::write_quantity_word(out, &fee.to_be_bytes());
    }
    out.end_array();
    out.key(b"blobGasUsedRatio");
    out.begin_array();
    for ratio in blob_ratios.iter() {
        let formatted = format!("{}", ratio);
        out.raw(formatted.as_bytes());
    }
    out.end_array();
    if req.has_percentiles {
        out.key(b"reward");
        out.begin_array();
        for row in rewards.iter() {
            out.begin_array();
            for &tip in row.iter() {
                let mut word = [0u8; 32];
                if let Some(low) = word.last_chunk_mut() {
            *low = tip.to_be_bytes();
        }
                rpc::write_quantity_word(out, &word);
            }
            out.end_array();
        }
        out.end_array();
    }
    out.end_object();
    Ok(())
}
