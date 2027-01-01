use json::Writer;
use ledger::Depth;

use crate::history::{Held, Reader};

fn write_prices(out: &mut Writer, name: &[u8], prices: &[u256::U256]) {
    out.key(name);
    out.begin_array();
    for price in prices {
        out.quantity_word(&price.to_be_bytes());
    }
    out.end_array();
}

fn write_ratios(out: &mut Writer, name: &[u8], ratios: &[f64]) {
    out.key(name);
    out.begin_array();
    for ratio in ratios {
        out.raw(format!("{}", ratio).as_bytes());
    }
    out.end_array();
}

pub fn render_fee_history(blocks: &[Held], asked: &rpc::FeeHistoryRequest, reader: &mut Reader) -> Result<Vec<u8>, rpc::Refusal> {
    if blocks.is_empty() {
        return Ok(b"{\"oldestBlock\":\"0x0\",\"gasUsedRatio\":[]}".to_vec());
    }
    let network = reader.network;
    let percentiles = asked.percentiles.as_deref().unwrap_or(&[]);
    let depth = if percentiles.is_empty() { Depth::Header } else { Depth::Whole };
    let mut base_fees: Vec<u256::U256> = Vec::with_capacity(blocks.len() + 1);
    let mut gas_ratios: Vec<f64> = Vec::with_capacity(blocks.len());
    let mut blob_base_fees: Vec<u256::U256> = Vec::with_capacity(blocks.len() + 1);
    let mut blob_ratios: Vec<f64> = Vec::with_capacity(blocks.len());
    let mut rewards: Vec<Vec<u128>> = Vec::new();
    let mut last_next_base_fee = u256::U256::ZERO;
    let mut last_blob_base_fee = u256::U256::ZERO;
    for (position, held) in blocks.iter().enumerate() {
        let entry = reader.fetch(held, depth)?;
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
        if !percentiles.is_empty() {
            let tips = entry.tips(base_fee);
            let mut block_rewards: Vec<u128> = Vec::with_capacity(percentiles.len());
            let total_gas = if network.is_ethereum() { tips.iter().map(|item| item.1 as u128).sum() } else { header.gas_used as u128 };
            for &p_scaled in percentiles.iter() {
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
    let mut out = Writer::new();
    out.begin_object();
    out.quantity_field(b"oldestBlock", blocks.first().map_or(0, |held| held.number()));
    write_prices(&mut out, b"baseFeePerGas", base_fees.as_slice());
    write_ratios(&mut out, b"gasUsedRatio", gas_ratios.as_slice());
    write_prices(&mut out, b"baseFeePerBlobGas", blob_base_fees.as_slice());
    write_ratios(&mut out, b"blobGasUsedRatio", blob_ratios.as_slice());
    if asked.percentiles.is_some() {
        out.key(b"reward");
        out.begin_array();
        for row in rewards.iter() {
            out.begin_array();
            for tip in row.iter() {
                out.quantity_word(&u256::U256::from_u128(*tip).to_be_bytes());
            }
            out.end_array();
        }
        out.end_array();
    }
    out.end_object();
    Ok(out.into_bytes())
}
