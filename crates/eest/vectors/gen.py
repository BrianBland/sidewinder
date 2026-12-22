import json
import os
import sys

FIXTURES = os.environ.get("EEST_FIXTURES") or sys.exit("set EEST_FIXTURES to the state_tests directory of execution-spec-tests v5.4.0")
RELEASE = "ethereum/execution-spec-tests v5.4.0 fixtures_develop.tar.gz"
FORKS = ["Cancun", "Prague", "Osaka"]
TX_BYTES_LIMIT = 2048
SELECTION = [
    ("berlin/eip2930_access_list/test_repeated_address_acl.json", 3),
    ("berlin/eip2930_access_list/test_eip2930_tx_validity.json", 3),
    ("berlin/eip2930_access_list/test_account_storage_warm_cold_state.json", 3),
    ("cancun/eip1153_tstore/test_tload_after_sstore.json", 2),
    ("cancun/eip1153_tstore/test_gas_usage.json", 3),
    ("cancun/eip1153_tstore/test_reentrant_selfdestructing_call.json", 2),
    ("cancun/eip4844_blobs/test_invalid_tx_blob_count.json", 4),
    ("cancun/eip4844_blobs/test_invalid_tx_max_fee_per_blob_gas_state.json", 3),
    ("cancun/eip4844_blobs/test_invalid_blob_hash_versioning_single_tx.json", 3),
    ("cancun/eip4844_blobs/test_blob_tx_attribute_opcodes.json", 3),
    ("cancun/eip4844_blobs/test_blob_tx_attribute_gasprice_opcode.json", 3),
    ("cancun/eip4844_blobs/test_valid_inputs.json", 2),
    ("cancun/eip4844_blobs/test_invalid_inputs.json", 3),
    ("cancun/eip5656_mcopy/test_mcopy_on_empty_memory.json", 3),
    ("cancun/eip5656_mcopy/test_no_memory_corruption_on_upper_create_stack_levels.json", 2),
    ("cancun/eip6780_selfdestruct/test_selfdestruct_created_in_same_tx_with_revert.json", 3),
    ("cancun/eip6780_selfdestruct/test_self_destructing_initcode_create_tx.json", 3),
    ("cancun/eip6780_selfdestruct/test_selfdestruct_pre_existing.json", 1),
    ("cancun/eip7516_blobgasfee/test_blobbasefee_stack_overflow.json", 2),
    ("constantinople/eip1014_create2/test_create2_return_data.json", 3),
    ("paris/eip7610_create_collision/test_init_collision_create_opcode.json", 4),
    ("paris/eip7610_create_collision/test_init_collision_create_tx.json", 4),
    ("shanghai/eip3651_warm_coinbase/test_warm_coinbase_gas_usage.json", 3),
    ("prague/eip2537_bls_12_381_precompiles/test_valid_gas_pairing.json", 2),
    ("prague/eip2537_bls_12_381_precompiles/test_invalid_gas_g1msm.json", 2),
    ("prague/eip2537_bls_12_381_precompiles/test_isogeny_kernel_values.json", 2),
    ("prague/eip2537_bls_12_381_precompiles/test_precompile_before_fork.json", 3),
    ("prague/eip7623_increase_calldata_cost/test_gas_consumption_below_data_floor.json", 4),
    ("prague/eip7623_increase_calldata_cost/test_transaction_validity_type_0.json", 2),
    ("prague/eip7702_set_code_tx/test_empty_authorization_list.json", 2),
    ("prague/eip7702_set_code_tx/test_contract_create.json", 2),
    ("prague/eip7702_set_code_tx/test_set_code_type_tx_pre_fork.json", 2),
    ("prague/eip7702_set_code_tx/test_signature_s_out_of_range.json", 2),
    ("prague/eip7702_set_code_tx/test_set_code_to_non_empty_storage_non_zero_nonce.json", 2),
    ("prague/eip7702_set_code_tx/test_pointer_to_pointer.json", 2),
    ("prague/eip7702_set_code_tx/test_pointer_reentry.json", 2),
    ("prague/eip7702_set_code_tx/test_nonce_overflow_after_first_authorization.json", 2),
    ("prague/eip7702_set_code_tx/test_self_set_code_cost.json", 4),
    ("prague/eip7702_set_code_tx/test_valid_tx_invalid_chain_id.json", 4),
    ("prague/eip7702_set_code_tx/test_set_code_to_account_deployed_in_same_tx.json", 2),
    ("prague/eip7702_set_code_tx/test_set_code_transaction_fee_validations.json", 4),
    ("prague/eip7702_set_code_tx/test_ext_code_on_self_set_code.json", 2),
    ("osaka/eip7594_peerdas/test_invalid_max_blobs_per_tx.json", 2),
    ("osaka/eip7594_peerdas/test_valid_max_blobs_per_tx.json", 2),
    ("osaka/eip7823_modexp_upper_bounds/test_modexp_over_boundary.json", 2),
    ("osaka/eip7823_modexp_upper_bounds/test_modexp_boundary.json", 2),
    ("osaka/eip7825_transaction_gas_limit_cap/test_tx_gas_limit_cap_exceeded.json", 1),
    ("osaka/eip7825_transaction_gas_limit_cap/test_tx_gas_limit_cap_at_maximum.json", 1),
    ("osaka/eip7883_modexp_gas_increase/test_modexp_boundary_inputs.json", 2),
    ("osaka/eip7883_modexp_gas_increase/test_modexp_invalid_inputs.json", 4),
    ("osaka/eip7939_count_leading_zeros/test_clz_gas_cost.json", 1),
    ("osaka/eip7939_count_leading_zeros/test_clz_from_set_code.json", 1),
    ("osaka/eip7939_count_leading_zeros/test_clz_call_operation.json", 3),
    ("osaka/eip7939_count_leading_zeros/test_clz_stack_underflow.json", 1),
    ("osaka/eip7951_p256verify_precompiles/test_precompile_as_tx_entry_point.json", 1),
    ("osaka/eip7951_p256verify_precompiles/test_gas.json", 4),
    ("osaka/eip7951_p256verify_precompiles/test_call_types.json", 3),
    ("osaka/eip7951_p256verify_precompiles/test_modular_comparison.json", 3),
    ("osaka/eip7951_p256verify_precompiles/test_invalid.json", 4),
    ("static/state_tests/stSStoreTest/sstore_0to0to0.json", 2),
    ("static/state_tests/stSStoreTest/sstore_Xto0toX.json", 2),
    ("static/state_tests/stRefundTest/refund_CallA.json", 3),
    ("static/state_tests/stRevertTest/RevertPrefound.json", 3),
    ("static/state_tests/stCreate2/create2collisionStorageParis.json", 3),
    ("static/state_tests/stCreate2/RevertDepthCreate2OOG.json", 3),
    ("static/state_tests/stCallCodes/callcallcodecall_010.json", 3),
    ("static/state_tests/stStaticCall/static_callcallcodecall_010_OOGMAfter.json", 3),
    ("static/state_tests/stExtCodeHash/extCodeHashDeletedAccount.json", 3),
    ("static/state_tests/stPreCompiledContracts2/CALLCODEEcrecover0.json", 3),
    ("static/state_tests/stPreCompiledContracts2/CallSha256_1.json", 3),
    ("static/state_tests/stPreCompiledContracts2/CallRipemd160_1.json", 3),
    ("static/state_tests/stZeroKnowledge/ecpairing_one_point_fail.json", 1),
    ("static/state_tests/stZeroKnowledge2/ecadd_0-0_0-0_21000_128.json", 1),
    ("static/state_tests/stEIP1559/lowGasLimit.json", 3),
    ("static/state_tests/stEIP1559/tipTooHigh.json", 3),
    ("static/state_tests/stEIP3607/transactionCollidingWithNonEmptyAccount_send_Paris.json", 3),
    ("static/state_tests/stSelfBalance/selfBalanceCallTypes.json", 3),
    ("static/state_tests/stLogTests/log4_nonEmptyMem.json", 3),
    ("static/state_tests/stSpecialTest/sha3_deja.json", 3),
    ("static/state_tests/stTransactionTest/HighGasPriceParis.json", 3),
    ("static/state_tests/stTransactionTest/NoSrcAccount1559.json", 3),
    ("static/state_tests/stSystemOperationsTest/doubleSelfdestructTouch_Paris.json", 3),
    ("static/state_tests/stMemoryTest/mem32kb_singleByte+33.json", 3),
    ("static/state_tests/stBadOpcode/invalidAddr.json", 1),
]


def slim(test):
    posts = {}
    for fork in FORKS:
        entries = test["post"].get(fork)
        if not entries:
            continue
        posts[fork] = []
        for entry in entries:
            kept = {"hash": entry["hash"], "logs": entry["logs"], "indexes": entry["indexes"]}
            if len(entry.get("txbytes", "")) <= TX_BYTES_LIMIT:
                kept["txbytes"] = entry["txbytes"]
            if "expectException" in entry:
                kept["expectException"] = entry["expectException"]
            posts[fork].append(kept)
    if not posts:
        return None
    config = {"chainid": test["config"]["chainid"], "blobSchedule": {}}
    for fork in FORKS:
        schedule = test["config"].get("blobSchedule", {}).get(fork)
        if schedule is not None and fork in posts:
            config["blobSchedule"][fork] = schedule
    return {"env": test["env"], "pre": test["pre"], "transaction": test["transaction"], "post": posts, "config": config}


def rust_string(text):
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def main():
    out = []
    cases = 0
    posts = 0
    for relative, limit in SELECTION:
        path = os.path.join(FIXTURES, relative)
        if not os.path.exists(path):
            sys.exit("missing fixture " + relative)
        tests = json.load(open(path))
        kept = {}
        for name in sorted(tests):
            body = slim(tests[name])
            if body is not None:
                kept[name] = body
        names = sorted(kept)
        if len(names) > limit:
            stride = len(names) / limit
            names = [names[int(i * stride)] for i in range(limit)]
        chosen = {name: kept[name] for name in names}
        if not chosen:
            sys.exit("no cases in " + relative)
        cases += len(chosen)
        for body in chosen.values():
            for entries in body["post"].values():
                posts += len(entries)
        text = json.dumps(chosen, separators=(",", ":"), sort_keys=True)
        out.append("    (" + rust_string(relative) + ", b" + rust_string(text) + "),")
        if os.environ.get("EEST_GEN_VERBOSE"):
            print(len(text), relative)
    lines = [
        "pub const SOURCE: &str = " + rust_string(RELEASE) + ";",
        "pub const CASE_COUNT: usize = %d;" % cases,
        "pub const POST_COUNT: usize = %d;" % posts,
        "pub const FIXTURES: &[(&str, &[u8])] = &[",
    ]
    lines += out
    lines.append("];")
    target = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "vectors.rs")
    open(target, "w").write("\n".join(lines) + "\n")
    print("cases", cases, "posts", posts, "bytes", os.path.getsize(target))


if __name__ == "__main__":
    main()
