use evm::Fault;
use evm::FrameKind;
use evm::HaltReason;
use evm::Metering;

use crate::frames::End;
use crate::words::put_decimal;

const NAMES: [&str; 256] = [
    "STOP", "ADD", "MUL", "SUB", "DIV", "SDIV", "MOD", "SMOD",
    "ADDMOD", "MULMOD", "EXP", "SIGNEXTEND", "", "", "", "",
    "LT", "GT", "SLT", "SGT", "EQ", "ISZERO", "AND", "OR",
    "XOR", "NOT", "BYTE", "SHL", "SHR", "SAR", "CLZ", "",
    "KECCAK256", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "ADDRESS", "BALANCE", "ORIGIN", "CALLER", "CALLVALUE", "CALLDATALOAD", "CALLDATASIZE", "CALLDATACOPY",
    "CODESIZE", "CODECOPY", "GASPRICE", "EXTCODESIZE", "EXTCODECOPY", "RETURNDATASIZE", "RETURNDATACOPY", "EXTCODEHASH",
    "BLOCKHASH", "COINBASE", "TIMESTAMP", "NUMBER", "PREVRANDAO", "GASLIMIT", "CHAINID", "SELFBALANCE",
    "BASEFEE", "BLOBHASH", "BLOBBASEFEE", "SLOTNUM", "", "", "", "",
    "POP", "MLOAD", "MSTORE", "MSTORE8", "SLOAD", "SSTORE", "JUMP", "JUMPI",
    "PC", "MSIZE", "GAS", "JUMPDEST", "TLOAD", "TSTORE", "MCOPY", "PUSH0",
    "PUSH1", "PUSH2", "PUSH3", "PUSH4", "PUSH5", "PUSH6", "PUSH7", "PUSH8",
    "PUSH9", "PUSH10", "PUSH11", "PUSH12", "PUSH13", "PUSH14", "PUSH15", "PUSH16",
    "PUSH17", "PUSH18", "PUSH19", "PUSH20", "PUSH21", "PUSH22", "PUSH23", "PUSH24",
    "PUSH25", "PUSH26", "PUSH27", "PUSH28", "PUSH29", "PUSH30", "PUSH31", "PUSH32",
    "DUP1", "DUP2", "DUP3", "DUP4", "DUP5", "DUP6", "DUP7", "DUP8",
    "DUP9", "DUP10", "DUP11", "DUP12", "DUP13", "DUP14", "DUP15", "DUP16",
    "SWAP1", "SWAP2", "SWAP3", "SWAP4", "SWAP5", "SWAP6", "SWAP7", "SWAP8",
    "SWAP9", "SWAP10", "SWAP11", "SWAP12", "SWAP13", "SWAP14", "SWAP15", "SWAP16",
    "LOG0", "LOG1", "LOG2", "LOG3", "LOG4", "", "", "SETSELFDELEGATE",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "DATALOAD", "DATALOADN", "DATASIZE", "DATACOPY", "", "", "", "",
    "", "", "", "", "", "", "", "",
    "RJUMP", "RJUMPI", "RJUMPV", "CALLF", "RETF", "JUMPF", "DUPN", "SWAPN",
    "EXCHANGE", "", "", "", "EOFCREATE", "", "RETURNCONTRACT", "",
    "CREATE", "CALL", "CALLCODE", "RETURN", "DELEGATECALL", "CREATE2", "", "RETURNDATALOAD",
    "EXTCALL", "EXTDELEGATECALL", "STATICCALL", "EXTSTATICCALL", "", "REVERT", "INVALID", "SELFDESTRUCT",
];

const HEX: [u8; 16] = *b"0123456789abcdef";

pub fn put_undefined(out: &mut Vec<u8>, op: u8) {
    out.extend_from_slice(b"opcode 0x");
    if op >= 16 {
        out.push(HEX[op as usize >> 4]);
    }
    out.push(HEX[op as usize & 15]);
    out.extend_from_slice(b" not defined");
}

pub fn put_name(out: &mut Vec<u8>, op: u8) {
    let name = NAMES[op as usize];
    if name.is_empty() {
        put_undefined(out, op);
    } else {
        out.extend_from_slice(name.as_bytes());
    }
}

fn put_sizes(out: &mut Vec<u8>, what: &[u8], size: u64, limit: u64) {
    out.extend_from_slice(what);
    out.extend_from_slice(b": code size ");
    put_decimal(out, size);
    out.extend_from_slice(b" limit ");
    put_decimal(out, limit);
}

fn put_pair(out: &mut Vec<u8>, what: &[u8], left: usize, between: &[u8], right: usize) {
    out.extend_from_slice(what);
    put_decimal(out, left as u64);
    out.extend_from_slice(between);
    put_decimal(out, right as u64);
    out.push(b')');
}

fn halt_text(reason: HaltReason) -> &'static [u8] {
    match reason {
        HaltReason::InvalidJump => b"invalid jump destination",
        HaltReason::InvalidOpcode => b"invalid opcode",
        HaltReason::StackUnderflow => b"stack underflow",
        HaltReason::StackOverflow => b"stack limit reached",
        HaltReason::WriteProtection => b"write protection",
        HaltReason::ReturnDataOutOfBounds => b"return data out of bounds",
        HaltReason::CallDepth => b"max call depth exceeded",
        HaltReason::InsufficientBalance => b"insufficient balance for transfer",
        HaltReason::NonceOverflow => b"nonce uint64 overflow",
        HaltReason::CreateCollision => b"contract address collision",
        HaltReason::PrecompileFailure => b"precompiled failed",
        _ => b"out of gas",
    }
}

pub fn put_fault(out: &mut Vec<u8>, fault: &Fault) {
    let plain: &[u8] = match fault {
        Fault::Halt(reason) => halt_text(*reason),
        Fault::OutOfGas => b"out of gas",
        Fault::GasOverflow => b"gas uint64 overflow",
        Fault::InvalidJump => b"invalid jump destination",
        Fault::WriteProtection => b"write protection",
        Fault::ReturnDataOutOfBounds => b"return data out of bounds",
        Fault::CallDepth => b"max call depth exceeded",
        Fault::InsufficientBalance => b"insufficient balance for transfer",
        Fault::NonceOverflow => b"nonce uint64 overflow",
        Fault::Collision => b"contract address collision",
        Fault::CodePrefix => b"invalid code: must not begin with 0xef",
        Fault::CodeDeposit => b"contract creation code storage out of gas",
        Fault::Precompile => b"precompiled failed",
        Fault::Metering(Metering::OutOfGas) => b"out of gas: out of gas",
        Fault::Metering(Metering::Overflow) => b"out of gas: gas uint64 overflow",
        Fault::Metering(Metering::WriteProtection) => b"out of gas: write protection",
        Fault::Metering(Metering::Sentry) => b"out of gas: not enough gas for reentrancy sentry",
        Fault::Metering(Metering::InitcodeSize { size, limit }) => return put_sizes(out, b"out of gas: max initcode size exceeded", *size, *limit),
        Fault::CodeSize { size, limit } => return put_sizes(out, b"max code size exceeded", *size, *limit),
        Fault::StackUnderflow { held, needed } => return put_pair(out, b"stack underflow (", *held, b" <=> ", *needed),
        Fault::StackOverflow { held, limit } => return put_pair(out, b"stack limit reached ", *held, b" (", *limit),
        Fault::Undefined { op, operand } => {
            out.extend_from_slice(b"invalid opcode: ");
            put_name(out, *op);
            if let Some(operand) = operand {
                out.extend_from_slice(b" (operand: 0x");
                out.push(HEX[*operand as usize >> 4]);
                out.push(HEX[*operand as usize & 15]);
                out.push(b')');
            }
            return;
        }
    };
    out.extend_from_slice(plain);
}

pub fn put_end(out: &mut Vec<u8>, end: &End) {
    match end {
        End::Success => {}
        End::Revert => out.extend_from_slice(b"execution reverted"),
        End::Halt(fault) => put_fault(out, fault),
    }
}

pub fn parity_text(end: &End) -> &'static [u8] {
    let fault = match end {
        End::Success => return b"",
        End::Revert => return b"Reverted",
        End::Halt(fault) => fault,
    };
    match fault {
        Fault::WriteProtection | Fault::Metering(Metering::WriteProtection) | Fault::Halt(HaltReason::WriteProtection) => b"Mutable Call In Static Context",
        Fault::OutOfGas | Fault::GasOverflow | Fault::Metering(_) | Fault::CodeDeposit | Fault::CodeSize { .. } => b"Out of gas",
        Fault::Undefined { .. } | Fault::Halt(HaltReason::InvalidOpcode) => b"Bad instruction",
        Fault::InvalidJump | Fault::Halt(HaltReason::InvalidJump) => b"Bad jump destination",
        Fault::StackUnderflow { .. } | Fault::Halt(HaltReason::StackUnderflow) => b"Stack underflow",
        Fault::StackOverflow { .. } | Fault::Halt(HaltReason::StackOverflow) => b"Out of stack",
        Fault::ReturnDataOutOfBounds | Fault::Halt(HaltReason::ReturnDataOutOfBounds) => b"Out of bounds",
        Fault::Collision | Fault::Halt(HaltReason::CreateCollision) => b"Contract address collision",
        Fault::CodePrefix => b"Invalid code",
        Fault::NonceOverflow | Fault::Halt(HaltReason::NonceOverflow) => b"Nonce overflow",
        Fault::InsufficientBalance | Fault::Halt(HaltReason::InsufficientBalance) => b"Insufficient balance for transfer",
        Fault::CallDepth | Fault::Halt(HaltReason::CallDepth) => b"Max call depth exceeded",
        Fault::Precompile | Fault::Halt(HaltReason::PrecompileFailure) => b"Built-in failed",
        Fault::Halt(_) => b"Out of gas",
    }
}

pub fn put_converted(out: &mut Vec<u8>, end: &End) {
    let End::Halt(fault) = end else {
        out.extend_from_slice(parity_text(end));
        return;
    };
    match fault {
        Fault::Metering(_) => out.extend_from_slice(b"Out of gas"),
        Fault::StackOverflow { held: 1024, limit: 1023 } => out.extend_from_slice(b"Out of stack"),
        Fault::OutOfGas | Fault::GasOverflow | Fault::CodeDeposit | Fault::InvalidJump | Fault::ReturnDataOutOfBounds | Fault::Precompile
        | Fault::Undefined { .. } | Fault::StackUnderflow { .. } => out.extend_from_slice(parity_text(end)),
        fault => put_fault(out, fault),
    }
}

pub fn kind_name(kind: FrameKind) -> &'static [u8] {
    match kind {
        FrameKind::Call => b"CALL",
        FrameKind::CallCode => b"CALLCODE",
        FrameKind::DelegateCall => b"DELEGATECALL",
        FrameKind::StaticCall => b"STATICCALL",
        FrameKind::Create => b"CREATE",
        FrameKind::Create2 => b"CREATE2",
        FrameKind::SelfDestruct => b"SELFDESTRUCT",
    }
}

pub fn low_kind_name(kind: FrameKind) -> &'static [u8] {
    match kind {
        FrameKind::Call => b"call",
        FrameKind::CallCode => b"callcode",
        FrameKind::DelegateCall => b"delegatecall",
        FrameKind::StaticCall => b"staticcall",
        FrameKind::Create => b"create",
        FrameKind::Create2 => b"create2",
        FrameKind::SelfDestruct => b"selfdestruct",
    }
}
