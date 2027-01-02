# Unproved crates

Every crate is proved unless listed here with a reason and an exit plan.

| Crate | Scope | Reason | Exit plan |
|---|---|---|---|
| sysraw | whole crate | raw mmap/hugepage `Mapping`, `HugeArena`, io_uring setup/enter, O_DIRECT `openat`, affinity, futex, thread names; `std::os::linux` lacks wrappers | upstream wrappers or per-call contracts as axioms; hand-prove `Mapping` bounds |
| uring | whole crate | raw-pointer + atomic access to kernel-shared ring memory | split SQE encoding into a proved module; hand-prove ring index arithmetic |
| coil | whole crate | raw frame pointers into hugepage buffer pool, io_uring shared buffers | `page`, `pagemap` and `groups` prove the page format, the slots and which page holds a key. `record` checks changes, allocation, WAL frames, code entries, indexes and snapshot metadata. Move the remaining pool and replay decisions behind checked interfaces |
| import | whole crate | hugepage scratch slices (sysraw), O_DIRECT bulk page writes, concurrent page allocator | build pages through `page`; allocator behind a proved interface |
| rootd | whole crate | depends on unproved coil/sysraw (PageBacking, frontier arena) | `roots` proves the structures and the arithmetic under `#![never_panics]`: subtries, sheets, memos, the table, strips, the merging and climbing of the lanes, proof paths, the layouts of the saved files and the pacing of saves. The threads, files, locks and the order of the steps stay in `rootd` |
| forge | whole crate | jumps into machine code the JIT wrote, reads and writes frames through raw pointers from it, maps executable memory | translation validation of each trace against the interpreter's semantics; `jit`, which writes the code, is proved memory-safe already |
| granary | `depot.rs`, `shelf.rs`, `yard.rs`: everything but the size classes | the heap of the node: free lists through raw pointers, mappings, `GlobalAlloc`, which Rattle does not have; tested with threads that pass blocks around and that end, and large blocks that lose their pages | Rattle's own `Allocator` interface over a proved free list, or upstream support for `GlobalAlloc` |
| follow | whole crate | glue over unproved coil/rootd (CoilBacking, diff -> ChangeSet, root check + commit); a proved crate may not depend on an unproved one | proved once coil exposes a proved read/commit interface |

`sched` has no unproved scope: scheduler, MV memory and the thread glue (`std::thread::scope`, `Mutex`, `Condvar`, atomics) are Rust-dialect code proved safe. Pinning and futex waits would go through `sysraw` and add a row here.
