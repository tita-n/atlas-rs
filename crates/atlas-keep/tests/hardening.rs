use std::fs;

use atlas_keep::{disable_core_dumps, harden_process, lock_process_memory};
use nix::sys::resource::{getrlimit, Resource};

fn vmlck_kib() -> u64 {
    let status = fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
    status
        .lines()
        .find_map(|line| {
            line.strip_prefix("VmLck:")
                .and_then(|value| value.split_whitespace().next())
                .and_then(|value| value.parse::<u64>().ok())
        })
        .expect("VmLck field in /proc/self/status")
}

#[test]
fn process_hardening_disables_core_dumps_and_locks_memory() {
    disable_core_dumps().expect("disable core dumps");
    assert_eq!(
        getrlimit(Resource::RLIMIT_CORE).expect("read core limit"),
        (0, 0)
    );

    lock_process_memory().expect("lock process memory");
    assert!(vmlck_kib() > 0);

    harden_process().expect("harden process idempotently");
    assert_eq!(
        getrlimit(Resource::RLIMIT_CORE).expect("read core limit after full hardening"),
        (0, 0)
    );
    assert!(vmlck_kib() > 0);
}
