use std::time::{SystemTime, UNIX_EPOCH};

use atlas_guard::dangerous_approval::{
    ApprovalRoute, DangerousApproval, DenialReason, TypedPassword,
};
use atlas_guard::sudo_password::{SudoPassword, SudoPasswordError, SudoPasswordStore};

struct CleanupEntry {
    application: String,
}

impl Drop for CleanupEntry {
    fn drop(&mut self) {
        if let Ok(store) = SudoPasswordStore::for_application(&self.application) {
            let _ = store.clear();
        }
    }
}

fn unique_store() -> (SudoPasswordStore, CleanupEntry) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let application = format!("atlas-test-{}-{nanos}", std::process::id());
    let store = SudoPasswordStore::for_application(&application).expect("test keyring profile");
    let cleanup = CleanupEntry { application };
    (store, cleanup)
}

#[test]
fn real_system_keyring_round_trip_and_dangerous_approval_fallback() {
    let (store, _cleanup) = unique_store();
    assert!(
        !store.is_stored().expect("initial keyring lookup"),
        "unique test entry must start absent"
    );
    assert!(matches!(
        store.load(),
        Err(SudoPasswordError::PasswordNotFound)
    ));

    let secret = "  s3cret $!* pass with spaces  ";
    let password = SudoPassword::new(secret).expect("password");
    assert_eq!(format!("{password:?}"), "SudoPassword([REDACTED])");
    assert!(!format!("{password:?}").contains("s3cret"));
    assert_eq!(password.byte_len(), secret.len());

    store.store(&password).expect("store in system keyring");
    assert!(store.is_stored().expect("is_stored after store"));

    let loaded = store.load().expect("load from system keyring");
    assert_eq!(loaded.as_bytes(), secret.as_bytes());
    assert_eq!(
        format!("{loaded:?}"),
        "SudoPassword([REDACTED])",
        "loaded secret must stay redacted"
    );

    let approval = DangerousApproval::new(
        "Run a privileged package install",
        "This asks the system package manager to install software using administrator rights.",
    )
    .expect("approval");

    let wrong = TypedPassword::new("not the stored password").expect("wrong password");
    let denied = approval.approve_with_password(&wrong, &store);
    assert_eq!(denied.route(), ApprovalRoute::TypedPasswordFallback);
    assert_eq!(denied.denial_reason(), Some(DenialReason::PasswordMismatch));
    assert!(!denied.is_approved());

    let correct = TypedPassword::new(secret).expect("typed stored password");
    let approved = approval.approve_with_password(&correct, &store);
    assert_eq!(
        approved,
        atlas_guard::dangerous_approval::DangerousApprovalDecision::Approved {
            route: ApprovalRoute::TypedPasswordFallback
        }
    );

    // Storing a new value replaces the old one and still never exposes it.
    let replacement = SudoPassword::new("replacement-secret-42").expect("replacement");
    store
        .store(&replacement)
        .expect("replace in system keyring");
    assert_eq!(
        store.load().expect("load replacement").as_bytes(),
        b"replacement-secret-42"
    );
    assert!(!approval
        .approve_with_password(&correct, &store)
        .is_approved());

    store.clear().expect("clear system keyring entry");
    assert!(!store.is_stored().expect("is_stored after clear"));
    assert!(matches!(
        store.load(),
        Err(SudoPasswordError::PasswordNotFound)
    ));
    let replacement_typed = TypedPassword::new("replacement-secret-42").expect("typed replacement");
    assert!(
        !approval
            .approve_with_password(&replacement_typed, &store)
            .is_approved(),
        "cleared entry cannot approve"
    );
}

#[test]
fn keyring_application_profiles_are_validated() {
    assert!(matches!(
        SudoPasswordStore::for_application(""),
        Err(SudoPasswordError::InvalidApplication { .. })
    ));
    assert!(matches!(
        SudoPasswordStore::for_application("bad profile\n"),
        Err(SudoPasswordError::InvalidApplication { .. })
    ));
    assert!(matches!(
        SudoPasswordStore::for_application("x".repeat(129)),
        Err(SudoPasswordError::InvalidApplication { .. })
    ));
}
