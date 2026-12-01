//! Test-only: every test thread gets its own state folder, so tests never touch the real one or each other.

use std::cell::RefCell;
use std::path::PathBuf;

thread_local! {
    static STATE: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

/// The state folder of the current test thread (a throwaway default until `tmp` sets one).
pub fn state_dir() -> PathBuf {
    STATE.with(|s| s.borrow().clone()).unwrap_or_else(|| std::env::temp_dir().join(format!("meshy-test-{}-default", std::process::id())))
}

/// A fresh folder for this test, made the current thread's state folder.
pub fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("meshy-test-{}-{name}-{}", std::process::id(), crate::new_id()));
    std::fs::create_dir_all(&d).unwrap();
    STATE.with(|s| *s.borrow_mut() = Some(d.clone()));
    d
}
