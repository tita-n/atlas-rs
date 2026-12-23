//! Shared Atlas types, configuration, paths, logging, and protocol messages.

pub mod config;
pub mod logging;
pub mod paths;
pub mod protocol;
pub mod state;

pub const APP_NAME: &str = "atlas";
pub const PROTOCOL_VERSION: u32 = 1;
