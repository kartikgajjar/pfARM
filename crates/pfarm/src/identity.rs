//! Device identity helpers: MAC address bits and keyed hashes of identifying values.
//!
//! Types only for now; the registry that uses them comes in a later row.
#![cfg_attr(not(test), allow(dead_code))]

pub mod keyed;
pub mod mac;
