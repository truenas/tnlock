// SPDX-License-Identifier: LGPL-3.0-or-later
//! The one place where durable state changes. A backend that keeps durable
//! state outside the region would see each change here. Without one, these
//! do nothing.

use crate::abi::Key;
use crate::records::RecKey;

#[inline]
pub fn durable_opened(_client: &Key, _cookie: u64, _blob: &[u8], _owner_data: &[u8]) {}

#[inline]
pub fn durable_orphaned(_client: &Key, _cookie: u64) {}

/// `owner_data` is the owner data that replaces the orphan's, or None when
/// the open keeps it (S6.4).
#[inline]
pub fn durable_reconnected(_client: &Key, _cookie: u64, _owner_data: Option<&[u8]>) {}

#[inline]
pub fn durable_gone(_client: &Key, _cookie: u64) {}

/// A TNL_REC_DURABLE record reaches the backend before the put returns (S8.2).
#[inline]
pub fn rec_put(_namespace: u32, _key: &RecKey, _value: &[u8]) -> i32 {
    0
}

#[inline]
pub fn rec_gone(_namespace: u32, _key: &RecKey) {}
