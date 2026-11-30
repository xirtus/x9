#![no_std]

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Magic header `"SXCR"` in little-endian (`0x5243_5853`).
pub const CRDT_MAGIC: u32 = 0x5243_5853;

/// Wire format version for `CrdtDelta`.
pub const CRDT_VERSION: u8 = 1;

/// Magic header `"SXLW"` for compact binary [`LwwMap`] wire encoding (`0x574C_5853`).
pub const LWW_MAP_MAGIC: u32 = 0x574C_5853;

/// Wire format version for [`LwwMap`].
pub const LWW_MAP_VERSION: u8 = 1;

// ---------------------------------------------------------------------------
// Logical Clock & Replica Identity
// ---------------------------------------------------------------------------

/// Globally unique operation identifier ordered lexicographically by `(clock, replica)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OpId {
    pub clock: u64,
    pub replica: u64,
}

impl OpId {
    pub const fn new(clock: u64, replica: u64) -> Self {
        Self { clock, replica }
    }
}

// ---------------------------------------------------------------------------
// Collaborative Sequence Text CRDT (RGA — Replicated Growable Array)
// ---------------------------------------------------------------------------

/// Operations for the RGA collaborative text CRDT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TextOp {
    Insert {
        id: OpId,
        after: Option<OpId>,
        ch: char,
    },
    Delete {
        target: OpId,
    },
}

#[derive(Debug, Clone, Copy)]
struct RgaNode {
    ch: char,
}

/// Replicated Growable Array (RGA) sequence CRDT for real-time collaborative text editing.
///
/// Nodes form a causal parent tree rooted at `None`. Among siblings sharing the same
/// `after` parent, higher `OpId` sorts first. The document text is the pre-order
/// depth-first traversal of the tree skipping tombstoned (deleted) nodes.
///
/// This representation is strictly commutative, associative, and idempotent, even when
/// operations arrive arbitrarily out of causal order (including deletes arriving before
/// their corresponding inserts, or child inserts arriving before their parent).
#[derive(Debug, Clone)]
pub struct TextCrdt {
    replica: u64,
    clock: u64,
    nodes: BTreeMap<OpId, RgaNode>,
    /// Children of each parent (`None` = document head), kept sorted in descending `OpId` order.
    children: BTreeMap<Option<OpId>, Vec<OpId>>,
    /// Tombstone set of deleted `OpId`s.
    deleted: BTreeSet<OpId>,
}

impl TextCrdt {
    /// Creates an empty `TextCrdt` for the given `replica` identifier.
    pub fn new(replica: u64) -> Self {
        Self {
            replica,
            clock: 0,
            nodes: BTreeMap::new(),
            children: BTreeMap::new(),
            deleted: BTreeSet::new(),
        }
    }

    /// Returns this replica's identifier.
    pub fn replica(&self) -> u64 {
        self.replica
    }

    /// Returns the current Lamport clock value.
    pub fn clock(&self) -> u64 {
        self.clock
    }

    /// Collects visible (non-deleted) `OpId`s in document order using iterative pre-order DFS.
    fn visible_ids(&self) -> Vec<OpId> {
        let mut out = Vec::new();
        let Some(roots) = self.children.get(&None) else {
            return out;
        };

        let mut stack: Vec<OpId> = Vec::with_capacity(roots.len());
        let mut visited: BTreeSet<OpId> = BTreeSet::new();

        // Push in reverse so the highest OpId (index 0) is popped first.
        for &id in roots.iter().rev() {
            stack.push(id);
        }

        while let Some(id) = stack.pop() {
            if !visited.insert(id) {
                continue;
            }
            if let Some(_node) = self.nodes.get(&id) {
                if !self.deleted.contains(&id) {
                    out.push(id);
                }
                if let Some(kids) = self.children.get(&Some(id)) {
                    for &kid in kids.iter().rev() {
                        stack.push(kid);
                    }
                }
            }
        }

        out
    }

    /// Inserts a single character at `char_index` (clamped to document length) and returns the op.
    pub fn insert_at(&mut self, char_index: usize, ch: char) -> TextOp {
        let after = if char_index == 0 {
            None
        } else {
            let visible = self.visible_ids();
            if char_index <= visible.len() {
                Some(visible[char_index - 1])
            } else {
                visible.last().copied()
            }
        };

        self.clock = self.clock.saturating_add(1);
        let id = OpId {
            clock: self.clock,
            replica: self.replica,
        };
        let op = TextOp::Insert { id, after, ch };
        self.apply(op.clone());
        op
    }

    /// Inserts a string starting at `char_index` (clamped to document length) and returns the ops.
    pub fn insert_str_at(&mut self, char_index: usize, s: &str) -> Vec<TextOp> {
        let mut ops = Vec::with_capacity(s.chars().count());
        let mut after = if char_index == 0 {
            None
        } else {
            let visible = self.visible_ids();
            if char_index <= visible.len() {
                Some(visible[char_index - 1])
            } else {
                visible.last().copied()
            }
        };

        for ch in s.chars() {
            self.clock = self.clock.saturating_add(1);
            let id = OpId {
                clock: self.clock,
                replica: self.replica,
            };
            let op = TextOp::Insert { id, after, ch };
            self.apply(op.clone());
            ops.push(op);
            after = Some(id);
        }

        ops
    }

    /// Deletes the visible character at `char_index`, returning `Some(TextOp::Delete)` if in bounds.
    pub fn delete_at(&mut self, char_index: usize) -> Option<TextOp> {
        let visible = self.visible_ids();
        let target = *visible.get(char_index)?;
        let op = TextOp::Delete { target };
        self.apply(op.clone());
        Some(op)
    }

    /// Applies a `TextOp` idempotently and commutatively.
    ///
    /// Returns `true` if the operation mutated local state, or `false` if it was a duplicate
    /// or malformed (e.g. self-referential `after == Some(id)`).
    pub fn apply(&mut self, op: TextOp) -> bool {
        match op {
            TextOp::Insert { id, after, ch } => {
                if after == Some(id) {
                    return false;
                }
                if id.clock > self.clock {
                    self.clock = id.clock;
                }
                if self.nodes.contains_key(&id) {
                    return false;
                }
                self.nodes.insert(id, RgaNode { ch });

                let siblings = self.children.entry(after).or_default();
                // Maintain descending OpId order: higher OpId sorts first.
                match siblings.binary_search_by(|probe| id.cmp(probe)) {
                    Ok(_) => {}
                    Err(pos) => siblings.insert(pos, id),
                }
                true
            }
            TextOp::Delete { target } => self.deleted.insert(target),
        }
    }

    /// Materializes the current visible document text.
    pub fn to_string(&self) -> String {
        let mut out = String::new();
        let Some(roots) = self.children.get(&None) else {
            return out;
        };

        let mut stack: Vec<OpId> = Vec::with_capacity(roots.len());
        let mut visited: BTreeSet<OpId> = BTreeSet::new();

        for &id in roots.iter().rev() {
            stack.push(id);
        }

        while let Some(id) = stack.pop() {
            if !visited.insert(id) {
                continue;
            }
            if let Some(node) = self.nodes.get(&id) {
                if !self.deleted.contains(&id) {
                    out.push(node.ch);
                }
                if let Some(kids) = self.children.get(&Some(id)) {
                    for &kid in kids.iter().rev() {
                        stack.push(kid);
                    }
                }
            }
        }

        out
    }

    /// Returns the BLAKE3 digest of the current document text for `hash://blake3:...` commits.
    pub fn snapshot_hash(&self) -> [u8; 32] {
        let text = self.to_string();
        *blake3::hash(text.as_bytes()).as_bytes()
    }
}

// ---------------------------------------------------------------------------
// LWW-Map CRDT (Document Metadata & Metaspace State)
// ---------------------------------------------------------------------------

/// Operation for the Last-Write-Wins map CRDT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapOp {
    pub key: String,
    pub value: Vec<u8>,
    pub id: OpId,
}

/// Last-Write-Wins (LWW) Map CRDT for document metadata, themes, and Metaspace 3D transforms.
#[derive(Debug, Clone)]
pub struct MapCrdt {
    replica: u64,
    clock: u64,
    entries: BTreeMap<String, (OpId, Vec<u8>)>,
}

impl MapCrdt {
    /// Creates an empty `MapCrdt` for the given `replica`.
    pub fn new(replica: u64) -> Self {
        Self {
            replica,
            clock: 0,
            entries: BTreeMap::new(),
        }
    }

    /// Sets `key` to `value` locally and returns the corresponding `MapOp`.
    pub fn set(&mut self, key: &str, value: Vec<u8>) -> MapOp {
        self.clock = self.clock.saturating_add(1);
        let id = OpId {
            clock: self.clock,
            replica: self.replica,
        };
        let op = MapOp {
            key: String::from(key),
            value,
            id,
        };
        self.apply(op.clone());
        op
    }

    /// Applies a `MapOp` using LWW conflict resolution (strictly higher `OpId` wins).
    ///
    /// Returns `true` if this write won and updated the map, or `false` if stale/duplicate.
    pub fn apply(&mut self, op: MapOp) -> bool {
        if op.id.clock > self.clock {
            self.clock = op.id.clock;
        }
        if let Some((existing_id, _)) = self.entries.get(&op.key) {
            if op.id <= *existing_id {
                return false;
            }
        }
        self.entries.insert(op.key, (op.id, op.value));
        true
    }

    /// Looks up the current value for `key`.
    pub fn get(&self, key: &str) -> Option<&[u8]> {
        self.entries.get(key).map(|(_, v)| v.as_slice())
    }
}

// ---------------------------------------------------------------------------
// State-Based LWW-Element-Map CRDT with Binary Wire Codec & BLAKE3 Digest
// ---------------------------------------------------------------------------

/// State-based Last-Writer-Wins Element Map keyed by
/// `String -> (timestamp: u64, actor_id: u64, value: Vec<u8>)`.
///
/// Concurrent writes to the same key are resolved deterministically by comparing
/// `(timestamp, actor_id, value)` lexicographically, guaranteeing strict
/// commutativity, associativity, and idempotency across all replicas.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LwwMap {
    entries: BTreeMap<String, (u64, u64, Vec<u8>)>,
}

impl LwwMap {
    /// Creates an empty `LwwMap`.
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Returns the number of keys currently stored in this map.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the map has no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Sets `key` to `value` with logical/wall `timestamp` and `actor_id`.
    ///
    /// Wins if `(timestamp, actor_id)` is strictly greater than the existing entry
    /// (with deterministic tie-breaking by `actor_id`, and by value bytes if both
    /// `timestamp` and `actor_id` are identical). Returns `true` if the map changed.
    pub fn set(
        &mut self,
        key: impl Into<String>,
        value: impl Into<Vec<u8>>,
        timestamp: u64,
        actor_id: u64,
    ) -> bool {
        let key = key.into();
        let value = value.into();
        if let Some((cur_ts, cur_actor, cur_val)) = self.entries.get(&key) {
            let incoming_ord = (timestamp, actor_id, value.as_slice());
            let current_ord = (*cur_ts, *cur_actor, cur_val.as_slice());
            if incoming_ord <= current_ord {
                return false;
            }
        }
        self.entries.insert(key, (timestamp, actor_id, value));
        true
    }

    /// Returns the current value bytes for `key`, if present.
    pub fn get(&self, key: &str) -> Option<&[u8]> {
        self.entries.get(key).map(|(_, _, v)| v.as_slice())
    }

    /// Returns `(timestamp, actor_id, value)` for `key`, if present.
    pub fn get_entry(&self, key: &str) -> Option<(u64, u64, &[u8])> {
        self.entries
            .get(key)
            .map(|(ts, actor, v)| (*ts, *actor, v.as_slice()))
    }

    /// Returns the maximum timestamp across all entries, or `0` if empty.
    pub fn max_timestamp(&self) -> u64 {
        self.entries
            .values()
            .map(|(ts, _, _)| *ts)
            .max()
            .unwrap_or(0)
    }

    /// Iterates over `(key, timestamp, actor_id, value)` in sorted key order.
    pub fn entries(&self) -> impl Iterator<Item = (&str, u64, u64, &[u8])> {
        self.entries
            .iter()
            .map(|(k, (ts, actor, v))| (k.as_str(), *ts, *actor, v.as_slice()))
    }

    /// Merges `other` into `self` using deterministic LWW conflict resolution.
    ///
    /// Returns the number of keys that were inserted or updated in `self`.
    pub fn merge(&mut self, other: &LwwMap) -> usize {
        let mut updated = 0;
        for (key, (ts, actor, val)) in &other.entries {
            if self.set(key.clone(), val.clone(), *ts, *actor) {
                updated += 1;
            }
        }
        updated
    }

    /// Encodes the map into a compact little-endian binary wire frame (`"SXLW"`).
    ///
    /// Entries are emitted in sorted key order, so identical states produce
    /// byte-for-byte identical binary frames with zero JSON overhead.
    pub fn encode_binary(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&LWW_MAP_MAGIC.to_le_bytes());
        buf.push(LWW_MAP_VERSION);
        write_u32(&mut buf, self.entries.len() as u32);
        for (key, (ts, actor, val)) in &self.entries {
            write_bytes(&mut buf, key.as_bytes());
            write_u64(&mut buf, *ts);
            write_u64(&mut buf, *actor);
            write_bytes(&mut buf, val);
        }
        buf
    }

    /// Decodes a compact binary `LwwMap` wire frame (`"SXLW"`).
    ///
    /// Returns `None` if the magic, version, UTF-8 keys, lengths, or bounds are invalid
    /// or if trailing bytes remain.
    pub fn decode_binary(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        if r.read_u32().ok()? != LWW_MAP_MAGIC {
            return None;
        }
        if r.read_u8().ok()? != LWW_MAP_VERSION {
            return None;
        }
        let count = r.read_u32().ok()? as usize;
        let mut map = Self::new();
        for _ in 0..count {
            let key = r.read_string().ok()?;
            let ts = r.read_u64().ok()?;
            let actor = r.read_u64().ok()?;
            let val = r.read_bytes().ok()?.to_vec();
            map.set(key, val, ts, actor);
        }
        if r.remaining() != 0 {
            return None;
        }
        Some(map)
    }

    /// Computes a deterministic BLAKE3-256 state digest over all sorted entries
    /// for instant O(1) sync equality checks between peers.
    pub fn state_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"sxp-crdt:lww-map:v1");
        hasher.update(&(self.entries.len() as u32).to_le_bytes());
        for (key, (ts, actor, val)) in &self.entries {
            hasher.update(&(key.len() as u32).to_le_bytes());
            hasher.update(key.as_bytes());
            hasher.update(&ts.to_le_bytes());
            hasher.update(&actor.to_le_bytes());
            hasher.update(&(val.len() as u32).to_le_bytes());
            hasher.update(val);
        }
        *hasher.finalize().as_bytes()
    }

    /// Formats the map as clean human-readable `key=value` lines in sorted key order.
    pub fn format_summary(&self) -> String {
        let mut out = String::new();
        for (idx, (key, (_, _, val))) in self.entries.iter().enumerate() {
            if idx > 0 {
                out.push('\n');
            }
            out.push_str(key);
            out.push('=');
            out.push_str(&String::from_utf8_lossy(val));
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Live Presence & Cursors
// ---------------------------------------------------------------------------

/// Ephemeral collaborator cursor and selection presence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorPresence {
    pub replica: u64,
    pub name: String,
    pub cursor: u32,
    pub selection_end: u32,
    pub color_rgb: u32,
    pub updated_at: u64,
}

/// Tracks active collaborator cursors with TTL-based expiry.
#[derive(Debug, Clone, Default)]
pub struct PresenceState {
    cursors: BTreeMap<u64, CursorPresence>,
}

impl PresenceState {
    /// Creates an empty `PresenceState`.
    pub fn new() -> Self {
        Self {
            cursors: BTreeMap::new(),
        }
    }

    /// Updates a replica's cursor presence, ignoring stale updates with an older `updated_at`.
    pub fn update(&mut self, p: CursorPresence) {
        if let Some(existing) = self.cursors.get(&p.replica) {
            if p.updated_at < existing.updated_at {
                return;
            }
        }
        self.cursors.insert(p.replica, p);
    }

    /// Returns all collaborator cursors active at `now_secs` within `ttl_secs`.
    pub fn active(&self, now_secs: u64, ttl_secs: u64) -> Vec<&CursorPresence> {
        self.cursors
            .values()
            .filter(|p| now_secs.saturating_sub(p.updated_at) <= ttl_secs)
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Compact Binary Wire Codec (Zero JSON, Little-Endian)
// ---------------------------------------------------------------------------

/// Errors returned while decoding a binary `CrdtDelta`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrdtError {
    InvalidMagic,
    UnsupportedVersion(u8),
    UnexpectedEof,
    InvalidTag(u8),
    InvalidChar(u32),
    InvalidUtf8,
    TrailingBytes,
}

impl fmt::Display for CrdtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CrdtError::InvalidMagic => write!(f, "invalid CRDT magic header"),
            CrdtError::UnsupportedVersion(v) => write!(f, "unsupported CRDT wire version: {}", v),
            CrdtError::UnexpectedEof => write!(f, "unexpected end of CRDT buffer"),
            CrdtError::InvalidTag(t) => write!(f, "invalid CRDT operation tag: {}", t),
            CrdtError::InvalidChar(c) => write!(f, "invalid Unicode scalar value: 0x{:x}", c),
            CrdtError::InvalidUtf8 => write!(f, "invalid UTF-8 string in CRDT payload"),
            CrdtError::TrailingBytes => write!(f, "trailing bytes after CRDT delta"),
        }
    }
}

/// Wire-serializable batch of text ops, map ops, and presence updates for `live://` SXP streams.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CrdtDelta {
    pub text_ops: Vec<TextOp>,
    pub map_ops: Vec<MapOp>,
    pub cursors: Vec<CursorPresence>,
}

impl CrdtDelta {
    /// Encodes this delta into a compact little-endian binary frame starting with `"SXCR"`.
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();

        // Header: magic ("SXCR") + version
        buf.extend_from_slice(&CRDT_MAGIC.to_le_bytes());
        buf.push(CRDT_VERSION);

        // Text ops
        write_u32(&mut buf, self.text_ops.len() as u32);
        for op in &self.text_ops {
            match op {
                TextOp::Insert { id, after, ch } => {
                    buf.push(0);
                    write_op_id(&mut buf, *id);
                    match after {
                        None => buf.push(0),
                        Some(parent) => {
                            buf.push(1);
                            write_op_id(&mut buf, *parent);
                        }
                    }
                    write_u32(&mut buf, *ch as u32);
                }
                TextOp::Delete { target } => {
                    buf.push(1);
                    write_op_id(&mut buf, *target);
                }
            }
        }

        // Map ops
        write_u32(&mut buf, self.map_ops.len() as u32);
        for op in &self.map_ops {
            write_bytes(&mut buf, op.key.as_bytes());
            write_bytes(&mut buf, &op.value);
            write_op_id(&mut buf, op.id);
        }

        // Cursor presence
        write_u32(&mut buf, self.cursors.len() as u32);
        for c in &self.cursors {
            write_u64(&mut buf, c.replica);
            write_bytes(&mut buf, c.name.as_bytes());
            write_u32(&mut buf, c.cursor);
            write_u32(&mut buf, c.selection_end);
            write_u32(&mut buf, c.color_rgb);
            write_u64(&mut buf, c.updated_at);
        }

        buf
    }

    /// Decodes a binary `CrdtDelta` frame, validating magic, version, UTF-8, and bounds.
    pub fn decode(buf: &[u8]) -> Result<Self, CrdtError> {
        let mut r = Reader::new(buf);

        let magic = r.read_u32()?;
        if magic != CRDT_MAGIC {
            return Err(CrdtError::InvalidMagic);
        }

        let version = r.read_u8()?;
        if version != CRDT_VERSION {
            return Err(CrdtError::UnsupportedVersion(version));
        }

        // Text ops
        let text_count = r.read_u32()? as usize;
        let mut text_ops = Vec::with_capacity(text_count.min(r.remaining()));
        for _ in 0..text_count {
            let tag = r.read_u8()?;
            match tag {
                0 => {
                    let id = r.read_op_id()?;
                    let has_after = r.read_u8()?;
                    let after = match has_after {
                        0 => None,
                        1 => Some(r.read_op_id()?),
                        other => return Err(CrdtError::InvalidTag(other)),
                    };
                    let code = r.read_u32()?;
                    let ch = char::from_u32(code).ok_or(CrdtError::InvalidChar(code))?;
                    text_ops.push(TextOp::Insert { id, after, ch });
                }
                1 => {
                    let target = r.read_op_id()?;
                    text_ops.push(TextOp::Delete { target });
                }
                other => return Err(CrdtError::InvalidTag(other)),
            }
        }

        // Map ops
        let map_count = r.read_u32()? as usize;
        let mut map_ops = Vec::with_capacity(map_count.min(r.remaining()));
        for _ in 0..map_count {
            let key = r.read_string()?;
            let value = r.read_bytes()?.to_vec();
            let id = r.read_op_id()?;
            map_ops.push(MapOp { key, value, id });
        }

        // Cursor presence
        let cursor_count = r.read_u32()? as usize;
        let mut cursors = Vec::with_capacity(cursor_count.min(r.remaining()));
        for _ in 0..cursor_count {
            let replica = r.read_u64()?;
            let name = r.read_string()?;
            let cursor = r.read_u32()?;
            let selection_end = r.read_u32()?;
            let color_rgb = r.read_u32()?;
            let updated_at = r.read_u64()?;
            cursors.push(CursorPresence {
                replica,
                name,
                cursor,
                selection_end,
                color_rgb,
                updated_at,
            });
        }

        if r.remaining() != 0 {
            return Err(CrdtError::TrailingBytes);
        }

        Ok(Self {
            text_ops,
            map_ops,
            cursors,
        })
    }
}

#[inline]
fn write_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

#[inline]
fn write_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

#[inline]
fn write_op_id(buf: &mut Vec<u8>, id: OpId) {
    write_u64(buf, id.clock);
    write_u64(buf, id.replica);
}

#[inline]
fn write_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    write_u32(buf, bytes.len() as u32);
    buf.extend_from_slice(bytes);
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], CrdtError> {
        let end = self.pos.checked_add(len).ok_or(CrdtError::UnexpectedEof)?;
        if end > self.buf.len() {
            return Err(CrdtError::UnexpectedEof);
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, CrdtError> {
        Ok(self.read_slice(1)?[0])
    }

    fn read_u32(&mut self) -> Result<u32, CrdtError> {
        let b = self.read_slice(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, CrdtError> {
        let b = self.read_slice(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_op_id(&mut self) -> Result<OpId, CrdtError> {
        let clock = self.read_u64()?;
        let replica = self.read_u64()?;
        Ok(OpId { clock, replica })
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], CrdtError> {
        let len = self.read_u32()? as usize;
        self.read_slice(len)
    }

    fn read_string(&mut self) -> Result<String, CrdtError> {
        let bytes = self.read_bytes()?;
        let s = core::str::from_utf8(bytes).map_err(|_| CrdtError::InvalidUtf8)?;
        Ok(String::from(s))
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// Deterministic xorshift64 PRNG for shuffling operation delivery orders in tests.
    fn shuffle<T>(items: &mut [T], mut seed: u64) {
        let n = items.len();
        if n <= 1 {
            return;
        }
        for i in (1..n).rev() {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let j = (seed as usize) % (i + 1);
            items.swap(i, j);
        }
    }

    #[test]
    fn three_replica_concurrent_convergence() {
        // Shared initial state: "Hello World"
        let mut a = TextCrdt::new(1);
        let mut b = TextCrdt::new(2);
        let mut c = TextCrdt::new(3);

        let init_ops = a.insert_str_at(0, "Hello World");
        for op in &init_ops {
            assert!(b.apply(op.clone()));
            assert!(c.apply(op.clone()));
        }
        assert_eq!(a.to_string(), "Hello World");
        assert_eq!(b.to_string(), "Hello World");
        assert_eq!(c.to_string(), "Hello World");

        // Concurrent edits across A, B, and C without syncing yet:
        // - All three insert concurrently at index 0 and index 5
        // - Overlapping deletes of "World" (indices in "Hello World")
        let mut ops_a = Vec::new();
        ops_a.extend(a.insert_str_at(0, "[A]"));
        // Delete 'W' (now at index 9) and 'o' (now at index 9)
        if let Some(d) = a.delete_at(9) {
            ops_a.push(d);
        }
        if let Some(d) = a.delete_at(9) {
            ops_a.push(d);
        }
        ops_a.push(a.insert_at(8, '!'));

        let mut ops_b = Vec::new();
        ops_b.extend(b.insert_str_at(0, "[B]"));
        // Overlapping delete of 'o' (index 7 in "Hello World" + 3 = 10) and 'r'
        if let Some(d) = b.delete_at(10) {
            ops_b.push(d);
        }
        if let Some(d) = b.delete_at(10) {
            ops_b.push(d);
        }
        ops_b.extend(b.insert_str_at(8, " SXP"));

        let mut ops_c = Vec::new();
        ops_c.extend(c.insert_str_at(0, "[C]"));
        // Delete 'W', 'o', 'r' overlapping with A and B, plus append Unicode
        if let Some(d) = c.delete_at(9) {
            ops_c.push(d);
        }
        ops_c.extend(c.insert_str_at(999, " 🚀"));

        // Exchange deltas in three completely different shuffled orders (including out-of-order!)
        let mut to_a = [ops_b.clone(), ops_c.clone()].concat();
        let mut to_b = [ops_a.clone(), ops_c.clone()].concat();
        let mut to_c = [ops_a.clone(), ops_b.clone()].concat();

        shuffle(&mut to_a, 0xA11CE_0001);
        shuffle(&mut to_b, 0xB0B_0002);
        shuffle(&mut to_c, 0xCA401_0003);

        for op in to_a {
            a.apply(op);
        }
        for op in to_b {
            b.apply(op);
        }
        for op in to_c {
            c.apply(op);
        }

        // Also verify a fresh 4th replica receiving ALL ops in reverse order converges identically!
        let mut d = TextCrdt::new(4);
        let mut all_ops = [init_ops, ops_a, ops_b, ops_c].concat();
        all_ops.reverse();
        for op in all_ops {
            d.apply(op);
        }

        let text_a = a.to_string();
        let text_b = b.to_string();
        let text_c = c.to_string();
        let text_d = d.to_string();

        assert_eq!(text_a, text_b);
        assert_eq!(text_b, text_c);
        assert_eq!(text_c, text_d);

        // Higher OpId sorts first among siblings at root: [C] (replica 3) > [B] (2) > [A] (1)
        assert!(text_a.starts_with("[C][B][A]"));
        assert!(text_a.ends_with(" 🚀"));

        // Exact BLAKE3 snapshot hash convergence
        assert_eq!(a.snapshot_hash(), b.snapshot_hash());
        assert_eq!(b.snapshot_hash(), c.snapshot_hash());
        assert_eq!(c.snapshot_hash(), d.snapshot_hash());
    }

    #[test]
    fn idempotency_no_duplication() {
        let mut a = TextCrdt::new(10);
        let mut b = TextCrdt::new(20);

        let mut ops = a.insert_str_at(0, "Lugosi CRDT");
        let del = a.delete_at(6).unwrap();
        ops.push(del);

        // Apply once to B
        for op in &ops {
            assert!(b.apply(op.clone()));
        }
        let first_text = b.to_string();
        let first_hash = b.snapshot_hash();
        assert_eq!(first_text, "LugosiCRDT");

        // Re-apply the exact same delta twice more — every op must return false and not duplicate
        for _ in 0..2 {
            for op in &ops {
                assert!(!b.apply(op.clone()));
            }
        }
        assert_eq!(b.to_string(), first_text);
        assert_eq!(b.snapshot_hash(), first_hash);

        // MapCrdt idempotency
        let mut map = MapCrdt::new(1);
        let mop = MapOp {
            key: String::from("title"),
            value: b"Spec".to_vec(),
            id: OpId::new(5, 2),
        };
        assert!(map.apply(mop.clone()));
        assert!(!map.apply(mop));
        assert_eq!(map.get("title"), Some(b"Spec".as_slice()));
    }

    #[test]
    fn binary_delta_roundtrip_and_corruption_rejection() {
        let mut text = TextCrdt::new(7);
        let mut text_ops = text.insert_str_at(0, "Hi 🌐");
        text_ops.push(text.delete_at(1).unwrap());

        let mut map = MapCrdt::new(7);
        let map_ops = vec![
            map.set("title", b"Metaspace Lobby".to_vec()),
            map.set("transform.cube1", vec![0, 1, 2, 3, 255]),
        ];

        let cursors = vec![
            CursorPresence {
                replica: 7,
                name: String::from("Alice"),
                cursor: 3,
                selection_end: 5,
                color_rgb: 0xFF33_66,
                updated_at: 1_700_000_000,
            },
            CursorPresence {
                replica: 9,
                name: String::from("Bob"),
                cursor: 0,
                selection_end: 0,
                color_rgb: 0x00CC_FF,
                updated_at: 1_700_000_005,
            },
        ];

        let delta = CrdtDelta {
            text_ops,
            map_ops,
            cursors,
        };

        let encoded = delta.encode();
        // Verify magic bytes are literal "SXCR"
        assert_eq!(&encoded[0..4], b"SXCR");

        let decoded = CrdtDelta::decode(&encoded).expect("valid delta must decode");
        assert_eq!(decoded, delta);

        // Corruption: bad magic
        let mut bad_magic = encoded.clone();
        bad_magic[0] ^= 0xFF;
        assert_eq!(CrdtDelta::decode(&bad_magic), Err(CrdtError::InvalidMagic));

        // Corruption: unsupported version
        let mut bad_ver = encoded.clone();
        bad_ver[4] = 99;
        assert_eq!(
            CrdtDelta::decode(&bad_ver),
            Err(CrdtError::UnsupportedVersion(99))
        );

        // Corruption: truncated payload
        assert_eq!(
            CrdtDelta::decode(&encoded[..encoded.len() - 3]),
            Err(CrdtError::UnexpectedEof)
        );
        assert_eq!(CrdtDelta::decode(&encoded[..2]), Err(CrdtError::UnexpectedEof));

        // Corruption: trailing garbage
        let mut trailing = encoded.clone();
        trailing.push(0xAA);
        assert_eq!(CrdtDelta::decode(&trailing), Err(CrdtError::TrailingBytes));

        // Corruption: invalid text op tag
        let mut bad_tag = encoded.clone();
        // Header (5 bytes) + text_count (4 bytes) -> first op tag at index 9
        bad_tag[9] = 42;
        assert_eq!(CrdtDelta::decode(&bad_tag), Err(CrdtError::InvalidTag(42)));

        // Corruption: invalid UTF-8 in map key
        let bad_utf8_delta = CrdtDelta {
            text_ops: Vec::new(),
            map_ops: vec![MapOp {
                key: String::from("ok"),
                value: Vec::new(),
                id: OpId::new(1, 1),
            }],
            cursors: Vec::new(),
        };
        let mut bad_utf8 = bad_utf8_delta.encode();
        // 5 (hdr) + 4 (text_count=0) + 4 (map_count=1) + 4 (key_len=2) -> key bytes at 17..19
        bad_utf8[17] = 0xFF;
        bad_utf8[18] = 0xFE;
        assert_eq!(CrdtDelta::decode(&bad_utf8), Err(CrdtError::InvalidUtf8));
    }

    #[test]
    fn map_crdt_lww_conflict_resolution_and_presence_ttl() {
        // LWW conflict resolution: same clock, higher replica wins; higher clock always wins
        let mut m1 = MapCrdt::new(1);
        let mut m2 = MapCrdt::new(2);

        let op1 = m1.set("theme", b"light".to_vec()); // OpId(1, 1)
        let op2 = m2.set("theme", b"dark".to_vec()); // OpId(1, 2)

        // Apply in opposite orders
        assert!(m1.apply(op2.clone())); // (1, 2) > (1, 1) -> wins
        assert!(!m2.apply(op1.clone())); // (1, 1) < (1, 2) -> rejected

        assert_eq!(m1.get("theme"), Some(b"dark".as_slice()));
        assert_eq!(m2.get("theme"), Some(b"dark".as_slice()));

        // Next write from m1 has clock=2, so (2, 1) > (1, 2) -> wins on both
        let op3 = m1.set("theme", b"obsidian".to_vec());
        assert_eq!(op3.id, OpId::new(2, 1));
        assert!(m2.apply(op3));
        assert_eq!(m1.get("theme"), Some(b"obsidian".as_slice()));
        assert_eq!(m2.get("theme"), Some(b"obsidian".as_slice()));

        // PresenceState TTL expiry & stale update rejection
        let mut presence = PresenceState::new();
        presence.update(CursorPresence {
            replica: 1,
            name: String::from("Alice"),
            cursor: 10,
            selection_end: 15,
            color_rgb: 0xFF00_00,
            updated_at: 100,
        });
        presence.update(CursorPresence {
            replica: 2,
            name: String::from("Bob"),
            cursor: 20,
            selection_end: 20,
            color_rgb: 0x00FF_00,
            updated_at: 125,
        });

        // Stale update for replica 1 should be ignored
        presence.update(CursorPresence {
            replica: 1,
            name: String::from("Alice-Stale"),
            cursor: 0,
            selection_end: 0,
            color_rgb: 0x0000_00,
            updated_at: 90,
        });

        // At t=120 with ttl=30: both Alice (age 20) and Bob (future/0) are active
        let active_120 = presence.active(120, 30);
        assert_eq!(active_120.len(), 2);
        assert_eq!(active_120[0].name, "Alice");

        // At t=131 with ttl=30: Alice (age 31) expired, Bob (age 6) still active
        let active_131 = presence.active(131, 30);
        assert_eq!(active_131.len(), 1);
        assert_eq!(active_131[0].replica, 2);
        assert_eq!(active_131[0].name, "Bob");

        // At t=200 with ttl=30: everyone expired
        assert!(presence.active(200, 30).is_empty());
    }

    #[test]
    fn lww_map_commutativity_associativity_idempotency_and_digest() {
        let mut a = LwwMap::new();
        a.set("title", b"Alpha Board", 10, 1);
        a.set("shared", b"from-alpha", 20, 100);
        a.set("only_a", b"1", 5, 1);

        let mut b = LwwMap::new();
        b.set("title", b"Beta Board", 10, 2); // Same timestamp (10), higher actor_id (2 > 1) -> wins
        b.set("shared", b"from-beta", 15, 999); // Lower timestamp (15 < 20) -> loses despite higher actor_id
        b.set("only_b", b"2", 7, 2);

        let mut c = LwwMap::new();
        c.set("only_c", b"3", 9, 3);
        c.set("shared", b"from-gamma", 20, 200); // Same timestamp (20), higher actor_id (200 > 100) -> wins

        // Commutativity: merge(a, b) == merge(b, a)
        let mut ab = a.clone();
        let ab_updates = ab.merge(&b);
        assert_eq!(ab_updates, 2); // title + only_b updated

        let mut ba = b.clone();
        let ba_updates = ba.merge(&a);
        assert_eq!(ba_updates, 2); // shared + only_a updated

        assert_eq!(ab, ba);
        assert_eq!(ab.state_digest(), ba.state_digest());
        assert_eq!(ab.get("title"), Some(b"Beta Board".as_slice()));
        assert_eq!(ab.get("shared"), Some(b"from-alpha".as_slice()));

        // Idempotency: merging again produces 0 updates and identical digest
        let digest_before = ab.state_digest();
        assert_eq!(ab.merge(&b), 0);
        assert_eq!(ab.merge(&a), 0);
        assert_eq!(ab.state_digest(), digest_before);

        // Associativity: merge(merge(a, b), c) == merge(a, merge(b, c))
        let mut ab_c = ab.clone();
        ab_c.merge(&c);

        let mut bc = b.clone();
        bc.merge(&c);
        let mut a_bc = a.clone();
        a_bc.merge(&bc);

        assert_eq!(ab_c, a_bc);
        assert_eq!(ab_c.state_digest(), a_bc.state_digest());
        assert_eq!(ab_c.get("shared"), Some(b"from-gamma".as_slice()));
        assert_eq!(ab_c.len(), 5);
    }

    #[test]
    fn lww_map_binary_roundtrip_summary_and_corruption_rejection() {
        let mut map = LwwMap::new();
        assert!(map.is_empty());
        assert_eq!(map.format_summary(), "");

        assert!(map.set("status", b"online", 100, 42));
        assert!(map.set("author", b"alice", 101, 42));
        assert!(!map.set("status", b"stale", 99, 999)); // Older timestamp rejected
        assert!(!map.set("status", b"online", 100, 42)); // Duplicate rejected

        // Sorted key=value summary
        assert_eq!(map.format_summary(), "author=alice\nstatus=online");

        // Binary roundtrip
        let wire = map.encode_binary();
        assert_eq!(&wire[0..4], b"SXLW");
        let decoded = LwwMap::decode_binary(&wire).expect("valid LwwMap binary must decode");
        assert_eq!(decoded, map);
        assert_eq!(decoded.state_digest(), map.state_digest());
        assert_eq!(decoded.encode_binary(), wire);

        // Plain UTF-8 "key=value" must NOT decode as binary LwwMap
        assert!(LwwMap::decode_binary(b"status=online").is_none());

        // Bad magic
        let mut bad_magic = wire.clone();
        bad_magic[0] ^= 0xFF;
        assert!(LwwMap::decode_binary(&bad_magic).is_none());

        // Bad version
        let mut bad_ver = wire.clone();
        bad_ver[4] = 99;
        assert!(LwwMap::decode_binary(&bad_ver).is_none());

        // Truncated
        assert!(LwwMap::decode_binary(&wire[..wire.len() - 1]).is_none());
        assert!(LwwMap::decode_binary(&wire[..3]).is_none());

        // Trailing bytes
        let mut trailing = wire.clone();
        trailing.push(0x00);
        assert!(LwwMap::decode_binary(&trailing).is_none());

        // Invalid UTF-8 key
        let mut bad_utf8 = wire.clone();
        // 4 (magic) + 1 (ver) + 4 (count) + 4 (key_len=6) -> key bytes at 13..19
        bad_utf8[13] = 0xFF;
        bad_utf8[14] = 0xFE;
        assert!(LwwMap::decode_binary(&bad_utf8).is_none());
    }
}
