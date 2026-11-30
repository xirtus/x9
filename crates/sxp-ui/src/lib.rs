#![no_std]

//! Declarative binary semantic UI tree ("Gopher 2.0") for SXP.
//!
//! Instead of shipping HTML/CSS/JS bundles, a remote node serves `/ui/index`
//! as a compact, flat, index-linked binary scene graph with zero pointer chasing.
//! Both SexOS `sexdisplay` and Lugosi's WebGPU/React frontend decode this exact
//! binary format.

extern crate alloc;

use alloc::vec::Vec;

/// Magic bytes `"SXUI"` (`0x4955_5853` in little-endian).
pub const UI_MAGIC: u32 = u32::from_le_bytes(*b"SXUI");
pub const UI_VERSION: u8 = 1;
pub const UI_HEADER_LEN: usize = 16;
pub const UI_NODE_LEN: usize = 32;
pub const NO_NODE: u16 = u16::MAX;

/// Semantic UI element kinds.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiKind {
    StackV = 0x01,
    StackH = 0x02,
    Grid = 0x03,
    Text = 0x04,
    Metric = 0x05,
    Button = 0x06,
    Input = 0x07,
    Canvas3D = 0x08,
    StreamView = 0x09,
    Link = 0x0A,
    List = 0x0B,
    /// Raster/vector image (`binding = hash://blake3:...` or `live://...`).
    Image = 0x0C,
    /// Video stream or content-addressed clip (`binding = hash://blake3:...` or `live://...`).
    Video = 0x0D,
    /// Audio stream or content-addressed track (`binding = hash://blake3:...` or `live://...`).
    Audio = 0x0E,
    /// Collaborative CRDT rich-text document (`binding = live://.../doc/ops`).
    RichText = 0x0F,
    /// Hierarchical drive/file explorer (`binding = live://.../drive`).
    FileTree = 0x10,
    /// Tier-2 capability-sandboxed Wasm app component (`binding = hash://blake3:...`).
    WasmApp = 0x11,
    /// Live collaborator presence bar (`binding = live://.../presence`).
    PresenceBar = 0x12,
}

impl UiKind {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::StackV),
            0x02 => Some(Self::StackH),
            0x03 => Some(Self::Grid),
            0x04 => Some(Self::Text),
            0x05 => Some(Self::Metric),
            0x06 => Some(Self::Button),
            0x07 => Some(Self::Input),
            0x08 => Some(Self::Canvas3D),
            0x09 => Some(Self::StreamView),
            0x0A => Some(Self::Link),
            0x0B => Some(Self::List),
            0x0C => Some(Self::Image),
            0x0D => Some(Self::Video),
            0x0E => Some(Self::Audio),
            0x0F => Some(Self::RichText),
            0x10 => Some(Self::FileTree),
            0x11 => Some(Self::WasmApp),
            0x12 => Some(Self::PresenceBar),
            _ => None,
        }
    }
}

/// Style/layout hint flags on [`UiNode`].
pub mod style {
    pub const FILL: u8 = 0x01;
    pub const SCROLL: u8 = 0x02;
    pub const BORDER: u8 = 0x04;
    pub const MONO: u8 = 0x08;
    pub const ACCENT: u8 = 0x10;
}

/// 16-byte header at the start of a serialized SXP-UI document.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UiTreeHeader {
    pub magic: u32,
    pub version: u8,
    pub _reserved: u8,
    pub root_index: u16,
    pub node_count: u32,
    pub string_table_len: u32,
}

const _: () = assert!(core::mem::size_of::<UiTreeHeader>() == UI_HEADER_LEN);

/// 32-byte flat UI node record. Strings/URIs live in the trailing UTF-8 arena.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UiNode {
    pub kind: u8,
    pub flags: u8,
    pub parent: u16,
    pub first_child: u16,
    pub next_sibling: u16,
    pub label_off: u32,
    pub label_len: u32,
    pub binding_off: u32,
    pub binding_len: u32,
    pub action_id: u32,
    pub _reserved: u32,
}

const _: () = assert!(core::mem::size_of::<UiNode>() == UI_NODE_LEN);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiError {
    BufferTooSmall,
    BadMagic,
    UnsupportedVersion(u8),
    InvalidNodeKind(u8),
    OutOfBoundsString,
    InvalidUtf8,
}

/// Builder for constructing compact binary SXP-UI documents.
pub struct UiBuilder {
    nodes: Vec<UiNode>,
    strings: Vec<u8>,
}

impl UiBuilder {
    pub fn new() -> Self {
        Self {
            nodes: Vec::new(),
            strings: Vec::new(),
        }
    }

    fn intern(&mut self, s: &str) -> (u32, u32) {
        if s.is_empty() {
            return (0, 0);
        }
        let off = self.strings.len() as u32;
        self.strings.extend_from_slice(s.as_bytes());
        (off, s.len() as u32)
    }

    /// Add a node attached under `parent` (pass [`NO_NODE`] for the root).
    pub fn add(
        &mut self,
        parent: u16,
        kind: UiKind,
        flags: u8,
        label: &str,
        binding: &str,
        action_id: u32,
    ) -> u16 {
        let idx = self.nodes.len() as u16;
        let (label_off, label_len) = self.intern(label);
        let (binding_off, binding_len) = self.intern(binding);

        self.nodes.push(UiNode {
            kind: kind as u8,
            flags,
            parent,
            first_child: NO_NODE,
            next_sibling: NO_NODE,
            label_off,
            label_len,
            binding_off,
            binding_len,
            action_id,
            _reserved: 0,
        });

        if parent != NO_NODE {
            let p = parent as usize;
            if self.nodes[p].first_child == NO_NODE {
                self.nodes[p].first_child = idx;
            } else {
                let mut cur = self.nodes[p].first_child as usize;
                while self.nodes[cur].next_sibling != NO_NODE {
                    cur = self.nodes[cur].next_sibling as usize;
                }
                self.nodes[cur].next_sibling = idx;
            }
        }
        idx
    }

    /// Encode the complete binary UI tree into a contiguous byte vector.
    pub fn encode(&self) -> Vec<u8> {
        let total = UI_HEADER_LEN + self.nodes.len() * UI_NODE_LEN + self.strings.len();
        let mut out = Vec::with_capacity(total);

        // Header
        out.extend_from_slice(&UI_MAGIC.to_le_bytes());
        out.push(UI_VERSION);
        out.push(0);
        out.extend_from_slice(&0u16.to_le_bytes()); // root_index = 0
        out.extend_from_slice(&(self.nodes.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.strings.len() as u32).to_le_bytes());

        // Nodes
        for n in &self.nodes {
            out.push(n.kind);
            out.push(n.flags);
            out.extend_from_slice(&n.parent.to_le_bytes());
            out.extend_from_slice(&n.first_child.to_le_bytes());
            out.extend_from_slice(&n.next_sibling.to_le_bytes());
            out.extend_from_slice(&n.label_off.to_le_bytes());
            out.extend_from_slice(&n.label_len.to_le_bytes());
            out.extend_from_slice(&n.binding_off.to_le_bytes());
            out.extend_from_slice(&n.binding_len.to_le_bytes());
            out.extend_from_slice(&n.action_id.to_le_bytes());
            out.extend_from_slice(&n._reserved.to_le_bytes());
        }

        // UTF-8 string arena
        out.extend_from_slice(&self.strings);
        out
    }
}

impl Default for UiBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Zero-copy validated reader for an encoded SXP-UI document.
pub struct UiTreeView<'a> {
    pub header: UiTreeHeader,
    node_bytes: &'a [u8],
    string_table: &'a [u8],
}

impl<'a> UiTreeView<'a> {
    pub fn parse(buf: &'a [u8]) -> Result<Self, UiError> {
        if buf.len() < UI_HEADER_LEN {
            return Err(UiError::BufferTooSmall);
        }
        let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if magic != UI_MAGIC {
            return Err(UiError::BadMagic);
        }
        let version = buf[4];
        if version != UI_VERSION {
            return Err(UiError::UnsupportedVersion(version));
        }
        let root_index = u16::from_le_bytes([buf[6], buf[7]]);
        let node_count = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let string_table_len = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);

        let nodes_size = (node_count as usize)
            .checked_mul(UI_NODE_LEN)
            .ok_or(UiError::BufferTooSmall)?;
        let strings_start = UI_HEADER_LEN
            .checked_add(nodes_size)
            .ok_or(UiError::BufferTooSmall)?;
        let strings_end = strings_start
            .checked_add(string_table_len as usize)
            .ok_or(UiError::BufferTooSmall)?;
        if buf.len() < strings_end {
            return Err(UiError::BufferTooSmall);
        }

        let header = UiTreeHeader {
            magic,
            version,
            _reserved: 0,
            root_index,
            node_count,
            string_table_len,
        };
        let view = Self {
            header,
            node_bytes: &buf[UI_HEADER_LEN..strings_start],
            string_table: &buf[strings_start..strings_end],
        };

        // Validate every node kind and string slice upfront.
        for i in 0..node_count as usize {
            let n = view.node_unchecked(i);
            if UiKind::from_u8(n.kind).is_none() {
                return Err(UiError::InvalidNodeKind(n.kind));
            }
            view.slice_str(n.label_off, n.label_len)?;
            view.slice_str(n.binding_off, n.binding_len)?;
        }

        Ok(view)
    }

    pub fn node_count(&self) -> usize {
        self.header.node_count as usize
    }

    pub fn node(&self, index: usize) -> Option<UiNode> {
        if index >= self.node_count() {
            return None;
        }
        Some(self.node_unchecked(index))
    }

    fn node_unchecked(&self, index: usize) -> UiNode {
        let b = &self.node_bytes[index * UI_NODE_LEN..(index + 1) * UI_NODE_LEN];
        UiNode {
            kind: b[0],
            flags: b[1],
            parent: u16::from_le_bytes([b[2], b[3]]),
            first_child: u16::from_le_bytes([b[4], b[5]]),
            next_sibling: u16::from_le_bytes([b[6], b[7]]),
            label_off: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            label_len: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
            binding_off: u32::from_le_bytes([b[16], b[17], b[18], b[19]]),
            binding_len: u32::from_le_bytes([b[20], b[21], b[22], b[23]]),
            action_id: u32::from_le_bytes([b[24], b[25], b[26], b[27]]),
            _reserved: u32::from_le_bytes([b[28], b[29], b[30], b[31]]),
        }
    }

    fn slice_str(&self, off: u32, len: u32) -> Result<&'a str, UiError> {
        let start = off as usize;
        let end = start
            .checked_add(len as usize)
            .ok_or(UiError::OutOfBoundsString)?;
        if end > self.string_table.len() {
            return Err(UiError::OutOfBoundsString);
        }
        core::str::from_utf8(&self.string_table[start..end]).map_err(|_| UiError::InvalidUtf8)
    }

    pub fn label(&self, node: &UiNode) -> &'a str {
        self.slice_str(node.label_off, node.label_len).unwrap_or("")
    }

    pub fn binding(&self, node: &UiNode) -> &'a str {
        self.slice_str(node.binding_off, node.binding_len)
            .unwrap_or("")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_decodes_lugosi_node_dashboard() {
        let mut b = UiBuilder::new();
        let root = b.add(NO_NODE, UiKind::StackV, style::FILL, "Beau-5090", "", 0);
        let temp = b.add(
            root,
            UiKind::Metric,
            style::BORDER | style::MONO,
            "GPU Temp",
            "live://beau-5090/telemetry/temp",
            0,
        );
        let run = b.add(
            root,
            UiKind::Button,
            style::ACCENT,
            "Dispatch Inference",
            "/actions/infer",
            101,
        );

        let bytes = b.encode();
        // Compact binary scene graph: 16 + 3*32 + strings (~75 bytes) < 220 bytes!
        assert!(bytes.len() < 220);

        let view = UiTreeView::parse(&bytes).unwrap();
        assert_eq!(view.node_count(), 3);
        let root_node = view.node(root as usize).unwrap();
        assert_eq!(root_node.first_child, temp);
        assert_eq!(view.label(&root_node), "Beau-5090");

        let temp_node = view.node(temp as usize).unwrap();
        assert_eq!(temp_node.next_sibling, run);
        assert_eq!(view.binding(&temp_node), "live://beau-5090/telemetry/temp");

        let run_node = view.node(run as usize).unwrap();
        assert_eq!(run_node.action_id, 101);
        assert_eq!(view.binding(&run_node), "/actions/infer");
    }

    #[test]
    fn encodes_and_decodes_metaspace_docs_drive_rich_tree() {
        let mut b = UiBuilder::new();
        let root = b.add(NO_NODE, UiKind::StackV, style::FILL, "Lugosi Metaspace", "", 0);
        let presence = b.add(
            root,
            UiKind::PresenceBar,
            style::BORDER,
            "Collaborators",
            "live://xirtus.dev/metaspace/presence",
            0,
        );
        let body = b.add(root, UiKind::StackH, style::FILL, "", "", 0);
        let drive = b.add(
            body,
            UiKind::FileTree,
            style::SCROLL | style::BORDER,
            "Nextcloud Drive",
            "live://xirtus.dev/drive",
            1,
        );
        let doc = b.add(
            body,
            UiKind::RichText,
            style::FILL | style::SCROLL,
            "Spec v2",
            "live://xirtus.dev/doc/ops",
            2,
        );
        let media = b.add(root, UiKind::Grid, style::BORDER, "Media & Apps", "", 0);
        let img = b.add(
            media,
            UiKind::Image,
            0,
            "Banner",
            "hash://blake3:af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
            0,
        );
        let vid = b.add(
            media,
            UiKind::Video,
            0,
            "Demo Reel",
            "live://beau-5090/media/demo.av1",
            0,
        );
        let aud = b.add(
            media,
            UiKind::Audio,
            0,
            "Voice Room",
            "live://xirtus.dev/metaspace/audio",
            0,
        );
        let wasm = b.add(
            media,
            UiKind::WasmApp,
            style::ACCENT,
            "Whiteboard",
            "hash://blake3:0000000000000000000000000000000000000000000000000000000000000001",
            42,
        );

        let bytes = b.encode();
        let view = UiTreeView::parse(&bytes).unwrap();
        assert_eq!(view.header.magic, UI_MAGIC);
        assert_eq!(view.header.version, UI_VERSION);
        assert_eq!(view.node_count(), 10);

        let checks = [
            (presence, UiKind::PresenceBar, "Collaborators", "live://xirtus.dev/metaspace/presence", 0),
            (drive, UiKind::FileTree, "Nextcloud Drive", "live://xirtus.dev/drive", 1),
            (doc, UiKind::RichText, "Spec v2", "live://xirtus.dev/doc/ops", 2),
            (
                img,
                UiKind::Image,
                "Banner",
                "hash://blake3:af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
                0,
            ),
            (vid, UiKind::Video, "Demo Reel", "live://beau-5090/media/demo.av1", 0),
            (aud, UiKind::Audio, "Voice Room", "live://xirtus.dev/metaspace/audio", 0),
            (
                wasm,
                UiKind::WasmApp,
                "Whiteboard",
                "hash://blake3:0000000000000000000000000000000000000000000000000000000000000001",
                42,
            ),
        ];

        for (idx, expected_kind, expected_label, expected_binding, expected_action) in checks {
            let node = view.node(idx as usize).unwrap();
            assert_eq!(UiKind::from_u8(node.kind), Some(expected_kind));
            assert_eq!(view.label(&node), expected_label);
            assert_eq!(view.binding(&node), expected_binding);
            assert_eq!(node.action_id, expected_action);
        }

        // Verify sibling chain under `media` and out-of-range kind rejection.
        let media_node = view.node(media as usize).unwrap();
        assert_eq!(media_node.first_child, img);
        assert_eq!(view.node(img as usize).unwrap().next_sibling, vid);
        assert_eq!(view.node(vid as usize).unwrap().next_sibling, aud);
        assert_eq!(view.node(aud as usize).unwrap().next_sibling, wasm);
        assert_eq!(view.node(wasm as usize).unwrap().next_sibling, NO_NODE);

        assert_eq!(UiKind::from_u8(0x00), None);
        assert_eq!(UiKind::from_u8(0x13), None);
    }

    #[test]
    fn encodes_and_decodes_wasm_app_node() {
        let mut b = UiBuilder::new();
        let root = b.add(
            NO_NODE,
            UiKind::StackV,
            style::FILL,
            "Kintsugi Native WASM Shader",
            "",
            0,
        );
        let uri = "hash://blake3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let app = b.add(
            root,
            UiKind::WasmApp,
            style::BORDER | style::ACCENT,
            "Kintsugi Shader",
            uri,
            7,
        );

        let bytes = b.encode();
        let view = UiTreeView::parse(&bytes).unwrap();
        assert_eq!(view.node_count(), 2);

        let app_node = view.node(app as usize).unwrap();
        assert_eq!(app_node.kind, 0x11);
        assert_eq!(UiKind::from_u8(app_node.kind), Some(UiKind::WasmApp));
        assert_eq!(view.label(&app_node), "Kintsugi Shader");
        assert_eq!(view.binding(&app_node), uri);
        assert_eq!(app_node.action_id, 7);
    }

    #[test]
    fn adversarial_fuzz_5000_ui_tree_buffers_zero_panics() {
        struct Xorshift64(u64);
        impl Xorshift64 {
            fn next_u64(&mut self) -> u64 {
                let mut x = self.0;
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                self.0 = x;
                x
            }
            fn next_usize(&mut self, bound: usize) -> usize {
                (self.next_u64() as usize) % bound
            }
        }

        let mut b = UiBuilder::new();
        let root = b.add(NO_NODE, UiKind::StackV, style::FILL, "Root", "", 0);
        b.add(
            root,
            UiKind::Metric,
            style::BORDER | style::MONO,
            "Temp",
            "live://beau-5090/gpu0/temp",
            1,
        );
        b.add(
            root,
            UiKind::WasmApp,
            style::ACCENT,
            "Shader",
            "hash://blake3:af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
            2,
        );
        let valid = b.encode();

        let mut rng = Xorshift64(0x5358_5549_4655_5A5A);
        let mut buf = alloc::vec![0u8; 512];

        for i in 0..5_000usize {
            let slice: &[u8] = if i % 2 == 0 {
                // Pure random bytes (occasionally with valid SXUI magic prefix)
                let len = rng.next_usize(320);
                for byte in &mut buf[..len] {
                    *byte = rng.next_u64() as u8;
                }
                if len >= 5 && i % 4 == 0 {
                    buf[0..4].copy_from_slice(&UI_MAGIC.to_le_bytes());
                    buf[4] = UI_VERSION;
                }
                &buf[..len]
            } else {
                // Bit-flipped / truncated valid UI document
                buf[..valid.len()].copy_from_slice(&valid);
                let flips = 1 + rng.next_usize(6);
                for _ in 0..flips {
                    let idx = rng.next_usize(valid.len());
                    buf[idx] ^= 1u8 << rng.next_usize(8);
                }
                let len = if rng.next_usize(3) == 0 {
                    rng.next_usize(valid.len())
                } else {
                    valid.len()
                };
                &buf[..len]
            };

            if let Ok(view) = UiTreeView::parse(slice) {
                for idx in 0..view.node_count() {
                    if let Some(node) = view.node(idx) {
                        let _ = view.label(&node);
                        let _ = view.binding(&node);
                    }
                }
            }
        }
    }
}
