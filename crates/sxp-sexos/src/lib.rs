#![no_std]

//! Pure `no_std` SexOS native integration crate for:
//! - `sexnet` PDX server: zero-copy NIC DMA ring buffer validation and PKU (`WRPKRU`) handoff.
//! - `Kaleidoscope` / `sexdisplay`: deterministic flat box layout from `SXUI` binary trees to draw commands.

extern crate alloc;

/// Zero-copy NIC-to-PKU DMA buffer handoff for SexOS `sexnet` PDX servers.
pub mod pku {
    use sxp_cap::{CapError, CapToken, Rights};
    use sxp_wire::{FrameHeader, FrameView, WireError, FRAME_HEADER_LEN};

    /// Hardware PKU domain handoff authorization returned after in-place NIC DMA validation.
    ///
    /// Authorizes SexOS `sexnet` to execute the hardware `WRPKRU` domain key flip on
    /// the validated DMA page without copying frame bytes.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct PkuGrant {
        pub target_domain: u32,
        pub session_id: u64,
        pub seq: u64,
        pub op_count: u16,
        pub frame_len: usize,
    }

    /// Errors returned when validating an incoming NIC DMA buffer for PKU domain handoff.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum HandoffError {
        Wire(WireError),
        Cap(CapError),
        PkuDomainMismatch { expected: u32, got: u32 },
        UnalignedDmaBuffer,
    }

    impl From<WireError> for HandoffError {
        fn from(err: WireError) -> Self {
            Self::Wire(err)
        }
    }

    impl From<CapError> for HandoffError {
        fn from(err: CapError) -> Self {
            Self::Cap(err)
        }
    }

    /// Validate a NIC DMA ring buffer in-place with zero `memcpy` and authorize a SexOS PKU handoff.
    ///
    /// Checks:
    /// 1. `dma_buf` base pointer is 8-byte aligned for [`FrameHeader`] / hardware DMA handoff.
    /// 2. [`FrameView::parse_and_validate`] succeeds in-place across all pipelined operations.
    /// 3. The frame's `pku_domain` matches `target_pku`.
    /// 4. `cap` authorizes [`Rights::READ`] on its prefix for `target_pku` at `now_secs`
    ///    (which also enforces `cap.pku_domain == 0 || cap.pku_domain == target_pku` and expiry).
    pub fn validate_nic_buffer_for_pku<'a>(
        dma_buf: &'a [u8],
        cap: &CapToken,
        target_pku: u32,
        now_secs: u64,
    ) -> Result<(FrameView<'a>, PkuGrant), HandoffError> {
        let align = core::mem::align_of::<FrameHeader>();
        if (dma_buf.as_ptr() as usize) % align != 0 {
            return Err(HandoffError::UnalignedDmaBuffer);
        }

        let view = FrameView::parse_and_validate(dma_buf).map_err(HandoffError::Wire)?;

        if view.header.pku_domain != target_pku {
            return Err(HandoffError::PkuDomainMismatch {
                expected: target_pku,
                got: view.header.pku_domain,
            });
        }

        cap.authorize(cap.prefix_str(), Rights::READ, target_pku, now_secs)
            .map_err(HandoffError::Cap)?;

        let frame_len = FRAME_HEADER_LEN + view.header.payload_len as usize;
        let grant = PkuGrant {
            target_domain: target_pku,
            session_id: view.header.session_id,
            seq: view.header.seq,
            op_count: view.header.op_count,
            frame_len,
        };

        Ok((view, grant))
    }
}

/// Native `SXUI` to `Kaleidoscope` / `sexdisplay` deterministic draw-command bridge.
pub mod kaleidoscope {
    use alloc::vec;
    use alloc::vec::Vec;
    use sxp_ui::{style, UiKind, UiTreeView, NO_NODE};

    const CONTAINER_PAD: i32 = 8;
    const SIBLING_GAP: i32 = 8;
    const CONTAINER_HEADER_H: i32 = 24;

    /// Axis-aligned pixel rectangle in `sexdisplay` viewport coordinates.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Rect {
        pub x: i32,
        pub y: i32,
        pub w: i32,
        pub h: i32,
    }

    impl Rect {
        /// Returns `true` if `self` and `other` have strictly overlapping interior areas.
        pub const fn overlaps(&self, other: &Self) -> bool {
            if self.w <= 0 || self.h <= 0 || other.w <= 0 || other.h <= 0 {
                return false;
            }
            let a_r = self.x.saturating_add(self.w);
            let a_b = self.y.saturating_add(self.h);
            let b_r = other.x.saturating_add(other.w);
            let b_b = other.y.saturating_add(other.h);
            self.x < b_r && a_r > other.x && self.y < b_b && a_b > other.y
        }

        /// Returns `true` if `self` lies completely within `(0, 0, viewport_w, viewport_h)`.
        pub const fn within_viewport(&self, viewport_w: i32, viewport_h: i32) -> bool {
            self.x >= 0
                && self.y >= 0
                && self.w > 0
                && self.h > 0
                && self.x.saturating_add(self.w) <= viewport_w
                && self.y.saturating_add(self.h) <= viewport_h
        }
    }

    /// Flat draw command emitted for SexOS `sexdisplay` / `Kaleidoscope` compositing.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum DrawCmd<'a> {
        Panel {
            rect: Rect,
            accent: bool,
        },
        Text {
            rect: Rect,
            text: &'a str,
            mono: bool,
        },
        Metric {
            rect: Rect,
            label: &'a str,
            binding: &'a str,
        },
        Button {
            rect: Rect,
            label: &'a str,
            binding: &'a str,
            action_id: u32,
        },
        Link {
            rect: Rect,
            label: &'a str,
            uri: &'a str,
        },
        WasmViewport {
            rect: Rect,
            label: &'a str,
            hash_uri: &'a str,
        },
        Canvas3D {
            rect: Rect,
            label: &'a str,
        },
    }

    impl<'a> DrawCmd<'a> {
        /// Return the bounding rectangle of this draw command.
        pub const fn rect(&self) -> Rect {
            match *self {
                Self::Panel { rect, .. }
                | Self::Text { rect, .. }
                | Self::Metric { rect, .. }
                | Self::Button { rect, .. }
                | Self::Link { rect, .. }
                | Self::WasmViewport { rect, .. }
                | Self::Canvas3D { rect, .. } => rect,
            }
        }
    }

    /// Perform deterministic box layout over a flat `SXUI` [`UiTreeView`] (zero DOM, zero CSS)
    /// and emit a flat list of [`DrawCmd`]s strictly bounded within `(viewport_w, viewport_h)`.
    pub fn layout_sxui_for_kaleidoscope<'a>(
        tree: &'a UiTreeView<'a>,
        viewport_w: i32,
        viewport_h: i32,
    ) -> Vec<DrawCmd<'a>> {
        let mut cmds = Vec::new();
        let count = tree.node_count();
        if count == 0 || viewport_w <= 0 || viewport_h <= 0 {
            return cmds;
        }
        let root_idx = tree.header.root_index as usize;
        if root_idx >= count {
            return cmds;
        }

        let mut visited = vec![false; count];
        let root_rect = Rect {
            x: 0,
            y: 0,
            w: viewport_w,
            h: viewport_h,
        };
        layout_node(tree, root_idx, root_rect, &mut visited, &mut cmds);
        cmds
    }

    fn layout_node<'a>(
        tree: &'a UiTreeView<'a>,
        node_idx: usize,
        rect: Rect,
        visited: &mut [bool],
        cmds: &mut Vec<DrawCmd<'a>>,
    ) {
        if rect.w <= 0 || rect.h <= 0 || node_idx >= visited.len() || visited[node_idx] {
            return;
        }
        visited[node_idx] = true;

        let Some(node) = tree.node(node_idx) else {
            return;
        };
        let Some(kind) = UiKind::from_u8(node.kind) else {
            return;
        };

        let label = tree.label(&node);
        let binding = tree.binding(&node);
        let accent = (node.flags & style::ACCENT) != 0;
        let bordered = (node.flags & style::BORDER) != 0;
        let mono = (node.flags & style::MONO) != 0;

        match kind {
            UiKind::StackV | UiKind::StackH | UiKind::Grid | UiKind::List => {
                if bordered || accent {
                    cmds.push(DrawCmd::Panel { rect, accent });
                }

                let pad = if (bordered || accent)
                    && rect.w > CONTAINER_PAD * 2
                    && rect.h > CONTAINER_PAD * 2
                {
                    CONTAINER_PAD
                } else {
                    0
                };
                let mut inner = Rect {
                    x: rect.x + pad,
                    y: rect.y + pad,
                    w: rect.w - pad * 2,
                    h: rect.h - pad * 2,
                };

                // Collect unvisited direct children.
                let mut children = Vec::new();
                let mut cur = node.first_child;
                let mut guard = 0usize;
                while cur != NO_NODE && guard < visited.len() {
                    let idx = cur as usize;
                    if idx >= visited.len() || visited[idx] {
                        break;
                    }
                    children.push(idx);
                    cur = match tree.node(idx) {
                        Some(n) => n.next_sibling,
                        None => NO_NODE,
                    };
                    guard += 1;
                }

                if !label.is_empty() {
                    if children.is_empty() {
                        cmds.push(DrawCmd::Text {
                            rect: inner,
                            text: label,
                            mono,
                        });
                        return;
                    }
                    let header_gap = if inner.h > CONTAINER_HEADER_H + SIBLING_GAP + 4 {
                        SIBLING_GAP
                    } else {
                        0
                    };
                    if inner.h > CONTAINER_HEADER_H + header_gap {
                        cmds.push(DrawCmd::Text {
                            rect: Rect {
                                x: inner.x,
                                y: inner.y,
                                w: inner.w,
                                h: CONTAINER_HEADER_H,
                            },
                            text: label,
                            mono,
                        });
                        inner.y += CONTAINER_HEADER_H + header_gap;
                        inner.h -= CONTAINER_HEADER_H + header_gap;
                    }
                }

                if children.is_empty() || inner.w <= 0 || inner.h <= 0 {
                    return;
                }

                match kind {
                    UiKind::StackV | UiKind::List => {
                        layout_stack_v(tree, &children, inner, visited, cmds);
                    }
                    UiKind::StackH => {
                        layout_stack_h(tree, &children, inner, visited, cmds);
                    }
                    UiKind::Grid => {
                        layout_grid(tree, &children, inner, visited, cmds);
                    }
                    _ => unreachable!(),
                }
            }
            UiKind::Text => {
                cmds.push(DrawCmd::Text {
                    rect,
                    text: label,
                    mono,
                });
            }
            UiKind::Metric => {
                cmds.push(DrawCmd::Metric {
                    rect,
                    label,
                    binding,
                });
            }
            UiKind::Button => {
                cmds.push(DrawCmd::Button {
                    rect,
                    label,
                    binding,
                    action_id: node.action_id,
                });
            }
            UiKind::Link => {
                cmds.push(DrawCmd::Link {
                    rect,
                    label,
                    uri: binding,
                });
            }
            UiKind::WasmApp => {
                cmds.push(DrawCmd::WasmViewport {
                    rect,
                    label,
                    hash_uri: binding,
                });
            }
            UiKind::Canvas3D => {
                cmds.push(DrawCmd::Canvas3D { rect, label });
            }
            UiKind::Input
            | UiKind::StreamView
            | UiKind::Image
            | UiKind::Video
            | UiKind::Audio
            | UiKind::RichText
            | UiKind::FileTree
            | UiKind::PresenceBar => {
                if !binding.is_empty() {
                    cmds.push(DrawCmd::Metric {
                        rect,
                        label,
                        binding,
                    });
                } else {
                    cmds.push(DrawCmd::Text {
                        rect,
                        text: label,
                        mono,
                    });
                }
            }
        }
    }

    fn node_weight(tree: &UiTreeView<'_>, idx: usize) -> i64 {
        let Some(node) = tree.node(idx) else {
            return 1;
        };
        let fill_bonus = if (node.flags & style::FILL) != 0 { 1 } else { 0 };
        let base = match UiKind::from_u8(node.kind) {
            Some(UiKind::WasmApp | UiKind::Canvas3D) => 3,
            Some(UiKind::Grid | UiKind::StackV | UiKind::StackH | UiKind::List) => 2,
            _ => 1,
        };
        base + fill_bonus
    }

    fn layout_stack_v<'a>(
        tree: &'a UiTreeView<'a>,
        children: &[usize],
        inner: Rect,
        visited: &mut [bool],
        cmds: &mut Vec<DrawCmd<'a>>,
    ) {
        let n = children.len();
        let gap = if n > 1 && inner.h > (n as i32 - 1) * SIBLING_GAP + n as i32 {
            SIBLING_GAP
        } else {
            0
        };
        let total_gap = gap * (n as i32 - 1);
        let avail_h = (inner.h - total_gap).max(0);
        let total_weight: i64 = children.iter().map(|&c| node_weight(tree, c)).sum::<i64>().max(1);

        let bottom = inner.y + inner.h;
        let mut cur_y = inner.y;
        for (i, &child_idx) in children.iter().enumerate() {
            let remaining_slots = (n - 1 - i) as i32;
            let h = if i + 1 == n {
                (bottom - cur_y).max(0)
            } else {
                let w = node_weight(tree, child_idx);
                let raw = ((avail_h as i64 * w) / total_weight) as i32;
                let max_allowed = (bottom - cur_y - remaining_slots * (1 + gap)).max(0);
                raw.clamp(if max_allowed > 0 { 1 } else { 0 }, max_allowed)
            };
            let child_rect = Rect {
                x: inner.x,
                y: cur_y,
                w: inner.w,
                h,
            };
            layout_node(tree, child_idx, child_rect, visited, cmds);
            cur_y = cur_y.saturating_add(h).saturating_add(gap);
        }
    }

    fn layout_stack_h<'a>(
        tree: &'a UiTreeView<'a>,
        children: &[usize],
        inner: Rect,
        visited: &mut [bool],
        cmds: &mut Vec<DrawCmd<'a>>,
    ) {
        let n = children.len();
        let gap = if n > 1 && inner.w > (n as i32 - 1) * SIBLING_GAP + n as i32 {
            SIBLING_GAP
        } else {
            0
        };
        let total_gap = gap * (n as i32 - 1);
        let avail_w = (inner.w - total_gap).max(0);
        let total_weight: i64 = children.iter().map(|&c| node_weight(tree, c)).sum::<i64>().max(1);

        let right = inner.x + inner.w;
        let mut cur_x = inner.x;
        for (i, &child_idx) in children.iter().enumerate() {
            let remaining_slots = (n - 1 - i) as i32;
            let w = if i + 1 == n {
                (right - cur_x).max(0)
            } else {
                let weight = node_weight(tree, child_idx);
                let raw = ((avail_w as i64 * weight) / total_weight) as i32;
                let max_allowed = (right - cur_x - remaining_slots * (1 + gap)).max(0);
                raw.clamp(if max_allowed > 0 { 1 } else { 0 }, max_allowed)
            };
            let child_rect = Rect {
                x: cur_x,
                y: inner.y,
                w,
                h: inner.h,
            };
            layout_node(tree, child_idx, child_rect, visited, cmds);
            cur_x = cur_x.saturating_add(w).saturating_add(gap);
        }
    }

    fn isqrt_ceil(n: usize) -> usize {
        if n <= 1 {
            return n;
        }
        let mut k = 1usize;
        while k.saturating_mul(k) < n {
            k += 1;
        }
        k
    }

    fn layout_grid<'a>(
        tree: &'a UiTreeView<'a>,
        children: &[usize],
        inner: Rect,
        visited: &mut [bool],
        cmds: &mut Vec<DrawCmd<'a>>,
    ) {
        let n = children.len();
        let cols = if n <= 2 { n } else { isqrt_ceil(n).min(n) };
        let rows = n.div_ceil(cols);

        let gap_x = if cols > 1 && inner.w > (cols as i32 - 1) * SIBLING_GAP + cols as i32 {
            SIBLING_GAP
        } else {
            0
        };
        let gap_y = if rows > 1 && inner.h > (rows as i32 - 1) * SIBLING_GAP + rows as i32 {
            SIBLING_GAP
        } else {
            0
        };

        let cell_w = (inner.w - gap_x * (cols as i32 - 1)) / cols as i32;
        let cell_h = (inner.h - gap_y * (rows as i32 - 1)) / rows as i32;
        if cell_w <= 0 || cell_h <= 0 {
            return;
        }

        for (idx, &child_idx) in children.iter().enumerate() {
            let r = (idx / cols) as i32;
            let c = (idx % cols) as i32;
            let cx = inner.x + c * (cell_w + gap_x);
            let cy = inner.y + r * (cell_h + gap_y);
            let child_rect = Rect {
                x: cx,
                y: cy,
                w: cell_w,
                h: cell_h,
            };
            layout_node(tree, child_idx, child_rect, visited, cmds);
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use crate::kaleidoscope::{layout_sxui_for_kaleidoscope, DrawCmd};
    use crate::pku::{validate_nic_buffer_for_pku, HandoffError, PkuGrant};
    use sxp_cap::{CapError, CapToken, NodeId, Rights};
    use sxp_ui::{style, UiBuilder, UiKind, UiTreeView, NO_NODE};
    use sxp_wire::{flags, FrameWriter, Opcode, Status, WireError};

    #[repr(align(8))]
    struct AlignedDma<const N: usize>([u8; N]);

    fn build_valid_dma_frame(pku_domain: u32, session_id: u64, seq: u64) -> (AlignedDma<256>, usize) {
        let mut dma = AlignedDma([0u8; 256]);
        let mut writer =
            FrameWriter::new(&mut dma.0, session_id, seq, pku_domain, flags::PKU_HANDOFF).unwrap();
        writer
            .push_op(Opcode::Walk, 1, Status::Ok, b"/gpu0/temp")
            .unwrap();
        writer
            .push_op(Opcode::Read, 1, Status::Ok, &[0u8; 8])
            .unwrap();
        let len = writer.finish().unwrap();
        (dma, len)
    }

    #[test]
    fn pku_handoff_succeeds_zero_copy_for_valid_frame_and_matching_domain() {
        let (dma, len) = build_valid_dma_frame(5, 0xCAFE_BABE, 42);
        let cap = CapToken::mint(
            NodeId([1u8; 32]),
            NodeId([2u8; 32]),
            Rights::READ.union(Rights::STREAM),
            5,
            2_000,
            "/gpu0",
        )
        .unwrap();

        let slice = &dma.0[..len];
        let (view, grant) = validate_nic_buffer_for_pku(slice, &cap, 5, 1_500).unwrap();

        assert_eq!(
            grant,
            PkuGrant {
                target_domain: 5,
                session_id: 0xCAFE_BABE,
                seq: 42,
                op_count: 2,
                frame_len: len,
            }
        );

        // Prove zero-copy: op bodies point directly inside `dma.0`.
        let base = slice.as_ptr() as usize;
        let end = base + slice.len();
        let ops: Vec<_> = view.ops().collect();
        assert_eq!(ops.len(), 2);
        assert_eq!(ops[0].body, b"/gpu0/temp");
        for op in &ops {
            let ptr = op.body.as_ptr() as usize;
            assert!(ptr >= base && ptr + op.body.len() <= end);
        }

        // Wildcard cap (pku_domain == 0) also succeeds for target domain 5.
        let wildcard_cap = CapToken::mint(
            NodeId([1u8; 32]),
            NodeId([2u8; 32]),
            Rights::READ,
            0,
            0,
            "/",
        )
        .unwrap();
        assert!(validate_nic_buffer_for_pku(slice, &wildcard_cap, 5, 9_999).is_ok());
    }

    #[test]
    fn pku_handoff_rejects_corrupt_frames_expired_caps_mismatches_and_unaligned_dma() {
        let (mut dma, len) = build_valid_dma_frame(5, 7, 1);
        let cap = CapToken::mint(
            NodeId([1u8; 32]),
            NodeId([2u8; 32]),
            Rights::READ,
            5,
            1_000,
            "/gpu0",
        )
        .unwrap();

        // 1. Unaligned DMA buffer (offset by 1 byte).
        let unaligned = &dma.0[1..len];
        assert_eq!(
            validate_nic_buffer_for_pku(unaligned, &cap, 5, 500).unwrap_err(),
            HandoffError::UnalignedDmaBuffer
        );

        // 2. PKU domain mismatch between frame header (5) and target_pku (9).
        assert_eq!(
            validate_nic_buffer_for_pku(&dma.0[..len], &cap, 9, 500).unwrap_err(),
            HandoffError::PkuDomainMismatch {
                expected: 9,
                got: 5,
            }
        );

        // 3. Expired capability token.
        assert_eq!(
            validate_nic_buffer_for_pku(&dma.0[..len], &cap, 5, 1_001).unwrap_err(),
            HandoffError::Cap(CapError::Expired)
        );

        // 4. Capability bound to a different PKU domain than frame & target.
        let wrong_cap = CapToken::mint(
            NodeId([1u8; 32]),
            NodeId([2u8; 32]),
            Rights::READ,
            3,
            2_000,
            "/gpu0",
        )
        .unwrap();
        assert_eq!(
            validate_nic_buffer_for_pku(&dma.0[..len], &wrong_cap, 5, 500).unwrap_err(),
            HandoffError::Cap(CapError::PkuMismatch)
        );

        // 5. Corrupted frame magic.
        dma.0[0] ^= 0xFF;
        assert_eq!(
            validate_nic_buffer_for_pku(&dma.0[..len], &cap, 5, 500).unwrap_err(),
            HandoffError::Wire(WireError::BadMagic)
        );
    }

    #[test]
    fn kaleidoscope_lays_out_multi_node_sxui_dashboard_without_overlap() {
        let mut b = UiBuilder::new();
        let root = b.add(
            NO_NODE,
            UiKind::StackV,
            style::FILL | style::BORDER,
            "Beau-5090 SexOS Dashboard",
            "",
            0,
        );
        let grid = b.add(root, UiKind::Grid, style::BORDER, "Telemetry", "", 0);
        b.add(
            grid,
            UiKind::Metric,
            style::MONO,
            "GPU Temp",
            "live://beau-5090/gpu0/temp",
            0,
        );
        b.add(
            grid,
            UiKind::Metric,
            style::MONO,
            "VRAM Used",
            "live://beau-5090/gpu0/vram",
            0,
        );
        b.add(
            grid,
            UiKind::Link,
            0,
            "Cluster Status",
            "sex://xirtus.dev/cluster",
            0,
        );
        b.add(
            grid,
            UiKind::Button,
            style::ACCENT,
            "Flush Queue",
            "/actions/flush",
            77,
        );
        b.add(
            root,
            UiKind::WasmApp,
            style::FILL | style::ACCENT,
            "Kintsugi Shader",
            "hash://blake3:af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
            101,
        );
        let actions = b.add(root, UiKind::StackH, 0, "", "", 0);
        b.add(
            actions,
            UiKind::Button,
            style::ACCENT,
            "Dispatch",
            "/actions/infer",
            102,
        );
        b.add(actions, UiKind::Canvas3D, style::BORDER, "Mesh Viewport", "", 0);

        let encoded = b.encode();
        let tree = UiTreeView::parse(&encoded).unwrap();
        let (vw, vh) = (1280, 720);
        let cmds = layout_sxui_for_kaleidoscope(&tree, vw, vh);

        // Verify all expected semantic draw commands were emitted.
        assert!(cmds.iter().any(|c| matches!(c, DrawCmd::Panel { .. })));
        assert!(cmds
            .iter()
            .any(|c| matches!(c, DrawCmd::Metric { label: "GPU Temp", .. })));
        assert!(cmds
            .iter()
            .any(|c| matches!(c, DrawCmd::Button { action_id: 77, .. })));
        assert!(cmds
            .iter()
            .any(|c| matches!(c, DrawCmd::Link { uri: "sex://xirtus.dev/cluster", .. })));
        assert!(cmds
            .iter()
            .any(|c| matches!(c, DrawCmd::WasmViewport { label: "Kintsugi Shader", .. })));
        assert!(cmds
            .iter()
            .any(|c| matches!(c, DrawCmd::Canvas3D { label: "Mesh Viewport", .. })));

        // Every DrawCmd must be strictly within the viewport with positive dimensions.
        for cmd in &cmds {
            let r = cmd.rect();
            assert!(
                r.within_viewport(vw, vh),
                "DrawCmd {:?} out of viewport ({}x{})",
                cmd,
                vw,
                vh
            );
        }

        // All non-Panel (foreground content) DrawCmds must be pairwise non-overlapping.
        let content_cmds: Vec<_> = cmds
            .iter()
            .filter(|c| !matches!(c, DrawCmd::Panel { .. }))
            .collect();
        assert!(content_cmds.len() >= 8);
        for i in 0..content_cmds.len() {
            for j in (i + 1)..content_cmds.len() {
                let a = content_cmds[i].rect();
                let b = content_cmds[j].rect();
                assert!(
                    !a.overlaps(&b),
                    "overlapping DrawCmds: {:?} vs {:?}",
                    content_cmds[i],
                    content_cmds[j]
                );
            }
        }
    }
}
