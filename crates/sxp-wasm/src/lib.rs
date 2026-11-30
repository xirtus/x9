//! Tier-2 capability-sandboxed Wasm app host runtime for Lugosi and SXP.
//!
//! Remote or local untrusted Wasm components (`UiKind::WasmApp`) run inside a
//! deterministic `wasmi` interpreter with:
//! - Optional upfront BLAKE3 integrity verification (`hash://blake3:<hex>`)
//! - Strict CPU fuel metering so malicious or buggy apps can never hang the host
//! - Capability-checked SXP host imports only (`sxp::ns_read`, `sxp::ns_write`, `sxp::ui_emit`)
//!   enforcing [`CapToken`] rights, path prefixes, PKU domain, and expiration.

use std::fmt;

use sxp_blob::{parse_hash_uri, verify_blob};
use sxp_cap::{CapToken, Rights};
use sxp_ns::{Namespace, NsError};
use sxp_ui::{UiError, UiTreeView};
use wasmi::{Caller, Config, Engine, Instance, Linker, Memory, Module, Store};

/// Default CPU fuel budget per [`WasmSandbox::run_render`] invocation.
pub const DEFAULT_FUEL_LIMIT: u64 = 1_000_000;

/// Default CPU fuel budget for server-side edge compute invocations (`/actions/wasm`).
pub const DEFAULT_EDGE_FUEL_LIMIT: u64 = 100_000;

/// Result of executing a fuel-metered edge compute Wasm module via [`run_edge_wasm`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WasmEdgeResult {
    /// Return value produced by the guest entrypoint (`run` or `main`).
    pub result: i32,
    /// CPU fuel units consumed during instantiation and execution.
    pub fuel_used: u64,
}

/// Host error: invalid guest linear memory pointer, length, or missing `"memory"` export.
pub const ERR_INVALID_MEMORY: i32 = -1;
/// Host error: path argument was not valid UTF-8.
pub const ERR_INVALID_UTF8: i32 = -2;
/// Host error: capability authorization failed (path escape, missing right, PKU mismatch, or expired).
pub const ERR_CAP_DENIED: i32 = -3;
/// Host error: target namespace path does not exist.
pub const ERR_NOT_FOUND: i32 = -4;
/// Host error: underlying namespace read/write error.
pub const ERR_NS_ERROR: i32 = -5;
/// Host error: emitted UI buffer failed [`UiTreeView::parse`] validation.
pub const ERR_INVALID_UI: i32 = -6;

/// Errors returned by [`WasmSandbox`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WasmError {
    /// Expected hash string was not a valid `hash://blake3:<64-hex>` URI.
    InvalidHashUri,
    /// Wasm binary did not match the expected BLAKE3 content digest.
    HashMismatch,
    /// Guest exhausted its configured CPU fuel budget.
    FuelExhausted,
    /// Failed to compile/validate the Wasm module.
    Compile(String),
    /// Failed to instantiate the Wasm module.
    Instantiate(String),
    /// Required export was missing or had the wrong signature.
    MissingExport(&'static str),
    /// Guest trapped during execution.
    Trap(String),
    /// Guest `sxp_render()` returned a negative status code.
    GuestReturnedError(i32),
    /// Guest `sxp_render()` succeeded without calling `sxp::ui_emit`.
    NoUiEmitted,
    /// Emitted UI bytes failed validation.
    InvalidUi(UiError),
}

impl fmt::Display for WasmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHashUri => write!(f, "invalid hash://blake3:<hex> URI"),
            Self::HashMismatch => write!(f, "Wasm binary BLAKE3 hash mismatch"),
            Self::FuelExhausted => write!(f, "Wasm guest exhausted CPU fuel limit"),
            Self::Compile(msg) => write!(f, "Wasm compile error: {msg}"),
            Self::Instantiate(msg) => write!(f, "Wasm instantiate error: {msg}"),
            Self::MissingExport(name) => write!(f, "missing or invalid Wasm export `{name}`"),
            Self::Trap(msg) => write!(f, "Wasm trap: {msg}"),
            Self::GuestReturnedError(rc) => write!(f, "Wasm sxp_render returned error code {rc}"),
            Self::NoUiEmitted => write!(f, "Wasm sxp_render completed without emitting a UI tree"),
            Self::InvalidUi(e) => write!(f, "invalid SXP-UI tree emitted by Wasm guest: {e:?}"),
        }
    }
}

impl std::error::Error for WasmError {}

struct HostState<N: Namespace> {
    namespace: N,
    cap: CapToken,
    pku_domain: u32,
    now_secs: u64,
    last_ui: Option<Vec<u8>>,
}

/// Capability-sandboxed Tier-2 Wasm app host runtime.
pub struct WasmSandbox<N: Namespace> {
    store: Store<HostState<N>>,
    instance: Instance,
    fuel_limit: u64,
}

impl<N: Namespace + 'static> WasmSandbox<N> {
    /// Load, optionally BLAKE3-verify, and instantiate a sandboxed Wasm app.
    ///
    /// If `expected_hash_uri` is `Some("hash://blake3:...")`, `wasm_bytes` is verified
    /// via [`sxp_blob::verify_blob`] before compilation or instantiation.
    pub fn new(
        wasm_bytes: &[u8],
        expected_hash_uri: Option<&str>,
        cap: CapToken,
        pku_domain: u32,
        now_secs: u64,
        fuel_limit: u64,
        namespace: N,
    ) -> Result<Self, WasmError> {
        if let Some(uri) = expected_hash_uri {
            let expected_digest = parse_hash_uri(uri).ok_or(WasmError::InvalidHashUri)?;
            if !verify_blob(&expected_digest, wasm_bytes) {
                return Err(WasmError::HashMismatch);
            }
        }

        let mut config = Config::default();
        config.consume_fuel(true);
        let engine = Engine::new(&config);

        let module =
            Module::new(&engine, wasm_bytes).map_err(|e| WasmError::Compile(e.to_string()))?;

        let state = HostState {
            namespace,
            cap,
            pku_domain,
            now_secs,
            last_ui: None,
        };
        let mut store = Store::new(&engine, state);
        store
            .set_fuel(fuel_limit)
            .map_err(|e| WasmError::Instantiate(e.to_string()))?;

        let mut linker = Linker::<HostState<N>>::new(&engine);
        register_sxp_host_functions(&mut linker)?;

        let pre = linker
            .instantiate(&mut store, &module)
            .map_err(|e| WasmError::Instantiate(e.to_string()))?;
        let instance = pre
            .start(&mut store)
            .map_err(|e| map_exec_error(e, &store))?;

        Ok(Self {
            store,
            instance,
            fuel_limit,
        })
    }

    /// Update the CPU fuel budget applied on each [`Self::run_render`] call.
    pub fn set_fuel_limit(&mut self, fuel_limit: u64) {
        self.fuel_limit = fuel_limit;
    }

    /// Update the host timestamp (Unix seconds) used for [`CapToken::authorize`].
    pub fn set_now_secs(&mut self, now_secs: u64) {
        self.store.data_mut().now_secs = now_secs;
    }

    /// Return remaining fuel in the store after the most recent execution.
    pub fn remaining_fuel(&self) -> u64 {
        self.store.get_fuel().unwrap_or(0)
    }

    /// Borrow the sandbox's underlying [`Namespace`].
    pub fn namespace(&self) -> &N {
        &self.store.data().namespace
    }

    /// Mutably borrow the sandbox's underlying [`Namespace`].
    pub fn namespace_mut(&mut self) -> &mut N {
        &mut self.store.data_mut().namespace
    }

    /// Return the most recently emitted validated `sxp-ui` binary tree, if any.
    pub fn last_ui(&self) -> Option<&[u8]> {
        self.store.data().last_ui.as_deref()
    }

    /// Invoke the guest's exported `sxp_render() -> i32` function under the configured
    /// fuel budget and return the validated binary `sxp-ui` tree emitted via `sxp::ui_emit`.
    pub fn run_render(&mut self) -> Result<Vec<u8>, WasmError> {
        self.store.data_mut().last_ui = None;
        self.store
            .set_fuel(self.fuel_limit)
            .map_err(|e| WasmError::Trap(e.to_string()))?;

        let render = self
            .instance
            .get_typed_func::<(), i32>(&self.store, "sxp_render")
            .map_err(|_| WasmError::MissingExport("sxp_render"))?;

        let rc = render
            .call(&mut self.store, ())
            .map_err(|e| map_exec_error(e, &self.store))?;

        if rc < 0 {
            return Err(WasmError::GuestReturnedError(rc));
        }

        let ui_bytes = self
            .store
            .data()
            .last_ui
            .clone()
            .ok_or(WasmError::NoUiEmitted)?;

        UiTreeView::parse(&ui_bytes).map_err(WasmError::InvalidUi)?;
        Ok(ui_bytes)
    }
}

/// Verify (optionally via `hash://blake3:<64-hex>`), instantiate, and execute a pure
/// fuel-metered edge compute Wasm module inside `wasmi` with zero host imports.
///
/// Looks for exported entrypoints in order:
/// 1. `run(i32) -> i32` (called with `arg`)
/// 2. `main(i32) -> i32` (called with `arg`)
/// 3. `run() -> i32`
/// 4. `main() -> i32`
pub fn run_edge_wasm(
    wasm_bytes: &[u8],
    expected_hash_uri: Option<&str>,
    arg: i32,
    fuel_limit: u64,
) -> Result<WasmEdgeResult, WasmError> {
    if let Some(uri) = expected_hash_uri {
        let expected_digest = parse_hash_uri(uri).ok_or(WasmError::InvalidHashUri)?;
        if !verify_blob(&expected_digest, wasm_bytes) {
            return Err(WasmError::HashMismatch);
        }
    }

    let mut config = Config::default();
    config.consume_fuel(true);
    let engine = Engine::new(&config);

    let module =
        Module::new(&engine, wasm_bytes).map_err(|e| WasmError::Compile(e.to_string()))?;

    let mut store = Store::new(&engine, ());
    store
        .set_fuel(fuel_limit)
        .map_err(|e| WasmError::Instantiate(e.to_string()))?;

    let linker = Linker::<()>::new(&engine);
    let pre = linker
        .instantiate(&mut store, &module)
        .map_err(|e| WasmError::Instantiate(e.to_string()))?;
    let instance = pre
        .start(&mut store)
        .map_err(|e| map_exec_error(e, &store))?;

    let result = if let Ok(f) = instance.get_typed_func::<i32, i32>(&store, "run") {
        f.call(&mut store, arg)
            .map_err(|e| map_exec_error(e, &store))?
    } else if let Ok(f) = instance.get_typed_func::<i32, i32>(&store, "main") {
        f.call(&mut store, arg)
            .map_err(|e| map_exec_error(e, &store))?
    } else if let Ok(f) = instance.get_typed_func::<(), i32>(&store, "run") {
        f.call(&mut store, ())
            .map_err(|e| map_exec_error(e, &store))?
    } else if let Ok(f) = instance.get_typed_func::<(), i32>(&store, "main") {
        f.call(&mut store, ())
            .map_err(|e| map_exec_error(e, &store))?
    } else {
        return Err(WasmError::MissingExport("run|main"));
    };

    let remaining = store.get_fuel().unwrap_or(0);
    let fuel_used = fuel_limit.saturating_sub(remaining);

    Ok(WasmEdgeResult { result, fuel_used })
}

fn map_exec_error<T>(err: wasmi::Error, store: &Store<T>) -> WasmError {
    if let Some(trap_code) = err.as_trap_code() {
        if trap_code == wasmi::core::TrapCode::OutOfFuel {
            return WasmError::FuelExhausted;
        }
    }
    if store.get_fuel().ok() == Some(0) {
        return WasmError::FuelExhausted;
    }
    WasmError::Trap(err.to_string())
}

fn guest_memory<N: Namespace>(caller: &mut Caller<'_, HostState<N>>) -> Option<Memory> {
    caller.get_export("memory").and_then(|ext| ext.into_memory())
}

fn read_guest_bytes<N: Namespace>(
    caller: &mut Caller<'_, HostState<N>>,
    ptr: i32,
    len: i32,
) -> Result<Vec<u8>, i32> {
    if ptr < 0 || len < 0 {
        return Err(ERR_INVALID_MEMORY);
    }
    let start = ptr as usize;
    let size = len as usize;
    let end = start.checked_add(size).ok_or(ERR_INVALID_MEMORY)?;
    let mem = guest_memory(caller).ok_or(ERR_INVALID_MEMORY)?;
    let data = mem.data(caller);
    if end > data.len() {
        return Err(ERR_INVALID_MEMORY);
    }
    Ok(data[start..end].to_vec())
}

fn write_guest_bytes<N: Namespace>(
    caller: &mut Caller<'_, HostState<N>>,
    ptr: i32,
    cap: i32,
    bytes: &[u8],
) -> Result<usize, i32> {
    if ptr < 0 || cap < 0 {
        return Err(ERR_INVALID_MEMORY);
    }
    let start = ptr as usize;
    let to_write = bytes.len().min(cap as usize);
    let end = start.checked_add(to_write).ok_or(ERR_INVALID_MEMORY)?;
    let mem = guest_memory(caller).ok_or(ERR_INVALID_MEMORY)?;
    let data = mem.data_mut(caller);
    if end > data.len() {
        return Err(ERR_INVALID_MEMORY);
    }
    data[start..end].copy_from_slice(&bytes[..to_write]);
    Ok(to_write)
}

fn register_sxp_host_functions<N: Namespace + 'static>(
    linker: &mut Linker<HostState<N>>,
) -> Result<(), WasmError> {
    linker
        .func_wrap(
            "sxp",
            "ns_read",
            |mut caller: Caller<'_, HostState<N>>,
             path_ptr: i32,
             path_len: i32,
             out_ptr: i32,
             out_cap: i32|
             -> i32 {
                if out_ptr < 0 || out_cap < 0 {
                    return ERR_INVALID_MEMORY;
                }
                let path_bytes = match read_guest_bytes(&mut caller, path_ptr, path_len) {
                    Ok(b) => b,
                    Err(code) => return code,
                };
                let path = match std::str::from_utf8(&path_bytes) {
                    Ok(s) => s,
                    Err(_) => return ERR_INVALID_UTF8,
                };

                let (cap, pku_domain, now_secs) = {
                    let st = caller.data();
                    (st.cap, st.pku_domain, st.now_secs)
                };
                if cap
                    .authorize(path, Rights::READ, pku_domain, now_secs)
                    .is_err()
                {
                    return ERR_CAP_DENIED;
                }

                let read_result = caller.data().namespace.read(path, 0, out_cap as usize);
                let data = match read_result {
                    Ok(d) => d,
                    Err(NsError::NotFound) => return ERR_NOT_FOUND,
                    Err(_) => return ERR_NS_ERROR,
                };

                match write_guest_bytes(&mut caller, out_ptr, out_cap, &data) {
                    Ok(n) => n as i32,
                    Err(code) => code,
                }
            },
        )
        .map_err(|e| WasmError::Instantiate(e.to_string()))?;

    linker
        .func_wrap(
            "sxp",
            "ns_write",
            |mut caller: Caller<'_, HostState<N>>,
             path_ptr: i32,
             path_len: i32,
             data_ptr: i32,
             data_len: i32|
             -> i32 {
                let path_bytes = match read_guest_bytes(&mut caller, path_ptr, path_len) {
                    Ok(b) => b,
                    Err(code) => return code,
                };
                let path = match std::str::from_utf8(&path_bytes) {
                    Ok(s) => s,
                    Err(_) => return ERR_INVALID_UTF8,
                };
                let payload = match read_guest_bytes(&mut caller, data_ptr, data_len) {
                    Ok(b) => b,
                    Err(code) => return code,
                };

                let (cap, pku_domain, now_secs) = {
                    let st = caller.data();
                    (st.cap, st.pku_domain, st.now_secs)
                };
                if cap
                    .authorize(path, Rights::WRITE, pku_domain, now_secs)
                    .is_err()
                {
                    return ERR_CAP_DENIED;
                }

                match caller.data_mut().namespace.write(path, &payload) {
                    Ok(n) => n as i32,
                    Err(NsError::NotFound) => ERR_NOT_FOUND,
                    Err(_) => ERR_NS_ERROR,
                }
            },
        )
        .map_err(|e| WasmError::Instantiate(e.to_string()))?;

    linker
        .func_wrap(
            "sxp",
            "ui_emit",
            |mut caller: Caller<'_, HostState<N>>, ptr: i32, len: i32| -> i32 {
                let bytes = match read_guest_bytes(&mut caller, ptr, len) {
                    Ok(b) => b,
                    Err(code) => return code,
                };
                if UiTreeView::parse(&bytes).is_err() {
                    return ERR_INVALID_UI;
                }
                caller.data_mut().last_ui = Some(bytes);
                0
            },
        )
        .map_err(|e| WasmError::Instantiate(e.to_string()))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sxp_blob::format_hash_uri;
    use sxp_cap::{Blake3Hash, NodeId};
    use sxp_ns::MemNamespace;
    use sxp_ui::{style, UiBuilder, UiKind, NO_NODE};

    // --- Minimal raw Wasm binary builder helpers (no external wat compiler) ---

    fn push_uleb(out: &mut Vec<u8>, mut val: u32) {
        loop {
            let mut byte = (val & 0x7F) as u8;
            val >>= 7;
            if val != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if val == 0 {
                break;
            }
        }
    }

    fn push_sleb(out: &mut Vec<u8>, mut val: i32) {
        loop {
            let mut byte = (val & 0x7F) as u8;
            val >>= 7;
            let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
            if !done {
                byte |= 0x80;
            }
            out.push(byte);
            if done {
                break;
            }
        }
    }

    fn push_str(out: &mut Vec<u8>, s: &str) {
        push_uleb(out, s.len() as u32);
        out.extend_from_slice(s.as_bytes());
    }

    fn push_section(wasm: &mut Vec<u8>, id: u8, content: &[u8]) {
        wasm.push(id);
        push_uleb(wasm, content.len() as u32);
        wasm.extend_from_slice(content);
    }

    fn push_i32_const(code: &mut Vec<u8>, v: i32) {
        code.push(0x41);
        push_sleb(code, v);
    }

    /// Build a valid Wasm module importing `sxp::ns_read`, `sxp::ns_write`, and
    /// `sxp::ui_emit`, exporting 1 page of `"memory"` and `sxp_render() -> i32`,
    /// with active data segments and custom `sxp_render` body instructions.
    fn build_sxp_wasm_module(
        data_segments: &[(u32, &[u8])],
        local_i32_count: u32,
        render_body_ops: &[u8],
    ) -> Vec<u8> {
        let mut wasm = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];

        // Type section (id=1):
        //   type 0: (i32, i32, i32, i32) -> i32   [ns_read, ns_write]
        //   type 1: (i32, i32) -> i32             [ui_emit]
        //   type 2: () -> i32                     [sxp_render]
        let mut types = Vec::new();
        push_uleb(&mut types, 3);
        types.extend_from_slice(&[0x60, 4, 0x7F, 0x7F, 0x7F, 0x7F, 1, 0x7F]);
        types.extend_from_slice(&[0x60, 2, 0x7F, 0x7F, 1, 0x7F]);
        types.extend_from_slice(&[0x60, 0, 1, 0x7F]);
        push_section(&mut wasm, 1, &types);

        // Import section (id=2):
        //   func 0: sxp.ns_read  (type 0)
        //   func 1: sxp.ns_write (type 0)
        //   func 2: sxp.ui_emit  (type 1)
        let mut imports = Vec::new();
        push_uleb(&mut imports, 3);
        for (name, ty_idx) in [("ns_read", 0u32), ("ns_write", 0u32), ("ui_emit", 1u32)] {
            push_str(&mut imports, "sxp");
            push_str(&mut imports, name);
            imports.push(0x00); // func import
            push_uleb(&mut imports, ty_idx);
        }
        push_section(&mut wasm, 2, &imports);

        // Function section (id=3): func 3 has type 2 (() -> i32)
        let mut funcs = Vec::new();
        push_uleb(&mut funcs, 1);
        push_uleb(&mut funcs, 2);
        push_section(&mut wasm, 3, &funcs);

        // Memory section (id=5): 1 page (64 KiB)
        let mut mems = Vec::new();
        push_uleb(&mut mems, 1);
        mems.push(0x00); // min only
        push_uleb(&mut mems, 1);
        push_section(&mut wasm, 5, &mems);

        // Export section (id=7): "memory" (mem 0), "sxp_render" (func 3)
        let mut exports = Vec::new();
        push_uleb(&mut exports, 2);
        push_str(&mut exports, "memory");
        exports.push(0x02);
        push_uleb(&mut exports, 0);
        push_str(&mut exports, "sxp_render");
        exports.push(0x00);
        push_uleb(&mut exports, 3);
        push_section(&mut wasm, 7, &exports);

        // Code section (id=10): 1 function body
        let mut body = Vec::new();
        if local_i32_count > 0 {
            push_uleb(&mut body, 1); // 1 local decl group
            push_uleb(&mut body, local_i32_count);
            body.push(0x7F); // i32
        } else {
            push_uleb(&mut body, 0);
        }
        body.extend_from_slice(render_body_ops);
        body.push(0x0B); // end

        let mut code_sec = Vec::new();
        push_uleb(&mut code_sec, 1);
        push_uleb(&mut code_sec, body.len() as u32);
        code_sec.extend_from_slice(&body);
        push_section(&mut wasm, 10, &code_sec);

        // Data section (id=11)
        if !data_segments.is_empty() {
            let mut data_sec = Vec::new();
            push_uleb(&mut data_sec, data_segments.len() as u32);
            for (offset, bytes) in data_segments {
                data_sec.push(0x00); // active segment, memidx 0
                push_i32_const(&mut data_sec, *offset as i32);
                data_sec.push(0x0B); // end offset expr
                push_uleb(&mut data_sec, bytes.len() as u32);
                data_sec.extend_from_slice(bytes);
            }
            push_section(&mut wasm, 11, &data_sec);
        }

        wasm
    }

    fn sample_ui_bytes() -> Vec<u8> {
        let mut ui = UiBuilder::new();
        let root = ui.add(NO_NODE, UiKind::StackV, style::FILL, "Wasm Counter", "", 0);
        ui.add(
            root,
            UiKind::RichText,
            style::BORDER,
            "Collaborative Notes",
            "live://xirtus.dev/app/doc/ops",
            1,
        );
        ui.encode()
    }

    fn test_cap(prefix: &str, rights: Rights) -> CapToken {
        CapToken::mint(
            NodeId([0x11; 32]),
            NodeId([0x22; 32]),
            rights,
            7,
            2_000,
            prefix,
        )
        .unwrap()
    }

    #[test]
    fn wasm_sandbox_enforces_capabilities_and_emits_validated_ui() {
        let ui_bytes = sample_ui_bytes();
        let allowed_path = b"/app/state";
        let out_path = b"/app/out";
        let forbidden_path = b"/wallet/keys";

        // Memory layout:
        // 0x0100: "/app/state"
        // 0x0120: "/app/out"
        // 0x0140: "/wallet/keys"
        // 0x0200: encoded sxp-ui tree
        // 0x0400: read scratch buffer (64 bytes)
        let mut ops = Vec::new();

        // 1) local 0 = ns_read("/app/state", 0x0400, 64)
        push_i32_const(&mut ops, 0x0100);
        push_i32_const(&mut ops, allowed_path.len() as i32);
        push_i32_const(&mut ops, 0x0400);
        push_i32_const(&mut ops, 64);
        ops.extend_from_slice(&[0x10, 0x00]); // call ns_read
        ops.extend_from_slice(&[0x21, 0x00]); // local.set 0

        // if local 0 <= 0 { return -100; }
        ops.extend_from_slice(&[0x20, 0x00]); // local.get 0
        push_i32_const(&mut ops, 0);
        ops.push(0x4C); // i32.le_s
        ops.extend_from_slice(&[0x04, 0x40]); // if void
        push_i32_const(&mut ops, -100);
        ops.push(0x0F); // return
        ops.push(0x0B); // end

        // 2) Copy the bytes read from /app/state into /app/out via ns_write
        push_i32_const(&mut ops, 0x0120);
        push_i32_const(&mut ops, out_path.len() as i32);
        push_i32_const(&mut ops, 0x0400);
        ops.extend_from_slice(&[0x20, 0x00]); // local.get 0 (len)
        ops.extend_from_slice(&[0x10, 0x01]); // call ns_write
        push_i32_const(&mut ops, 0);
        ops.push(0x49); // i32.lt_s
        ops.extend_from_slice(&[0x04, 0x40]); // if void
        push_i32_const(&mut ops, -101);
        ops.push(0x0F); // return
        ops.push(0x0B); // end

        // 3) Attempt forbidden ns_read("/wallet/keys") -> MUST return ERR_CAP_DENIED (-3)
        push_i32_const(&mut ops, 0x0140);
        push_i32_const(&mut ops, forbidden_path.len() as i32);
        push_i32_const(&mut ops, 0x0400);
        push_i32_const(&mut ops, 64);
        ops.extend_from_slice(&[0x10, 0x00]); // call ns_read
        push_i32_const(&mut ops, ERR_CAP_DENIED);
        ops.push(0x47); // i32.ne
        ops.extend_from_slice(&[0x04, 0x40]); // if void (not blocked as expected!)
        push_i32_const(&mut ops, -102);
        ops.push(0x0F); // return
        ops.push(0x0B); // end

        // 4) Emit validated sxp-ui tree via ui_emit(0x0200, ui_bytes.len())
        push_i32_const(&mut ops, 0x0200);
        push_i32_const(&mut ops, ui_bytes.len() as i32);
        ops.extend_from_slice(&[0x10, 0x02]); // call ui_emit
        push_i32_const(&mut ops, 0);
        ops.push(0x47); // i32.ne
        ops.extend_from_slice(&[0x04, 0x40]); // if void
        push_i32_const(&mut ops, -103);
        ops.push(0x0F); // return
        ops.push(0x0B); // end

        // Return 0 (success)
        push_i32_const(&mut ops, 0);

        let wasm = build_sxp_wasm_module(
            &[
                (0x0100, allowed_path),
                (0x0120, out_path),
                (0x0140, forbidden_path),
                (0x0200, &ui_bytes),
            ],
            1,
            &ops,
        );

        let digest = Blake3Hash::hash_bytes(&wasm).0;
        let hash_uri = format_hash_uri(&digest);

        let mut ns = MemNamespace::new();
        ns.insert("/app/state", b"hello-from-sxp-ns".to_vec());
        ns.insert("/wallet/keys", b"TOP_SECRET_PRIVATE_KEY".to_vec());

        let cap = test_cap("/app", Rights::READ.union(Rights::WRITE));
        let mut sandbox = WasmSandbox::new(
            &wasm,
            Some(&hash_uri),
            cap,
            7,
            1_500,
            DEFAULT_FUEL_LIMIT,
            ns,
        )
        .unwrap();

        let rendered = sandbox.run_render().unwrap();
        assert_eq!(rendered, ui_bytes);

        // Verify the guest actually received the bytes from `/app/state` and wrote them to `/app/out`.
        assert_eq!(
            sandbox.namespace().read("/app/out", 0, 64).unwrap(),
            b"hello-from-sxp-ns"
        );

        let view = UiTreeView::parse(&rendered).unwrap();
        assert_eq!(view.node_count(), 2);
        let root = view.node(0).unwrap();
        assert_eq!(view.label(&root), "Wasm Counter");
        let doc = view.node(1).unwrap();
        assert_eq!(UiKind::from_u8(doc.kind), Some(UiKind::RichText));
        assert_eq!(view.binding(&doc), "live://xirtus.dev/app/doc/ops");
    }

    #[test]
    fn forbidden_path_returns_negative_cap_error_code() {
        let forbidden_path = b"/wallet/keys";
        let mut ops = Vec::new();
        push_i32_const(&mut ops, 0x0100);
        push_i32_const(&mut ops, forbidden_path.len() as i32);
        push_i32_const(&mut ops, 0x0200);
        push_i32_const(&mut ops, 64);
        ops.extend_from_slice(&[0x10, 0x00]); // call sxp::ns_read -> returns ERR_CAP_DENIED

        let wasm = build_sxp_wasm_module(&[(0x0100, forbidden_path)], 0, &ops);

        let mut ns = MemNamespace::new();
        ns.insert("/wallet/keys", b"TOP_SECRET".to_vec());

        let cap = test_cap("/app", Rights::READ);
        let mut sandbox = WasmSandbox::new(
            &wasm,
            None,
            cap,
            7,
            1_500,
            DEFAULT_FUEL_LIMIT,
            ns,
        )
        .unwrap();

        assert_eq!(
            sandbox.run_render(),
            Err(WasmError::GuestReturnedError(ERR_CAP_DENIED))
        );
    }

    #[test]
    fn fuel_limit_kills_infinite_loop_cleanly() {
        // loop $L
        //   br $L
        // end
        // i32.const 0
        let ops = [0x03, 0x40, 0x0C, 0x00, 0x0B, 0x41, 0x00];
        let wasm = build_sxp_wasm_module(&[], 0, &ops);

        let cap = test_cap("/app", Rights::READ);
        let mut sandbox =
            WasmSandbox::new(&wasm, None, cap, 7, 1_500, 1_000, MemNamespace::new()).unwrap();

        assert_eq!(sandbox.run_render(), Err(WasmError::FuelExhausted));
        assert!(sandbox.remaining_fuel() < 10);
    }

    #[test]
    fn invalid_ui_emit_is_rejected() {
        let garbage = b"NOT_SXUI_BYTES";
        let mut ops = Vec::new();
        push_i32_const(&mut ops, 0x0100);
        push_i32_const(&mut ops, garbage.len() as i32);
        ops.extend_from_slice(&[0x10, 0x02]); // call sxp::ui_emit -> returns ERR_INVALID_UI

        let wasm = build_sxp_wasm_module(&[(0x0100, garbage)], 0, &ops);
        let cap = test_cap("/app", Rights::READ);
        let mut sandbox =
            WasmSandbox::new(&wasm, None, cap, 7, 1_500, DEFAULT_FUEL_LIMIT, MemNamespace::new())
                .unwrap();

        assert_eq!(
            sandbox.run_render(),
            Err(WasmError::GuestReturnedError(ERR_INVALID_UI))
        );
        assert!(sandbox.last_ui().is_none());
    }

    #[test]
    fn blake3_hash_mismatch_rejects_tampered_wasm_before_instantiation() {
        let ops = [0x41, 0x00]; // i32.const 0
        let valid_wasm = build_sxp_wasm_module(&[], 0, &ops);
        let expected_digest = Blake3Hash::hash_bytes(&valid_wasm).0;
        let expected_uri = format_hash_uri(&expected_digest);

        let mut tampered_wasm = valid_wasm.clone();
        // Corrupt a byte (even corrupting the magic header — hash check must fire BEFORE compilation!)
        tampered_wasm[0] ^= 0xFF;

        let cap = test_cap("/app", Rights::READ);
        let err = WasmSandbox::new(
            &tampered_wasm,
            Some(&expected_uri),
            cap,
            7,
            1_500,
            DEFAULT_FUEL_LIMIT,
            MemNamespace::new(),
        )
        .err()
        .expect("tampered Wasm binary must be rejected");

        assert_eq!(err, WasmError::HashMismatch);
    }
}
