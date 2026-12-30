//! Native write-only clipboard adapter (`D-035`, `D-046`, `D-048`).
//!
//! Design invariants:
//! - Strictly *write-only*: exposes only `copy` and `clear` via
//!   [`ClipboardPort`]. No clipboard read API exists anywhere in this module.
//! - **Windows (`#[cfg(windows)]`):** uses Win32 `OpenClipboard` /
//!   `EmptyClipboard` / `SetClipboardData` (`CF_UNICODETEXT`) and registers
//!   history/cloud suppression formats
//!   (`ExcludeClipboardContentFromMonitorProcessing`,
//!   `CanIncludeInClipboardHistory = 0`, `CanUploadToCloudClipboard = 0`).
//!   Never calls `GetClipboardData`. `unsafe` is strictly isolated to this
//!   platform helper with documented safety invariants.
//! - **Unix (`#[cfg(unix)]`):** invokes `wl-copy` (when `WAYLAND_DISPLAY` is
//!   set) or `xsel --clipboard` (when `DISPLAY` is set) with secret bytes sent
//!   exclusively over `stdin` — never in command-line arguments. Returns an
//!   explicit error when no graphical session or tool is available (e.g.
//!   headless WSL2). As noted in `D-046`, `wl-copy 2.2.1` cannot attach
//!   `x-kde-passwordManagerHint` alongside `text/plain;charset=utf-8` in a
//!   single invocation; multi-MIME Wayland hints remain a documented residual
//!   risk until a native `wl_data_source` client is introduced.
//! - **No infinite retries (`D-048`):** every OS or subprocess failure is
//!   returned immediately so the UI can display an explicit alert and the
//!   manual **"Limpar agora"** button.
//! - **Redacted `Debug`:** never prints clipboard contents, secrets, or
//!   environment values.

use core::fmt;

use criptykey_app::{AppError, ClipboardPort};

/// Platform-native *write-only* clipboard adapter satisfying [`ClipboardPort`].
pub struct NativeClipboard {
    inner: ClipboardInner,
}

enum ClipboardInner {
    Native(PlatformClipboard),
    Fallback(Box<dyn ClipboardPort>),
}

impl NativeClipboard {
    /// Creates a new platform-native write-only clipboard adapter.
    pub fn new() -> Self {
        Self {
            inner: ClipboardInner::Native(PlatformClipboard::new()),
        }
    }

    /// Creates a clipboard adapter delegating to an explicitly injected
    /// write-only fallback backend (primarily for automated tests).
    pub fn with_fallback(fallback: Box<dyn ClipboardPort>) -> Self {
        Self {
            inner: ClipboardInner::Fallback(fallback),
        }
    }

    /// Returns a static label identifying the active backend kind without
    /// exposing secrets or environment values.
    pub fn backend_kind(&self) -> &'static str {
        match &self.inner {
            ClipboardInner::Native(platform) => platform.kind(),
            ClipboardInner::Fallback(_) => "fallback",
        }
    }
}

impl Default for NativeClipboard {
    fn default() -> Self {
        Self::new()
    }
}

impl ClipboardPort for NativeClipboard {
    fn copy(&mut self, text: &str) -> Result<(), AppError> {
        match &mut self.inner {
            ClipboardInner::Native(platform) => platform.copy(text),
            ClipboardInner::Fallback(fallback) => fallback.copy(text),
        }
    }

    fn clear(&mut self) -> Result<(), AppError> {
        match &mut self.inner {
            ClipboardInner::Native(platform) => platform.clear(),
            ClipboardInner::Fallback(fallback) => fallback.clear(),
        }
    }
}

impl fmt::Debug for NativeClipboard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeClipboard")
            .field("backend", &self.backend_kind())
            .field("write_only", &true)
            .finish()
    }
}

// ============================================================================
// Unix backend (Wayland `wl-copy` / X11 `xsel` over stdin only)
// ============================================================================

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnixBackendKind {
    WaylandWlCopy,
    X11Xsel,
}

#[cfg(unix)]
impl UnixBackendKind {
    fn from_env(wayland_display: Option<&str>, x11_display: Option<&str>) -> Option<Self> {
        let has_wayland = wayland_display.is_some_and(|v| !v.is_empty());
        if has_wayland {
            return Some(Self::WaylandWlCopy);
        }
        let has_x11 = x11_display.is_some_and(|v| !v.is_empty());
        if has_x11 {
            return Some(Self::X11Xsel);
        }
        None
    }

    fn program(self) -> &'static str {
        match self {
            Self::WaylandWlCopy => "wl-copy",
            Self::X11Xsel => "xsel",
        }
    }

    fn copy_args(self) -> &'static [&'static str] {
        match self {
            Self::WaylandWlCopy => &["--type", "text/plain;charset=utf-8"],
            Self::X11Xsel => &["--clipboard", "--input"],
        }
    }

    fn clear_args(self) -> &'static [&'static str] {
        match self {
            Self::WaylandWlCopy => &["--clear"],
            Self::X11Xsel => &["--clipboard", "--clear"],
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::WaylandWlCopy => "unix-wayland-wl-copy",
            Self::X11Xsel => "unix-x11-xsel",
        }
    }
}

#[cfg(unix)]
struct UnixCommandRunner {
    backend: Option<UnixBackendKind>,
}

#[cfg(unix)]
impl UnixCommandRunner {
    fn from_system_env() -> Self {
        let wayland = std::env::var("WAYLAND_DISPLAY").ok();
        let display = std::env::var("DISPLAY").ok();
        Self {
            backend: UnixBackendKind::from_env(wayland.as_deref(), display.as_deref()),
        }
    }

    fn run(program: &str, args: &[&str], stdin_bytes: Option<&[u8]>) -> Result<(), AppError> {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let mut cmd = Command::new(program);
        cmd.args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .stdin(if stdin_bytes.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            });

        let mut child = cmd
            .spawn()
            .map_err(|_| AppError::ClipboardFailure("clipboard helper failed to start"))?;

        if let Some(bytes) = stdin_bytes {
            let Some(mut stdin) = child.stdin.take() else {
                let _ = child.wait();
                return Err(AppError::ClipboardFailure(
                    "clipboard helper stdin unavailable",
                ));
            };
            let write_result = stdin.write_all(bytes).and_then(|()| stdin.flush());
            // Always close stdin before waiting so the helper observes EOF.
            drop(stdin);
            if write_result.is_err() {
                let _ = child.wait();
                return Err(AppError::ClipboardFailure(
                    "failed writing secret to clipboard helper stdin",
                ));
            }
        }

        let status = child
            .wait()
            .map_err(|_| AppError::ClipboardFailure("clipboard helper wait failed"))?;
        if status.success() {
            Ok(())
        } else {
            Err(AppError::ClipboardFailure(
                "clipboard helper exited with error",
            ))
        }
    }
}

#[cfg(unix)]
struct PlatformClipboard {
    runner: UnixCommandRunner,
}

#[cfg(unix)]
impl PlatformClipboard {
    fn new() -> Self {
        Self {
            runner: UnixCommandRunner::from_system_env(),
        }
    }

    fn kind(&self) -> &'static str {
        match self.runner.backend {
            Some(kind) => kind.label(),
            None => "unix-headless-unavailable",
        }
    }

    fn copy(&mut self, text: &str) -> Result<(), AppError> {
        let Some(kind) = self.runner.backend else {
            return Err(AppError::ClipboardFailure(
                "no graphical clipboard session available",
            ));
        };
        UnixCommandRunner::run(kind.program(), kind.copy_args(), Some(text.as_bytes()))
    }

    fn clear(&mut self) -> Result<(), AppError> {
        let Some(kind) = self.runner.backend else {
            return Err(AppError::ClipboardFailure(
                "no graphical clipboard session available",
            ));
        };
        UnixCommandRunner::run(kind.program(), kind.clear_args(), None)
    }
}

// ============================================================================
// Windows backend (Win32 write-only with history/cloud suppression formats)
// ============================================================================

#[cfg(windows)]
#[allow(unsafe_code)]
mod win32 {
    use core::ptr;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    use criptykey_app::AppError;
    use windows_sys::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL};
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE,
    };
    use windows_sys::Win32::System::Ole::CF_UNICODETEXT;
    use zeroize::{Zeroize, Zeroizing};

    const FMT_EXCLUDE_MONITOR: &str = "ExcludeClipboardContentFromMonitorProcessing";
    const FMT_CAN_INCLUDE_HISTORY: &str = "CanIncludeInClipboardHistory";
    const FMT_CAN_UPLOAD_CLOUD: &str = "CanUploadToCloudClipboard";

    /// RAII guard ensuring `CloseClipboard` is called on every exit path.
    struct ClipboardGuard;

    impl ClipboardGuard {
        fn open() -> Result<Self, AppError> {
            // SAFETY: Calling OpenClipboard with a null HWND associates the
            // open clipboard with the current task. Caller owns the lock until
            // `Drop` invokes `CloseClipboard`.
            let ok = unsafe { OpenClipboard(ptr::null_mut()) };
            if ok == 0 {
                return Err(AppError::ClipboardFailure(
                    "failed to open Windows clipboard",
                ));
            }
            Ok(Self)
        }
    }

    impl Drop for ClipboardGuard {
        fn drop(&mut self) {
            // SAFETY: Only constructed after a successful `OpenClipboard`.
            unsafe {
                let _ = CloseClipboard();
            }
        }
    }

    fn to_wide_nul(s: &str) -> Zeroizing<Vec<u16>> {
        let mut wide: Vec<u16> = OsStr::new(s).encode_wide().collect();
        wide.push(0);
        Zeroizing::new(wide)
    }

    fn register_format(name: &str) -> Result<u32, AppError> {
        let wide = to_wide_nul(name);
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 buffer alive for the call.
        let id = unsafe { RegisterClipboardFormatW(wide.as_ptr()) };
        if id == 0 {
            return Err(AppError::ClipboardFailure(
                "failed to register clipboard suppression format",
            ));
        }
        Ok(id)
    }

    fn set_global_bytes(format: u32, bytes: &[u8]) -> Result<(), AppError> {
        if bytes.is_empty() {
            return Err(AppError::ClipboardFailure(
                "refusing to allocate empty clipboard buffer",
            ));
        }
        // SAFETY: `GlobalAlloc(GMEM_MOVEABLE, len)` with `len > 0` returns either
        // null or a valid movable global memory handle of at least `bytes.len()` bytes.
        let hmem: HGLOBAL = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes.len()) };
        if hmem.is_null() {
            return Err(AppError::ClipboardFailure(
                "failed to allocate clipboard global memory",
            ));
        }

        // SAFETY: `hmem` is a freshly allocated valid handle.
        let locked = unsafe { GlobalLock(hmem) } as *mut u8;
        if locked.is_null() {
            // SAFETY: `hmem` has not been transferred to the OS and must be freed.
            unsafe {
                let _ = GlobalFree(hmem);
            }
            return Err(AppError::ClipboardFailure(
                "failed to lock clipboard global memory",
            ));
        }

        // SAFETY: `locked` points to `bytes.len()` writable bytes and does not
        // overlap `bytes`.
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), locked, bytes.len());
            let _ = GlobalUnlock(hmem);
        }

        // SAFETY: Caller holds the open clipboard lock and `hmem` is an
        // unlocked movable global memory handle. On success, ownership of
        // `hmem` transfers to the system and must NOT be freed.
        let result: HANDLE = unsafe { SetClipboardData(format, hmem as HANDLE) };
        if result.is_null() {
            // SAFETY: `SetClipboardData` failed, so caller still owns `hmem`.
            // Best-effort zeroization before freeing so secret bytes are cleared.
            unsafe {
                let ptr_clear = GlobalLock(hmem) as *mut u8;
                if !ptr_clear.is_null() {
                    core::slice::from_raw_parts_mut(ptr_clear, bytes.len()).zeroize();
                    let _ = GlobalUnlock(hmem);
                }
                let _ = GlobalFree(hmem);
            }
            return Err(AppError::ClipboardFailure(
                "failed to set Windows clipboard data",
            ));
        }
        Ok(())
    }

    pub(super) fn copy(text: &str) -> Result<(), AppError> {
        let _guard = ClipboardGuard::open()?;

        // SAFETY: Caller holds the open clipboard lock.
        if unsafe { EmptyClipboard() } == 0 {
            return Err(AppError::ClipboardFailure(
                "failed to clear Windows clipboard before copy",
            ));
        }

        // Register and set Windows history/cloud/monitor suppression flags first
        // so clipboard listeners see the exclusion hints alongside the data.
        let exclude_fmt = register_format(FMT_EXCLUDE_MONITOR)?;
        let history_fmt = register_format(FMT_CAN_INCLUDE_HISTORY)?;
        let cloud_fmt = register_format(FMT_CAN_UPLOAD_CLOUD)?;
        let zero_dword = 0u32.to_le_bytes();

        set_global_bytes(exclude_fmt, &zero_dword)?;
        set_global_bytes(history_fmt, &zero_dword)?;
        set_global_bytes(cloud_fmt, &zero_dword)?;

        let wide = to_wide_nul(text);
        let byte_len = wide
            .len()
            .checked_mul(core::mem::size_of::<u16>())
            .ok_or(AppError::ClipboardFailure("clipboard text size overflow"))?;
        // SAFETY: `wide` is initialized `Vec<u16>` of length `wide.len()`, so its
        // byte representation has length `wide.len() * 2` and no padding.
        let utf16_bytes =
            unsafe { core::slice::from_raw_parts(wide.as_ptr() as *const u8, byte_len) };
        set_global_bytes(u32::from(CF_UNICODETEXT), utf16_bytes)?;
        Ok(())
    }

    pub(super) fn clear() -> Result<(), AppError> {
        let _guard = ClipboardGuard::open()?;
        // SAFETY: Caller holds the open clipboard lock.
        if unsafe { EmptyClipboard() } == 0 {
            return Err(AppError::ClipboardFailure(
                "failed to clear Windows clipboard",
            ));
        }
        Ok(())
    }
}

#[cfg(windows)]
struct PlatformClipboard;

#[cfg(windows)]
impl PlatformClipboard {
    fn new() -> Self {
        Self
    }

    fn kind(&self) -> &'static str {
        "windows-win32-write-only"
    }

    fn copy(&mut self, text: &str) -> Result<(), AppError> {
        win32::copy(text)
    }

    fn clear(&mut self) -> Result<(), AppError> {
        win32::clear()
    }
}

// ============================================================================
// Unsupported platforms
// ============================================================================

#[cfg(not(any(unix, windows)))]
struct PlatformClipboard;

#[cfg(not(any(unix, windows)))]
impl PlatformClipboard {
    fn new() -> Self {
        Self
    }

    fn kind(&self) -> &'static str {
        "unsupported"
    }

    fn copy(&mut self, _text: &str) -> Result<(), AppError> {
        Err(AppError::ClipboardFailure(
            "native clipboard backend is not supported on this platform",
        ))
    }

    fn clear(&mut self) -> Result<(), AppError> {
        Err(AppError::ClipboardFailure(
            "native clipboard backend is not supported on this platform",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use criptykey_app::InMemoryClipboard;

    #[test]
    fn fallback_adapter_supports_write_only_copy_and_clear_with_redacted_debug() {
        let mut cb = NativeClipboard::with_fallback(Box::new(InMemoryClipboard::new()));
        let secret = "Sup3r-S3cr3t-Cred!";

        assert_eq!(cb.backend_kind(), "fallback");
        cb.copy(secret).unwrap();

        let dbg = format!("{cb:?}");
        assert!(!dbg.contains(secret));
        assert!(dbg.contains("write_only: true"));
        assert!(dbg.contains("fallback"));

        cb.clear().unwrap();
    }

    #[test]
    fn fallback_error_propagates_without_retry() {
        let mut mem = InMemoryClipboard::new();
        mem.set_fail_copy(Some("copy failed"));
        mem.set_fail_clear(Some("clear failed"));

        let mut cb = NativeClipboard::with_fallback(Box::new(mem));
        assert_eq!(
            cb.copy("secret"),
            Err(AppError::ClipboardFailure("copy failed"))
        );
        assert_eq!(cb.clear(), Err(AppError::ClipboardFailure("clear failed")));
    }

    #[cfg(unix)]
    #[test]
    fn unix_backend_selection_prefers_wayland_then_x11_else_headless() {
        assert_eq!(
            UnixBackendKind::from_env(Some("wayland-0"), Some(":0")),
            Some(UnixBackendKind::WaylandWlCopy)
        );
        assert_eq!(
            UnixBackendKind::from_env(Some(""), Some(":0")),
            Some(UnixBackendKind::X11Xsel)
        );
        assert_eq!(
            UnixBackendKind::from_env(None, Some(":0")),
            Some(UnixBackendKind::X11Xsel)
        );
        assert_eq!(UnixBackendKind::from_env(None, None), None);
        assert_eq!(UnixBackendKind::from_env(Some(""), Some("")), None);
    }

    #[cfg(unix)]
    #[test]
    fn unix_backend_never_places_secrets_in_args() {
        for kind in [UnixBackendKind::WaylandWlCopy, UnixBackendKind::X11Xsel] {
            let copy_args = kind.copy_args();
            let clear_args = kind.clear_args();
            assert!(!copy_args.is_empty());
            assert!(!clear_args.is_empty());
            assert!(!kind.program().is_empty());
        }
        assert_eq!(UnixBackendKind::WaylandWlCopy.clear_args(), &["--clear"]);
        assert_eq!(
            UnixBackendKind::X11Xsel.clear_args(),
            &["--clipboard", "--clear"]
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_headless_reports_explicit_error_without_spawning() {
        let mut cb = NativeClipboard {
            inner: ClipboardInner::Native(PlatformClipboard {
                runner: UnixCommandRunner { backend: None },
            }),
        };
        assert_eq!(cb.backend_kind(), "unix-headless-unavailable");
        assert_eq!(
            cb.copy("secret"),
            Err(AppError::ClipboardFailure(
                "no graphical clipboard session available"
            ))
        );
        assert_eq!(
            cb.clear(),
            Err(AppError::ClipboardFailure(
                "no graphical clipboard session available"
            ))
        );
        let dbg = format!("{cb:?}");
        assert!(!dbg.contains("secret"));
    }

    #[cfg(unix)]
    #[test]
    fn unix_command_runner_passes_secret_on_stdin_and_propagates_errors() {
        // Use `/bin/sh` to inspect argv and stdin without touching the real clipboard.
        let secret = "S3cr3t-On-Stdin-Only!";
        let script = "test $# -eq 0 && [ \"$(cat)\" = \"S3cr3t-On-Stdin-Only!\" ]";
        let res = UnixCommandRunner::run("/bin/sh", &["-c", script], Some(secret.as_bytes()));
        assert!(res.is_ok());

        // Non-zero exit propagates explicit ClipboardFailure.
        let err = UnixCommandRunner::run("/bin/sh", &["-c", "exit 7"], None).unwrap_err();
        assert_eq!(
            err,
            AppError::ClipboardFailure("clipboard helper exited with error")
        );

        // Missing executable propagates explicit ClipboardFailure.
        let err = UnixCommandRunner::run(
            "/nonexistent/criptykey-clipboard-helper",
            &[],
            Some(b"secret"),
        )
        .unwrap_err();
        assert_eq!(
            err,
            AppError::ClipboardFailure("clipboard helper failed to start")
        );
    }
}
