//! Host memory-pressure monitoring, hysteresis tracking, and page-release
//! helpers shared across server binaries.
//!
//! When enabled via `--yield-on-memory-pressure`, the server watches the OS
//! memory-pressure signal, refuses query-bearing frames with
//! [`OVERLOADED_MESSAGE`] (without charging credits), and asks its engines to
//! drop cached client keys and advise the kernel that mapped table pages are
//! cold.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// `RESP_ERROR` message sent for query-bearing frames while yielding.
/// Starts with [`pir_credit::SERVER_OVERLOADED_PREFIX`].
pub const OVERLOADED_MESSAGE: &str = "server overloaded: host memory pressure; retry later";

/// How often the OS memory-pressure probe is sampled.
pub const POLL_INTERVAL: Duration = Duration::from_secs(1);

/// How long pressure must remain [`MemoryLevel::Normal`] before queries resume.
pub const DEFAULT_RECOVERY_COOLDOWN: Duration = Duration::from_secs(45);

const MIB: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryLevel {
    Normal,
    Warn,
    Critical,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transition {
    None,
    EnteredYielding,
    ReRelease,
    ExitedYielding,
}

/// Hysteresis state machine that enters yielding immediately on pressure and
/// exits only after [`MemoryLevel::Normal`] holds for `cooldown`.
pub struct PressureTracker {
    yielding: bool,
    last_level: MemoryLevel,
    normal_since: Option<Instant>,
    cooldown: Duration,
}

impl PressureTracker {
    pub fn new(cooldown: Duration) -> Self {
        Self {
            yielding: false,
            last_level: MemoryLevel::Normal,
            normal_since: None,
            cooldown,
        }
    }

    pub fn update(&mut self, level: MemoryLevel, now: Instant) -> Transition {
        match level {
            MemoryLevel::Normal => {
                if !self.yielding {
                    self.last_level = MemoryLevel::Normal;
                    return Transition::None;
                }
                let since = *self.normal_since.get_or_insert(now);
                if now.saturating_duration_since(since) >= self.cooldown {
                    self.yielding = false;
                    self.normal_since = None;
                    self.last_level = MemoryLevel::Normal;
                    Transition::ExitedYielding
                } else {
                    Transition::None
                }
            }
            MemoryLevel::Warn | MemoryLevel::Critical => {
                self.normal_since = None;
                let prev = self.last_level;
                self.last_level = level;
                if !self.yielding {
                    self.yielding = true;
                    Transition::EnteredYielding
                } else if level == MemoryLevel::Critical && prev != MemoryLevel::Critical {
                    Transition::ReRelease
                } else {
                    Transition::None
                }
            }
        }
    }
}

/// Shared flag checked on the hot query path before credit admission.
pub struct MemoryPressureGate {
    enabled: bool,
    yielding: AtomicBool,
}

impl MemoryPressureGate {
    pub fn from_flag(enabled: bool) -> Arc<Self> {
        Arc::new(Self {
            enabled,
            yielding: AtomicBool::new(false),
        })
    }

    pub fn disabled() -> Arc<Self> {
        Self::from_flag(false)
    }

    pub fn enabled() -> Arc<Self> {
        Self::from_flag(true)
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn is_yielding(&self) -> bool {
        self.yielding.load(Ordering::Acquire)
    }

    pub fn set_yielding(&self, yielding: bool) {
        self.yielding.store(yielding, Ordering::Release);
    }
}

/// Classify macOS `kern.memorystatus_vm_pressure_level` bitmask:
/// `1` = normal, `2` = warn, `4` = critical.
pub fn classify_macos_pressure_level(raw: i32) -> MemoryLevel {
    if (raw & 4) != 0 {
        MemoryLevel::Critical
    } else if (raw & 2) != 0 {
        MemoryLevel::Warn
    } else {
        MemoryLevel::Normal
    }
}

fn memory_floor_level(avail_bytes: u64, total_bytes: u64) -> MemoryLevel {
    if total_bytes == 0 {
        return MemoryLevel::Normal;
    }
    let crit_floor = (total_bytes / 20).clamp(256 * MIB, 512 * MIB);
    let warn_floor = (total_bytes / 8).clamp(512 * MIB, 1536 * MIB);
    if avail_bytes < crit_floor {
        MemoryLevel::Critical
    } else if avail_bytes < warn_floor {
        MemoryLevel::Warn
    } else {
        MemoryLevel::Normal
    }
}

/// Classify Windows `LowMemoryResourceNotification` + `GlobalMemoryStatusEx`.
pub fn classify_windows_memory(
    low_memory: bool,
    memory_load_pct: u32,
    avail_phys: u64,
    total_phys: u64,
) -> MemoryLevel {
    let floor = memory_floor_level(avail_phys, total_phys);
    if low_memory || memory_load_pct >= 92 || floor == MemoryLevel::Critical {
        MemoryLevel::Critical
    } else if memory_load_pct >= 85 || floor == MemoryLevel::Warn {
        MemoryLevel::Warn
    } else {
        MemoryLevel::Normal
    }
}

/// Extract `(some_avg10, full_avg10)` from `/proc/pressure/memory`.
pub fn parse_linux_psi(text: &str) -> Option<(f64, f64)> {
    let mut some = None;
    let mut full = None;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let kind = parts.next()?;
        let avg10 = parts
            .find_map(|field| field.strip_prefix("avg10="))
            .and_then(|value| value.parse::<f64>().ok());
        match kind {
            "some" => some = avg10,
            "full" => full = avg10,
            _ => {}
        }
    }
    Some((some.unwrap_or(0.0), full.unwrap_or(0.0)))
}

/// Extract `(total_bytes, avail_bytes)` from `/proc/meminfo` (KiB units).
pub fn parse_linux_meminfo(text: &str) -> Option<(u64, u64)> {
    let mut total_kib = None;
    let mut avail_kib = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kib = rest.split_whitespace().next()?.parse::<u64>().ok();
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kib = rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    Some((
        total_kib?.saturating_mul(1024),
        avail_kib?.saturating_mul(1024),
    ))
}

/// Classify Linux PSI and `/proc/meminfo` readings.
pub fn classify_linux_memory(psi: Option<(f64, f64)>, meminfo: Option<(u64, u64)>) -> MemoryLevel {
    let (some_avg10, full_avg10) = psi.unwrap_or((0.0, 0.0));
    let floor = meminfo.map_or(MemoryLevel::Normal, |(total, avail)| {
        memory_floor_level(avail, total)
    });
    if full_avg10 >= 10.0 || some_avg10 >= 30.0 || floor == MemoryLevel::Critical {
        MemoryLevel::Critical
    } else if full_avg10 >= 2.0 || some_avg10 >= 10.0 || floor == MemoryLevel::Warn {
        MemoryLevel::Warn
    } else {
        MemoryLevel::Normal
    }
}

#[cfg(target_os = "macos")]
pub struct SystemMemoryProbe;

#[cfg(target_os = "macos")]
impl SystemMemoryProbe {
    pub fn new() -> Self {
        Self
    }

    pub fn sample(&self) -> MemoryLevel {
        let mut level: libc::c_int = 1;
        let mut size = std::mem::size_of::<libc::c_int>();
        let rc = unsafe {
            libc::sysctlbyname(
                c"kern.memorystatus_vm_pressure_level".as_ptr(),
                (&mut level as *mut libc::c_int).cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 {
            MemoryLevel::Normal
        } else {
            classify_macos_pressure_level(level)
        }
    }
}

#[cfg(target_os = "linux")]
pub struct SystemMemoryProbe;

#[cfg(target_os = "linux")]
impl SystemMemoryProbe {
    pub fn new() -> Self {
        Self
    }

    pub fn sample(&self) -> MemoryLevel {
        let psi = std::fs::read_to_string("/proc/pressure/memory")
            .ok()
            .and_then(|text| parse_linux_psi(&text));
        let meminfo = std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|text| parse_linux_meminfo(&text));
        classify_linux_memory(psi, meminfo)
    }
}

#[cfg(windows)]
mod win {
    pub type Handle = *mut std::ffi::c_void;
    pub type Bool = i32;

    #[repr(C)]
    pub struct MemoryStatusEx {
        pub dw_length: u32,
        pub dw_memory_load: u32,
        pub ull_total_phys: u64,
        pub ull_avail_phys: u64,
        pub ull_total_page_file: u64,
        pub ull_avail_page_file: u64,
        pub ull_total_virtual: u64,
        pub ull_avail_virtual: u64,
        pub ull_avail_extended_virtual: u64,
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn CreateMemoryResourceNotification(notification_type: i32) -> Handle;
        pub fn QueryMemoryResourceNotification(handle: Handle, state: *mut Bool) -> Bool;
        pub fn CloseHandle(handle: Handle) -> Bool;
        pub fn GlobalMemoryStatusEx(buffer: *mut MemoryStatusEx) -> Bool;
        pub fn GetCurrentProcess() -> Handle;
        pub fn SetProcessWorkingSetSize(
            process: Handle,
            minimum_working_set_size: usize,
            maximum_working_set_size: usize,
        ) -> Bool;
    }
}

#[cfg(windows)]
pub struct SystemMemoryProbe {
    low_mem_handle: Option<win::Handle>,
}

// SAFETY: A Windows memory resource notification handle is process-wide and
// safe to move across threads for querying and closing.
#[cfg(windows)]
unsafe impl Send for SystemMemoryProbe {}

#[cfg(windows)]
impl SystemMemoryProbe {
    pub fn new() -> Self {
        let handle = unsafe { win::CreateMemoryResourceNotification(0) };
        Self {
            low_mem_handle: (!handle.is_null()).then_some(handle),
        }
    }

    pub fn sample(&self) -> MemoryLevel {
        let mut low_memory = false;
        if let Some(handle) = self.low_mem_handle {
            let mut state: win::Bool = 0;
            if unsafe { win::QueryMemoryResourceNotification(handle, &mut state) } != 0 {
                low_memory = state != 0;
            }
        }
        let mut status = win::MemoryStatusEx {
            dw_length: std::mem::size_of::<win::MemoryStatusEx>() as u32,
            dw_memory_load: 0,
            ull_total_phys: 0,
            ull_avail_phys: 0,
            ull_total_page_file: 0,
            ull_avail_page_file: 0,
            ull_total_virtual: 0,
            ull_avail_virtual: 0,
            ull_avail_extended_virtual: 0,
        };
        if unsafe { win::GlobalMemoryStatusEx(&mut status) } == 0 {
            return if low_memory {
                MemoryLevel::Critical
            } else {
                MemoryLevel::Normal
            };
        }
        classify_windows_memory(
            low_memory,
            status.dw_memory_load,
            status.ull_avail_phys,
            status.ull_total_phys,
        )
    }
}

#[cfg(windows)]
impl Drop for SystemMemoryProbe {
    fn drop(&mut self) {
        if let Some(handle) = self.low_mem_handle.take() {
            unsafe {
                win::CloseHandle(handle);
            }
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub struct SystemMemoryProbe;

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
impl SystemMemoryProbe {
    pub fn new() -> Self {
        Self
    }

    pub fn sample(&self) -> MemoryLevel {
        MemoryLevel::Normal
    }
}

impl Default for SystemMemoryProbe {
    fn default() -> Self {
        Self::new()
    }
}

/// Hint the OS that resident pages for a read-only mapping can be reclaimed.
pub fn advise_dontneed(ptr: *const u8, len: usize) {
    #[cfg(unix)]
    {
        if !ptr.is_null() && len > 0 {
            unsafe {
                libc::madvise(ptr as *mut libc::c_void, len, libc::MADV_DONTNEED);
            }
        }
    }
    #[cfg(windows)]
    {
        let _ = (ptr, len);
        trim_process_working_set();
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (ptr, len);
    }
}

/// Ask Windows to trim the current process working set; no-op elsewhere.
pub fn trim_process_working_set() {
    #[cfg(windows)]
    unsafe {
        win::SetProcessWorkingSetSize(win::GetCurrentProcess(), usize::MAX, usize::MAX);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracker_enters_immediately_escalates_and_waits_for_cooldown() {
        let start = Instant::now();
        let mut tracker = PressureTracker::new(Duration::from_secs(45));

        assert_eq!(tracker.update(MemoryLevel::Normal, start), Transition::None);
        assert_eq!(
            tracker.update(MemoryLevel::Warn, start + Duration::from_secs(1)),
            Transition::EnteredYielding
        );
        assert_eq!(
            tracker.update(MemoryLevel::Warn, start + Duration::from_secs(2)),
            Transition::None
        );
        assert_eq!(
            tracker.update(MemoryLevel::Critical, start + Duration::from_secs(3)),
            Transition::ReRelease
        );
        assert_eq!(
            tracker.update(MemoryLevel::Critical, start + Duration::from_secs(4)),
            Transition::None
        );
        // Normal for 30s, then another spike resets the cooldown window.
        assert_eq!(
            tracker.update(MemoryLevel::Normal, start + Duration::from_secs(10)),
            Transition::None
        );
        assert_eq!(
            tracker.update(MemoryLevel::Normal, start + Duration::from_secs(40)),
            Transition::None
        );
        assert_eq!(
            tracker.update(MemoryLevel::Warn, start + Duration::from_secs(45)),
            Transition::None
        );
        assert_eq!(
            tracker.update(MemoryLevel::Normal, start + Duration::from_secs(50)),
            Transition::None
        );
        assert_eq!(
            tracker.update(MemoryLevel::Normal, start + Duration::from_secs(94)),
            Transition::None
        );
        assert_eq!(
            tracker.update(MemoryLevel::Normal, start + Duration::from_secs(95)),
            Transition::ExitedYielding
        );
        assert_eq!(
            tracker.update(MemoryLevel::Normal, start + Duration::from_secs(100)),
            Transition::None
        );
    }

    #[test]
    fn macos_pressure_bitmask_classification() {
        assert_eq!(classify_macos_pressure_level(1), MemoryLevel::Normal);
        assert_eq!(classify_macos_pressure_level(2), MemoryLevel::Warn);
        assert_eq!(classify_macos_pressure_level(4), MemoryLevel::Critical);
        assert_eq!(classify_macos_pressure_level(6), MemoryLevel::Critical);
    }

    #[test]
    fn windows_memory_classification() {
        let total = 16 * 1024 * MIB;
        assert_eq!(
            classify_windows_memory(false, 60, 6 * 1024 * MIB, total),
            MemoryLevel::Normal
        );
        assert_eq!(
            classify_windows_memory(false, 85, 6 * 1024 * MIB, total),
            MemoryLevel::Warn
        );
        assert_eq!(
            classify_windows_memory(false, 70, 1024 * MIB, total),
            MemoryLevel::Warn
        );
        assert_eq!(
            classify_windows_memory(false, 92, 6 * 1024 * MIB, total),
            MemoryLevel::Critical
        );
        assert_eq!(
            classify_windows_memory(true, 40, 8 * 1024 * MIB, total),
            MemoryLevel::Critical
        );
        assert_eq!(
            classify_windows_memory(false, 70, 400 * MIB, total),
            MemoryLevel::Critical
        );
    }

    #[test]
    fn linux_psi_and_meminfo_parsing_and_classification() {
        let psi = parse_linux_psi(
            "some avg10=12.50 avg60=4.00 avg300=1.00 total=123\n\
             full avg10=1.25 avg60=0.50 avg300=0.10 total=45\n",
        )
        .unwrap();
        assert_eq!(psi, (12.5, 1.25));

        let meminfo = parse_linux_meminfo(
            "MemTotal:       16384000 kB\n\
             MemFree:          500000 kB\n\
             MemAvailable:    4096000 kB\n",
        )
        .unwrap();
        assert_eq!(meminfo, (16_384_000 * 1024, 4_096_000 * 1024));

        assert_eq!(
            classify_linux_memory(Some((1.0, 0.2)), Some(meminfo)),
            MemoryLevel::Normal
        );
        assert_eq!(
            classify_linux_memory(Some(psi), Some(meminfo)),
            MemoryLevel::Warn
        );
        assert_eq!(
            classify_linux_memory(Some((3.0, 10.0)), Some(meminfo)),
            MemoryLevel::Critical
        );
        assert_eq!(
            classify_linux_memory(Some((0.0, 0.0)), Some((16 * 1024 * MIB, 300 * MIB))),
            MemoryLevel::Critical
        );
    }
}
