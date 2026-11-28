//! Foreground focus for the PIN dialog shown by another process during signing.

use windows_sys::Win32::Foundation::{HWND, LPARAM};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{KEYEVENTF_KEYUP, VK_MENU, keybd_event};
use windows_sys::Win32::UI::WindowsAndMessaging as wm;
use windows_sys::core::BOOL;

unsafe extern "system" fn collect_visible(hwnd: HWND, lparam: LPARAM) -> BOOL {
    // SAFETY: `lparam` points to the Vec passed by `visible_windows`.
    unsafe {
        if wm::IsWindowVisible(hwnd) != 0 {
            (*(lparam as *mut Vec<isize>)).push(hwnd as isize);
        }
    }
    1
}

fn visible_windows() -> Vec<isize> {
    let mut out: Vec<isize> = Vec::new();
    // SAFETY: the callback only writes to `out`, which lives for the whole call.
    unsafe { wm::EnumWindows(Some(collect_visible), &mut out as *mut Vec<isize> as LPARAM) };
    out
}

/// The windowless agent can't raise the PIN dialog, so each **new** foreign window gets focus once (retrying broke it with NTE_PERM).
pub fn pump_foreground(stop: &std::sync::atomic::AtomicBool) {
    use std::collections::HashSet;
    use std::sync::atomic::Ordering;
    let own_pid = std::process::id();
    let mut known: HashSet<isize> = visible_windows().into_iter().collect();
    let mut handled: HashSet<u32> = HashSet::from([own_pid]);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !stop.load(Ordering::Relaxed) && std::time::Instant::now() < deadline {
        // SAFETY: no-precondition calls on just-enumerated window handles (closed ones fail harmlessly).
        unsafe {
            wm::AllowSetForegroundWindow(u32::MAX);
            for hwnd in visible_windows() {
                if !known.insert(hwnd) {
                    continue;
                }
                let mut pid: u32 = 0;
                wm::GetWindowThreadProcessId(hwnd as HWND, &mut pid);
                if !handled.insert(pid) {
                    continue;
                }
                wm::AllowSetForegroundWindow(pid);
                // A real ALT keystroke resets Windows' foreground lock.
                keybd_event(VK_MENU as u8, 0, 0, 0);
                keybd_event(VK_MENU as u8, 0, KEYEVENTF_KEYUP, 0);
                wm::SetForegroundWindow(hwnd as HWND);
                wm::BringWindowToTop(hwnd as HWND);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(150));
    }
}
