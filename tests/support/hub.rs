//! Keep spawned global services and notification settings within each fixture.
use std::{path::PathBuf, process::Command};

pub struct TestHub(pub PathBuf);
impl TestHub {
    pub fn configure<'a>(&self, cmd: &'a mut Command) -> &'a mut Command {
        cmd.env("WARDEN_CONFIG_DIR", &self.0)
            .env("WARDEN_HUB_PORT", "0")
            .env("WARDEN_DISABLE_NOTIFICATIONS", "1")
    }
}
impl Drop for TestHub {
    fn drop(&mut self) {
        let path = self.0.join("hub.lock");
        let Ok(owner) = std::fs::File::open(&path) else {
            return;
        };
        if !matches!(owner.try_lock(), Err(std::fs::TryLockError::WouldBlock)) {
            return;
        }
        let Ok(text) = std::fs::read_to_string(path) else {
            return;
        };
        let Ok(pid) = text.trim().parse::<u32>() else {
            return;
        };
        if pid <= 1 {
            return;
        }
        #[cfg(unix)]
        unsafe {
            libc::kill(pid as i32, libc::SIGTERM);
        }
        #[cfg(windows)]
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/F"])
            .status();
    }
}
