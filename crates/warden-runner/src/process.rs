//! The control pipe is owned only by wardend. Its EOF reaches the supervisor
//! even on SIGKILL, when Rust destructors in the daemon cannot run.
use anyhow::{Context, Result, ensure};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    process::{Child, ChildStdin, Command, ExitStatus, Output, Stdio},
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

pub struct Managed {
    child: Child,
    control: Option<ChildStdin>,
    #[cfg(windows)]
    job: job::Job,
}
impl Managed {
    pub fn spawn(cmd: &Command, stdout: Stdio, stderr: Stdio) -> Result<Self> {
        let mut wrapper = Command::new(std::env::current_exe()?);
        wrapper
            .arg("__supervise")
            .arg(cmd.get_program())
            .args(cmd.get_args())
            .env_clear()
            .envs(cmd.get_envs().filter_map(|(k, v)| v.map(|v| (k, v))));
        if let Some(dir) = cmd.get_current_dir() {
            wrapper.current_dir(dir);
        }
        let mut child = wrapper
            .stdin(Stdio::piped())
            .stdout(stdout)
            .stderr(stderr)
            .spawn()?;
        let mut control = child.stdin.take().context("supervisor control pipe")?;
        #[cfg(windows)]
        let job = match job::Job::attach(&child) {
            Ok(job) => job,
            Err(e) => {
                drop(control);
                child.wait()?;
                return Err(e);
            }
        };
        // The Windows supervisor cannot create descendants before assignment.
        if let Err(e) = control.write_all(b"G") {
            drop(control);
            child.wait()?;
            return Err(e.into());
        }
        Ok(Self {
            child,
            control: Some(control),
            #[cfg(windows)]
            job,
        })
    }
    pub fn status(&mut self) -> Result<Option<ExitStatus>> {
        Ok(self.child.try_wait()?)
    }
}
impl Drop for Managed {
    fn drop(&mut self) {
        drop(self.control.take());
        #[cfg(windows)]
        self.job.terminate();
        if let Err(e) = self.child.wait() {
            eprintln!("reap supervisor: {e}");
        }
    }
}
pub fn output(cmd: &Command, cancel: &CancellationToken, deadline: Instant) -> Result<Output> {
    let mut stdout = tempfile::tempfile()?;
    let mut stderr = tempfile::tempfile()?;
    ensure!(!cancel.is_cancelled(), "gate cancelled");
    ensure!(Instant::now() < deadline, "gate timed out");
    let mut process = Managed::spawn(cmd, stdout.try_clone()?.into(), stderr.try_clone()?.into())?;
    let status = loop {
        if let Some(status) = process.status()? {
            break status;
        }
        ensure!(!cancel.is_cancelled(), "gate cancelled");
        ensure!(Instant::now() < deadline, "gate timed out");
        std::thread::sleep(Duration::from_millis(2));
    };
    let read = |file: &mut File| -> Result<Vec<u8>> {
        file.seek(SeekFrom::Start(0))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        Ok(bytes)
    };
    Ok(Output {
        status,
        stdout: read(&mut stdout)?,
        stderr: read(&mut stderr)?,
    })
}
pub fn supervise() -> Result<i32> {
    let mut args = std::env::args_os().skip(2);
    let mut cmd = Command::new(args.next().context("missing supervised executable")?);
    cmd.args(args).stdin(Stdio::null());
    let mut go = [0u8];
    std::io::stdin().read_exact(&mut go)?;
    ensure!(go == *b"G", "invalid supervisor handshake");
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        #[cfg(target_os = "linux")]
        // Adopt killed grandchildren so a container's PID 1 need not reap them.
        if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let mut child = cmd.process_group(0).spawn()?;
        let group = -(i32::try_from(child.id())?);
        let mut pipe = libc::pollfd {
            fd: 0,
            events: libc::POLLIN,
            revents: 0,
        };
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break Some(status);
            }
            let ready = unsafe { libc::poll(&mut pipe, 1, 3) };
            if ready > 0
                || (ready < 0
                    && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted)
            {
                break None;
            }
        };
        // The leader may have exited leaving background children in its group.
        if unsafe { libc::kill(group, libc::SIGKILL) } < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ESRCH) {
                return Err(err.into());
            }
        }
        let status = match status {
            Some(s) => s,
            None => child.wait()?,
        };
        #[cfg(target_os = "linux")]
        reap_adopted()?;
        Ok(status.code().unwrap_or(1))
    }
    #[cfg(windows)]
    {
        Ok(cmd.status()?.code().unwrap_or(1))
    }
}
#[cfg(target_os = "linux")]
fn reap_adopted() -> Result<()> {
    // A helper may create a new session. Once its parent dies Linux reparents it
    // to this subreaper. Never signal a PID obtained from another user's tree.
    loop {
        let children = std::fs::read_to_string("/proc/thread-self/children")?;
        if children.trim().is_empty() {
            return Ok(());
        }
        for value in children.split_whitespace() {
            let child = value.parse::<libc::pid_t>()?;
            unsafe {
                libc::kill(child, libc::SIGKILL);
            }
            loop {
                if unsafe { libc::waitpid(child, std::ptr::null_mut(), 0) } >= 0 {
                    break;
                }
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::Interrupted {
                    return Err(error.into());
                }
            }
        }
    }
}
#[cfg(windows)]
mod job {
    use anyhow::Result;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::System::JobObjects::*;
    pub struct Job(OwnedHandle);
    impl Job {
        pub fn attach(child: &std::process::Child) -> Result<Self> {
            unsafe {
                let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                if handle.is_null() {
                    return Err(std::io::Error::last_os_error().into());
                }
                let owned = OwnedHandle::from_raw_handle(handle);
                let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                if SetInformationJobObject(
                    handle,
                    JobObjectExtendedLimitInformation,
                    std::ptr::from_ref(&limits).cast(),
                    std::mem::size_of_val(&limits) as u32,
                ) == 0
                    || AssignProcessToJobObject(handle, child.as_raw_handle()) == 0
                {
                    return Err(std::io::Error::last_os_error().into());
                }
                Ok(Self(owned))
            }
        }
        pub fn terminate(&self) {
            unsafe {
                TerminateJobObject(self.0.as_raw_handle(), 1);
            }
        }
    }
}
