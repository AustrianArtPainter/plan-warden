use std::io;

fn nofile() -> io::Result<libc::rlimit> {
    let mut limits = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes into a valid, initialized rlimit.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limits) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(limits)
}

/// Called only by the daemon executable, before creating its Tokio workers.
pub fn raise_nofile() {
    let result = nofile().and_then(|mut limits| {
        let target = limits.rlim_max.min(8192);
        if limits.rlim_cur < target {
            limits.rlim_cur = target;
            // SAFETY: the hard limit is unchanged and the new soft limit fits it.
            if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limits) } == -1 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    });
    if let Err(err) = result {
        eprintln!("wardend: retaining inherited file descriptor limit: {err}");
    }
}

pub(super) fn ipc_capacity() -> usize {
    // Budget against the effective limit even if setrlimit failed. Leave room
    // for SQLite, the HTTP listener, gates and subprocess pipes.
    let soft = nofile().map_or(256, |limits| limits.rlim_cur);
    usize::try_from(soft)
        .unwrap_or(usize::MAX)
        .saturating_sub(64)
        .max(1)
}
