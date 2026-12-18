//! Process events from the kernel's process connector (`cn_proc`): forks,
//! so sessions can follow process trees, and exits, for exit status.
//!
//! A message is a `cn_msg` header (`linux/connector.h`) followed by a
//! `proc_event` (`linux/cn_proc.h`), in the host's byte order.

/// `cb_id` of the process connector.
pub const CN_IDX_PROC: u32 = 1;
pub const CN_VAL_PROC: u32 = 1;
/// The op that subscribes a socket to process events.
pub const PROC_CN_MCAST_LISTEN: u32 = 1;

const PROC_EVENT_FORK: u32 = 0x0000_0001;
const PROC_EVENT_EXEC: u32 = 0x0000_0002;
const PROC_EVENT_EXIT: u32 = 0x8000_0000;

/// `struct cn_msg` without its payload: id (8), seq, ack, len (2), flags (2).
pub const CN_MSG_LEN: usize = 20;
/// `what`, `cpu`, then an 8-byte-aligned `timestamp_ns`, then the data.
const EVENT_DATA: usize = 16;

/// A process event the monitor uses. Threads are left out: a new thread
/// is not a new program, and its exit is not one ending.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcEvent {
    Fork {
        parent: u32,
        child: u32,
    },
    /// The process exec'd. Sent as it happens, in order with its fork and
    /// exit; the audit records of the same exec can arrive later.
    Exec {
        pid: u32,
        /// When, on the kernel's monotonic clock: finer than audit's.
        monotonic_ns: u64,
    },
    Exit {
        pid: u32,
        /// Exit status when it exited normally.
        code: i32,
        /// Terminating signal, 0 when it exited normally.
        signal: i32,
        /// When, on the kernel's monotonic clock (`ktime_get_ns`).
        monotonic_ns: u64,
    },
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// Decodes one connector message (from its `cn_msg` header on). `None` for
/// anything that is not a fork or exit of a whole process.
pub fn decode(msg: &[u8]) -> Option<ProcEvent> {
    if u32_at(msg, 0)? != CN_IDX_PROC || u32_at(msg, 4)? != CN_VAL_PROC {
        return None;
    }
    let ev = msg.get(CN_MSG_LEN..)?;
    let what = u32_at(ev, 0)?;
    let data = EVENT_DATA;
    match what {
        PROC_EVENT_FORK => {
            // parent_pid, parent_tgid, child_pid, child_tgid
            let parent_tgid = u32_at(ev, data + 4)?;
            let child_pid = u32_at(ev, data + 8)?;
            let child_tgid = u32_at(ev, data + 12)?;
            (child_pid == child_tgid).then_some(ProcEvent::Fork {
                parent: parent_tgid,
                child: child_pid,
            })
        }
        PROC_EVENT_EXEC => {
            // process_pid, process_tgid: after exec the process is its tgid.
            Some(ProcEvent::Exec {
                pid: u32_at(ev, data + 4)?,
                monotonic_ns: u64_at(ev, 8)?,
            })
        }
        PROC_EVENT_EXIT => {
            // process_pid, process_tgid, exit_code, exit_signal, ...
            let pid = u32_at(ev, data)?;
            let tgid = u32_at(ev, data + 4)?;
            let status = u32_at(ev, data + 8)?;
            if pid != tgid {
                return None;
            }
            let (code, signal) = wait_status(status);
            Some(ProcEvent::Exit {
                pid,
                code,
                signal,
                monotonic_ns: u64_at(ev, 8)?,
            })
        }
        _ => None,
    }
}

/// Splits a wait status into (exit code, terminating signal).
pub fn wait_status(status: u32) -> (i32, i32) {
    let signal = (status & 0x7f) as i32;
    if signal == 0 {
        (((status >> 8) & 0xff) as i32, 0)
    } else {
        (0, signal)
    }
}

/// The subscribe message: `cn_msg` with a 4-byte op as its payload.
pub fn listen_message() -> Vec<u8> {
    let mut m = Vec::with_capacity(CN_MSG_LEN + 4);
    m.extend_from_slice(&CN_IDX_PROC.to_ne_bytes());
    m.extend_from_slice(&CN_VAL_PROC.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes()); // seq
    m.extend_from_slice(&0u32.to_ne_bytes()); // ack
    m.extend_from_slice(&4u16.to_ne_bytes()); // len
    m.extend_from_slice(&0u16.to_ne_bytes()); // flags
    m.extend_from_slice(&PROC_CN_MCAST_LISTEN.to_ne_bytes());
    m
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn msg(what: u32, ts: u64, data: &[u32]) -> Vec<u8> {
        let mut m = Vec::new();
        for v in [CN_IDX_PROC, CN_VAL_PROC, 7, 0] {
            m.extend_from_slice(&v.to_ne_bytes());
        }
        m.extend_from_slice(&((16 + data.len() * 4) as u16).to_ne_bytes());
        m.extend_from_slice(&0u16.to_ne_bytes());
        m.extend_from_slice(&what.to_ne_bytes());
        m.extend_from_slice(&3u32.to_ne_bytes()); // cpu
        m.extend_from_slice(&ts.to_ne_bytes());
        for v in data {
            m.extend_from_slice(&v.to_ne_bytes());
        }
        m
    }

    #[test]
    fn decodes_a_process_fork() {
        assert_eq!(
            decode(&msg(PROC_EVENT_FORK, 1, &[10, 10, 11, 11])),
            Some(ProcEvent::Fork {
                parent: 10,
                child: 11
            })
        );
        // A thread of a thread: the parent's process is its tgid.
        assert_eq!(
            decode(&msg(PROC_EVENT_FORK, 1, &[12, 10, 13, 13])),
            Some(ProcEvent::Fork {
                parent: 10,
                child: 13
            })
        );
    }

    #[test]
    fn leaves_out_new_threads_and_their_exits() {
        assert_eq!(decode(&msg(PROC_EVENT_FORK, 1, &[10, 10, 12, 10])), None);
        assert_eq!(
            decode(&msg(PROC_EVENT_EXIT, 1, &[12, 10, 0, 17, 1, 1])),
            None
        );
    }

    #[test]
    fn decodes_an_exec_as_its_process() {
        assert_eq!(
            decode(&msg(PROC_EVENT_EXEC, 42, &[11, 11])),
            Some(ProcEvent::Exec {
                pid: 11,
                monotonic_ns: 42
            })
        );
        assert_eq!(decode(&msg(PROC_EVENT_EXEC, 1, &[11])), None);
    }

    #[test]
    fn decodes_exit_status_and_signal() {
        assert_eq!(
            decode(&msg(PROC_EVENT_EXIT, 99, &[11, 11, 1 << 8, 17, 10, 10])),
            Some(ProcEvent::Exit {
                pid: 11,
                code: 1,
                signal: 0,
                monotonic_ns: 99
            })
        );
        assert_eq!(
            decode(&msg(PROC_EVENT_EXIT, 5, &[11, 11, 9, 17, 10, 10])),
            Some(ProcEvent::Exit {
                pid: 11,
                code: 0,
                signal: 9,
                monotonic_ns: 5
            })
        );
    }

    #[test]
    fn ignores_other_events_ids_and_short_messages() {
        assert_eq!(decode(&msg(0x4, 1, &[11, 11, 0, 0])), None); // uid
        let mut other = msg(PROC_EVENT_FORK, 1, &[10, 10, 11, 11]);
        other[0] = 9;
        assert_eq!(decode(&other), None);
        let full = msg(PROC_EVENT_EXIT, 1, &[11, 11, 0, 17, 10, 10]);
        for n in 0..CN_MSG_LEN + EVENT_DATA + 12 {
            assert_eq!(decode(&full[..n]), None, "{n} bytes");
        }
    }

    #[test]
    fn listen_message_is_cn_msg_and_op() {
        let m = listen_message();
        assert_eq!(m.len(), CN_MSG_LEN + 4);
        assert_eq!(u32_at(&m, CN_MSG_LEN), Some(PROC_CN_MCAST_LISTEN));
    }
}
