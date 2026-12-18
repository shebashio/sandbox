//! Netlink framing, and the audit control messages sbx-init sends: pure
//! byte layouts, so they are tested off Linux.

use crate::audit::GUEST_AUDIT_ARCH;

/// `struct nlmsghdr`: len, type, flags, seq, pid.
pub const NLMSG_HDRLEN: usize = 16;
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
pub const NLM_F_REQUEST: u16 = 0x1;
pub const NLM_F_ACK: u16 = 0x4;

/// Audit control message types (`linux/audit.h`).
pub const AUDIT_GET: u16 = 1000;
pub const AUDIT_SET: u16 = 1001;
pub const AUDIT_ADD_RULE: u16 = 1011;
/// `AUDIT_FIRST_USER_MSG`: from here on, types are audit records (text).
pub const AUDIT_FIRST_RECORD: u16 = 1100;

/// `audit_status.mask` bits.
pub const AUDIT_STATUS_ENABLED: u32 = 0x01;
pub const AUDIT_STATUS_FAILURE: u32 = 0x02;
pub const AUDIT_STATUS_PID: u32 = 0x04;
pub const AUDIT_STATUS_BACKLOG_LIMIT: u32 = 0x10;
pub const AUDIT_STATUS_BACKLOG_WAIT_TIME: u32 = 0x20;

/// `audit_status.enabled = 2`: the configuration cannot change until reboot.
pub const AUDIT_LOCKED: u32 = 2;
/// `audit_status.failure = 1`: on overload, log to the console and go on.
pub const AUDIT_FAIL_PRINTK: u32 = 1;

const AUDIT_FILTER_EXIT: u32 = 0x04;
const AUDIT_ALWAYS: u32 = 2;
const AUDIT_ARCH: u32 = 11;
const AUDIT_EQUAL: u32 = 0x4000_0000;
const AUDIT_BITMASK_SIZE: usize = 64;
const AUDIT_MAX_FIELDS: usize = 64;

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// One netlink message: header, then `payload`.
pub fn message(kind: u16, flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    let len = NLMSG_HDRLEN + payload.len();
    let mut m = Vec::with_capacity(align4(len));
    m.extend_from_slice(&u32::try_from(len).unwrap_or(u32::MAX).to_ne_bytes());
    m.extend_from_slice(&kind.to_ne_bytes());
    m.extend_from_slice(&flags.to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(payload);
    m.resize(align4(len), 0);
    m
}

/// The messages in one datagram: (type, payload). Stops at the first one
/// whose length does not fit.
///
/// An audit record is the rest of the datagram, whatever its header says:
/// the kernel sends each record in a datagram of its own and, for
/// compatibility, sets its `nlmsg_len` to the length of the text alone,
/// without the header (see `audit_log_end` and the comment in
/// `kauditd_send_multicast_skb`). Taken at its word, that length would cut
/// the last 16 bytes off every record.
pub fn messages(mut buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while buf.len() >= NLMSG_HDRLEN {
        let len = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let kind = u16::from_ne_bytes([buf[4], buf[5]]);
        if kind >= AUDIT_FIRST_RECORD {
            let text = &buf[NLMSG_HDRLEN..];
            let end = text.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
            out.push((kind, &text[..end]));
            break;
        }
        if len < NLMSG_HDRLEN || len > buf.len() {
            break;
        }
        out.push((kind, &buf[NLMSG_HDRLEN..len]));
        buf = &buf[align4(len).min(buf.len())..];
    }
    out
}

/// The error code of an `NLMSG_ERROR` payload: 0 for an ack, else -errno.
pub fn error_code(payload: &[u8]) -> Option<i32> {
    Some(i32::from_ne_bytes(payload.get(..4)?.try_into().ok()?))
}

/// `struct audit_status` with the fields `mask` names set. Older and newer
/// kernels take the prefix they know.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AuditStatus {
    pub mask: u32,
    pub enabled: u32,
    pub failure: u32,
    pub pid: u32,
    pub rate_limit: u32,
    pub backlog_limit: u32,
    pub lost: u32,
    pub backlog: u32,
    pub feature_bitmap: u32,
    pub backlog_wait_time: u32,
}

impl AuditStatus {
    pub fn to_bytes(self) -> Vec<u8> {
        [
            self.mask,
            self.enabled,
            self.failure,
            self.pid,
            self.rate_limit,
            self.backlog_limit,
            self.lost,
            self.backlog,
            self.feature_bitmap,
            self.backlog_wait_time,
        ]
        .iter()
        .flat_map(|v| v.to_ne_bytes())
        .collect()
    }

    /// Reads an `AUDIT_GET` reply.
    pub fn parse(payload: &[u8]) -> Option<Self> {
        let at = |i: usize| -> Option<u32> {
            Some(u32::from_ne_bytes(
                payload.get(i * 4..i * 4 + 4)?.try_into().ok()?,
            ))
        };
        Some(Self {
            mask: at(0)?,
            enabled: at(1)?,
            failure: at(2)?,
            pid: at(3)?,
            rate_limit: at(4)?,
            backlog_limit: at(5)?,
            lost: at(6)?,
            backlog: at(7)?,
            feature_bitmap: at(8).unwrap_or(0),
            backlog_wait_time: at(9).unwrap_or(0),
        })
    }
}

/// `struct audit_rule_data` for `-a always,exit -F arch=<guest> -S <syscalls>`
/// ([`GUEST_AUDIT_ARCH`]).
pub fn exit_rule(syscalls: &[u32]) -> Vec<u8> {
    let mut mask = [0u32; AUDIT_BITMASK_SIZE];
    for &n in syscalls {
        if let Some(word) = mask.get_mut((n / 32) as usize) {
            *word |= 1 << (n % 32);
        }
    }
    let mut fields = [0u32; AUDIT_MAX_FIELDS];
    let mut values = [0u32; AUDIT_MAX_FIELDS];
    let mut fieldflags = [0u32; AUDIT_MAX_FIELDS];
    fields[0] = AUDIT_ARCH;
    values[0] = GUEST_AUDIT_ARCH;
    fieldflags[0] = AUDIT_EQUAL;

    let mut out = Vec::with_capacity(4 * (4 + AUDIT_BITMASK_SIZE + 3 * AUDIT_MAX_FIELDS));
    for v in [AUDIT_FILTER_EXIT, AUDIT_ALWAYS, 1] {
        out.extend_from_slice(&v.to_ne_bytes());
    }
    for v in mask.iter().chain(&fields).chain(&values).chain(&fieldflags) {
        out.extend_from_slice(&v.to_ne_bytes());
    }
    out.extend_from_slice(&0u32.to_ne_bytes()); // buflen
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn frames_and_splits_messages() {
        let a = message(AUDIT_GET, NLM_F_REQUEST, 7, &[]);
        let b = message(1300, 0, 0, b"audit(1.000:1): x");
        assert_eq!(a.len(), NLMSG_HDRLEN);
        assert_eq!(b.len() % 4, 0);
        let both = [a.clone(), b].concat();
        let got = messages(&both);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], (AUDIT_GET, &[][..]));
        assert_eq!(got[1].0, 1300);
        assert_eq!(got[1].1, b"audit(1.000:1): x");
    }

    #[test]
    fn stops_at_a_bad_length() {
        let mut m = message(AUDIT_GET, 0, 0, b"abcd");
        m[0] = 200;
        assert!(messages(&m).is_empty());
        assert!(messages(&m[..10]).is_empty());
    }

    #[test]
    fn a_record_is_the_whole_datagram_whatever_its_length_says() {
        let text = b"audit(1.000:1): argc=2 a0=\"curl\" a1=\"https://api.github.com/zen\"";
        // As the kernel sends it: nlmsg_len counts the text, not the header.
        let mut m = message(1309, 0, 0, text);
        m[..4].copy_from_slice(&u32::try_from(text.len()).unwrap().to_ne_bytes());
        assert_eq!(messages(&m), vec![(1309, &text[..])]);
        // A record shorter than a header is still read.
        let mut short = message(1307, 0, 0, b"cwd=\"/\"");
        short[..4].copy_from_slice(&7u32.to_ne_bytes());
        assert_eq!(messages(&short), vec![(1307, &b"cwd=\"/\""[..])]);
    }

    #[test]
    fn status_round_trips() {
        let s = AuditStatus {
            mask: AUDIT_STATUS_PID,
            pid: 1,
            lost: 42,
            ..AuditStatus::default()
        };
        let b = s.to_bytes();
        assert_eq!(b.len(), 40);
        assert_eq!(AuditStatus::parse(&b), Some(s));
        // An older kernel's shorter reply still parses.
        assert_eq!(AuditStatus::parse(&b[..32]).unwrap().lost, 42);
        assert_eq!(AuditStatus::parse(&b[..20]), None);
    }

    #[test]
    fn exit_rule_layout() {
        let r = exit_rule(&[221, 281]);
        assert_eq!(r.len(), 1040);
        let word = |i: usize| u32::from_ne_bytes(r[i * 4..i * 4 + 4].try_into().unwrap());
        assert_eq!((word(0), word(1), word(2)), (0x04, 2, 1));
        // mask[6] bit 29 is syscall 221; mask[8] bit 25 is 281.
        assert_eq!(word(3 + 6), 1 << 29);
        assert_eq!(word(3 + 8), 1 << 25);
        let fields = 3 + 64;
        assert_eq!(word(fields), 11);
        assert_eq!(word(fields + 64), GUEST_AUDIT_ARCH);
        assert_eq!(word(fields + 128), 0x4000_0000);
        assert_eq!(word(fields + 192), 0);
    }

    #[test]
    fn error_codes() {
        assert_eq!(error_code(&0i32.to_ne_bytes()), Some(0));
        assert_eq!(error_code(&(-1i32).to_ne_bytes()), Some(-1));
        assert_eq!(error_code(&[1]), None);
    }
}
