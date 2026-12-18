//! Which session each process belongs to.
//!
//! A session starts at a process sbx-init spawned for the host (`sbx exec`,
//! the agent): its root. Children join their parent's session when they fork
//! (or, if the fork was not seen in time, when they exec), and leave it when
//! they exit. Anything else is "system".

use std::collections::HashMap;
use std::sync::Arc;

pub const SYSTEM: &str = "system";

/// A session's label and the pid of its root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub label: Arc<str>,
    pub root: u32,
}

#[derive(Debug, Default)]
pub struct Sessions {
    members: HashMap<u32, Session>,
}

impl Sessions {
    pub fn new() -> Self {
        Self::default()
    }

    /// `pid` starts a session called `label`.
    pub fn register_root(&mut self, pid: u32, label: &str) {
        self.members.insert(
            pid,
            Session {
                label: Arc::from(label),
                root: pid,
            },
        );
    }

    /// `child` was forked by `parent`.
    pub fn fork(&mut self, parent: u32, child: u32) {
        if let Some(s) = self.members.get(&parent).cloned() {
            self.members.insert(child, s);
        } else {
            // A reused pid must not keep an old session.
            self.members.remove(&child);
        }
    }

    /// The session of a process that exec'd, joining its parent's when its
    /// fork was not seen.
    pub fn resolve(&mut self, pid: u32, ppid: u32) -> Option<Session> {
        if let Some(s) = self.members.get(&pid) {
            return Some(s.clone());
        }
        let s = self.members.get(&ppid)?.clone();
        self.members.insert(pid, s.clone());
        Some(s)
    }

    pub fn knows(&self, pid: u32) -> bool {
        self.members.contains_key(&pid)
    }

    pub fn exit(&mut self, pid: u32) {
        self.members.remove(&pid);
    }

    /// Forgets processes `alive` says are gone (their exit was not seen).
    pub fn prune(&mut self, alive: impl Fn(u32) -> bool) {
        self.members.retain(|pid, _| alive(*pid));
    }

    pub fn len(&self) -> usize {
        self.members.len()
    }

    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn children_inherit_their_parents_session() {
        let mut s = Sessions::new();
        s.register_root(100, "agent");
        s.fork(100, 101);
        s.fork(101, 102);
        let got = s.resolve(102, 101).unwrap();
        assert_eq!((&*got.label, got.root), ("agent", 100));
    }

    #[test]
    fn an_exec_whose_fork_was_missed_joins_its_parent() {
        let mut s = Sessions::new();
        s.register_root(100, "exec");
        assert_eq!(s.resolve(105, 100).unwrap().root, 100);
        assert!(s.knows(105));
    }

    #[test]
    fn outside_any_session_is_none() {
        let mut s = Sessions::new();
        s.register_root(100, "exec");
        s.fork(1, 200);
        assert!(s.resolve(200, 1).is_none());
        assert!(!s.knows(200));
    }

    #[test]
    fn exit_and_reuse_forget_the_old_session() {
        let mut s = Sessions::new();
        s.register_root(100, "exec");
        s.fork(100, 101);
        s.exit(101);
        assert!(!s.knows(101));
        s.fork(100, 101);
        // 101 reused by a process forked outside the session.
        s.fork(1, 101);
        assert!(s.resolve(101, 1).is_none());
    }

    #[test]
    fn prune_drops_the_dead() {
        let mut s = Sessions::new();
        s.register_root(100, "exec");
        s.fork(100, 101);
        s.prune(|pid| pid == 100);
        assert_eq!(s.len(), 1);
    }
}
