//! A sandbox's logs in the dashboard: `L` in its details opens them, live,
//! in a scrollable view; `esc` goes back to the details.
//!
//! One background task follows the logs of whichever sandbox the view is
//! open on (the event loop tells it through a watch), and posts what
//! arrives to the event loop like every other task.

use std::collections::VecDeque;

use crossterm::event::KeyCode;
use sbx_audit::time::format_millis;
use sbx_proto::v1::{SandboxLogEntry, SandboxLogSource, SandboxLogsRequest};
use tokio::sync::{mpsc, watch};

use super::{LOG_RETRY, Msg};
use crate::Client;

/// The most lines the view keeps; older ones scroll away.
pub const MAX_LINES: usize = 2000;

/// What the follower posts about the sandbox whose logs are open.
#[derive(Debug)]
pub enum Update {
    /// (Re)joined: the history follows.
    Reset,
    Entry(Box<SandboxLogEntry>),
    /// The daemon could not give them.
    Failed(String),
}

/// One line as the view shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLine {
    /// Time of day (UTC) and source.
    pub head: String,
    pub body: String,
    /// A guest console line, rather than an event of sbxd's.
    pub console: bool,
    /// A warning or error from sbxd.
    pub alert: bool,
}

impl LogLine {
    fn of(e: &SandboxLogEntry) -> Self {
        let ts = format_millis(e.time_unix_ms);
        Self {
            head: format!(
                "{} {:<7}",
                ts.get(11..23).unwrap_or(&ts),
                crate::logs::source_name(e)
            ),
            // Tabs would leave the terminal's cursor somewhere else.
            body: crate::logs::entry_body(e).replace('\t', "    "),
            console: e.source == i32::from(SandboxLogSource::Console),
            alert: crate::logs::is_alert(e),
        }
    }
}

/// The open logs view.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogsView {
    pub lines: VecDeque<LogLine>,
    /// Lines scrolled back from the newest; 0 keeps up with new ones.
    pub back: usize,
    pub error: Option<String>,
    /// The history has started to arrive.
    pub joined: bool,
}

impl LogsView {
    pub fn apply(&mut self, u: Update) {
        match u {
            Update::Reset => {
                *self = Self {
                    joined: true,
                    ..Self::default()
                }
            }
            Update::Entry(e) => {
                self.error = None;
                self.lines.push_back(LogLine::of(&e));
                if self.lines.len() > MAX_LINES {
                    self.lines.pop_front();
                }
                // Scrolled back: what is on screen stays put.
                if self.back > 0 {
                    self.back = (self.back + 1).min(self.lines.len());
                }
            }
            Update::Failed(why) => self.error = Some(why),
        }
    }

    /// Handles a key; `false` when it closes the view. `page` is the
    /// number of lines shown at once.
    pub fn on_key(&mut self, code: KeyCode, page: usize) -> bool {
        let most = self.lines.len().saturating_sub(page.max(1));
        self.back = match code {
            KeyCode::Esc => return false,
            KeyCode::Up | KeyCode::Char('k') => self.back.saturating_add(1),
            KeyCode::Down | KeyCode::Char('j') => self.back.saturating_sub(1),
            KeyCode::PageUp => self.back.saturating_add(page.max(1)),
            KeyCode::PageDown => self.back.saturating_sub(page.max(1)),
            KeyCode::Home | KeyCode::Char('g') => most,
            KeyCode::End | KeyCode::Char('G') => 0,
            _ => self.back,
        }
        .min(most);
        true
    }

    /// The lines that fit in `height` rows, as scrolled.
    pub fn window(&self, height: usize) -> impl Iterator<Item = &LogLine> {
        let n = self.lines.len();
        let back = self.back.min(n.saturating_sub(height));
        let end = n - back;
        self.lines.range(end.saturating_sub(height)..end)
    }
}

/// Follows the logs of the sandbox `want` names, if any, until it changes;
/// rejoins after the stream ends or fails (sbxd restarted).
pub(super) async fn follow(
    client: Client,
    tx: mpsc::Sender<Msg>,
    mut want: watch::Receiver<Option<String>>,
) {
    let mut sandboxes = client.sandboxes;
    loop {
        let open = want.borrow_and_update().clone();
        let Some(id) = open else {
            if want.changed().await.is_err() {
                return;
            }
            continue;
        };
        let post = |u: Update| tx.send(Msg::SandboxLogs(id.clone(), u));
        let req = SandboxLogsRequest {
            sandbox: id.clone(),
            follow: true,
            tail: u32::try_from(MAX_LINES).unwrap_or(u32::MAX),
            since_unix_ms: 0,
        };
        let ended = tokio::select! {
            r = sandboxes.logs(req) => match r {
                Ok(live) => {
                    if post(Update::Reset).await.is_err() {
                        return;
                    }
                    let mut live = live.into_inner();
                    loop {
                        tokio::select! {
                            m = live.message() => match m {
                                Ok(Some(e)) => {
                                    if post(Update::Entry(Box::new(e))).await.is_err() {
                                        return;
                                    }
                                }
                                Ok(None) => break true,
                                Err(s) => break post(Update::Failed(s.message().to_owned())).await.is_ok(),
                            },
                            c = want.changed() => {
                                if c.is_err() {
                                    return;
                                }
                                break false;
                            }
                        }
                    }
                }
                Err(s) => post(Update::Failed(s.message().to_owned())).await.is_ok(),
            },
            c = want.changed() => {
                if c.is_err() {
                    return;
                }
                false
            }
        };
        // Ended or failed on its own: try again a little later, or at once
        // for another sandbox.
        if ended {
            tokio::select! {
                () = tokio::time::sleep(LOG_RETRY) => {}
                c = want.changed() => {
                    if c.is_err() {
                        return;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(n: i64, text: &str) -> Update {
        Update::Entry(Box::new(SandboxLogEntry {
            time_unix_ms: 1_797_330_692_000 + n,
            source: SandboxLogSource::Console.into(),
            text: text.into(),
            ..Default::default()
        }))
    }

    fn texts<'a>(it: impl Iterator<Item = &'a LogLine>) -> Vec<&'a str> {
        it.map(|l| l.body.as_str()).collect()
    }

    #[test]
    fn lines_show_the_time_of_day_and_where_they_came_from() {
        let mut v = LogsView::default();
        v.apply(entry(876, "a\tb"));
        let l = &v.lines[0];
        assert_eq!(l.head, "10:31:32.876 console");
        assert_eq!(l.body, "a    b");
        assert!(l.console && !l.alert);
    }

    #[test]
    fn it_keeps_up_with_new_lines_until_scrolled_back() {
        let mut v = LogsView::default();
        for i in 0..10 {
            v.apply(entry(i, &i.to_string()));
        }
        assert_eq!(texts(v.window(3)), ["7", "8", "9"]);
        assert!(v.on_key(KeyCode::Up, 3));
        assert_eq!(texts(v.window(3)), ["6", "7", "8"]);
        // New lines do not move what is on screen while scrolled back.
        v.apply(entry(10, "10"));
        assert_eq!(texts(v.window(3)), ["6", "7", "8"]);
        assert!(v.on_key(KeyCode::Home, 3));
        assert_eq!(texts(v.window(3)), ["0", "1", "2"]);
        assert!(v.on_key(KeyCode::PageUp, 3), "already at the top");
        assert_eq!(texts(v.window(3)), ["0", "1", "2"]);
        assert!(v.on_key(KeyCode::End, 3));
        assert_eq!(texts(v.window(3)), ["8", "9", "10"]);
        assert!(!v.on_key(KeyCode::Esc, 3));
    }

    #[test]
    fn it_holds_at_most_max_lines_and_a_reset_clears_it() {
        let mut v = LogsView::default();
        for i in 0..(MAX_LINES as i64 + 5) {
            v.apply(entry(i, &i.to_string()));
        }
        assert_eq!(v.lines.len(), MAX_LINES);
        assert_eq!(v.lines[0].body, "5");
        v.apply(Update::Failed("sbxd went away".into()));
        assert_eq!(v.error.as_deref(), Some("sbxd went away"));
        v.apply(Update::Reset);
        assert!(v.lines.is_empty() && v.error.is_none() && v.joined);
    }
}
