//! Verified search over a deliberately small public projection of the log.
use std::{collections::VecDeque, path::Path};

use serde::{Deserialize, Serialize};

use crate::{AUDITED, Record, time, visit};

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Search {
    pub q: String,
    pub sandbox: String,
    pub kind: String,
    pub level: String,
    pub since: String,
    pub until: String,
    pub before: Option<u64>,
    pub limit: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct Entry {
    pub seq: u64,
    pub ts: String,
    pub kind: String,
    pub level: String,
    pub sandbox: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Page {
    pub entries: VecDeque<Entry>,
    pub next_before: Option<u64>,
    pub verified_records: u64,
    pub from_genesis: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum SearchError {
    #[error("Invalid audit filters. Use UTC timestamps, filters up to 128 bytes and limit 1–200.")]
    Invalid,
    #[error("No local audit log found.")]
    Missing,
    #[error("Cannot read or verify the audit log. Run sbx audit verify for details.")]
    Verification,
}

fn timestamp(value: &str, fallback: i64) -> Result<i64, SearchError> {
    if value.is_empty() {
        return Ok(fallback);
    }
    let ms = time::parse_millis(value).ok_or(SearchError::Invalid)?;
    if time::format_millis(ms).get(..19) != value.get(..19) {
        return Err(SearchError::Invalid);
    }
    Ok(ms)
}

pub fn search(dir: &Path, filters: Search) -> Result<Page, SearchError> {
    let Search {
        q,
        sandbox,
        kind,
        level,
        since,
        until,
        before,
        limit,
    } = filters;
    let limit = limit.unwrap_or(50);
    if !(1..=200).contains(&limit)
        || [&q, &sandbox, &kind, &level, &since, &until]
            .iter()
            .any(|s| s.len() > 128 || s.contains(char::is_control))
    {
        return Err(SearchError::Invalid);
    }
    let since = timestamp(&since, i64::MIN)?;
    let until = timestamp(&until, i64::MAX)?;
    if since > until {
        return Err(SearchError::Invalid);
    }
    if !dir
        .join(crate::CURRENT)
        .try_exists()
        .map_err(|_| SearchError::Verification)?
    {
        return Err(SearchError::Missing);
    }
    let q = q.to_ascii_lowercase();
    let mut entries = VecDeque::with_capacity(limit);
    let mut more = false;
    let report = visit(dir, |r: &Record| {
        if before.is_some_and(|seq| r.seq >= seq) {
            return;
        }
        // Never match against hidden values, even for count or pagination.
        let event = if AUDITED.contains(&r.kind.as_str()) || r.kind == "audit.truncated" {
            r.kind.as_str()
        } else {
            "unknown"
        };
        let severity = match r.level.as_str() {
            "INFO" | "WARN" | "ERROR" => r.level.as_str(),
            _ => "UNKNOWN",
        };
        let id = r
            .fields
            .get("sandbox")
            .and_then(|v| v.as_str())
            .filter(|v| v.len() == 12 && v.bytes().all(|b| b.is_ascii_hexdigit()));
        let Some(ms) = time::parse_millis(&r.ts) else {
            return;
        };
        let ts = time::format_millis(ms);
        if !(since..=until).contains(&ms)
            || (!kind.is_empty() && kind != event)
            || (!level.is_empty() && !level.eq_ignore_ascii_case(severity))
            || !id.unwrap_or_default().starts_with(&sandbox)
            || (!q.is_empty()
                && ![
                    event,
                    severity,
                    id.unwrap_or_default(),
                    &ts,
                    &r.seq.to_string(),
                ]
                .iter()
                .any(|v| v.to_ascii_lowercase().contains(&q)))
        {
            return;
        }
        if entries.len() == limit {
            entries.pop_back();
            more = true;
        }
        entries.push_front(Entry {
            seq: r.seq,
            ts,
            kind: event.into(),
            level: severity.into(),
            sandbox: id.map(str::to_owned),
        });
    })
    .map_err(|_| SearchError::Verification)?;
    Ok(Page {
        next_before: entries.back().filter(|_| more).map(|e| e.seq),
        entries,
        verified_records: report.records,
        from_genesis: report.from_genesis,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::{AuditLog, CURRENT, Event, MAX_FILE_BYTES};
    use std::fs;

    #[test]
    fn verified_pages_cross_rotation_without_exposing_hidden_fields() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::open(dir.path()).unwrap();
        for i in 0..4 {
            if i == 2 {
                log.lock().size = MAX_FILE_BYTES;
            }
            log.append(Event {
                kind: if i == 1 { "secret.set" } else { "sandbox.exec" }.into(),
                level: "INFO".into(),
                target: "hidden".into(),
                fields: serde_json::json!({"sandbox":"abcdef123456", "program":"hidden", "nested":{"token":"hidden"}}).as_object().unwrap().clone(),
            }).unwrap();
        }
        drop(log);
        let query = |before| Search {
            q: "EXEC".into(),
            sandbox: "abc".into(),
            level: "info".into(),
            limit: Some(2),
            before,
            ..Search::default()
        };
        let page = search(dir.path(), query(None)).unwrap();
        assert_eq!(page.verified_records, 4);
        assert_eq!(
            page.entries.iter().map(|e| e.seq).collect::<Vec<_>>(),
            [4, 3]
        );
        assert_eq!(page.next_before, Some(3));
        assert!(!serde_json::to_string(&page).unwrap().contains("hidden"));
        let older = search(dir.path(), query(page.next_before)).unwrap();
        assert_eq!(older.entries[0].seq, 1);
        assert_eq!(older.next_before, None);
        let hidden = search(
            dir.path(),
            Search {
                q: "hidden".into(),
                ..Search::default()
            },
        )
        .unwrap();
        assert!(hidden.entries.is_empty());
        let file = dir.path().join(CURRENT);
        let text = fs::read_to_string(&file)
            .unwrap()
            .replace("hidden", "changed");
        fs::write(file, text).unwrap();
        assert!(matches!(
            search(dir.path(), query(Some(2))),
            Err(SearchError::Verification)
        ));
    }

    #[test]
    fn rejects_invalid_filters_and_missing_log() {
        let dir = tempfile::tempdir().unwrap();
        for filters in [
            Search {
                limit: Some(0),
                ..Search::default()
            },
            Search {
                limit: Some(201),
                ..Search::default()
            },
            Search {
                q: "x".repeat(129),
                ..Search::default()
            },
            Search {
                since: "bad".into(),
                ..Search::default()
            },
        ] {
            assert!(matches!(
                search(dir.path(), filters),
                Err(SearchError::Invalid)
            ));
        }
        assert!(matches!(
            search(dir.path(), Search::default()),
            Err(SearchError::Missing)
        ));
    }
}
