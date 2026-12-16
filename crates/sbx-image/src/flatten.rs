//! Flattens an OCI image's layers into one tar, applying whiteouts.
//!
//! Nothing is unpacked onto the host: entries are read from the layer tars and
//! written straight into the output tar, so a hostile image cannot use symlinks
//! or `..` to write outside a directory here. Paths are still normalised and
//! `..` is refused, because the output is extracted inside the builder VM.
//!
//! Two passes: the first walks layers top to bottom and decides which entry
//! of which layer survives; the second walks them bottom to top and writes the
//! survivors, so directories come before their contents and a hard link comes
//! after its target.

use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::path::{Component, Path};

use flate2::read::GzDecoder;
use tar::{Archive, Builder, EntryType, Header};

use crate::{Error, Result};

const WHITEOUT_PREFIX: &str = ".wh.";
const OPAQUE_MARKER: &str = ".wh..wh..opq";

/// How a layer blob is compressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    None,
    Gzip,
}

/// One layer to read, oldest first.
pub trait LayerSource {
    fn compression(&self) -> Compression;
    fn open(&self) -> io::Result<Box<dyn Read + '_>>;
}

/// A file to add to the output, replacing anything the image has at `path`.
#[derive(Debug)]
pub struct Inject<'a> {
    pub path: &'a str,
    pub mode: u32,
    pub data: &'a [u8],
}

/// What a flatten produced.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Stats {
    pub entries: u64,
    pub bytes: u64,
    /// Entries dropped because a parent path is a symlink or a file.
    pub skipped: u64,
}

/// Writes the merged filesystem of `layers` (oldest first) to `out` as a tar,
/// followed by `inject`. Returns the number of entries and payload bytes.
pub fn flatten<L: LayerSource, W: Write>(
    layers: &[L],
    inject: &[Inject<'_>],
    out: W,
) -> Result<Stats> {
    let injected: HashSet<String> = inject
        .iter()
        .map(|i| normalise(Path::new(i.path)))
        .collect::<Result<Vec<Option<String>>>>()?
        .into_iter()
        .flatten()
        .collect();
    let survivors = survivors(layers, &injected)?;
    // Parent directories of injected files, made by us so that an image
    // cannot put a symlink there and redirect the file.
    let mut injected_dirs: Vec<String> = Vec::new();
    for path in &injected {
        for dir in ancestors(path) {
            if !injected_dirs.iter().any(|d| d == dir) {
                injected_dirs.push(dir.to_owned());
            }
        }
    }
    injected_dirs.sort();

    let mut builder = Builder::new(out);
    builder.mode(tar::HeaderMode::Complete);
    let mut written: HashSet<String> = HashSet::new();
    // Paths written so far that are not directories.
    let mut non_dirs: HashSet<String> = HashSet::new();
    let mut stats = Stats::default();

    for (index, layer) in layers.iter().enumerate() {
        let keep = &survivors[index];
        if keep.is_empty() {
            continue;
        }
        let mut archive = Archive::new(decoder(layer)?);
        for entry in archive.entries().map_err(|e| layer_err(index, e))? {
            let mut entry = entry.map_err(|e| layer_err(index, e))?;
            let Some(path) = normalise(&entry.path().map_err(|e| layer_err(index, e))?)? else {
                continue;
            };
            if !keep.contains(&path) {
                continue;
            }
            // Never write through a symlink (or under a file): extracting such
            // an entry would land outside where its path says.
            if ancestors(&path).any(|dir| non_dirs.contains(dir)) {
                stats.skipped += 1;
                continue;
            }
            let mut header = entry.header().clone();
            // Ownership is numeric in OCI images. Without names, an extractor
            // cannot map them through its own /etc/passwd.
            clear_names(&mut header)?;
            match header.entry_type() {
                EntryType::Link => {
                    let target = entry
                        .link_name()
                        .map_err(|e| layer_err(index, e))?
                        .ok_or_else(|| Error::Layer {
                            layer: index,
                            reason: format!("hard link {path} has no target"),
                        })?;
                    let target = normalise(&target)?.ok_or_else(|| Error::Layer {
                        layer: index,
                        reason: format!("hard link {path} points at the root"),
                    })?;
                    if !written.contains(&target) {
                        return Err(Error::Layer {
                            layer: index,
                            reason: format!(
                                "hard link {path} points at {target}, which a later layer replaced or removed"
                            ),
                        });
                    }
                    builder.append_link(&mut header, &path, &target)?;
                }
                EntryType::Symlink => {
                    let target = entry
                        .link_name()
                        .map_err(|e| layer_err(index, e))?
                        .ok_or_else(|| Error::Layer {
                            layer: index,
                            reason: format!("symlink {path} has no target"),
                        })?;
                    // A symlink's target is resolved inside the guest, so it is
                    // kept as written.
                    builder.append_link(&mut header, &path, &target)?;
                }
                EntryType::Regular | EntryType::Continuous => {
                    stats.bytes += header.size()?;
                    builder.append_data(&mut header, &path, &mut entry)?;
                }
                EntryType::Directory | EntryType::Fifo | EntryType::Char | EntryType::Block => {
                    header.set_size(0);
                    builder.append_data(&mut header, &path, io::empty())?;
                }
                other => {
                    return Err(Error::Layer {
                        layer: index,
                        reason: format!("unsupported entry type {other:?} at {path}"),
                    });
                }
            }
            if header.entry_type() == EntryType::Directory {
                non_dirs.remove(&path);
            } else {
                non_dirs.insert(path.clone());
            }
            written.insert(path);
            stats.entries += 1;
        }
    }

    for dir in &injected_dirs {
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Directory);
        header.set_mode(0o755);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_size(0);
        builder.append_data(&mut header, dir, io::empty())?;
        stats.entries += 1;
    }
    for file in inject {
        let Some(path) = normalise(Path::new(file.path))? else {
            continue;
        };
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Regular);
        header.set_mode(file.mode);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_size(file.data.len() as u64);
        builder.append_data(&mut header, &path, file.data)?;
        stats.entries += 1;
        stats.bytes += file.data.len() as u64;
    }

    builder.into_inner()?.flush()?;
    Ok(stats)
}

fn clear_names(header: &mut Header) -> Result<()> {
    if header.as_ustar().is_some() || header.as_gnu().is_some() {
        header.set_username("")?;
        header.set_groupname("")?;
    }
    Ok(())
}

/// For each layer, the set of its paths that end up in the merged filesystem.
fn survivors<L: LayerSource>(
    layers: &[L],
    injected: &HashSet<String>,
) -> Result<Vec<HashSet<String>>> {
    // What layers above the current one have decided, keyed by path.
    // Injected files and their parent directories count as the top layer.
    let mut defined: HashSet<String> = injected.clone();
    for path in injected {
        defined.extend(ancestors(path).map(str::to_owned));
    }
    let mut non_dirs: HashSet<String> = injected.clone();
    let mut deleted: HashSet<String> = HashSet::new();
    let mut opaque: HashSet<String> = HashSet::new();

    let mut out = vec![HashSet::new(); layers.len()];
    for (index, layer) in layers.iter().enumerate().rev() {
        // Whiteouts and definitions in this layer hide lower layers only.
        let mut layer_defined = HashSet::new();
        let mut layer_non_dirs = HashSet::new();
        let mut layer_deleted = HashSet::new();
        let mut layer_opaque = HashSet::new();
        let mut kept = HashSet::new();
        let mut kinds: HashMap<String, bool> = HashMap::new();

        let mut archive = Archive::new(decoder(layer)?);
        for entry in archive.entries().map_err(|e| layer_err(index, e))? {
            let entry = entry.map_err(|e| layer_err(index, e))?;
            let Some(path) = normalise(&entry.path().map_err(|e| layer_err(index, e))?)? else {
                continue;
            };
            let (parent, name) = split(&path);
            if name == OPAQUE_MARKER {
                layer_opaque.insert(parent.to_owned());
                continue;
            }
            if let Some(hidden) = name.strip_prefix(WHITEOUT_PREFIX) {
                layer_deleted.insert(join(parent, hidden));
                continue;
            }
            let is_dir = entry.header().entry_type() == EntryType::Directory;
            // A path listed twice in one layer: the last entry wins.
            kinds.insert(path.clone(), is_dir);
            if hidden_by_upper(&path, &defined, &non_dirs, &deleted, &opaque) {
                continue;
            }
            kept.insert(path.clone());
            layer_defined.insert(path);
        }
        for (path, is_dir) in kinds {
            if !is_dir {
                layer_non_dirs.insert(path);
            }
        }

        defined.extend(layer_defined);
        non_dirs.extend(layer_non_dirs);
        deleted.extend(layer_deleted);
        opaque.extend(layer_opaque);
        out[index] = kept;
    }
    Ok(out)
}

/// Whether a path in a lower layer is hidden by the layers above it.
fn hidden_by_upper(
    path: &str,
    defined: &HashSet<String>,
    non_dirs: &HashSet<String>,
    deleted: &HashSet<String>,
    opaque: &HashSet<String>,
) -> bool {
    if defined.contains(path) || deleted.contains(path) {
        return true;
    }
    ancestors(path)
        .any(|dir| deleted.contains(dir) || opaque.contains(dir) || non_dirs.contains(dir))
}

/// Proper ancestors of `path`, nearest first ("a/b/c" gives "a/b", "a").
fn ancestors(path: &str) -> impl Iterator<Item = &str> {
    let mut rest = path;
    std::iter::from_fn(move || {
        let i = rest.rfind('/')?;
        rest = &rest[..i];
        Some(rest)
    })
}

fn split(path: &str) -> (&str, &str) {
    match path.rfind('/') {
        Some(i) => (&path[..i], &path[i + 1..]),
        None => ("", path),
    }
}

fn join(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_owned()
    } else {
        format!("{parent}/{name}")
    }
}

/// Turns a tar path into a relative path with no `.` parts and no trailing
/// slash. `None` for the root itself; an error for `..` anywhere.
pub(crate) fn normalise(path: &Path) -> Result<Option<String>> {
    let mut parts: Vec<&str> = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => {
                let part = part
                    .to_str()
                    .ok_or_else(|| Error::UnsafePath(path.display().to_string()))?;
                parts.push(part);
            }
            Component::CurDir | Component::RootDir => {}
            Component::ParentDir | Component::Prefix(_) => {
                return Err(Error::UnsafePath(path.display().to_string()));
            }
        }
    }
    if parts.is_empty() {
        Ok(None)
    } else {
        Ok(Some(parts.join("/")))
    }
}

fn decoder<L: LayerSource>(layer: &L) -> Result<Box<dyn Read + '_>> {
    let raw = layer.open()?;
    Ok(match layer.compression() {
        Compression::None => raw,
        Compression::Gzip => Box::new(GzDecoder::new(raw)),
    })
}

fn layer_err(layer: usize, e: io::Error) -> Error {
    Error::Layer {
        layer,
        reason: e.to_string(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A layer built in memory from (path, kind) pairs.
    struct Mem(Vec<u8>);

    enum Kind<'a> {
        Dir,
        File(&'a str),
        Link(&'a str),
        Symlink(&'a str),
    }

    impl LayerSource for Mem {
        fn compression(&self) -> Compression {
            Compression::None
        }
        fn open(&self) -> io::Result<Box<dyn Read + '_>> {
            Ok(Box::new(&self.0[..]))
        }
    }

    fn layer(entries: &[(&str, Kind<'_>)]) -> Mem {
        let mut b = Builder::new(Vec::new());
        for (path, kind) in entries {
            let mut h = Header::new_gnu();
            h.set_mode(0o644);
            match kind {
                Kind::Dir => {
                    h.set_entry_type(EntryType::Directory);
                    h.set_size(0);
                    b.append_data(&mut h, path, io::empty()).unwrap();
                }
                Kind::File(body) => {
                    h.set_entry_type(EntryType::Regular);
                    h.set_size(body.len() as u64);
                    b.append_data(&mut h, path, body.as_bytes()).unwrap();
                }
                Kind::Link(target) => {
                    h.set_entry_type(EntryType::Link);
                    h.set_size(0);
                    b.append_link(&mut h, path, target).unwrap();
                }
                Kind::Symlink(target) => {
                    h.set_entry_type(EntryType::Symlink);
                    h.set_size(0);
                    b.append_link(&mut h, path, target).unwrap();
                }
            }
        }
        Mem(b.into_inner().unwrap())
    }

    /// Flattens and returns (path, body-or-link) in output order.
    fn run(layers: &[Mem], inject: &[Inject<'_>]) -> Vec<(String, String)> {
        let mut out = Vec::new();
        flatten(layers, inject, &mut out).unwrap();
        let mut archive = Archive::new(&out[..]);
        archive
            .entries()
            .unwrap()
            .map(|e| {
                let mut e = e.unwrap();
                let path = e
                    .path()
                    .unwrap()
                    .to_string_lossy()
                    .trim_end_matches('/')
                    .to_owned();
                let detail = match e.header().entry_type() {
                    EntryType::Directory => "dir".to_owned(),
                    EntryType::Link | EntryType::Symlink => {
                        format!("-> {}", e.link_name().unwrap().unwrap().display())
                    }
                    _ => {
                        let mut s = String::new();
                        e.read_to_string(&mut s).unwrap();
                        s
                    }
                };
                (path, detail)
            })
            .collect()
    }

    fn paths(v: &[(String, String)]) -> Vec<&str> {
        v.iter().map(|(p, _)| p.as_str()).collect()
    }

    #[test]
    fn upper_file_replaces_lower() {
        let out = run(
            &[
                layer(&[("etc", Kind::Dir), ("etc/os", Kind::File("old"))]),
                layer(&[("etc/os", Kind::File("new"))]),
            ],
            &[],
        );
        assert_eq!(
            out,
            vec![
                ("etc".into(), "dir".into()),
                ("etc/os".into(), "new".into())
            ]
        );
    }

    #[test]
    fn whiteout_removes_file_and_directory_tree() {
        let out = run(
            &[
                layer(&[
                    ("a", Kind::Dir),
                    ("a/keep", Kind::File("k")),
                    ("a/gone", Kind::File("g")),
                    ("b", Kind::Dir),
                    ("b/deep", Kind::File("d")),
                ]),
                layer(&[("a/.wh.gone", Kind::File("")), (".wh.b", Kind::File(""))]),
            ],
            &[],
        );
        assert_eq!(paths(&out), vec!["a", "a/keep"]);
    }

    #[test]
    fn opaque_directory_hides_lower_contents_but_keeps_its_own() {
        let out = run(
            &[
                layer(&[("d", Kind::Dir), ("d/old", Kind::File("o"))]),
                layer(&[
                    ("d", Kind::Dir),
                    ("d/.wh..wh..opq", Kind::File("")),
                    ("d/new", Kind::File("n")),
                ]),
            ],
            &[],
        );
        assert_eq!(paths(&out), vec!["d", "d/new"]);
    }

    #[test]
    fn file_replacing_a_directory_hides_its_children() {
        let out = run(
            &[
                layer(&[("x", Kind::Dir), ("x/child", Kind::File("c"))]),
                layer(&[("x", Kind::File("now a file"))]),
            ],
            &[],
        );
        assert_eq!(out, vec![("x".into(), "now a file".into())]);
    }

    #[test]
    fn whiteout_applies_only_to_lower_layers() {
        // A layer may delete a lower file and add a new one at the same path.
        let out = run(
            &[
                layer(&[("f", Kind::File("old"))]),
                layer(&[(".wh.f", Kind::File("")), ("f", Kind::File("new"))]),
            ],
            &[],
        );
        assert_eq!(out, vec![("f".into(), "new".into())]);
    }

    #[test]
    fn hard_links_follow_their_target_and_symlinks_are_kept() {
        let out = run(
            &[layer(&[
                ("bin", Kind::Dir),
                ("bin/busybox", Kind::File("bb")),
                ("bin/sh", Kind::Link("bin/busybox")),
                ("bin/ls", Kind::Symlink("/bin/busybox")),
            ])],
            &[],
        );
        assert_eq!(out[2], ("bin/sh".into(), "-> bin/busybox".into()));
        assert_eq!(out[3], ("bin/ls".into(), "-> /bin/busybox".into()));
    }

    #[test]
    fn hard_link_to_a_removed_file_is_an_error() {
        let layers = [
            layer(&[("t", Kind::File("t")), ("l", Kind::Link("t"))]),
            layer(&[(".wh.t", Kind::File(""))]),
        ];
        let err = flatten(&layers, &[], Vec::new()).unwrap_err();
        assert!(
            err.to_string()
                .contains("which a later layer replaced or removed"),
            "{err}"
        );
    }

    #[test]
    fn parent_dir_components_are_refused() {
        let mut h = Header::new_gnu();
        h.set_entry_type(EntryType::Regular);
        h.set_size(1);
        // Builder refuses `..`, so write the name straight into the header.
        let name = b"../escape";
        h.as_old_mut().name[..name.len()].copy_from_slice(name);
        h.set_cksum();
        let mut raw = Vec::new();
        raw.extend_from_slice(h.as_bytes());
        raw.extend_from_slice(b"x");
        raw.resize(1024, 0);
        raw.extend_from_slice(&[0; 1024]);
        let err = flatten(&[Mem(raw)], &[], Vec::new()).unwrap_err();
        assert!(matches!(err, Error::UnsafePath(_)), "{err}");
    }

    #[test]
    fn injected_files_replace_the_image_copy() {
        let out = run(
            &[layer(&[
                ("sbin", Kind::Dir),
                ("sbin/sbx-init", Kind::File("image copy")),
            ])],
            &[Inject {
                path: "/sbin/sbx-init",
                mode: 0o755,
                data: b"ours",
            }],
        );
        assert_eq!(
            out,
            vec![
                ("sbin".into(), "dir".into()),
                ("sbin/sbx-init".into(), "ours".into())
            ]
        );
    }

    #[test]
    fn injected_parent_directories_replace_image_symlinks() {
        let out = run(
            &[layer(&[
                (".sbx", Kind::Symlink("/etc")),
                ("etc", Kind::Dir),
            ])],
            &[Inject {
                path: "/.sbx/sbx-init",
                mode: 0o755,
                data: b"ours",
            }],
        );
        assert_eq!(
            out,
            vec![
                ("etc".into(), "dir".into()),
                (".sbx".into(), "dir".into()),
                (".sbx/sbx-init".into(), "ours".into())
            ]
        );
    }

    #[test]
    fn entries_under_a_symlink_or_file_are_dropped() {
        let layers = [layer(&[
            ("etc", Kind::Dir),
            ("evil", Kind::Symlink("/etc")),
            ("evil/passwd", Kind::File("pwned")),
            ("f", Kind::File("plain")),
            ("f/under", Kind::File("x")),
        ])];
        let mut out = Vec::new();
        let stats = flatten(&layers, &[], &mut out).unwrap();
        assert_eq!(stats.skipped, 2);
        let mut archive = Archive::new(&out[..]);
        let names: Vec<String> = archive
            .entries()
            .unwrap()
            .map(|e| {
                e.unwrap()
                    .path()
                    .unwrap()
                    .to_string_lossy()
                    .trim_end_matches('/')
                    .to_owned()
            })
            .collect();
        assert_eq!(names, vec!["etc", "evil", "f"]);
    }

    #[test]
    fn owner_names_are_dropped_and_ids_kept() {
        let mut b = Builder::new(Vec::new());
        let mut h = Header::new_gnu();
        h.set_entry_type(EntryType::Regular);
        h.set_size(1);
        h.set_uid(65532);
        h.set_gid(65532);
        h.set_username("nonroot").unwrap();
        h.set_groupname("nonroot").unwrap();
        b.append_data(&mut h, "home/f", &b"x"[..]).unwrap();
        let mut out = Vec::new();
        flatten(&[Mem(b.into_inner().unwrap())], &[], &mut out).unwrap();
        let mut archive = Archive::new(&out[..]);
        let entry = archive.entries().unwrap().next().unwrap().unwrap();
        let h = entry.header();
        assert_eq!((h.uid().unwrap(), h.gid().unwrap()), (65532, 65532));
        assert_eq!(h.username().unwrap(), Some(""));
        assert_eq!(h.groupname().unwrap(), Some(""));
    }

    #[test]
    fn normalise_strips_dot_and_root() {
        assert_eq!(
            normalise(Path::new("./usr/bin/")).unwrap().as_deref(),
            Some("usr/bin")
        );
        assert_eq!(
            normalise(Path::new("/etc")).unwrap().as_deref(),
            Some("etc")
        );
        assert_eq!(normalise(Path::new("./")).unwrap(), None);
    }
}
