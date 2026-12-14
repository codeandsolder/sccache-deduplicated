// Copyright 2016 Mozilla Foundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#[cfg(feature = "dist-server")]
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::fmt;
use std::str::FromStr;

#[cfg(feature = "dist-server")]
use crate::errors::{Error, Result};

#[cfg(feature = "dist-server")]
mod job_map;
#[cfg(feature = "dist-server")]
pub use job_map::JobMap;

#[cfg(feature = "dist-client")]
pub mod client_auth;
#[cfg(any(feature = "dist-client", feature = "dist-server"))]
pub mod cluster;
#[cfg(any(feature = "dist-client", feature = "dist-server"))]
mod cluster_routes;
#[cfg(any(feature = "dist-client", feature = "dist-server"))]
pub mod execution_queue;
#[cfg(any(feature = "dist-client", feature = "dist-server"))]
pub mod http;
#[cfg(any(feature = "dist-client", feature = "dist-server"))]
pub mod native;
#[cfg(feature = "dist-server")]
mod placement_inputs;
#[cfg(feature = "dist-server")]
pub use placement_inputs::NativeInputClosure;

// TODO: paths (particularly outputs, which are accessed by an unsandboxed program)
// should be some pre-sanitised AbsPath type

#[cfg(feature = "dist-client")]
pub(crate) use self::path_transform::PathLayout;
pub use self::path_transform::PathTransformer;

#[cfg(feature = "dist-client")]
pub mod pkg;

pub(crate) mod roots;

mod path_transform {
    use super::roots::RootTable;
    #[cfg(windows)]
    use std::path::{Component, Components, Prefix, PrefixComponent};
    use std::path::{Path, PathBuf};
    use std::{collections::HashMap, sync::Arc};

    #[cfg(windows)]
    fn take_prefix<'a>(components: &'a mut Components<'_>) -> Option<PrefixComponent<'a>> {
        let prefix = components.next()?;
        let pc = match prefix {
            Component::Prefix(pc) => pc,
            _ => return None,
        };
        let root = components.next()?;
        if root != Component::RootDir {
            return None;
        }
        Some(pc)
    }

    #[cfg(windows)]
    fn transform_prefix_component(pc: PrefixComponent<'_>) -> Option<String> {
        match pc.kind() {
            // Transforming these to the same place means these may flip-flop
            // in the tracking map, but they're equivalent so not really an
            // issue
            Prefix::Disk(diskchar) | Prefix::VerbatimDisk(diskchar) => {
                assert!(diskchar.is_ascii_alphabetic());
                let diskchar = diskchar.to_ascii_uppercase();
                Some(format!("/prefix/disk-{}", char::from(diskchar)))
            }
            Prefix::Verbatim(_)
            | Prefix::VerbatimUNC(_, _)
            | Prefix::DeviceNS(_)
            | Prefix::UNC(_, _) => None,
        }
    }

    /// Root coordinates shared by command, input and output planning.
    /// Exact invocation observations are intentionally not part of this layout.
    #[derive(Clone, Debug, Default)]
    pub struct PathLayout {
        roots: Arc<RootTable<String>>,
        literal_roots: Arc<Vec<PathBuf>>,
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        replannable_roots: Arc<Vec<PathBuf>>,
    }

    #[derive(Debug)]
    pub struct PathTransformer {
        dist_to_local_path: HashMap<String, PathBuf>,
        layout: PathLayout,
    }

    impl Default for PathTransformer {
        fn default() -> Self {
            Self::new()
        }
    }

    impl PathTransformer {
        #[must_use = "the returned path transformer records paths for the distributed compilation"]
        pub fn new() -> Self {
            Self {
                dist_to_local_path: HashMap::new(),
                layout: PathLayout::default(),
            }
        }

        pub fn add_root_mapping(&mut self, local_root: PathBuf, dist_root: &str) {
            self.layout.add(local_root, dist_root);
        }

        /// Mark a compiler coordinate that can be replanned when actual
        /// execution observes a conflicting literal caller path.
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        pub(crate) fn add_replannable_root_mapping(&mut self, local: PathBuf, logical: &str) {
            self.add_root_mapping(local.clone(), logical);
            let projections = Arc::make_mut(&mut self.layout.replannable_roots);
            if !projections.contains(&local) {
                projections.push(local);
            }
        }

        /// Preserve a subtree's physical spelling and topology, even
        /// when an ancestor has a relocation mapping.
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        pub(crate) fn preserve_literal_root(&mut self, local: PathBuf) {
            let roots = Arc::make_mut(&mut self.layout.literal_roots);
            if !roots.contains(&local) {
                roots.push(local);
            }
        }

        /// Share declared coordinates without copying invocation-specific
        /// reverse observations. Subsequent root edits are copy-on-write.
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        pub(crate) fn fork_layout(&self) -> Self {
            Self {
                dist_to_local_path: HashMap::new(),
                layout: self.layout.clone(),
            }
        }

        /// Input inventories only need forward placement.
        #[cfg(feature = "dist-client")]
        pub(crate) fn into_layout(self) -> PathLayout {
            self.layout
        }

        pub fn as_dist_abs(&mut self, p: &Path) -> Option<String> {
            if !p.is_absolute() {
                return None;
            }
            self.as_dist(p)
        }

        pub fn as_dist(&mut self, p: &Path) -> Option<String> {
            let dist_path = self.layout.logical_path(p)?;
            self.dist_to_local_path
                .insert(dist_path.clone(), p.to_owned());
            Some(dist_path)
        }

        /// Forward-only lookup for planning without reverse observation.
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        pub(crate) fn logical_absolute_path(&self, p: &Path) -> Option<String> {
            self.layout.logical_absolute_path(p)
        }

        #[cfg(windows)]
        pub fn disk_mappings(&self) -> impl Iterator<Item = (PathBuf, String)> {
            let mut normal_mappings = HashMap::new();
            let mut verbatim_mappings = HashMap::new();
            for local_path in self.dist_to_local_path.values() {
                if !local_path.is_absolute() {
                    continue;
                }
                let mut components = local_path.components();
                let Some(local_prefix) = take_prefix(&mut components) else {
                    continue;
                };
                let local_prefix_component = Component::Prefix(local_prefix);
                let local_prefix_path: &Path = local_prefix_component.as_ref();
                let mappings = if let Prefix::VerbatimDisk(_) = local_prefix.kind() {
                    &mut verbatim_mappings
                } else {
                    &mut normal_mappings
                };
                if mappings.contains_key(local_prefix_path) {
                    continue;
                }
                let Some(dist_prefix) = transform_prefix_component(local_prefix) else {
                    continue;
                };
                mappings.insert(local_prefix_path.to_owned(), dist_prefix);
            }
            // Prioritise normal mappings for the same disk, as verbatim mappings can
            // look odd to users
            normal_mappings.into_iter().chain(verbatim_mappings)
        }

        pub fn path_mappings(&self) -> impl Iterator<Item = (PathBuf, String)> + '_ {
            let mappings = self.layout.roots.iter().cloned();
            #[cfg(windows)]
            let mappings = mappings.chain(self.disk_mappings());
            mappings
        }

        /// Transform a distributed path back to its local path.
        ///
        /// # Errors
        ///
        /// Returns an error for an embedded NUL, or on Windows when no local mapping exists.
        pub fn to_local(&self, p: &str) -> crate::errors::Result<PathBuf> {
            if p.as_bytes().contains(&0) {
                return Err(crate::errors::anyhow!(
                    "distributed path contains an embedded NUL"
                ));
            }
            if let Some(local) = self.dist_to_local_path.get(p) {
                return Ok(local.clone());
            }
            #[cfg(windows)]
            return Err(crate::errors::anyhow!("unknown distributed path: {p}"));
            #[cfg(unix)]
            Ok(self.decode_unmapped(p))
        }

        #[cfg(unix)]
        fn decode_unmapped(&self, p: &str) -> PathBuf {
            let path = Path::new(p);
            if let Some((local, suffix, _)) = self
                .layout
                .roots
                .iter()
                .filter_map(|(local, dist)| {
                    let root = Path::new(dist);
                    let suffix = path.strip_prefix(root).ok()?;
                    let physical = local.join(suffix);
                    (self.layout.logical_path(&physical).as_deref() == Some(p)).then_some((
                        local,
                        suffix,
                        root.components().count(),
                    ))
                })
                .min_by_key(|(_, _, depth)| std::cmp::Reverse(*depth))
            {
                return local.join(suffix);
            }
            path.to_owned()
        }
    }

    impl PathLayout {
        fn add(&mut self, local: PathBuf, logical: &str) {
            debug_assert!(local.is_absolute());
            debug_assert!(logical.starts_with('/'));
            let root = logical.trim_end_matches('/');
            let root = if root.is_empty() { "/" } else { root };
            Arc::make_mut(&mut self.roots).insert(local, root.to_owned());
        }

        #[cfg(all(feature = "dist-client", unix))]
        pub(crate) fn has_root_mapping(&self, path: &Path) -> bool {
            self.relocated_prefix(path).is_some()
        }

        #[cfg(feature = "dist-client")]
        pub(crate) fn logical_absolute_path(&self, p: &Path) -> Option<String> {
            if p.is_absolute() {
                self.logical_path(p)
            } else {
                None
            }
        }

        /// Runtime observations use native byte paths, not command strings.
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        pub(crate) fn runtime_logical_path(&self, path: &Path) -> PathBuf {
            self.relocated_prefix(path).map_or_else(
                || path.to_owned(),
                |(root, suffix)| Path::new(root).join(suffix),
            )
        }

        /// Logical destinations where late caller inputs may be added.
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        pub(crate) fn runtime_relocated_destinations(&self) -> impl Iterator<Item = &str> {
            self.roots.iter().filter_map(|(local, logical)| {
                (local != Path::new(logical)).then_some(logical.as_str())
            })
        }

        /// All physical placements at the most specific logical prefix.
        /// Round-trip filtering preserves explicit literal-root exceptions.
        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        pub(crate) fn runtime_candidates(&self, path: &Path) -> Vec<(usize, PathBuf)> {
            self.roots
                .iter()
                .filter_map(|(local, logical)| {
                    let root = Path::new(logical);
                    let suffix = path.strip_prefix(root).ok()?;
                    let physical = local.join(suffix);
                    (self.runtime_logical_path(&physical) == path)
                        .then(|| (root.components().count(), physical))
                })
                .collect()
        }

        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        pub(crate) fn replannable_root_moves(&self, physical: &Path) -> bool {
            self.replannable_roots
                .iter()
                .any(|root| physical.starts_with(root))
                && self.runtime_logical_path(physical) != physical
        }

        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        pub(crate) fn projection_parent_conflict(
            &self,
            from: &Path,
            to: &Path,
            fixed: impl Fn(usize) -> bool,
        ) -> Option<PathBuf> {
            self.runtime_candidates(from)
                .into_iter()
                .find_map(|(depth, physical)| {
                    (self.replannable_root_moves(&physical)
                        && physical
                            .parent()
                            .is_none_or(|parent| self.runtime_logical_path(parent) != to)
                        && !fixed(depth))
                    .then_some(physical)
                })
        }

        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        pub(crate) fn has_replannable_roots(&self) -> bool {
            self.replannable_roots
                .iter()
                .any(|root| self.replannable_root_moves(root))
        }

        #[cfg(all(feature = "dist-client", target_os = "linux"))]
        pub(crate) fn runtime_synthetic_ancestor(&self, path: &Path) -> bool {
            self.roots.iter().any(|(_, logical)| {
                let root = Path::new(logical);
                root != path && root.starts_with(path)
            })
        }

        fn relocated_prefix<'a>(&'a self, path: &'a Path) -> Option<(&'a String, &'a Path)> {
            self.roots
                .find(path, self.literal_roots.iter().map(PathBuf::as_path))
                .map(|(_, logical, suffix)| (logical, suffix))
        }

        fn logical_path(&self, p: &Path) -> Option<String> {
            let mapping = self.relocated_prefix(p);
            if let Some((root, suffix)) = mapping {
                let suffix = suffix.to_str()?;
                #[cfg(windows)]
                let suffix = suffix.replace('\\', "/");
                if suffix.is_empty() {
                    Some(root.clone())
                } else {
                    Some(format!("{}/{suffix}", root.trim_end_matches('/')))
                }
            } else {
                Self::encode_unmapped(p)
            }
        }

        #[cfg(unix)]
        fn encode_unmapped(p: &Path) -> Option<String> {
            Some(p.to_str()?.to_owned())
        }

        #[cfg(windows)]
        fn encode_unmapped(p: &Path) -> Option<String> {
            let mut components = p.components();

            // Extract the prefix (e.g. "C:/") if present
            let maybe_dist_prefix = if p.is_absolute() {
                let pc = take_prefix(&mut components)?;
                Some(transform_prefix_component(pc)?)
            } else {
                None
            };

            // Reconstruct the path (minus the prefix) as a Linux path
            let mut dist_suffix = String::new();
            for component in components {
                let part = match component {
                    Component::Prefix(_) | Component::RootDir => {
                        // On Windows there is such a thing as a path like C:file.txt
                        // It's not clear to me what the semantics of such a path are,
                        // so give up.
                        error!("unexpected part in path {:?}", p);
                        return None;
                    }
                    Component::Normal(osstr) => osstr.to_str()?,
                    // TODO: should be forbidden
                    Component::CurDir => ".",
                    Component::ParentDir => "..",
                };
                if !dist_suffix.is_empty() {
                    dist_suffix.push('/');
                }
                dist_suffix.push_str(part);
            }

            let dist_path = if let Some(mut dist_prefix) = maybe_dist_prefix {
                dist_prefix.push('/');
                dist_prefix.push_str(&dist_suffix);
                dist_prefix
            } else {
                dist_suffix
            };
            Some(dist_path)
        }
    }

    #[cfg(all(test, feature = "dist-client", target_os = "linux"))]
    #[test]
    fn source_projection_checks_parent_geometry_and_literal_names() {
        let mut transformer = PathTransformer::new();
        transformer.add_replannable_root_mapping(PathBuf::from("/checkout/project"), "/project");
        transformer.add_replannable_root_mapping(
            PathBuf::from("/checkout/project/subdir"),
            "/project/subdir",
        );
        let layout = transformer.into_layout();
        assert_eq!(
            layout.projection_parent_conflict(
                Path::new("/project/subdir"),
                Path::new("/project"),
                |_| false
            ),
            None
        );
        assert_eq!(
            layout.projection_parent_conflict(Path::new("/project"), Path::new("/"), |_| false),
            Some(PathBuf::from("/checkout/project"))
        );
        assert!(layout.replannable_root_moves(Path::new("/checkout/project/source.rs")));
        assert!(!layout.replannable_root_moves(Path::new("/checkout/unrelated.rs")));
        assert!(!layout.replannable_root_moves(Path::new("/project/source.rs")));
    }

    #[cfg(windows)]
    #[test]
    fn test_root_mapping() {
        let mut pt = PathTransformer::new();
        pt.add_root_mapping(PathBuf::from("C:/physical/project"), "/build");
        pt.add_root_mapping(PathBuf::from("C:/physical/project-target"), "/target");
        assert_eq!(
            pt.as_dist(Path::new("C:/physical/project/src/lib.rs"))
                .unwrap(),
            "/build/src/lib.rs"
        );
        assert_eq!(
            pt.as_dist(Path::new("C:/physical/project-target/debug/x.rlib"))
                .unwrap(),
            "/target/debug/x.rlib"
        );
        assert_eq!(
            pt.to_local("/build/src/lib.rs").unwrap(),
            PathBuf::from("C:/physical/project/src/lib.rs")
        );
        let mappings = pt.path_mappings().collect::<Vec<_>>();
        assert!(mappings.contains(&(PathBuf::from("C:/physical/project"), "/build".to_owned())));
    }

    #[cfg(windows)]
    #[test]
    fn test_basic() {
        let mut pt = PathTransformer::new();
        assert_eq!(pt.as_dist(Path::new("C:/a")).unwrap(), "/prefix/disk-C/a");
        assert_eq!(
            pt.as_dist(Path::new(r#"C:\a\b.c"#)).unwrap(),
            "/prefix/disk-C/a/b.c"
        );
        assert_eq!(
            pt.as_dist(Path::new("X:/other.c")).unwrap(),
            "/prefix/disk-X/other.c"
        );
        let mut disk_mappings: Vec<_> = pt.disk_mappings().collect();
        disk_mappings.sort();
        assert_eq!(
            disk_mappings,
            &[
                (Path::new("C:").into(), "/prefix/disk-C".into()),
                (Path::new("X:").into(), "/prefix/disk-X".into()),
            ]
        );
        assert_eq!(pt.to_local("/prefix/disk-C/a").unwrap(), Path::new("C:/a"));
        assert_eq!(
            pt.to_local("/prefix/disk-C/a/b.c").unwrap(),
            Path::new("C:/a/b.c")
        );
        assert_eq!(
            pt.to_local("/prefix/disk-X/other.c").unwrap(),
            Path::new("X:/other.c")
        );
    }

    #[cfg(windows)]
    #[test]
    fn test_relative_paths() {
        let mut pt = PathTransformer::new();
        assert_eq!(pt.as_dist(Path::new("a/b")).unwrap(), "a/b");
        assert_eq!(pt.as_dist(Path::new(r#"a\b"#)).unwrap(), "a/b");
        assert_eq!(pt.to_local("a/b").unwrap(), Path::new("a/b"));
    }

    #[cfg(windows)]
    #[test]
    fn test_verbatim_disks() {
        let mut pt = PathTransformer::new();
        assert_eq!(
            pt.as_dist(Path::new("X:/other.c")).unwrap(),
            "/prefix/disk-X/other.c"
        );
        pt.as_dist(Path::new(r#"\\?\X:\out\other.o"#));
        assert_eq!(
            pt.to_local("/prefix/disk-X/other.c").unwrap(),
            Path::new("X:/other.c")
        );
        assert_eq!(
            pt.to_local("/prefix/disk-X/out/other.o").unwrap(),
            Path::new(r#"\\?\X:\out\other.o"#)
        );
        let disk_mappings: Vec<_> = pt.disk_mappings().collect();
        // Verbatim disks should come last
        assert_eq!(
            disk_mappings,
            &[
                (Path::new("X:").into(), "/prefix/disk-X".into()),
                (Path::new(r#"\\?\X:"#).into(), "/prefix/disk-X".into()),
            ]
        );
    }

    #[cfg(windows)]
    #[test]
    fn test_slash_directions() {
        let mut pt = PathTransformer::new();
        assert_eq!(pt.as_dist(Path::new("C:/a")).unwrap(), "/prefix/disk-C/a");
        assert_eq!(pt.as_dist(Path::new("C:\\a")).unwrap(), "/prefix/disk-C/a");
        assert_eq!(pt.to_local("/prefix/disk-C/a").unwrap(), Path::new("C:/a"));
        assert_eq!(pt.disk_mappings().count(), 1);
    }
    #[cfg(unix)]
    #[test]
    fn test_root_mapping() -> crate::errors::Result<()> {
        let mut pt = PathTransformer::new();
        pt.add_root_mapping(PathBuf::from("/physical/project"), "/build");
        assert_eq!(
            pt.as_dist(Path::new("/physical/project/src/lib.rs"))
                .as_deref(),
            Some("/build/src/lib.rs")
        );
        assert_eq!(
            pt.to_local("/build/src/lib.rs")?,
            PathBuf::from("/physical/project/src/lib.rs")
        );
        Ok(())
    }

    #[test]
    fn nested_mapping_precedence_and_root() -> crate::errors::Result<()> {
        let mut transformer = PathTransformer::new();
        #[cfg(windows)]
        let local = Path::new("C:/physical/project");
        #[cfg(unix)]
        let local = Path::new("/physical/project");

        transformer.add_root_mapping(local.join("nested"), "/special/");
        transformer.add_root_mapping(local.to_owned(), "/mapped");
        assert_eq!(
            transformer
                .as_dist_abs(&local.join("nested/file"))
                .as_deref(),
            Some("/special/file")
        );
        assert_eq!(
            transformer.to_local("/special/file")?,
            local.join("nested/file")
        );
        assert_eq!(transformer.as_dist_abs(Path::new("relative")), None);
        transformer.add_root_mapping(local.join("root"), "/");
        assert_eq!(
            transformer.as_dist_abs(&local.join("root")).as_deref(),
            Some("/")
        );
        assert_eq!(
            transformer.as_dist_abs(&local.join("root/file")).as_deref(),
            Some("/file")
        );
        assert!(transformer.to_local("bad\0path").is_err());
        Ok(())
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    #[test]
    fn inventory_forward_lookup_does_not_record_reverse_paths() -> crate::errors::Result<()> {
        let mut transformer = PathTransformer::new();
        transformer.add_root_mapping(PathBuf::from("/first"), "/build");
        transformer.add_root_mapping(PathBuf::from("/second"), "/build");
        let input = Path::new("/second/input.rs");
        assert_eq!(
            transformer.logical_absolute_path(input).as_deref(),
            Some("/build/input.rs")
        );
        assert_eq!(
            transformer.to_local("/build/input.rs")?,
            Path::new("/first/input.rs")
        );
        assert_eq!(
            transformer.as_dist_abs(input).as_deref(),
            Some("/build/input.rs")
        );
        assert_eq!(transformer.to_local("/build/input.rs")?, input);
        assert_eq!(
            transformer.logical_absolute_path(Path::new("relative")),
            None
        );
        Ok(())
    }

    #[cfg(all(feature = "dist-client", target_os = "linux"))]
    #[test]
    fn layout_forks_share_coordinates_but_not_reverse_observations() -> crate::errors::Result<()> {
        let mut original = PathTransformer::new();
        original.add_root_mapping("/first".into(), "/build");
        original.add_root_mapping("/second".into(), "/build");
        assert_eq!(
            original.as_dist_abs(Path::new("/second/file")).as_deref(),
            Some("/build/file")
        );
        assert_eq!(original.to_local("/build/file")?, Path::new("/second/file"));
        let mut fork = original.fork_layout();
        assert_eq!(fork.to_local("/build/file")?, Path::new("/first/file"));
        fork.add_root_mapping("/first/nested".into(), "/other");
        assert_eq!(
            fork.logical_absolute_path(Path::new("/first/nested/file"))
                .as_deref(),
            Some("/other/file")
        );
        assert_eq!(
            original
                .logical_absolute_path(Path::new("/first/nested/file"))
                .as_deref(),
            Some("/build/nested/file")
        );
        let layout = original.into_layout();
        assert_eq!(
            layout
                .logical_absolute_path(Path::new("/second/file"))
                .as_deref(),
            Some("/build/file")
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn reverse_mapping_uses_distributed_precedence() -> crate::errors::Result<()> {
        let mut transformer = PathTransformer::new();
        transformer.add_root_mapping(PathBuf::from("/physical/deep/project"), "/mapped");
        transformer.add_root_mapping(PathBuf::from("/other"), "/mapped/nested");
        assert_eq!(
            transformer.to_local("/mapped/nested/file")?,
            PathBuf::from("/other/file")
        );
        Ok(())
    }
}

#[must_use = "conversion failure indicates a non-Unicode argument"]
pub fn osstrings_to_strings(osstrings: &[OsString]) -> Option<Vec<String>> {
    osstrings
        .iter()
        .map(|arg| arg.clone().into_string().ok())
        .collect::<Option<_>>()
}

#[must_use = "conversion failure indicates a non-Unicode environment entry"]
pub fn osstring_tuples_to_strings(
    osstring_tuples: &[(OsString, OsString)],
) -> Option<Vec<(String, String)>> {
    osstring_tuples
        .iter()
        .map(|(k, v)| Some((k.clone().into_string().ok()?, v.clone().into_string().ok()?)))
        .collect::<Option<_>>()
}

#[must_use = "the converted argument vector is returned rather than mutated in place"]
pub fn strings_to_osstrings(strings: &[String]) -> Vec<OsString> {
    strings
        .iter()
        .map(|arg| std::ffi::OsStr::new(arg).to_os_string())
        .collect::<Vec<_>>()
}

#[derive(Hash, Eq, PartialEq, Clone, Copy, Debug, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobId(pub u64);
impl fmt::Display for JobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
impl FromStr for JobId {
    type Err = <u64 as FromStr>::Err;
    fn from_str(s: &str) -> ::std::result::Result<Self, Self::Err> {
        u64::from_str(s).map(JobId)
    }
}
pub use sccache_peer_identity::PeerId as ServerId;
#[derive(Eq, PartialEq, Hash, Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerNonce(u64);
impl ServerNonce {
    #[must_use = "the generated nonce must identify this worker incarnation"]
    pub fn new() -> Self {
        Self(rand::random())
    }
}

impl Default for ServerNonce {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Hash, Eq, PartialEq, Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum JobState {
    Pending,
    Ready,
    Started,
    Complete,
}
impl fmt::Display for JobState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Pending => "pending",
            Self::Ready => "ready",
            Self::Started => "started",
            Self::Complete => "complete",
        }
        .fmt(f)
    }
}

// AllocJob

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobAlloc {
    pub auth: String,
    pub job_id: JobId,
    pub server_id: ServerId,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum AllocJobResult {
    Success { job_alloc: JobAlloc },
    Fail { msg: String },
}

// AssignJob

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssignJobResult {
    pub state: JobState,
}

// JobState

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum UpdateJobStateResult {
    Success,
    Fail { msg: String },
}

// HeartbeatServer

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatServerResult {
    pub is_new: bool,
    // Includes accepted jobs and assignment RPC reservations.
    pub assigned_job_ids: Vec<JobId>,
    // Scheduler-local exact capabilities invalidated by worker replacement.
    #[serde(skip)]
    pub lost_jobs: Vec<crate::build_runtime::wire::ReceiptClaim>,
}

// Status

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchedulerStatusResult {
    pub num_servers: usize,
    pub num_cpus: usize,
    pub in_progress: usize,
    pub max_jobs: usize,
    pub available_jobs: usize,
    pub nonrandomized_address_space_platforms:
        std::collections::BTreeSet<crate::build_runtime::ContentId>,
}

/// Authenticated process identity and minimum compute registration state.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchedulerIncarnation {
    pub epoch: u64,
    pub compute_registered: bool,
}

/// Authoritative scheduler maintenance state. Only a frozen barrier with
/// no outstanding capabilities allows a coordinated service replacement.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchedulerMaintenanceStatus {
    pub requested: bool,
    pub frozen: bool,
    pub ready: bool,
    pub native_requests: usize,
    pub assigned_jobs: usize,
    pub actions_and_admissions: usize,
    pub build_retention_groups: usize,
    pub tree_offers: usize,
}

#[cfg(feature = "dist-server")]
type ExtResult<T, E> = ::std::result::Result<T, E>;

/// Native assignment contains the exact declaration admitted by the cache.
#[cfg(feature = "dist-server")]
#[derive(Clone, Serialize, Deserialize)]
pub struct NativeAssignment {
    pub scheduler_incarnation: u64,
    pub trace: Option<crate::latency_trace::TraceContext>,
    pub ticket: crate::build_runtime::wire::Ticket,
    pub spec: crate::build_runtime::ExecutionSpec,
    /// Only distinct input totals cross the assignment transport. The
    /// required tree IDs in the spec declare the actual input closure.
    pub input_totals: NativeInputTotals,
    /// Scheduler-local shared tree closures.
    #[serde(skip)]
    pub input_closure: NativeInputClosure,
    /// Scheduler's advisory logical result-size forecast, never a hard limit.
    pub estimated_result_bytes: Option<u64>,
    /// Scheduler-local authenticated requester and advisory delivery telemetry.
    #[serde(skip)]
    pub receiver: Option<(ServerId, crate::build_runtime::wire::ClientDeliveryRates)>,
    #[serde(skip)]
    pub delivery_profile: Option<crate::build_runtime::ContentId>,
    /// Scheduler-local constraint for optional adaptive execution.
    #[serde(skip)]
    pub recompute: Option<crate::build_runtime::wire::RecomputeConstraint>,
}

#[cfg(feature = "dist-server")]
#[async_trait]
pub trait SchedulerOutgoing: Send + Sync {
    // To Server
    /// # Errors
    /// The worker could not be contacted or rejected the assignment.
    async fn do_assign_job(
        &self,
        server_id: ServerId,
        job_id: JobId,
        assignment: NativeAssignment,
        auth: String,
    ) -> Result<AssignJobResult>;
}

#[cfg(feature = "dist-server")]
#[async_trait]
pub trait ReceiptSubscription: Send + Sync {
    /// Apply exact membership changes without replacing existing watches.
    /// # Errors
    /// The subscription is unavailable or the update was rejected.
    async fn update(&self, delta: crate::build_runtime::wire::ReceiptWatchDelta) -> Result<()>;

    /// Wait for authoritative releases, retained until removed from the subscription.
    /// # Errors
    /// The connection or subscription is unavailable.
    async fn released(&self) -> Result<Vec<crate::build_runtime::wire::ReceiptClaim>>;
}

#[cfg(feature = "dist-server")]
#[async_trait]
pub trait ServerOutgoing: Send + Sync {
    /// Open a connection-owned subscription for exact terminal receipt owners.
    /// # Errors
    /// The subscription transport could not be established.
    async fn open_receipt_subscription(
        &self,
        claims: Vec<crate::build_runtime::wire::ReceiptClaim>,
    ) -> Result<Box<dyn ReceiptSubscription>>;
    // To Scheduler
    /// # Errors
    /// The scheduler could not accept or acknowledge the state update.
    async fn do_update_job_state(
        &self,
        job_id: JobId,
        state: JobState,
    ) -> Result<UpdateJobStateResult>;
}

// Trait to handle the creation and verification of job authorization tokens
#[cfg(feature = "dist-server")]
pub trait JobAuthorizer: Send + Sync {
    /// # Errors
    /// The job capability could not be signed.
    fn generate_token(&self, job_id: JobId) -> Result<String>;
    /// # Errors
    /// The supplied capability is invalid for the job.
    fn verify_token(&self, job_id: JobId, token: &str) -> Result<()>;
    /// # Errors
    /// The exact-content capability could not be signed.
    fn generate_blob_token(
        &self,
        blob: crate::build_runtime::BlobRef,
        recipient: crate::build_runtime::wire::BlobRecipient,
    ) -> Result<String>;
    /// # Errors
    /// The supplied capability is invalid for the requested content and recipient.
    fn verify_blob_token(
        &self,
        blob: crate::build_runtime::BlobRef,
        recipient: crate::build_runtime::wire::BlobRecipient,
        token: &str,
    ) -> Result<()>;
}

/// A narrowly scoped peer-source capability; never log its token.
#[cfg(feature = "dist-server")]
pub struct NativeBlobSource {
    pub server: ServerId,
    pub token: String,
}

/// Scheduler-owned union of the verified input blobs in an admitted action.
#[cfg(any(feature = "dist-server", feature = "native-store"))]
pub type NativeInputBlobs = std::collections::BTreeMap<crate::build_runtime::ContentId, u64>;

/// Distinct content totals used only for advisory staging progress.
#[cfg(any(feature = "dist-server", feature = "native-store"))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeInputTotals {
    pub bytes: u64,
    pub blobs: u64,
}

#[cfg(any(feature = "dist-server", feature = "native-store"))]
impl NativeInputTotals {
    #[must_use = "totals describe the declared distinct input closure"]
    pub fn from_blobs(blobs: &NativeInputBlobs) -> Self {
        Self {
            bytes: blobs.values().copied().fold(0, u64::saturating_add),
            blobs: u64::try_from(blobs.len()).unwrap_or(u64::MAX),
        }
    }

    #[cfg(all(target_os = "linux", feature = "native-store"))]
    pub(crate) const fn resolve(&mut self, size: u64) {
        self.bytes = self.bytes.saturating_sub(size);
        self.blobs = self.blobs.saturating_sub(1);
    }
}

/// Verified progress for one worker reservation; durations are relative to
/// the heartbeat snapshot, not synchronized wall clocks.
#[cfg(feature = "dist-server")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeJobProgress {
    pub phase: crate::build_runtime::wire::NativeJobPhase,
    pub phase_nanoseconds: u64,
    pub remaining_input_bytes: u64,
    pub remaining_input_blobs: u64,
}

/// Bounded snapshot of the worker-owned pipeline, including terminal
/// receipts pending scheduler reconciliation.
#[cfg(feature = "dist-server")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeQueueSnapshot {
    pub capacity: u32,
    pub compiler_slots: u32,
    pub compiler_active: u32,
    pub staging_slots: u32,
    pub publication_slots: u32,
    /// Independent terminal-receipt budget remaining after local reservations.
    pub receipt_credits: u32,
    pub jobs: JobMap<NativeJobProgress>,
}

/// Changed reservations since the last captured report. A missing entry is
/// an explicit removal; the header carries the current independent credits.
#[cfg(feature = "dist-server")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeQueueDelta {
    pub header: NativeQueueSnapshot,
    pub changed: std::collections::BTreeMap<JobId, NativeJobProgress>,
    pub removed: std::collections::BTreeSet<JobId>,
}

#[cfg(feature = "dist-server")]
impl NativeQueueDelta {
    /// An unchanged header and no affected jobs do not need a report.
    #[must_use = "unchanged queue deltas can be omitted"]
    pub fn empty(&self, previous: &NativeQueueSnapshot) -> bool {
        self.changed.is_empty() && self.removed.is_empty() && &self.header == previous
    }
}

#[cfg(feature = "dist-server")]
impl NativeQueueSnapshot {
    pub const MAX_CAPACITY: u32 = 65_536;

    /// A peer may own and serve CAS objects without admitting compilation.
    #[must_use = "storage-only peers advertise no execution capacity"]
    pub const fn storage_only() -> Self {
        Self {
            capacity: 0,
            compiler_slots: 0,
            compiler_active: 0,
            staging_slots: 0,
            publication_slots: 0,
            receipt_credits: 0,
            jobs: JobMap::new(),
        }
    }

    /// Capacity fields without the complete job inventory.
    #[must_use = "header excludes the job inventory"]
    pub const fn header(&self) -> Self {
        Self {
            capacity: self.capacity,
            compiler_slots: self.compiler_slots,
            compiler_active: self.compiler_active,
            staging_slots: self.staging_slots,
            publication_slots: self.publication_slots,
            receipt_credits: self.receipt_credits,
            jobs: JobMap::new(),
        }
    }

    #[must_use = "invalid telemetry must not drive scheduling"]
    pub fn valid(&self) -> bool {
        if self.capacity == 0 {
            return self == &Self::storage_only();
        }
        (1..=Self::MAX_CAPACITY).contains(&self.capacity)
            && (1..=Self::MAX_CAPACITY).contains(&self.compiler_slots)
            && self.compiler_active <= self.compiler_slots
            && (1..=self.capacity).contains(&self.staging_slots)
            && (1..=self.capacity).contains(&self.publication_slots)
            && self.receipt_credits <= Self::MAX_CAPACITY
            && self.jobs.len() <= Self::MAX_CAPACITY as usize
            && self
                .jobs
                .values()
                .filter(|job| job.phase != crate::build_runtime::wire::NativeJobPhase::Terminal)
                .count()
                <= self.capacity as usize
            && self.jobs.values().all(|job| {
                !job.phase.inputs_ready()
                    || (job.remaining_input_bytes == 0 && job.remaining_input_blobs == 0)
            })
    }

    #[must_use = "the dispatcher must have room for an additional reservation"]
    pub fn has_capacity(&self, assigned: impl Iterator<Item = JobId>) -> bool {
        self.available_reservations(assigned) != 0
    }

    #[must_use = "unobserved reservations consume local capacity independently of terminal receipts"]
    pub fn available_reservations(&self, assigned: impl Iterator<Item = JobId>) -> usize {
        let unobserved = assigned.filter(|id| !self.jobs.contains_key(id)).count();
        let active = self
            .jobs
            .values()
            .filter(|job| job.phase != crate::build_runtime::wire::NativeJobPhase::Terminal)
            .count();
        (self.capacity as usize)
            .saturating_sub(active)
            .min(self.receipt_credits as usize)
            .saturating_sub(unobserved)
    }

    #[must_use = "compiler admission excludes publication-only reservations"]
    pub fn compiler_demand(&self, assigned: impl Iterator<Item = JobId>) -> usize {
        let local = self
            .jobs
            .values()
            .filter(|job| job.phase.needs_compiler())
            .count();
        // Scheduler reservations made since the snapshot still compete.
        // Orphaned local reservations count until cancellation has drained.
        local.saturating_add(assigned.filter(|id| !self.jobs.contains_key(id)).count())
    }
}

#[cfg(feature = "dist-server")]
impl Default for NativeQueueSnapshot {
    fn default() -> Self {
        Self::storage_only()
    }
}

/// Advisory worker telemetry, never part of action identity or verification.
#[cfg(feature = "dist-server")]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativePlacement {
    pub cache_analytics: Option<crate::build_runtime::analytics::CacheSiteSummary>,
    pub package_limits: Option<crate::build_runtime::PackageDeliveryLimits>,
    pub residency: Option<crate::build_runtime::BlobResidency>,
    pub timing: crate::build_runtime::wire::WorkerTiming,
    pub cache_path_rates: crate::build_runtime::wire::CachePathRates,
    pub peer_download_rates: Vec<crate::build_runtime::wire::PeerTransferRate>,
    pub interfaces: crate::build_runtime::wire::InterfaceReport,
    pub queue: NativeQueueSnapshot,
    pub replication: crate::build_runtime::wire::ReplicaPolicy,
}

/// Authenticated native action lifecycle observations, emitted only after
/// the corresponding session operation has succeeded.
#[cfg(feature = "dist-server")]
pub enum NativeLifecycleEvent<'a> {
    Delivered(crate::build_runtime::DeliveryReceipt),
    /// The current assigned worker successfully renewed its exact lease.
    Renewed,
    InputsStaged,
    Negotiated,
    Committed {
        manifest: &'a crate::build_runtime::ResultManifest,
        retained_after_begin: std::time::Duration,
        observation: Option<crate::build_runtime::wire::ActionObservation>,
    },
}

/// Worker build engines advertised atomically with its scheduler heartbeat.
#[cfg(feature = "dist-server")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerCapabilities {
    pub native_platform: Option<crate::build_runtime::ContentId>,
    pub nonrandomized_address_space: bool,
    /// A native store is required for every admitted worker, including storage-only peers.
    pub native_placement: NativePlacement,
}

#[cfg(feature = "dist-server")]
impl WorkerCapabilities {
    /// An execution capability is a property of the actual worker, not
    /// something the submitting compiler or an input tree can promise.
    #[must_use = "the scheduler must select a worker able to realize the command"]
    pub fn supports_command(
        &self,
        platform: crate::build_runtime::ContentId,
        address_space: crate::build_runtime::AddressSpaceLayout,
    ) -> bool {
        self.native_platform == Some(platform)
            && (address_space == crate::build_runtime::AddressSpaceLayout::Inherited
                || self.nonrandomized_address_space)
    }
}

#[cfg(feature = "dist-server")]
#[async_trait]
pub trait SchedulerIncoming: Send + Sync + 'static {
    /// Predict the content that may need original-package delivery at any
    /// eligible worker. This advisory subset never authorizes or limits the
    /// worker's actual input acquisition.
    /// # Errors
    /// Worker registry is unavailable.
    fn placement_package_inputs(
        &self,
        assignment: &NativeAssignment,
    ) -> ExtResult<std::sync::Arc<NativeInputBlobs>, Error>;

    /// Allocate a native action from the shared worker capacity pool.
    ///
    /// # Errors
    /// Returns an error if allocation or assignment fails.
    async fn handle_alloc_native_job(
        self: std::sync::Arc<Self>,
        requester: &dyn SchedulerOutgoing,
        assignment: NativeAssignment,
        network: crate::build_runtime::NetworkSnapshot,
        packages: std::sync::Arc<crate::build_runtime::PackageCatalog>,
    ) -> ExtResult<AllocJobResult, Error>;
    /// Forecast a compatible alternate worker without reserving any job or
    /// consuming exploration state. The hit's current owner is excluded.
    /// # Errors
    /// Invalid placement declaration or unavailable scheduler state.
    fn quote_native_job(
        &self,
        assignment: &NativeAssignment,
        network: &crate::build_runtime::NetworkSnapshot,
        packages: &crate::build_runtime::PackageCatalog,
        witness: crate::build_runtime::wire::RecomputeWitness,
        remote_fraction: u64,
    ) -> ExtResult<Option<crate::build_runtime::wire::RecomputeQuote>, Error>;
    /// Rank trusted persistent destinations for an ephemeral producer's closure.
    /// # Errors
    /// Worker registry could not be inspected.
    fn replica_target(
        &self,
        producer: ServerId,
        blobs: &std::collections::BTreeMap<crate::build_runtime::ContentId, u64>,
        trusted: &std::collections::BTreeSet<ServerId>,
    ) -> ExtResult<Option<ServerId>, Error>;
    /// Rank and authorize an ordered batch of exact blobs using shared fleet evidence.
    /// # Errors
    /// The scheduler could not access worker state or sign a source capability.
    fn native_blob_source_batch(
        &self,
        blobs: &[(crate::build_runtime::BlobRef, Option<ServerId>)],
        requester: Option<ServerId>,
        recipient: crate::build_runtime::wire::BlobRecipient,
        recovery_network: Option<&crate::build_runtime::NetworkSnapshot>,
    ) -> ExtResult<Vec<Vec<NativeBlobSource>>, Error>;
    /// Record advisory producer residency for the current worker epoch.
    fn observe_native_lifecycle(
        &self,
        server_id: ServerId,
        job: JobId,
        event: NativeLifecycleEvent<'_>,
    );
    // From Server
    /// # Errors
    /// Worker state could not be validated or updated.
    fn handle_heartbeat_server(
        &self,
        server_id: ServerId,
        server_nonce: ServerNonce,
        cpu_capacity: f64,
        active_job_ids: &[JobId],
        job_authorizer: Box<dyn JobAuthorizer>,
        capabilities: WorkerCapabilities,
    ) -> ExtResult<HeartbeatServerResult, Error>;
    /// Apply only the changed worker reservations and acknowledge unknown
    /// ownership among those entries. Full reconciliation uses a heartbeat.
    /// # Errors
    /// Invalid delta or unavailable scheduler state.
    fn handle_worker_queue_delta(
        &self,
        server_id: ServerId,
        nonce: &ServerNonce,
        delta: NativeQueueDelta,
    ) -> ExtResult<Option<Vec<JobId>>, Error>;
    /// Install the process-owned live transport before accepting registrations.
    /// # Errors
    /// The scheduler already owns another transport.
    fn install_worker_visibility(
        &self,
        _mesh: std::sync::Arc<sccache_cluster_identity::mesh::Mesh>,
    ) -> ExtResult<(), Error> {
        Ok(())
    }
    /// Notify observers that verified peer connectivity changed.
    fn handle_topology_changed(&self) {}
    // From Server, best-effort observability metadata.
    /// # Errors
    /// Worker metadata could not be updated.
    fn handle_update_worker_name(
        &self,
        _server_id: ServerId,
        _server_nonce: ServerNonce,
        _worker_name: String,
    ) -> ExtResult<(), Error> {
        Ok(())
    }
    // From Client, best-effort observability metadata.
    /// # Errors
    /// Worker metadata could not be read.
    fn handle_get_worker_name(&self, _server_id: ServerId) -> ExtResult<Option<String>, Error> {
        Ok(None)
    }
    // From Server
    /// # Errors
    /// The job is unknown or its state transition is invalid.
    fn handle_update_job_state(
        &self,
        job_id: JobId,
        server_id: ServerId,
        job_state: JobState,
    ) -> ExtResult<UpdateJobStateResult, Error>;
    // From anyone
    /// # Errors
    /// Scheduler state could not be read.
    fn handle_status(&self) -> ExtResult<SchedulerStatusResult, Error>;
    /// Snapshot of the incarnation and registered compute reachability.
    /// # Errors
    /// Scheduler state is unavailable.
    fn incarnation_state(&self) -> ExtResult<SchedulerIncarnation, Error>;
    /// Observe the next change, with no recurring RPC while the state is stable.
    /// # Errors
    /// Scheduler state is unavailable.
    async fn watch_incarnation(
        &self,
        known: SchedulerIncarnation,
    ) -> ExtResult<SchedulerIncarnation, Error>;
    /// Opaque identifier of this scheduler process, not its persistent identity.
    fn incarnation(&self) -> u64;

    #[cfg(feature = "scheduler-dashboard")]
    /// # Errors
    /// Scheduler status could not be collected.
    fn handle_dashboard_snapshot(&self) -> ExtResult<sccache_dashboard::Snapshot, Error>;
    #[cfg(feature = "scheduler-dashboard")]
    /// # Errors
    /// The dashboard wake channel could not be registered.
    fn install_dashboard_waker(
        &self,
        sender: std::sync::mpsc::SyncSender<()>,
    ) -> ExtResult<(), Error>;
    /// Root-managed request for a quiescent maintenance barrier.
    fn maintenance_drain_file(&self) -> Option<&std::path::Path>;
    /// Publish the barrier state to placement and dashboard observers.
    fn set_maintenance_frozen(&self, frozen: bool);
}

/// An exact worker blob, either resident physical CAS encoding or an
/// owner-authorized logical view reconstructed on demand.
#[cfg(feature = "dist-server")]
pub enum WorkerBlobSource {
    Physical(std::fs::File, crate::build_runtime::BlobEncoding),
    Logical(Box<dyn std::io::Read + Send>),
}

#[cfg(feature = "dist-server")]
pub trait ServerIncoming: Send + Sync {
    /// Compiler slots in use, excluding jobs waiting for input or a slot.
    fn executing_jobs(&self) -> usize;
    fn capabilities(&self) -> WorkerCapabilities;
    /// Capture the full registration/reconciliation sample, atomically
    /// establishing the starting point for subsequent mutation reports.
    fn sample_worker_report(&self) -> WorkerCapabilities;

    /// Consume coalesced job changes. None requests a new full baseline.
    fn take_worker_queue_delta(&self) -> Option<NativeQueueDelta>;
    fn subscribe_worker_queue(&self) -> Option<tokio::sync::watch::Receiver<()>> {
        None
    }
    /// Maximum native metadata request size, for both compute and storage peers.
    fn native_metadata_limit(&self) -> usize;
    /// Open an exact local CAS blob for an authenticated scheduler request.
    /// # Errors
    /// The local content store could not read the exact blob.
    fn handle_native_blob(
        &self,
        blob: crate::build_runtime::BlobRef,
    ) -> ExtResult<Option<WorkerBlobSource>, Error>;
    /// Handle an authenticated scheduler request for worker-owned result pins.
    /// # Errors
    /// The request is invalid or worker storage is unavailable.
    fn handle_owner_lease(
        &self,
        request: crate::build_runtime::wire::OwnerLeaseRequest,
    ) -> ExtResult<crate::build_runtime::wire::OwnerLeaseReply, Error>;
    /// Optional, explicitly configured persistent replica receiver.
    #[cfg(target_os = "linux")]
    fn replica_receiver(&self) -> Option<std::sync::Arc<native::ReplicaReceiver>>;
    /// Access the worker-owned input ingestion service.
    fn tree_ingress(&self) -> std::sync::Arc<crate::build_runtime::TreeIngress>;
    /// Discover retained archives independently of package-import capability.
    /// # Errors
    /// The worker's local package index could not be read.
    fn handle_package_catalog(
        &self,
        missing: &[crate::build_runtime::BlobRef],
    ) -> ExtResult<crate::build_runtime::PackageCatalog, Error>;
    /// Original package provisioning belongs to the worker's local store.
    fn package_service(&self) -> Option<std::sync::Arc<http::PackageService>>;
    /// Accept an immutable native action assignment.
    ///
    /// # Errors
    /// Returns an error for incompatible platforms or duplicate assignments.
    fn handle_assign_native_job(
        &self,
        requester: std::sync::Arc<dyn ServerOutgoing>,
        job_id: JobId,
        assignment: NativeAssignment,
    ) -> ExtResult<AssignJobResult, Error>;
    /// Subscribe to a single local assignment's phase without polling its reservation.
    /// # Errors
    /// Observe an already dispatched native action without blocking for compilation.
    ///
    /// # Errors
    /// Returns an error if execution, scheduler reporting or publication fails.
    fn handle_run_native_job(
        &self,
        job_id: JobId,
        request: crate::build_runtime::wire::NativeRunRequest,
    ) -> ExtResult<crate::build_runtime::wire::NativeRunResult, Error>;
    /// Wait for a job phase different from the last observed phase, or its
    /// absence. Cancellation only drops the observer, never the assignment.
    fn watch_native_job(
        &self,
        job_id: JobId,
        after: Option<crate::build_runtime::wire::NativeJobPhase>,
    ) -> impl std::future::Future<Output = Option<crate::build_runtime::wire::NativeJobPhase>> + Send;
    // Reconcile scheduler-side reservations against local unclaimed jobs.
    // The cutoff predates the heartbeat request; later assignments must survive.
    /// # Errors
    /// Worker reservations could not be reconciled.
    fn handle_reconcile_assignments(
        &self,
        scheduler_incarnation: u64,
        assigned_job_ids: &[JobId],
        heartbeat_started_at: std::time::Instant,
    ) -> ExtResult<usize, Error>;
    /// Reconcile only the explicitly unowned reservations in a delta reply.
    /// # Errors
    /// Worker reservations could not be reconciled.
    fn handle_reconcile_delta(
        &self,
        scheduler_incarnation: u64,
        forgotten: &[JobId],
        captured: std::time::Instant,
    ) -> ExtResult<usize, Error>;
}
