//! Header lookups are supplied by the invocation's admitted input namespace.
//! In particular, a failed lookup is different from an unobservable path.
use serde::{Deserialize, Serialize};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
};

const MAX_HEADER: usize = 2 * 1024 * 1024;
const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_LOOKUPS: usize = 4096;

#[derive(Clone, Debug)]
pub enum Lookup {
    File {
        canonical: PathBuf,
        contents: Arc<str>,
    },
    Missing,
    Unknown,
}

/// The caller must implement resolution in the compiler's input namespace,
/// including symlinks, permissions, and negative lookups.
///
/// A mutable namespace
/// requires the returned witness to be revalidated before publication.
pub trait Namespace {
    fn lookup(&self, path: &Path) -> Lookup;
}

pub(crate) struct HostNamespace;
impl Namespace for HostNamespace {
    fn lookup(&self, path: &Path) -> Lookup {
        use std::{
            fs,
            io::{ErrorKind, Read},
        };
        let mut file = match fs::File::open(path) {
            Ok(file) => file,
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                return Lookup::Missing;
            }
            Err(_) => return Lookup::Unknown,
        };
        let Ok(metadata) = file.metadata() else {
            return Lookup::Unknown;
        };
        if !metadata.is_file() || metadata.len() > MAX_HEADER as u64 {
            return Lookup::Unknown;
        }
        let Ok(canonical) = path.canonicalize() else {
            return Lookup::Unknown;
        };
        let mut contents = String::new();
        if (&mut file)
            .take((MAX_HEADER + 1) as u64)
            .read_to_string(&mut contents)
            .is_err()
            || contents.len() > MAX_HEADER
        {
            return Lookup::Unknown;
        }
        Lookup::File {
            canonical,
            contents: contents.into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Observation {
    Missing,
    File {
        canonical: PathBuf,
        digest: [u8; 32],
        size: u64,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Witness {
    pub lookups: BTreeMap<PathBuf, Observation>,
}

impl Witness {
    /// Compare all positive and negative observations against the namespace
    /// that will actually supply the compiler inputs. A namespace generation
    /// can discharge this check wholesale if it is itself immutable.
    pub fn validates(&self, namespace: &dyn Namespace) -> bool {
        self.lookups
            .iter()
            .all(|(path, expected)| observation(&namespace.lookup(path)).as_ref() == Some(expected))
    }
}

fn observation(lookup: &Lookup) -> Option<Observation> {
    match lookup {
        Lookup::Missing => Some(Observation::Missing),
        Lookup::File {
            canonical,
            contents,
        } => Some(Observation::File {
            canonical: canonical.clone(),
            digest: *blake3::hash(contents.as_bytes()).as_bytes(),
            size: contents.len() as u64,
        }),
        Lookup::Unknown => None,
    }
}

pub(crate) struct ObservedNamespace<'a> {
    source: &'a dyn Namespace,
    cache: RefCell<BTreeMap<PathBuf, Lookup>>,
    canonical: RefCell<BTreeMap<PathBuf, [u8; 32]>>,
    witness: RefCell<Witness>,
    size: Cell<usize>,
    incomplete: Cell<bool>,
}

impl<'a> ObservedNamespace<'a> {
    pub(crate) fn new(source: &'a dyn Namespace) -> Self {
        Self {
            source,
            cache: RefCell::default(),
            canonical: RefCell::default(),
            witness: RefCell::default(),
            size: Cell::new(0),
            incomplete: Cell::new(false),
        }
    }

    pub(crate) const fn complete(&self) -> bool {
        !self.incomplete.get()
    }

    pub(crate) fn witness(&self) -> Witness {
        self.witness.borrow().clone()
    }

    pub(crate) fn lookup(&self, path: &Path) -> Lookup {
        if let Some(value) = self.cache.borrow().get(path) {
            return value.clone();
        }
        if path.to_str().is_none() || self.cache.borrow().len() >= MAX_LOOKUPS {
            self.incomplete.set(true);
            return Lookup::Unknown;
        }
        let mut result = self.source.lookup(path);
        if let Lookup::File {
            canonical,
            contents,
        } = &result
        {
            let new_size = self.size.get().saturating_add(contents.len());
            if path.to_str().is_none()
                || canonical.to_str().is_none()
                || !canonical.is_absolute()
                || contents.len() > MAX_HEADER
                || new_size > MAX_INPUT_BYTES
            {
                result = Lookup::Unknown;
            } else {
                let digest = *blake3::hash(contents.as_bytes()).as_bytes();
                if self
                    .canonical
                    .borrow_mut()
                    .insert(canonical.clone(), digest)
                    .is_some_and(|old| old != digest)
                {
                    result = Lookup::Unknown;
                } else {
                    self.size.set(new_size);
                }
            }
        }
        if let Some(observation) = observation(&result) {
            self.witness
                .borrow_mut()
                .lookups
                .insert(path.to_owned(), observation);
        } else {
            self.incomplete.set(true);
        }
        self.cache
            .borrow_mut()
            .insert(path.to_owned(), result.clone());
        result
    }
}
