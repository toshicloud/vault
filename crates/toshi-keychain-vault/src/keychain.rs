//! The OS keychain, behind one trait: where a `keychain:<service>/<account>` reference is read from, and where a new
//! home's seal is kept first ([`SealKey::load_or_create`](crate::SealKey::load_or_create)).
//!
//! - [`OsKeychain`]: the platform's own store, through `keyring`: the macOS Keychain, the Windows Credential Manager,
//!   or the Secret Service (GNOME Keyring, KWallet) over D-Bus on Linux and the BSDs. A system where none of them
//!   answers, such as a headless Linux host with no session bus, gets [`KeychainError::Unavailable`]. A platform with
//!   no store `keyring` reaches gets that too, never a store that keeps items in memory only.
//! - [`MemoryKeychain`]: items in this process's memory, for a test. [`NoKeychain`] answers every call
//!   `Unavailable`, as a host with no keychain running does.
//! - [`FileKeychain`]: a stand-in for a Unix host with no keychain, such as a CI runner. It's one file of items,
//!   which must be a regular file this process's user owns with no group or other bits, opened without following a
//!   link.
//!
//! No error here holds a secret. An error names the item by its service and account and says why. A reference that
//! doesn't parse isn't repeated at all, since what it holds may not be printable.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use zeroize::Zeroizing;

mod file;
#[cfg(all(test, unix))]
mod tests;

pub use file::FileKeychain;

/// A keychain reference's scheme.
pub const SCHEME: &str = "keychain:";

/// The longest service or account an item may name, in bytes.
pub const LONGEST_PART: usize = 256;

/// One keychain item: a service and an account, each non-empty, with no `/` and no control character.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Item {
    service: String,
    account: String,
}

/// Which half of an item a [`RefError`] is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// The part before the `/`.
    Service,
    /// The part after the `/`.
    Account,
}

impl fmt::Display for Part {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Part::Service => "service",
            Part::Account => "account",
        })
    }
}

/// Why a text is not a keychain reference. None of these repeats the text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefError {
    /// It doesn't start with `keychain:`.
    NotKeychain,
    /// It has no `/` between a service and an account.
    NoSlash,
    /// It has more than one `/`.
    ExtraSlash,
    /// The service or the account is empty.
    Empty(Part),
    /// It holds a control character.
    Control,
    /// The service or the account is longer than [`LONGEST_PART`].
    TooLong(Part),
}

impl fmt::Display for RefError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RefError::NotKeychain => write!(f, "is not a {SCHEME} reference"),
            RefError::NoSlash => write!(
                f,
                "has no / between its service and its account: it is {SCHEME}<service>/<account>"
            ),
            RefError::ExtraSlash => {
                write!(f, "has more than one /: it is {SCHEME}<service>/<account>")
            }
            RefError::Empty(Part::Service) => write!(f, "names no service before its /"),
            RefError::Empty(Part::Account) => write!(f, "names no account after its /"),
            RefError::Control => write!(f, "holds a control character"),
            RefError::TooLong(part) => write!(f, "has a {part} longer than {LONGEST_PART} bytes"),
        }
    }
}

impl std::error::Error for RefError {}

impl Item {
    /// The item `service` and `account` name.
    ///
    /// # Errors
    ///
    /// Either is empty, holds a `/` or a control character, or is longer than [`LONGEST_PART`].
    pub fn new(service: &str, account: &str) -> Result<Item, RefError> {
        for (text, part) in [(service, Part::Service), (account, Part::Account)] {
            if text.chars().any(char::is_control) {
                return Err(RefError::Control);
            }
            if text.is_empty() {
                return Err(RefError::Empty(part));
            }
            if text.contains('/') {
                return Err(RefError::ExtraSlash);
            }
            if text.len() > LONGEST_PART {
                return Err(RefError::TooLong(part));
            }
        }
        Ok(Item {
            service: service.to_owned(),
            account: account.to_owned(),
        })
    }

    /// The item a `keychain:<service>/<account>` reference names: exactly one `/`, with a service before it and an
    /// account after it.
    ///
    /// # Errors
    ///
    /// The text isn't such a reference ([`RefError`]).
    pub fn from_ref(reference: &str) -> Result<Item, RefError> {
        let rest = reference
            .strip_prefix(SCHEME)
            .ok_or(RefError::NotKeychain)?;
        if rest.chars().any(char::is_control) {
            return Err(RefError::Control);
        }
        let (service, account) = rest.split_once('/').ok_or(RefError::NoSlash)?;
        Item::new(service, account)
    }

    /// The service the item is kept under.
    pub fn service(&self) -> &str {
        &self.service
    }

    /// The account the item is kept for.
    pub fn account(&self) -> &str {
        &self.account
    }
}

/// The item as its reference, `keychain:<service>/<account>`.
impl fmt::Display for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{SCHEME}{}/{}", self.service, self.account)
    }
}

impl fmt::Debug for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Item({self})")
    }
}

/// Why a keychain call failed. None of these holds a secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeychainError {
    /// No keychain answers on this system: none is running, none can be reached, or it wouldn't let this process in.
    Unavailable,
    /// The keychain answered and refused the item.
    Refused,
    /// The keychain holds more than one item by that service and account.
    Ambiguous,
    /// The stand-in's file can't be trusted, read or written: why, never what it holds.
    File(String),
    /// The keychain didn't answer within its deadline. Unlike [`KeychainError::Unavailable`], this is never a reason to
    /// fall back to a file: the keychain may still hold, or later write, the item.
    Timeout,
    /// Too many calls to the keychain are still waiting on an answer, so this one wasn't started. Like
    /// [`KeychainError::Timeout`], never a reason to fall back to a file.
    Busy,
    /// The thread a call ran on couldn't be started, or ended without answering. Never a reason to fall back to a
    /// file: the keychain may have answered.
    Thread,
}

impl fmt::Display for KeychainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeychainError::Unavailable => write!(f, "no OS keychain answers on this system"),
            KeychainError::Refused => write!(f, "the OS keychain refused the item"),
            KeychainError::Ambiguous => {
                write!(f, "the OS keychain holds more than one item by that name")
            }
            KeychainError::File(why) => f.write_str(why),
            KeychainError::Timeout => write!(f, "the OS keychain did not answer in time"),
            KeychainError::Busy => {
                write!(f, "the OS keychain has too many unanswered calls in flight")
            }
            KeychainError::Thread => write!(f, "the OS keychain thread failed before answering"),
        }
    }
}

impl std::error::Error for KeychainError {}

/// A store of secrets by [`Item`].
pub trait Keychain: Send + Sync {
    /// The secret `item` holds, or `None` when the keychain holds no such item.
    ///
    /// # Errors
    ///
    /// The keychain can't be read ([`KeychainError`]).
    fn get(&self, item: &Item) -> Result<Option<Zeroizing<Vec<u8>>>, KeychainError>;

    /// Keep `secret` as `item`, in place of what it held.
    ///
    /// # Errors
    ///
    /// The keychain can't be written ([`KeychainError`]).
    fn put(&self, item: &Item, secret: &[u8]) -> Result<(), KeychainError>;

    /// Remove `item`. An item that isn't there is no error.
    ///
    /// # Errors
    ///
    /// The keychain can't be written ([`KeychainError`]).
    fn delete(&self, item: &Item) -> Result<(), KeychainError>;
}

/// How long a call to the platform's own keychain may take before it fails [`KeychainError::Timeout`]. A store
/// waiting on a prompt or a locked session bus would otherwise hold its caller, and a server's start, forever.
pub const OS_KEYCHAIN_TIMEOUT: Duration = Duration::from_secs(3);

/// The platform's own keychain. Each call runs on a thread of its own and fails [`KeychainError::Timeout`]
/// when the store doesn't answer within [`OS_KEYCHAIN_TIMEOUT`].
#[derive(Clone, Copy, Debug, Default)]
pub struct OsKeychain;

/// Whether this build reaches a platform store. Elsewhere `keyring` keeps items in memory only, which neither a
/// reference nor a seal may be read from.
const NATIVE: bool = cfg!(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "windows",
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd"
));

/// The most keychain threads [`run_with_timeout`] keeps waiting on at once, process-wide. A store that never answers
/// would otherwise collect one stuck thread per call.
const MAX_INFLIGHT_KEYCHAIN_THREADS: usize = 4;

/// The threads [`run_with_timeout`] started whose `op` hasn't returned yet.
static INFLIGHT_KEYCHAIN_THREADS: AtomicUsize = AtomicUsize::new(0);

/// A count of threads still running: the process-wide one, or a [`TimeoutKeychain`]'s own.
#[derive(Clone)]
enum ThreadCount {
    Process(&'static AtomicUsize),
    Own(Arc<AtomicUsize>),
}

impl ThreadCount {
    fn counter(&self) -> &AtomicUsize {
        match self {
            ThreadCount::Process(counter) => counter,
            ThreadCount::Own(counter) => counter,
        }
    }
}

/// One thread's place in a [`ThreadCount`], given back when it's dropped: by the thread once its `op` returns, or by
/// the caller when the thread couldn't be started.
struct ThreadPermit {
    count: ThreadCount,
}

impl ThreadPermit {
    /// A place in `count`, or `None` when `max` threads already hold one.
    fn acquire(count: ThreadCount, max: usize) -> Option<ThreadPermit> {
        let counter = count.counter();
        let mut held = counter.load(Ordering::Acquire);
        while held < max {
            match counter.compare_exchange_weak(held, held + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Some(ThreadPermit { count }),
                Err(now) => held = now,
            }
        }
        None
    }
}

impl Drop for ThreadPermit {
    fn drop(&mut self) {
        self.count.counter().fetch_sub(1, Ordering::AcqRel);
    }
}

/// Run `op` on a thread of its own and wait at most `timeout` for its answer. A thread that doesn't answer in
/// time is left detached: it holds neither the caller nor the process's exit, and its late answer is dropped. At most
/// 4 threads run at once in this process; a stuck one keeps its place until its `op`
/// returns.
///
/// # Errors
///
/// `op`'s own error; [`KeychainError::Timeout`] when it didn't answer in time; [`KeychainError::Busy`] when too many
/// threads are still running; [`KeychainError::Thread`] when no thread could be started or it ended without
/// answering. None of these is [`KeychainError::Unavailable`], so none is a reason to fall back to a file.
pub fn run_with_timeout<T: Send + 'static>(
    timeout: Duration,
    op: impl FnOnce() -> Result<T, KeychainError> + Send + 'static,
) -> Result<T, KeychainError> {
    run_bounded(
        ThreadCount::Process(&INFLIGHT_KEYCHAIN_THREADS),
        MAX_INFLIGHT_KEYCHAIN_THREADS,
        timeout,
        op,
    )
}

/// [`run_with_timeout`], counted in `count` with at most `max` threads running.
fn run_bounded<T: Send + 'static>(
    count: ThreadCount,
    max: usize,
    timeout: Duration,
    op: impl FnOnce() -> Result<T, KeychainError> + Send + 'static,
) -> Result<T, KeychainError> {
    use std::sync::mpsc::{RecvTimeoutError, sync_channel};

    let permit = ThreadPermit::acquire(count, max).ok_or(KeychainError::Busy)?;
    let (tx, rx) = sync_channel(1);
    // The permit moves into the thread and is given back once `op` returns, before its answer is sent, so a caller
    // that has the answer finds the place free. A spawn that fails drops the closure, and the permit with it.
    let spawned = std::thread::Builder::new()
        .name("toshi-keychain".into())
        .spawn(move || {
            let answer = op();
            drop(permit);
            let _ = tx.send(answer);
        });
    if spawned.is_err() {
        return Err(KeychainError::Thread);
    }
    match rx.recv_timeout(timeout) {
        Ok(result) => result,
        Err(RecvTimeoutError::Timeout) => Err(KeychainError::Timeout),
        Err(RecvTimeoutError::Disconnected) => Err(KeychainError::Thread),
    }
}

/// The deepest cause chain [`is_absence_cause`] walks, so a chain that loops ends.
const DEEPEST_CAUSE: usize = 16;

/// Text in a cause that says the store answered and said no, or can't be trusted to have said nothing: a locked
/// collection, a dismissed or cancelled prompt, a denied permission, an interaction that isn't allowed or a store
/// that is read-only. Any of these in the chain makes it a refusal, whatever else the chain says.
const REFUSAL_MARKERS: [&str; 12] = [
    "locked",
    "prompt",
    "dismissed",
    "denied",
    "canceled",
    "cancelled",
    "auth",
    "permission",
    "interaction",
    "read-only",
    "readonly",
    "read only",
];

/// Text in a cause that names an absent session bus or keychain daemon outright (never a D-Bus service name).
const BUS_ABSENCE_MARKERS: &[&str] = &[
    "unable to autolaunch a dbus-daemon",
    "no session bus",
    "no keychain daemon",
];

/// Exact D-Bus absence diagnostic phrases whose subject is the Linux Secret Service (`org.freedesktop.secrets`,
/// case-sensitive). Matching the full subject phrase prevents unrelated subjects (such as
/// `"org.freedesktop.secrets: master password was not provided"`, prefixed/suffixed service names, or wrong case)
/// from ever being mistaken for an absent daemon.
const SECRET_SERVICE_ABSENCE_PHRASES: &[(&str, &str)] = &[("the name ", " was not provided")];

/// The D-Bus well-known name of the Linux Secret Service (case-sensitive per D-Bus spec).
const SECRET_SERVICE_NAME: &str = "org.freedesktop.secrets";

/// Whether `raw` (preserving case) contains a known D-Bus absence diagnostic whose exact case-sensitive subject is
/// [`SECRET_SERVICE_NAME`].
fn names_absent_secret_service(raw: &str, lower: &str) -> bool {
    let needle = SECRET_SERVICE_NAME;
    SECRET_SERVICE_ABSENCE_PHRASES
        .iter()
        .any(|(prefix, suffix)| {
            let mut start = 0;
            while let Some(rel) = lower[start..].find(prefix) {
                let subject_start = start + rel + prefix.len();
                let subject_end = subject_start + needle.len();
                if raw.get(subject_start..subject_end) == Some(needle)
                    && lower
                        .get(subject_end..)
                        .is_some_and(|rest| rest.starts_with(suffix))
                {
                    return true;
                }
                start = start + rel + 1;
            }
            false
        })
}

/// Whether `error` and the causes behind it positively say no store is there to answer: some link names an absent
/// session bus, keychain daemon, or exact D-Bus Secret Service absence diagnostic
/// ([`names_absent_secret_service`]), and none says the store answered and said no ([`REFUSAL_MARKERS`]). Anything
/// else, an unknown platform failure, a prefixed/suffixed/wrong-case service name, a missing password, a numeric
/// status or a read-only store, is not absence. The text is only looked at, never kept.
fn is_absence_cause(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut absent = false;
    let mut cause = Some(error);
    for _ in 0..DEEPEST_CAUSE {
        let Some(error) = cause else {
            break;
        };
        let raw = Zeroizing::new(error.to_string());
        let text = Zeroizing::new(raw.to_ascii_lowercase());
        if REFUSAL_MARKERS.iter().any(|marker| text.contains(marker)) {
            return false;
        }
        let bus_absent = BUS_ABSENCE_MARKERS
            .iter()
            .any(|marker| text.contains(marker));
        absent |= bus_absent || names_absent_secret_service(&raw, &text);
        cause = error.source();
    }
    absent
}

/// A `keyring` failure as a [`KeychainError`]. The library's own text is left out: some of its errors carry the
/// bytes it was handed. Only a store positively named absent ([`is_absence_cause`]) is
/// [`KeychainError::Unavailable`]; every other failure, a locked collection, a dismissed prompt, a read-only store or
/// one this code doesn't know, is [`KeychainError::Refused`], which is never a reason to fall back to a file.
fn os_error(error: keyring::Error) -> KeychainError {
    match error {
        keyring::Error::NoStorageAccess(inner) | keyring::Error::PlatformFailure(inner) => {
            let inner: &(dyn std::error::Error + 'static) = inner.as_ref();
            if is_absence_cause(inner) {
                KeychainError::Unavailable
            } else {
                KeychainError::Refused
            }
        }
        keyring::Error::Ambiguous(_) => KeychainError::Ambiguous,
        _ => KeychainError::Refused,
    }
}

impl Keychain for OsKeychain {
    fn get(&self, item: &Item) -> Result<Option<Zeroizing<Vec<u8>>>, KeychainError> {
        if !NATIVE {
            return Err(KeychainError::Unavailable);
        }
        let (service, account) = (item.service.clone(), item.account.clone());
        run_with_timeout(OS_KEYCHAIN_TIMEOUT, move || {
            match keyring::Entry::new(&service, &account)
                .map_err(os_error)?
                .get_secret()
            {
                Ok(secret) => Ok(Some(Zeroizing::new(secret))),
                Err(keyring::Error::NoEntry) => Ok(None),
                Err(error) => Err(os_error(error)),
            }
        })
    }

    fn put(&self, item: &Item, secret: &[u8]) -> Result<(), KeychainError> {
        if !NATIVE {
            return Err(KeychainError::Unavailable);
        }
        let (service, account) = (item.service.clone(), item.account.clone());
        let secret = Zeroizing::new(secret.to_vec());
        run_with_timeout(OS_KEYCHAIN_TIMEOUT, move || {
            keyring::Entry::new(&service, &account)
                .map_err(os_error)?
                .set_secret(&secret)
                .map_err(os_error)
        })
    }

    fn delete(&self, item: &Item) -> Result<(), KeychainError> {
        if !NATIVE {
            return Err(KeychainError::Unavailable);
        }
        let (service, account) = (item.service.clone(), item.account.clone());
        run_with_timeout(OS_KEYCHAIN_TIMEOUT, move || {
            match keyring::Entry::new(&service, &account)
                .map_err(os_error)?
                .delete_credential()
            {
                Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                Err(error) => Err(os_error(error)),
            }
        })
    }
}

/// Another keychain, each of whose calls fails [`KeychainError::Timeout`] when it doesn't answer within `timeout`.
/// A call that runs late is left running on a thread of its own; its answer is dropped. At most `max_inflight`
/// of its threads run at once, counted for this keychain alone; a call past that fails [`KeychainError::Busy`].
pub struct TimeoutKeychain {
    inner: Arc<dyn Keychain>,
    timeout: Duration,
    inflight: Arc<AtomicUsize>,
    max_inflight: usize,
}

impl TimeoutKeychain {
    /// `inner`, each of whose calls may take at most `timeout`.
    pub fn new(inner: Arc<dyn Keychain>, timeout: Duration) -> Self {
        TimeoutKeychain::with_max_inflight(inner, timeout, MAX_INFLIGHT_KEYCHAIN_THREADS)
    }

    /// [`TimeoutKeychain::new`], with at most `max_inflight` threads running at once.
    pub fn with_max_inflight(
        inner: Arc<dyn Keychain>,
        timeout: Duration,
        max_inflight: usize,
    ) -> Self {
        TimeoutKeychain {
            inner,
            timeout,
            inflight: Arc::new(AtomicUsize::new(0)),
            max_inflight,
        }
    }

    /// How many of this keychain's threads are still running.
    pub fn inflight(&self) -> usize {
        self.inflight.load(Ordering::Acquire)
    }

    fn run<T: Send + 'static>(
        &self,
        op: impl FnOnce() -> Result<T, KeychainError> + Send + 'static,
    ) -> Result<T, KeychainError> {
        run_bounded(
            ThreadCount::Own(Arc::clone(&self.inflight)),
            self.max_inflight,
            self.timeout,
            op,
        )
    }
}

impl fmt::Debug for TimeoutKeychain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TimeoutKeychain")
            .field("timeout", &self.timeout)
            .field("max_inflight", &self.max_inflight)
            .finish_non_exhaustive()
    }
}

impl Keychain for TimeoutKeychain {
    fn get(&self, item: &Item) -> Result<Option<Zeroizing<Vec<u8>>>, KeychainError> {
        let (inner, item) = (Arc::clone(&self.inner), item.clone());
        self.run(move || inner.get(&item))
    }

    fn put(&self, item: &Item, secret: &[u8]) -> Result<(), KeychainError> {
        let (inner, item, secret) = (
            Arc::clone(&self.inner),
            item.clone(),
            Zeroizing::new(secret.to_vec()),
        );
        self.run(move || inner.put(&item, &secret))
    }

    fn delete(&self, item: &Item) -> Result<(), KeychainError> {
        let (inner, item) = (Arc::clone(&self.inner), item.clone());
        self.run(move || inner.delete(&item))
    }
}

/// Another keychain that must keep what it's given: for a home configured to keep its secrets in the OS keychain and
/// nowhere else. A put the keychain can't take because none answers fails [`KeychainError::Refused`], not
/// [`KeychainError::Unavailable`], so a new home's seal is never made in a file in its place. Reads and deletes pass through as they are.
pub struct RequiredKeychain {
    inner: Arc<dyn Keychain>,
}

impl RequiredKeychain {
    /// `inner`, required to keep what it's given.
    pub fn new(inner: Arc<dyn Keychain>) -> Self {
        RequiredKeychain { inner }
    }
}

impl fmt::Debug for RequiredKeychain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequiredKeychain").finish_non_exhaustive()
    }
}

impl Keychain for RequiredKeychain {
    fn get(&self, item: &Item) -> Result<Option<Zeroizing<Vec<u8>>>, KeychainError> {
        self.inner.get(item)
    }

    fn put(&self, item: &Item, secret: &[u8]) -> Result<(), KeychainError> {
        match self.inner.put(item, secret) {
            Err(KeychainError::Unavailable) => Err(KeychainError::Refused),
            other => other,
        }
    }

    fn delete(&self, item: &Item) -> Result<(), KeychainError> {
        self.inner.delete(item)
    }
}

/// A keychain that answers every call [`KeychainError::Unavailable`], as a host with none running does.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoKeychain;

impl Keychain for NoKeychain {
    fn get(&self, _item: &Item) -> Result<Option<Zeroizing<Vec<u8>>>, KeychainError> {
        Err(KeychainError::Unavailable)
    }

    fn put(&self, _item: &Item, _secret: &[u8]) -> Result<(), KeychainError> {
        Err(KeychainError::Unavailable)
    }

    fn delete(&self, _item: &Item) -> Result<(), KeychainError> {
        Err(KeychainError::Unavailable)
    }
}

/// Items in this process's memory, gone when it ends.
#[derive(Default)]
pub struct MemoryKeychain {
    items: Mutex<BTreeMap<Item, Zeroizing<Vec<u8>>>>,
}

impl MemoryKeychain {
    /// A keychain with no item.
    pub fn new() -> MemoryKeychain {
        MemoryKeychain::default()
    }

    /// The items it holds, by reference, and never their secrets.
    pub fn items(&self) -> Vec<Item> {
        self.held().keys().cloned().collect()
    }

    fn held(&self) -> std::sync::MutexGuard<'_, BTreeMap<Item, Zeroizing<Vec<u8>>>> {
        self.items
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl fmt::Debug for MemoryKeychain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryKeychain")
            .field("items", &self.items())
            .finish()
    }
}

impl Keychain for MemoryKeychain {
    fn get(&self, item: &Item) -> Result<Option<Zeroizing<Vec<u8>>>, KeychainError> {
        Ok(self.held().get(item).cloned())
    }

    fn put(&self, item: &Item, secret: &[u8]) -> Result<(), KeychainError> {
        self.held()
            .insert(item.clone(), Zeroizing::new(secret.to_vec()));
        Ok(())
    }

    fn delete(&self, item: &Item) -> Result<(), KeychainError> {
        self.held().remove(item);
        Ok(())
    }
}
