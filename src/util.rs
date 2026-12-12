use std::sync::{Mutex, MutexGuard};

/// Lock a mutex, recovering the inner value if a previous holder panicked.
///
/// None of the mutexes in this proxy protect invariants that could be left in
/// an unsound state by a panic (they are plain caches/counters), so recovering
/// is preferable to taking the whole process down.
#[inline]
pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
