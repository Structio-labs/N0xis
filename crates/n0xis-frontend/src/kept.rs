// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! What is one for an image, made once in a session.

use std::sync::{Arc, Mutex};

/// What was made of the last image asked about. `K` says which image, and whatever else the
/// answer was made from: another key is another answer. One is kept, since a session is about
/// one image.
pub(crate) struct Kept<K, T>(Mutex<Option<(K, Arc<T>)>>);

impl<K: PartialEq, T> Kept<K, T> {
    pub(crate) const fn new() -> Self {
        Kept(Mutex::new(None))
    }

    /// The answer under `key`, made where it is not kept. A source whose bytes can change under
    /// it has no key (`None`), and is asked again each time. It is made outside the lock: two
    /// that ask at once both make it, and neither waits.
    pub(crate) fn or_make(&self, key: Option<K>, make: impl FnOnce() -> T) -> Arc<T> {
        let Some(key) = key else { return Arc::new(make()) };
        if let Ok(kept) = self.0.lock()
            && let Some((of, answer)) = kept.as_ref()
            && *of == key
        {
            return answer.clone();
        }
        let answer = Arc::new(make());
        if let Ok(mut kept) = self.0.lock() {
            *kept = Some((key, answer.clone()));
        }
        answer
    }
}

#[cfg(test)]
mod tests {
    use super::Kept;

    #[test]
    fn an_answer_is_made_once_for_its_key() {
        let kept = Kept::new();
        assert_eq!(*kept.or_make(Some(1), || "one"), "one");
        assert_eq!(*kept.or_make(Some(1), || "again"), "one");
        assert_eq!(*kept.or_make(None, || "no key"), "no key");
        assert_eq!(*kept.or_make(Some(1), || "again"), "one");
        assert_eq!(*kept.or_make(Some(2), || "two"), "two");
    }
}
