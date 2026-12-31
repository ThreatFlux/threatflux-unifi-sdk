//! Telling whether a write that failed may have changed something.
//!
//! The error alone doesn't tell. A write may read first, and then nothing was
//! sent if that fails. And a server on the way can answer for the controller,
//! with an error code of its own.

use std::cell::Cell;

tokio::task_local! {
    static MAY_HAVE_CHANGED: Cell<bool>;
}

/// Run a write. Also returns whether the controller made or may have made a
/// change for it: a request that can change something was sent, and the
/// controller didn't refuse it. Only without one may the write be sent again. A
/// watch around this one learns of the change too.
pub fn watch<R: Send>(
    write: impl Future<Output = R> + Send,
) -> impl Future<Output = (R, bool)> + Send {
    // Boxed, because the futures of a sync are large already.
    let write = Box::pin(write);
    async move {
        let watched = async move { (write.await, MAY_HAVE_CHANGED.with(Cell::get)) };
        let (result, may_have_changed) = MAY_HAVE_CHANGED.scope(Cell::new(false), watched).await;
        if may_have_changed {
            note_change();
        }
        (result, may_have_changed)
    }
}

/// Note that the controller may have made a change, for a [`watch`] if there is
/// one.
pub fn note_change() {
    // Outside of a watch, nobody asks.
    let _ = MAY_HAVE_CHANGED.try_with(|changed| changed.set(true));
}
