//! Per-value layer provenance (LANG-F-014).
//!
//! The evaluated `Value` is layer-flattened by design: profile overlays and
//! patches are merged into one tree (highest priority wins; a profile type
//! change is not a warning under L-P09), and the JSON wire form carries no
//! record of which layer wrote a value. That is correct for the wire - a
//! receiver must not have to
//! re-implement merges - but an operator deciding how much to trust a value,
//! or a receiver auditing a peer document, needs to know whether a value came
//! from the base document, a profile, or a patch.
//!
//! This module records that provenance on demand (it costs nothing when off):
//! thread-local frames from value path to the layer that wrote it last,
//! filled while merges run and consumed by the inspection surface
//! (`inspect_path_with_layers`) or the audit trail. Merge semantics are
//! unchanged; only bookkeeping is added. Frames isolate a reentrant host
//! evaluation from the outer document, and every frame is removed on drop
//! so a caught panic cannot leave stale state (round-21 review).

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

type LayerMap = BTreeMap<String, String>;

thread_local! {
    /// Active layer frames, innermost last.
    static LAYERS: RefCell<Vec<LayerFrame>> = const { RefCell::new(Vec::new()) };
    /// Unique frame identity, so a guard removes exactly its own frame.
    static NEXT_FRAME_ID: Cell<u64> = const { Cell::new(0) };
    /// The owner a wrapper just opened and whose walk has not started yet.
    /// The walk's own scope takes it; a reentrant walk finds it empty and
    /// its records are discarded.
    static PENDING_OWNER: Cell<Option<u64>> = const { Cell::new(None) };
}

#[derive(Clone, Copy)]
enum FrameKind {
    Owner(u64),
    Scope { id: u64 },
}

struct LayerFrame {
    map: LayerMap,
    kind: FrameKind,
}

fn next_frame_id() -> u64 {
    NEXT_FRAME_ID.with(|id| {
        let value = id.get().wrapping_add(1);
        id.set(value);
        value
    })
}

fn clear_pending(id: u64) {
    PENDING_OWNER.with(|pending| {
        if pending.get() == Some(id) {
            pending.set(None);
        }
    });
}

/// A caller-owned layer recorder (inspect and the `evaluate_with_*`
/// wrappers). Dropping without [`Self::finish`] removes its frame.
pub(crate) struct LayerOwner {
    id: u64,
    finished: bool,
}

impl LayerOwner {
    /// Close the owner and return its map. Consuming, so the normal return
    /// path and the unwind path cannot both close one frame.
    pub(crate) fn finish(mut self) -> LayerMap {
        self.finished = true;
        clear_pending(self.id);
        LAYERS.with(|slot| {
            let mut frames = slot.borrow_mut();
            let index = frames
                .iter()
                .position(|frame| matches!(frame.kind, FrameKind::Owner(id) if id == self.id));
            index.map_or_else(LayerMap::new, |index| frames.remove(index).map)
        })
    }
}

impl Drop for LayerOwner {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        clear_pending(self.id);
        LAYERS.with(|slot| {
            let mut frames = slot.borrow_mut();
            if let Some(index) = frames
                .iter()
                .position(|frame| matches!(frame.kind, FrameKind::Owner(id) if id == self.id))
            {
                frames.remove(index);
            }
        });
    }
}

/// Start a caller-owned layer recorder.
pub(crate) fn begin_owner() -> LayerOwner {
    let id = next_frame_id();
    LAYERS.with(|slot| {
        slot.borrow_mut().push(LayerFrame {
            map: LayerMap::new(),
            kind: FrameKind::Owner(id),
        });
    });
    PENDING_OWNER.with(|pending| pending.set(Some(id)));
    LayerOwner {
        id,
        finished: false,
    }
}

/// One evaluation's layer scope. Dropping closes it on every exit path.
pub(crate) struct LayerScope {
    id: u64,
    merge_into: Option<u64>,
}

impl Drop for LayerScope {
    fn drop(&mut self) {
        finish_scope(self.id, self.merge_into);
    }
}

fn finish_scope(id: u64, merge_into: Option<u64>) {
    LAYERS.with(|slot| {
        let mut frames = slot.borrow_mut();
        let Some(index) = frames.iter().position(
            |frame| matches!(frame.kind, FrameKind::Scope { id: frame_id, .. } if frame_id == id),
        ) else {
            return;
        };
        let popped = frames.remove(index);
        let Some(owner_id) = merge_into else {
            return;
        };
        if let Some(owner) = frames
            .iter_mut()
            .find(|frame| matches!(frame.kind, FrameKind::Owner(id) if id == owner_id))
        {
            owner.map.extend(popped.map);
        }
    });
}

/// Start one evaluation's layer scope. Only the scope that takes a pending
/// owner token merges into that owner; a reentrant scope is discarded.
pub(crate) fn begin_scope() -> LayerScope {
    let id = next_frame_id();
    let merge_into = PENDING_OWNER.with(|pending| pending.take());
    LAYERS.with(|slot| {
        slot.borrow_mut().push(LayerFrame {
            map: LayerMap::new(),
            kind: FrameKind::Scope { id },
        });
    });
    LayerScope { id, merge_into }
}

/// True while a layer recorder is active; merge sites check this before
/// building any path string, so the off case costs one thread-local read.
pub(crate) fn is_active() -> bool {
    LAYERS.with(|slot| !slot.borrow().is_empty())
}

/// Number of live layer frames. Test-only observation of the unwind
/// guarantee; hosts never need this.
#[cfg(test)]
pub(crate) fn frame_depth() -> usize {
    LAYERS.with(|slot| slot.borrow().len())
}

/// Record that `layer` wrote the value at `path` (last writer wins).
/// Largest layer map kept in memory; beyond this further layer records
/// are dropped (the merge provenance map reports its own truncation).
const MAX_LAYER_PATHS: usize = 65_536;
/// Longest path or layer text retained (hostile keys are bounded).
const MAX_LAYER_TEXT: usize = 4_096;

fn bounded(text: &str) -> String {
    if text.len() <= MAX_LAYER_TEXT {
        return text.to_string();
    }
    let mut cut = MAX_LAYER_TEXT;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    text[..cut].to_string()
}

pub(crate) fn record(path: &str, layer: &str) {
    LAYERS.with(|slot| {
        let mut frames = slot.borrow_mut();
        let Some(frame) = frames.last_mut() else {
            return;
        };
        if frame.map.len() >= MAX_LAYER_PATHS && !frame.map.contains_key(path) {
            return;
        }
        frame.map.insert(bounded(path), bounded(layer));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reentrant_scope_is_discarded() {
        let owner = begin_owner();
        let walk = begin_scope();
        record("outer", "profile:outer");
        {
            let _inner = begin_scope();
            record("inner", "profile:inner");
        }
        drop(walk);
        let map = owner.finish();
        assert_eq!(map.get("outer").map(String::as_str), Some("profile:outer"));
        assert!(!map.contains_key("inner"));
        assert_eq!(frame_depth(), 0);
    }

    #[test]
    fn a_caught_panic_removes_layer_frames() {
        let caught = std::panic::catch_unwind(|| {
            let _owner = begin_owner();
            let _walk = begin_scope();
            record("x", "profile:p");
            panic!("boom");
        });
        assert!(caught.is_err());
        assert_eq!(frame_depth(), 0, "a caught panic left a layer frame");
    }
}
