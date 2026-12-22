//! Runtime scheduling is orthogonal to persisted task state. A task
//! can hold a check slot while paused for subsequent downloads.

/// The resource pool governing this task's next or current phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TaskPool {
    Download = 10,
    Check = 20,
    Seed = 30,
    Synthesis = 40,
}

/// Scheduler-owned state, sampled together with each status view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaskScheduling {
    pub pool: TaskPool,
    /// In the pool's FIFO, as opposed to consuming a slot.
    pub waiting: bool,
    /// User's pause intent or a startup hold. An ongoing check can
    /// continue while its subsequent download remains paused.
    pub paused: bool,
    /// Checked pieces count both successful and unsuccessful hashes.
    pub checked_pieces: Option<u64>,
    pub total_pieces: Option<u64>,
}

impl TaskScheduling {
    pub(super) fn new(pool: TaskPool, waiting: bool, paused: bool) -> Self {
        Self {
            pool,
            waiting,
            paused,
            checked_pieces: None,
            total_pieces: None,
        }
    }
}

/// Pagination interval (direct translation of aria2 getPaginationRange,
/// RpcMethodImpl.h): num<=0 -> empty; negative offset counts from the
/// tail (tempoffset = offset + size; offset then moves back num-1,
/// clamped to 0 with num shrunk); a positive offset past the end ->
/// empty. Returns the half-open interval (start, end).
/// Security fix: all arithmetic is saturating — offset/num are remote
/// i64 inputs; `offset + num` used to wrap negative at num=i64::MAX,
/// panicking on the `views[start..0]` slice (release wrap / debug
/// overflow panic — a remote DoS).
pub fn pagination_range(offset: i64, num: i64, size: i64) -> Option<(usize, usize)> {
    if num <= 0 {
        return None;
    }
    let mut offset = offset;
    let mut num = num;
    let size = size.max(0);
    if offset < 0 {
        let tempoffset = offset.saturating_add(size);
        if tempoffset < 0 {
            return None;
        }
        offset = tempoffset.saturating_sub(num - 1);
        if offset < 0 {
            offset = 0;
            num = tempoffset.saturating_add(1);
        }
    } else if size <= offset {
        return None;
    }
    let last = offset.saturating_add(num).min(size);
    Some((offset.max(0) as usize, last.max(0) as usize))
}

/// Page before building potentially large file views. The negative
/// offset form returns newest first.
pub(super) fn page<T, U>(
    items: impl Iterator<Item = T>,
    len: usize,
    offset: i64,
    num: u32,
    project: impl FnMut(T) -> U,
) -> Vec<U> {
    let (start, end) = pagination_range(offset, i64::from(num), len as i64).unwrap_or_default();
    let mut views: Vec<U> = items.skip(start).take(end - start).map(project).collect();
    if offset < 0 {
        views.reverse();
    }
    views
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_pool_discriminants() {
        assert_eq!(TaskPool::Download as u8, 10);
        assert_eq!(TaskPool::Check as u8, 20);
        assert_eq!(TaskPool::Seed as u8, 30);
        assert_eq!(TaskPool::Synthesis as u8, 40);
    }

    #[test]
    fn only_build_requested_views() {
        assert_eq!(
            page(0..1024, 1024, 1000, 1000, |i| {
                assert!(i >= 1000);
                i
            })
            .len(),
            24
        );
        assert_eq!(page(0..5, 5, -3, 2, |i| i), [2, 1]);
        assert!(page(0..5, 5, i64::MIN, u32::MAX, |i| i).is_empty());
        assert!(page(0..5, 5, 0, 0, |i| i).is_empty());
    }
}
