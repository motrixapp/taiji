//! Positional insertion rewrites the affected waiting suffix in the admission
//! transaction. An ordinary append only needs the new task's monotonic key.
use super::{Gid, Job, SessionActor};

impl SessionActor {
    pub(super) fn admission_suffix(&mut self, position: Option<usize>) -> Vec<(String, i64)> {
        let Some(index) = position else {
            return vec![];
        };
        self.queue
            .reserved_snapshot()
            .into_iter()
            .skip(index)
            .map(|entry| (entry.gid.to_string(), self.row_seq()))
            .collect()
    }

    pub(super) fn accept_admission_order(&mut self, order: &[(String, i64)]) {
        for (key, pos) in order {
            if let Some((row, _)) = self.rows.get_mut(key) {
                row.queue_pos = *pos;
            }
            if let Ok(raw) = u64::from_str_radix(key, 16)
                && let Some(Job::Http(job)) = self.jobs.get_mut(&Gid::from_u64(raw))
            {
                if let Some(row) = &mut job.restore {
                    row.queue_pos = *pos;
                }
                if let Some(mirror) = &job.mirror {
                    crate::lock(mirror).queue_pos = *pos;
                }
            }
        }
    }
}
