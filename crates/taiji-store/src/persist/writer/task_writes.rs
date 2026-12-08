//! Order removal against pending writes on the SQLite writer. A driver and
//! each queued row write hold its task's scope alive. Dropping the last owner
//! frees the entry, so a long-lived session keeps no history of removed GIDs.
use std::collections::HashMap;
use std::sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicBool, Ordering},
};
use tokio::sync::mpsc;

use super::job::PersistJob;

type Registry = Mutex<HashMap<String, Weak<TaskWrites>>>;

pub(super) struct TaskWrites {
    gid: String,
    retired: AtomicBool,
    registry: Weak<Registry>,
}

impl TaskWrites {
    pub(super) fn retired(&self) -> bool {
        self.retired.load(Ordering::Relaxed)
    }
    pub(super) fn revoke(&self) {
        self.retired.store(true, Ordering::Relaxed);
    }
}

impl Drop for TaskWrites {
    fn drop(&mut self) {
        if let Some(registry) = self.registry.upgrade() {
            let mut entries = crate::lock(&registry);
            if entries
                .get(&self.gid)
                .is_some_and(|entry| std::ptr::eq(entry.as_ptr(), self))
            {
                entries.remove(&self.gid);
            }
        }
    }
}

pub(super) struct Request {
    pub job: PersistJob,
    pub task: Option<Arc<TaskWrites>>,
}

#[derive(Clone)]
pub(super) struct Sender {
    tx: mpsc::Sender<Request>,
    registry: Arc<Registry>,
    task: Option<Arc<TaskWrites>>,
}

impl Sender {
    pub(super) fn new(tx: mpsc::Sender<Request>) -> Self {
        Self {
            tx,
            registry: Arc::default(),
            task: None,
        }
    }

    pub(super) fn for_task(&self, gid: &str) -> Self {
        let task = Arc::new(TaskWrites {
            gid: gid.into(),
            retired: AtomicBool::new(false),
            registry: Arc::downgrade(&self.registry),
        });
        // A new activation supersedes callbacks from the last one, even
        // when a pause/resume reused the same GID. Drop the old Arc outside
        // the registry lock because its destructor also uses that lock.
        let mut entries = crate::lock(&self.registry);
        let previous = entries
            .insert(gid.into(), Arc::downgrade(&task))
            .and_then(|weak| weak.upgrade());
        if let Some(old) = &previous {
            old.revoke();
        }
        drop(entries);
        Self {
            task: Some(task),
            ..self.clone()
        }
    }

    pub(super) fn scope(&self, gid: &str) -> Option<Arc<TaskWrites>> {
        match &self.task {
            Some(task) if task.gid == gid => Some(Arc::clone(task)),
            _ => crate::lock(&self.registry).get(gid).and_then(Weak::upgrade),
        }
    }

    pub(super) fn send(
        &self,
        job: PersistJob,
    ) -> impl Future<Output = Result<(), crate::error::StoreError>> + '_ {
        // These are the writes that can recreate a task or its independent
        // cookies. Progress, file and media-track rows have foreign keys.
        let gid = match &job {
            PersistJob::UpsertTorrent { row, .. }
            | PersistJob::InsertDownloadResult { row, .. } => Some(&row.gid),
            PersistJob::UpsertHttpTask { row, .. } => Some(&row.gid),
            PersistJob::UpsertMediaTask { row, .. } => Some(&row.gid),
            PersistJob::UpsertTaskCookies { gid, .. } | PersistJob::RemoveTask { gid, .. } => {
                Some(gid)
            }
            _ => None,
        };
        let task = gid.and_then(|gid| self.scope(gid));
        async move {
            let slot = self
                .tx
                .reserve()
                .await
                .map_err(|_| crate::error::StoreError::WriterClosed)?;
            slot.send(Request { job, task });
            Ok(())
        }
    }
}
