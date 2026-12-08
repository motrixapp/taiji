//! A media request exists before its manifest kind is known. Materializing
//! the first protocol row consumes the pending payload in that transaction.
use super::{
    HttpTaskRow, HttpTaskSnapshot, PersistHandle, PersistJob, TASK_KIND_MEDIA, TaskCookieRow,
    TorrentFileRow, TorrentRow,
};
use crate::error::StoreError;
use rusqlite::{Connection, OptionalExtension, params};
use tokio::sync::oneshot;

pub struct MediaAdmission {
    pub gid: String,
    pub request_hash: Vec<u8>,
    pub queue_pos: i64,
    pub paused: bool,
    pub pending_json: String,
}

impl PersistHandle {
    pub async fn promote_media_http(
        &self,
        row: HttpTaskRow,
    ) -> Result<HttpTaskSnapshot, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.job_tx
            .send(PersistJob::PromoteMediaHttp { row, reply })
            .await?;
        rx.await.map_err(|_| StoreError::WriterClosed)?
    }

    pub async fn admit_http(
        &self,
        row: HttpTaskRow,
        cookies: Vec<TaskCookieRow>,
        order: Vec<(String, i64)>,
    ) -> Result<(), StoreError> {
        let (reply, rx) = oneshot::channel();
        self.job_tx
            .send(PersistJob::AdmitHttp {
                order,
                row,
                cookies,
                reply,
            })
            .await?;
        rx.await.map_err(|_| StoreError::WriterClosed)?
    }
    pub async fn admit_torrent(
        &self,
        row: TorrentRow,
        files: Vec<TorrentFileRow>,
        order: Vec<(String, i64)>,
    ) -> Result<(), StoreError> {
        let (reply, rx) = oneshot::channel();
        self.job_tx
            .send(PersistJob::AdmitTorrent {
                order,
                row,
                files,
                reply,
            })
            .await?;
        rx.await.map_err(|_| StoreError::WriterClosed)?
    }

    pub async fn admit_media(
        &self,
        admission: MediaAdmission,
        cookies: Vec<TaskCookieRow>,
        order: Vec<(String, i64)>,
    ) -> Result<(), StoreError> {
        let (reply, rx) = oneshot::channel();
        self.job_tx
            .send(PersistJob::AdmitMedia {
                order,
                admission,
                cookies,
                reply,
            })
            .await?;
        rx.await.map_err(|_| StoreError::WriterClosed)?
    }
    pub async fn media_request_hash(&self, gid: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.job_tx
            .send(PersistJob::MediaRequestHash {
                gid: gid.into(),
                reply,
            })
            .await?;
        rx.await.map_err(|_| StoreError::WriterClosed)?
    }
    pub async fn load_pending_media(&self) -> Result<Vec<MediaAdmission>, StoreError> {
        self.recover_pending_media().await?.complete()
    }

    pub async fn recover_pending_media(
        &self,
    ) -> Result<super::StartupRows<MediaAdmission>, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.job_tx
            .send(PersistJob::LoadPendingMedia { reply })
            .await?;
        rx.await.map_err(|_| StoreError::WriterClosed)?
    }
    pub async fn set_queue_order(&self, order: Vec<(String, i64)>) -> Result<(), StoreError> {
        let (reply, rx) = oneshot::channel();
        self.job_tx
            .send(PersistJob::SetQueueOrder { order, reply })
            .await?;
        rx.await.map_err(|_| StoreError::WriterClosed)?
    }
}

pub(super) fn request_hash(conn: &Connection, gid: &str) -> Result<Option<Vec<u8>>, StoreError> {
    Ok(conn
        .query_row(
            "SELECT request_hash FROM media_admission WHERE gid=?1",
            [gid],
            |r| r.get(0),
        )
        .optional()?)
}

pub(super) fn admit(
    conn: &mut Connection,
    a: &MediaAdmission,
    cookies: &[TaskCookieRow],
    order: &[(String, i64)],
) -> Result<(), StoreError> {
    let tx = conn.transaction()?;
    if cookies
        .iter()
        .any(|r| r.gid != a.gid || r.task_kind != TASK_KIND_MEDIA)
    {
        return Err(StoreError::Internal(
            "media admission cookie owner mismatch".into(),
        ));
    }
    ensure_available(&tx, &a.gid)?;
    tx.execute(
        "INSERT INTO media_admission(gid, request_hash, queue_pos, paused, pending_json)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![a.gid, a.request_hash, a.queue_pos, a.paused, a.pending_json],
    )?;
    super::write_cookie::replace_cookie_rows(&tx, &a.gid, cookies)?;
    write_order(&tx, order)?;
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
pub(super) fn load_pending(conn: &Connection) -> Result<Vec<MediaAdmission>, StoreError> {
    recover_pending(conn)?.complete()
}

pub(super) fn recover_pending(
    conn: &Connection,
) -> Result<super::StartupRows<MediaAdmission>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT gid, request_hash, queue_pos, paused, pending_json FROM media_admission
         WHERE pending_json IS NOT NULL ORDER BY queue_pos, gid",
    )?;
    super::StartupRows::read(stmt.query([])?, |r| {
        Ok(MediaAdmission {
            gid: r.get(0)?,
            request_hash: r.get(1)?,
            queue_pos: r.get(2)?,
            paused: r.get(3)?,
            pending_json: r.get(4)?,
        })
    })
}

pub(super) fn ensure_available(conn: &Connection, gid: &str) -> Result<(), StoreError> {
    let used: bool = conn.query_row(
        "SELECT EXISTS(SELECT gid FROM torrent WHERE gid=?1
                       UNION ALL SELECT gid FROM http_task WHERE gid=?1
                       UNION ALL SELECT gid FROM media_task WHERE gid=?1
                       UNION ALL SELECT gid FROM media_admission WHERE gid=?1)",
        [gid],
        |r| r.get(0),
    )?;
    if used {
        return Err(StoreError::Internal("task GID already exists".into()));
    }
    Ok(())
}

pub(super) fn admit_http(
    conn: &mut Connection,
    row: &HttpTaskRow,
    cookies: &[TaskCookieRow],
    order: &[(String, i64)],
) -> Result<(), StoreError> {
    super::validate_task_state(&row.state, super::TaskFamily::Http, "http_task")?;
    if cookies
        .iter()
        .any(|c| c.gid != row.gid || c.task_kind != super::TASK_KIND_HTTP)
    {
        return Err(StoreError::Internal(
            "HTTP admission cookie owner mismatch".into(),
        ));
    }
    let tx = conn.transaction()?;
    ensure_available(&tx, &row.gid)?;
    super::write_http::write_http_row(&tx, row)?;
    super::write_cookie::replace_cookie_rows(&tx, &row.gid, cookies)?;
    write_order(&tx, order)?;
    tx.commit()?;
    Ok(())
}

pub(super) fn write_order(conn: &Connection, order: &[(String, i64)]) -> Result<(), StoreError> {
    if !order.is_empty() {
        for table in ["torrent", "http_task", "media_task", "media_admission"] {
            let mut update =
                conn.prepare(&format!("UPDATE {table} SET queue_pos=?2 WHERE gid=?1"))?;
            for (gid, pos) in order {
                update.execute(params![gid, pos])?;
            }
        }
    }
    Ok(())
}

pub(super) fn admit_torrent(
    conn: &mut Connection,
    row: &TorrentRow,
    files: &[TorrentFileRow],
    order: &[(String, i64)],
) -> Result<(), StoreError> {
    super::validate_task_state(&row.state, super::TaskFamily::Torrent, "torrent")?;
    if files.iter().any(|file| file.gid != row.gid) {
        return Err(StoreError::Internal(
            "torrent admission file owner mismatch".into(),
        ));
    }
    let tx = conn.transaction()?;
    ensure_available(&tx, &row.gid)?;
    super::write_torrent::write_torrent_row(&tx, row, Some(files))?;
    write_order(&tx, order)?;
    tx.commit()?;
    Ok(())
}

/// Resolve a media entry to its HTTP owner before spawning an HTTP driver.
/// The admission, request cookies and selected output survive either crash edge.
pub(super) fn promote_http(
    conn: &mut Connection,
    mut row: HttpTaskRow,
) -> Result<HttpTaskSnapshot, StoreError> {
    super::validate_task_state(&row.state, super::TaskFamily::Http, "http_task")?;
    let tx = conn.transaction()?;
    let rank: Option<Option<i64>> = tx
        .query_row(
            "SELECT queue_pos FROM (
             SELECT queue_pos FROM media_admission WHERE gid=?1 AND pending_json IS NOT NULL
             UNION ALL SELECT queue_pos FROM media_task WHERE gid=?1
         ) WHERE NOT EXISTS(SELECT 1 FROM http_task WHERE gid=?1)",
            [&row.gid],
            |r| r.get(0),
        )
        .optional()?;
    let Some(rank) = rank else {
        return Err(StoreError::Internal(
            "direct-link admission is no longer pending".into(),
        ));
    };
    row.queue_pos = rank.unwrap_or(row.queue_pos);
    super::write_http::write_http_row(&tx, &row)?;
    tx.execute("DELETE FROM media_task WHERE gid=?1", [&row.gid])?;
    tx.execute(
        "UPDATE task_cookie SET task_kind=?2 WHERE gid=?1",
        params![row.gid, super::TASK_KIND_HTTP],
    )?;
    let cookies = super::write_cookie::load_task_cookies(&tx, &row.gid)?;
    tx.commit()?;
    Ok(HttpTaskSnapshot { row, cookies })
}
