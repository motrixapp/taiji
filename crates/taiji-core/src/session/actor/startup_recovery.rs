//! Prepare a bounded window of metadata in parallel. The actor still applies
//! all journals, reservations and state transitions in durable queue order.
use super::{Metainfo, PersistedTaskConfig, Rebuilt, single_tier_from_announce};
use futures::{Stream, StreamExt, stream};
use std::sync::Arc;
use taiji_store::persist::{TorrentRow, TorrentSnapshot};
use tracing::warn;

pub(super) fn parse_torrents(
    rows: Vec<TorrentSnapshot>,
) -> impl Stream<Item = (TorrentSnapshot, Option<Metainfo>)> + Unpin {
    stream::iter(rows).map(parse_one).buffered(4)
}

async fn parse_one(mut snap: TorrentSnapshot) -> (TorrentSnapshot, Option<Metainfo>) {
    let Some(bytes) = snap.row.metadata.take() else {
        return (snap, None);
    };
    // Keep the original bytes even if a blocking worker fails. The mirror
    // needs them for later saves and exports, including the magnet fallback.
    let bytes = Arc::new(bytes);
    let input = Arc::clone(&bytes);
    let result = tokio::task::spawn_blocking(move || Metainfo::parse(&input)).await;
    snap.row.metadata = Some(Arc::unwrap_or_clone(bytes));
    let gid = &snap.row.gid;
    let parsed = match result {
        Ok(Ok(meta)) => Some(meta),
        Ok(Err(e)) => {
            warn!(target: "taiji::core::session", %gid, %e, "startup metadata unparseable; falling back to metadata state");
            None
        }
        Err(e) => {
            warn!(target: "taiji::core::session", %gid, %e, "startup metadata parse join failed");
            None
        }
    };
    (snap, parsed)
}

pub(super) fn rebuild(
    row: &TorrentRow,
    cfg: &PersistedTaskConfig,
    parsed: Option<Metainfo>,
) -> Rebuilt {
    if let Some(mut meta) = parsed {
        if let Err(error) = super::output_paths::apply(&mut meta, &cfg.output_paths) {
            return Rebuilt::Unrecoverable(error.to_string());
        }
        // RPC renameFile replay: wire-path overrides on top
        // of the output mapping (identity untouched — the
        // raw BLOB and both infohashes never move).
        if let Err(error) = super::rename_file::apply_renames(&mut meta, &cfg.file_renames) {
            return Rebuilt::Unrecoverable(error.to_string());
        }
        let tiers = if cfg.tiers.is_empty() {
            single_tier_from_announce(&meta.announce)
        } else {
            cfg.tiers.clone()
        };
        return Rebuilt::Torrent(Box::new((meta, tiers)));
    }
    match &cfg.magnet_uri {
        Some(uri) => Rebuilt::Magnet(uri.clone()),
        None => Rebuilt::Unrecoverable(format!(
            "no metadata and no magnet uri (state '{}', SPEC §5.4 metadata fallback unavailable)",
            row.state
        )),
    }
}
