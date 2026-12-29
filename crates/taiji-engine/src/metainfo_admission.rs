//! Structural admission shared by early manifests and payload assembly.
use taiji_bt::filetree::SwarmKind;
use taiji_domain::metainfo::{Metainfo, MetainfoError};
use taiji_store::layout::Layout;

pub fn validate(meta: &Metainfo) -> Result<(), MetainfoError> {
    layouts(meta).map(|_| ())
}

pub(crate) fn layouts(meta: &Metainfo) -> Result<(Layout, Layout), MetainfoError> {
    // Belt-and-braces over the parse faces: an empty file set is not a
    // downloadable task. The v1 `files: []` form is already rejected at
    // parse (`FileTreeError::EmptyFilesList`, BEP 3); this gate also
    // covers the v2 file-tree form whose root holds only empty
    // directories (`filetree::parse` deliberately yields no entries for
    // it) — with `pieces` as an empty byte string the piece-count
    // checks below pass with 0 == 0 and the task would start complete
    // at once.
    if meta.meta.files.is_empty() {
        return Err(MetainfoError::EmptyFileSet);
    }
    let wire = meta.meta.layout()?;
    let disk = meta.disk_layout()?;
    let length = u64::from(meta.meta.piece_length);
    let v1 = wire.total().div_ceil(length);
    let v2 = meta
        .meta
        .files
        .iter()
        .map(|file| file.length.div_ceil(length))
        .fold(0, u64::saturating_add);
    if meta.meta.kind != SwarmKind::V2Only {
        crate::config::ensure_piece_budget(v1)?;
        if meta.meta.identity.v1.is_none() {
            return Err(MetainfoError::NoV1Pieces);
        }
        if meta.v1_pieces.len() as u64 != v1 {
            return Err(MetainfoError::PiecesCountMismatch {
                got: meta.v1_pieces.len(),
                expected: v1 as usize,
            });
        }
    }
    if meta.meta.kind != SwarmKind::V1Only {
        crate::config::ensure_piece_budget(v2)?;
        if meta.meta.identity.v2.is_none() {
            return Err(MetainfoError::NoV2Identity);
        }
    }
    if meta.meta.kind == SwarmKind::Hybrid && v1 != v2 {
        return Err(MetainfoError::FacePieceCountMismatch {
            v1: v1 as usize,
            v2: v2 as usize,
        });
    }
    if meta.meta.kind == SwarmKind::Hybrid {
        for file in &meta.meta.files {
            if file.length > 0
                && !file
                    .v1_offset
                    .is_some_and(|offset| offset.is_multiple_of(length))
            {
                return Err(MetainfoError::MisalignedHybridLayout {
                    index: file.v1_offset.unwrap_or(0),
                });
            }
        }
    }
    Ok((wire, disk))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn early_admission_rejects_a_hash_count_that_cannot_cover_the_file() {
        let bytes=b"d4:infod6:lengthi32768e4:name1:x12:piece lengthi16384e6:pieces20:aaaaaaaaaaaaaaaaaaaaee";
        let meta = Metainfo::parse(bytes).unwrap_or_else(|e| panic!("{e}"));
        assert!(matches!(
            validate(&meta),
            Err(MetainfoError::PiecesCountMismatch {
                got: 1,
                expected: 2
            })
        ));
    }

    /// A metainfo whose parsed file set is empty is refused at admission.
    /// Two faces produce it: a v1 info dict with `files: []` +
    /// `pieces: ""` (aria2 issue #2379; the parse face rejects it since
    /// the `EmptyFilesList` gate — this byte-level form pins the full
    /// intake chain) and a v2 file tree whose root holds only empty
    /// directories (`filetree::parse` deliberately yields no entries —
    /// the `empty_dir_produces_no_entry` parser test stays as it is; the
    /// rejection belongs to admission). The old face passed both with
    /// `0 == 0` piece counts and started a zero-file, zero-piece task
    /// that was complete at once.
    #[test]
    fn admission_rejects_a_file_set_with_no_files() {
        // v1 face: `files: []` + `pieces: ""` (the reproduced #2379
        // input; parse rejects first — the intake chain never yields a
        // task).
        let v1_bytes = b"d4:infod5:filesle12:piece lengthi16384e6:pieces0:ee";
        assert!(matches!(
            Metainfo::parse(v1_bytes),
            Err(MetainfoError::Structure(
                taiji_bt::filetree::FileTreeError::EmptyFilesList
            ))
        ));

        // v2 face: a file tree whose root holds only an empty directory.
        // Keys byte-sorted ("file tree" < "meta version" < "piece
        // length"; top level "info" < "piece layers") per strict decode.
        let dict = |pairs: Vec<(Vec<u8>, taiji_bt::bencode::Value)>| {
            let mut v = pairs;
            v.sort_by(|a, b| a.0.cmp(&b.0));
            taiji_bt::bencode::Value::Dict(v)
        };
        let top = dict(vec![
            (b"info".to_vec(), {
                let tree = dict(vec![(b"dir".to_vec(), dict(vec![]))]);
                dict(vec![
                    (b"file tree".to_vec(), tree),
                    (b"meta version".to_vec(), taiji_bt::bencode::Value::Int(2)),
                    (
                        b"piece length".to_vec(),
                        taiji_bt::bencode::Value::Int(16384),
                    ),
                ])
            }),
            (b"piece layers".to_vec(), dict(vec![])),
        ]);
        let bytes = taiji_bt::bencode::encode(&top).unwrap_or_else(|e| panic!("encode: {e}"));
        let meta = Metainfo::parse(&bytes).unwrap_or_else(|e| panic!("parse: {e}"));
        assert!(
            matches!(validate(&meta), Err(MetainfoError::EmptyFileSet)),
            "a v2 tree with only empty directories must be refused at admission"
        );
    }
}
