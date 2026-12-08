//! Preserve healthy siblings when a persisted task cannot be decoded. A failure
//! to enumerate identities aborts the scan: its extent cannot be determined.
use crate::error::StoreError;
use rusqlite::{Row, Rows};
use std::collections::BTreeMap;

/// Successfully decoded tasks and the GIDs whose stored data needs attention.
/// Statement or cursor errors are returned separately because they obscure membership.
#[derive(Debug)]
pub struct StartupRows<T> {
    pub rows: Vec<T>,
    pub errors: BTreeMap<String, StoreError>,
}

impl<T> StartupRows<T> {
    pub(super) fn read(
        mut cursor: Rows<'_>,
        mut decode: impl FnMut(&Row<'_>) -> Result<T, StoreError>,
    ) -> Result<Self, StoreError> {
        let mut rows = Vec::new();
        let mut errors = BTreeMap::new();
        while let Some(row) = cursor.next()? {
            match decode(row) {
                Ok(value) => rows.push(value),
                Err(error) => {
                    errors.insert(row.get(0)?, error);
                }
            }
        }
        Ok(Self { rows, errors })
    }

    pub(super) fn complete(self) -> Result<Vec<T>, StoreError> {
        match self.errors.into_values().next() {
            Some(error) => Err(error),
            None => Ok(self.rows),
        }
    }
}
