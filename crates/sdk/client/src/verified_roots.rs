use crate::db_proof::VerifiedDatabaseRoots;
use pir_sdk::{DatabaseCatalog, DatabaseInfo, PirError, PirResult};
use std::collections::HashMap;

/// Session-local roots installed explicitly by the caller after verification.
/// Queries on a database with an installed root check its Merkle tree-tops
/// against that root.
#[derive(Clone, Debug, Default)]
pub(crate) struct VerifiedRootState {
    roots: HashMap<u8, VerifiedDatabaseRoots>,
    bound_catalog: Option<Vec<CatalogIdentity>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CatalogIdentity {
    db_id: u8,
    kind: String,
    height: u32,
    index_bins: u32,
    chunk_bins: u32,
    index_k: u8,
    chunk_k: u8,
    tag_seed: u64,
    dpf_n_index: u8,
    dpf_n_chunk: u8,
    has_bucket_merkle: bool,
    index_master_seed: u64,
    chunk_master_seed: u64,
    anchor_kind: u8,
    anchor_bytes: Vec<u8>,
    schema_version: u8,
}

impl VerifiedRootState {
    pub(crate) fn get(&self, db_id: u8) -> Option<&VerifiedDatabaseRoots> {
        self.roots.get(&db_id)
    }

    pub(crate) fn clear(&mut self) {
        self.roots.clear();
        self.bound_catalog = None;
    }

    pub(crate) fn install(
        &mut self,
        catalog: &DatabaseCatalog,
        roots: VerifiedDatabaseRoots,
    ) -> PirResult<()> {
        let db = catalog
            .get(roots.db_id)
            .ok_or(PirError::DatabaseNotFound(roots.db_id))?;
        ensure_roots_match_catalog(db, &roots)?;
        self.bound_catalog = Some(catalog_identity(catalog));
        self.roots.insert(roots.db_id, roots);
        Ok(())
    }

    /// Drop roots whose catalog identity rotated while keeping unaffected DBs.
    pub(crate) fn reconcile_catalog(&mut self, catalog: &DatabaseCatalog) {
        let identity = catalog_identity(catalog);
        if self
            .bound_catalog
            .as_ref()
            .is_some_and(|old| old != &identity)
        {
            self.clear();
            return;
        }
        self.roots.retain(|db_id, roots| {
            catalog
                .get(*db_id)
                .is_some_and(|db| ensure_roots_match_catalog(db, roots).is_ok())
        });
        if !self.roots.is_empty() {
            self.bound_catalog = Some(identity);
        }
    }
}

fn catalog_identity(catalog: &DatabaseCatalog) -> Vec<CatalogIdentity> {
    catalog
        .databases
        .iter()
        .map(|db| CatalogIdentity {
            db_id: db.db_id,
            kind: format!("{:?}", db.kind),
            height: db.height,
            index_bins: db.index_bins,
            chunk_bins: db.chunk_bins,
            index_k: db.index_k,
            chunk_k: db.chunk_k,
            tag_seed: db.tag_seed,
            dpf_n_index: db.dpf_n_index,
            dpf_n_chunk: db.dpf_n_chunk,
            has_bucket_merkle: db.has_bucket_merkle,
            index_master_seed: db.index_master_seed,
            chunk_master_seed: db.chunk_master_seed,
            anchor_kind: db.anchor_kind,
            anchor_bytes: db.anchor_bytes.clone(),
            schema_version: db.schema_version(),
        })
        .collect()
}

fn ensure_roots_match_catalog(db: &DatabaseInfo, roots: &VerifiedDatabaseRoots) -> PirResult<()> {
    if roots.height != db.height || roots.from_height != db.base_height() {
        return Err(PirError::VerificationFailed(format!(
            "verified roots do not match current catalog for db_id {}: roots {}..{}, catalog {}..{}",
            db.db_id,
            roots.from_height,
            roots.height,
            db.base_height(),
            db.height
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
