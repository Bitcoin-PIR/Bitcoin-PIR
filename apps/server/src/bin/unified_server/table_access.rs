use runtime::table::MappedSubTable;

/// Narrow read interface for BitcoinPIR cuckoo-table rows.
///
/// The mmap implementation below preserves the current behavior exactly. The
/// shape is intentionally smaller than `MappedSubTable` so an ORAM-backed table
/// can serve the same `group_id + index` requests without exposing full group
/// slices. HarmonyPIR is the caller: its query protocol sends explicit bin
/// indices.
pub(crate) trait CuckooTableAccess: Sync {
    fn bins_per_table(&self) -> usize;
    fn entry_size(&self) -> usize;
    fn group_exists(&self, group_id: usize) -> bool;
    fn append_entry(&self, group_id: usize, idx: usize, dst: &mut Vec<u8>) -> Result<(), String>;

    fn append_entries(
        &self,
        group_id: usize,
        indices: &[u32],
        zero_fill_oob: bool,
        dst: &mut Vec<u8>,
    ) -> Result<(), String> {
        for &idx in indices {
            let idx_usize = idx as usize;
            if idx_usize < self.bins_per_table() {
                self.append_entry(group_id, idx_usize, dst)?;
            } else if zero_fill_oob {
                dst.extend(std::iter::repeat_n(0u8, self.entry_size()));
            } else {
                return Err(format!("index {} out of range", idx));
            }
        }
        Ok(())
    }

    fn finish_request(&self) -> Result<(), String> {
        Ok(())
    }

    fn abort_request(&self, _reason: &str) {}
}

pub(crate) struct MmapCuckooTable<'a> {
    pub(crate) sub_table: &'a MappedSubTable,
    pub(crate) entry_size: usize,
}

impl<'a> MmapCuckooTable<'a> {
    pub(crate) const fn new(sub_table: &'a MappedSubTable, entry_size: usize) -> Self {
        Self {
            sub_table,
            entry_size,
        }
    }
}

impl CuckooTableAccess for MmapCuckooTable<'_> {
    fn bins_per_table(&self) -> usize {
        self.sub_table.bins_per_table
    }

    fn entry_size(&self) -> usize {
        self.entry_size
    }

    fn group_exists(&self, group_id: usize) -> bool {
        self.sub_table.try_group_bytes(group_id).is_some()
    }

    fn append_entry(&self, group_id: usize, idx: usize, dst: &mut Vec<u8>) -> Result<(), String> {
        let table_bytes = self
            .sub_table
            .try_group_bytes(group_id)
            .ok_or_else(|| format!("group_id {} out of range", group_id))?;
        if idx >= self.sub_table.bins_per_table {
            return Err(format!("index {} out of range", idx));
        }
        let offset = idx * self.entry_size;
        dst.extend_from_slice(&table_bytes[offset..offset + self.entry_size]);
        Ok(())
    }
}
