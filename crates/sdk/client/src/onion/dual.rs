use super::*;

#[async_trait]
impl DualSchemaPirClient for OnionClient {
    async fn sync_keys(
        &mut self,
        script_keys: &[ScriptKey],
        last_height: Option<u32>,
    ) -> PirResult<SyncResult> {
        require_fresh_sync(last_height)?;
        if !self.is_connected() {
            self.connect().await?;
        }
        let catalog = match &self.catalog {
            Some(catalog) => catalog.clone(),
            None => self.fetch_catalog().await?,
        };
        let plan = compute_sync_plan_for_schema(&catalog, batch_schema(script_keys)?, last_height)?;
        self.sync_keys_with_plan(script_keys, &plan, None).await
    }

    async fn sync_keys_with_plan(
        &mut self,
        script_keys: &[ScriptKey],
        plan: &SyncPlan,
        cached_results: Option<&[Option<QueryResult>]>,
    ) -> PirResult<SyncResult> {
        require_sync_base(plan, script_keys.len(), cached_results)?;
        if plan.is_empty() {
            return Ok(SyncResult {
                results: cached_results
                    .map(|r| r.to_vec())
                    .unwrap_or_else(|| vec![None; script_keys.len()]),
                synced_height: plan.target_height,
                was_fresh_sync: false,
            });
        }

        let catalog = self
            .catalog
            .clone()
            .ok_or_else(|| PirError::InvalidState("no catalog".into()))?;
        let mut merged: Vec<Option<QueryResult>> = cached_results
            .map(|r| r.to_vec())
            .unwrap_or_else(|| vec![None; script_keys.len()]);

        validate_sync_plan(&catalog, plan, script_keys)?;
        for step in &plan.steps {
            self.preflight_trusted_tree_tops(step.db_id).await?;
        }

        for (step_idx, step) in plan.steps.iter().enumerate() {
            log::info!(
                "[{}/{}] OnionPIR querying {} (db_id={}, height={})",
                step_idx + 1,
                plan.steps.len(),
                step.name,
                step.db_id,
                step.tip_height
            );
            let db_info = catalog
                .get(step.db_id)
                .ok_or(PirError::DatabaseNotFound(step.db_id))?
                .clone();
            let step_results = self.execute_step_keys(script_keys, step, &db_info).await?;
            if step.is_full() {
                merged = step_results;
            } else {
                merged = merge_delta_batch(&merged, &step_results)?;
            }
        }
        Ok(SyncResult {
            results: merged,
            synced_height: plan.target_height,
            was_fresh_sync: plan.is_fresh_sync,
        })
    }

    async fn query_keys(
        &mut self,
        script_keys: &[ScriptKey],
        db_id: u8,
    ) -> PirResult<Vec<Option<QueryResult>>> {
        if !self.is_connected() {
            return Err(PirError::NotConnected);
        }
        if self.catalog.is_none() {
            return Err(PirError::InvalidState("no catalog".into()));
        }
        let db_info = self
            .catalog
            .as_ref()
            .ok_or_else(|| PirError::InvalidState("no catalog".into()))?
            .get(db_id)
            .ok_or(PirError::DatabaseNotFound(db_id))?
            .clone();
        self.preflight_trusted_tree_tops(db_id).await?;

        let started_at = self.fire_query_start(db_id, script_keys.len());
        let step = SyncStep::from_db_info(&db_info);
        let result = self.execute_step_keys(script_keys, &step, &db_info).await;
        self.fire_query_end(db_id, script_keys.len(), result.is_ok(), started_at);
        result
    }
}
