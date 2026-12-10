use super::*;

#[async_trait]
impl DualSchemaPirClient for HarmonyClient {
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
        self.run_sync_plan_keys(script_keys, &plan, None, &NoProgress)
            .await
    }

    async fn sync_keys_with_plan(
        &mut self,
        script_keys: &[ScriptKey],
        plan: &SyncPlan,
        cached_results: Option<&[Option<QueryResult>]>,
    ) -> PirResult<SyncResult> {
        self.run_sync_plan_keys(script_keys, plan, cached_results, &NoProgress)
            .await
    }

    async fn query_keys(
        &mut self,
        script_keys: &[ScriptKey],
        db_id: u8,
    ) -> PirResult<Vec<Option<QueryResult>>> {
        if !self.is_connected() {
            return Err(PirError::NotConnected);
        }
        let db_info = self
            .catalog
            .as_ref()
            .ok_or_else(|| PirError::InvalidState("no catalog".into()))?
            .get(db_id)
            .ok_or(PirError::DatabaseNotFound(db_id))?
            .clone();
        self.preflight_bucket_tree_tops(&db_info).await?;

        let started_at = self.fire_query_start(db_id, script_keys.len());
        let step = SyncStep::from_db_info(&db_info);
        let result = self.execute_step_keys(script_keys, &step, &db_info).await;
        self.fire_query_end(db_id, script_keys.len(), result.is_ok(), started_at);
        result
    }
}
