-- Audit optimization: add eviction sort indexes on hot cache tables and drop redundant indexes.
create index if not exists mesh_mutual_cache_updated_idx on mesh_mutual_cache (updated_at, x_user_id);
create index if not exists mesh_live_mutuals_checked_idx on mesh_live_mutuals (checked_at);
drop index if exists mesh_threads_updated_idx;
drop index if exists mesh_messages_thread_idx;
