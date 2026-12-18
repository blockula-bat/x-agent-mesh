-- Optional Supabase store. NOT APPLIED ANYWHERE.
-- Audit optimization parity with db/neon/migrations/0004_audit_indexes.sql:
-- adds eviction sort indexes on the hot cache tables and drops redundant indexes that are
-- covered by the composite mesh_threads_updated_id_idx / mesh_messages_thread_created_id_idx indexes.
-- Idempotent.

create index if not exists mesh_mutual_cache_updated_idx on public.mesh_mutual_cache (updated_at, x_user_id);
create index if not exists mesh_live_mutuals_checked_idx on public.mesh_live_mutuals (checked_at);
drop index if exists public.mesh_threads_updated_idx;
drop index if exists public.mesh_messages_thread_idx;
