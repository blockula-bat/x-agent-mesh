-- Optional Supabase store. NOT APPLIED ANYWHERE.
-- Preserve the original roster for history and existing storage accounting.
alter table public.mesh_threads add column if not exists declined_by text[] not null default '{}';
alter table public.mesh_threads add column if not exists left_by text[] not null default '{}';
