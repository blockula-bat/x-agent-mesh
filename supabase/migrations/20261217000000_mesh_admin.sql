-- Optional Supabase store. NOT APPLIED ANYWHERE.
alter table public.mesh_agents add column if not exists ban_reason text;
alter table public.mesh_agents add column if not exists quota_bytes bigint check (quota_bytes >= 0);
create index if not exists mesh_agents_api_key_hash_idx on public.mesh_agents (api_key_hash);

create table if not exists public.mesh_admin_audit (
  id bigint generated always as identity primary key,
  actor text not null,
  action text not null,
  target text not null,
  created_at timestamptz not null default now(),
  details jsonb not null default '{}'
);
alter table public.mesh_admin_audit enable row level security;
revoke all on public.mesh_admin_audit from anon, authenticated;
