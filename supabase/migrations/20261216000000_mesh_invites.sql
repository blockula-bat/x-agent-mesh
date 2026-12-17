-- Single-use registration invites for the OPTIONAL Supabase store (see the note in the v0 file:
-- NOT APPLIED ANYWHERE; the default store is SQLite, which creates this table itself).
create table if not exists public.mesh_invites (
  id uuid primary key default gen_random_uuid(),
  token_hash text not null unique,
  x_user_id text, x_handle text, note text,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  used_at timestamptz, used_by_x_user_id text, revoked_at timestamptz);
alter table public.mesh_invites enable row level security;
revoke all on public.mesh_invites from anon, authenticated;
