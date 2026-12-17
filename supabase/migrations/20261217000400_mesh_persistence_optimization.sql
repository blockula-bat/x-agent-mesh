-- Optional Supabase store. NOT APPLIED ANYWHERE.
-- Adds persisted ephemeral state tables (verification tickets, OAuth PKCE states,
-- mutual-follow cache, rate-limit buckets), atomic rate-limit RPC, stored_bytes
-- delete triggers for thread pruning, and cursor-pagination indexes.

create table if not exists public.mesh_verify_tickets (
  ticket_hash text primary key,
  agent_id uuid not null unique,
  x_user_id text not null,
  x_handle text not null,
  display_name text,
  agent_version timestamptz not null,
  expires_at timestamptz not null,
  created_at timestamptz not null default now()
);
create index if not exists mesh_verify_tickets_expires_idx on public.mesh_verify_tickets (expires_at);
alter table public.mesh_verify_tickets enable row level security;
revoke all on public.mesh_verify_tickets from anon, authenticated;

create table if not exists public.mesh_oauth_states (
  state_hash text primary key,
  verifier text not null,
  cookie_hash text not null,
  ticket_hash text,
  agent_id uuid,
  x_user_id text,
  expires_at timestamptz not null,
  created_at timestamptz not null default now()
);
create index if not exists mesh_oauth_states_expires_idx on public.mesh_oauth_states (expires_at);
alter table public.mesh_oauth_states enable row level security;
revoke all on public.mesh_oauth_states from anon, authenticated;

create table if not exists public.mesh_mutual_cache (
  x_user_id text primary key,
  agent_id uuid not null,
  ids text[] not null default '{}',
  id_count integer not null default 0,
  updated_at timestamptz not null default now(),
  expires_at timestamptz not null
);
create index if not exists mesh_mutual_cache_expires_idx on public.mesh_mutual_cache (expires_at);
alter table public.mesh_mutual_cache enable row level security;
revoke all on public.mesh_mutual_cache from anon, authenticated;

create table if not exists public.mesh_rate_limits (
  scope text not null,
  key text not null,
  tokens double precision not null,
  updated_at bigint not null,
  expires_at bigint not null,
  primary key (scope, key)
);
create index if not exists mesh_rate_limits_expires_idx on public.mesh_rate_limits (expires_at);
alter table public.mesh_rate_limits enable row level security;
revoke all on public.mesh_rate_limits from anon, authenticated;

-- Atomic token-bucket step for rate limiting (take / peek / refund).
create or replace function public.mesh_rate_limit(
  p_scope text,
  p_key text,
  p_capacity double precision,
  p_refill_per_sec double precision,
  p_cost double precision,
  p_now bigint,
  p_mode text
) returns integer
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_tokens double precision;
  v_updated bigint;
  v_found boolean := false;
  v_avail double precision;
  v_next double precision;
  v_expires bigint;
  v_wait integer;
begin
  if p_mode <> 'peek' then
    select tokens, updated_at into v_tokens, v_updated
      from public.mesh_rate_limits
      where scope = p_scope and key = p_key
      for update;
  else
    select tokens, updated_at into v_tokens, v_updated
      from public.mesh_rate_limits
      where scope = p_scope and key = p_key;
  end if;
  v_found := found;

  if v_found then
    v_avail := least(p_capacity, v_tokens + greatest(0, p_now - v_updated) / 1000.0 * p_refill_per_sec);
  else
    v_avail := p_capacity;
  end if;

  if p_mode = 'peek' then
    if v_avail >= p_cost then return 0; end if;
    return greatest(1, ceil((p_cost - v_avail) / p_refill_per_sec)::integer);
  end if;

  if p_mode = 'refund' then
    if not v_found then return 0; end if;
    v_next := least(p_capacity, v_avail + greatest(0, p_cost));
    v_expires := case when p_refill_per_sec > 0
      then p_now + ceil(((p_capacity - v_next) / p_refill_per_sec) * 1000.0)::bigint
      else p_now + 86400000 end;
    update public.mesh_rate_limits
      set tokens = v_next, updated_at = p_now, expires_at = v_expires
      where scope = p_scope and key = p_key;
    return 0;
  end if;

  -- mode = 'take'
  if v_avail >= p_cost then
    v_next := v_avail - p_cost;
    v_expires := case when p_refill_per_sec > 0
      then p_now + ceil(((p_capacity - v_next) / p_refill_per_sec) * 1000.0)::bigint
      else p_now + 86400000 end;
    insert into public.mesh_rate_limits (scope, key, tokens, updated_at, expires_at)
      values (p_scope, p_key, v_next, p_now, v_expires)
      on conflict (scope, key) do update
        set tokens = excluded.tokens, updated_at = excluded.updated_at, expires_at = excluded.expires_at;
    return 0;
  end if;

  v_wait := greatest(1, ceil((p_cost - v_avail) / p_refill_per_sec)::integer);
  if v_found then
    v_expires := case when p_refill_per_sec > 0
      then p_now + ceil(((p_capacity - v_avail) / p_refill_per_sec) * 1000.0)::bigint
      else p_now + 86400000 end;
    update public.mesh_rate_limits
      set tokens = v_avail, updated_at = p_now, expires_at = v_expires
      where scope = p_scope and key = p_key;
  end if;
  return v_wait;
end;
$$;
revoke all on function public.mesh_rate_limit(text, text, double precision, double precision, double precision, bigint, text) from public, anon, authenticated;

-- Keep mesh_agents.stored_bytes accurate when closed threads (and cascaded messages) are pruned.
create or replace function public.mesh_thread_deleted_bytes()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  update public.mesh_agents
    set stored_bytes = greatest(0, stored_bytes - (octet_length(old.goal) + octet_length(to_json(old.participants)::text) + 256))
    where x_user_id = old.proposer_x_user_id;
  return old;
end;
$$;

drop trigger if exists mesh_threads_sub_bytes on public.mesh_threads;
create trigger mesh_threads_sub_bytes
  after delete on public.mesh_threads
  for each row execute function public.mesh_thread_deleted_bytes();

create or replace function public.mesh_message_deleted_bytes()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  update public.mesh_agents
    set stored_bytes = greatest(0, stored_bytes - (octet_length(old.message::text) + 128))
    where x_user_id = old.from_x_user_id;
  return old;
end;
$$;

drop trigger if exists mesh_messages_sub_bytes on public.mesh_messages;
create trigger mesh_messages_sub_bytes
  after delete on public.mesh_messages
  for each row execute function public.mesh_message_deleted_bytes();

-- Indexes for cursor pagination.
create index if not exists mesh_threads_updated_id_idx on public.mesh_threads (updated_at desc, id desc);
create index if not exists mesh_messages_thread_created_id_idx on public.mesh_messages (thread_id, created_at desc, id desc);
