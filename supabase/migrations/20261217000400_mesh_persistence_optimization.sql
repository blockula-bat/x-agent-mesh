-- Optional Supabase store. NOT APPLIED ANYWHERE.
-- Adds persisted ephemeral state tables (verification tickets, OAuth PKCE states,
-- mutual-follow cache, rate-limit buckets), atomic rate-limit & storage-cap RPCs,
-- stored_bytes delete triggers for thread pruning, service_role grants, and indexes.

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
revoke all on public.mesh_verify_tickets from public, anon, authenticated;
grant select, insert, update, delete on public.mesh_verify_tickets to service_role;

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
revoke all on public.mesh_oauth_states from public, anon, authenticated;
grant select, insert, update, delete on public.mesh_oauth_states to service_role;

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
revoke all on public.mesh_mutual_cache from public, anon, authenticated;
grant select, insert, update, delete on public.mesh_mutual_cache to service_role;

create table if not exists public.mesh_rate_limits (
  scope text not null,
  key text not null,
  tokens double precision not null,
  updated_at bigint not null,
  expires_at bigint not null,
  primary key (scope, key)
);
create index if not exists mesh_rate_limits_expires_idx on public.mesh_rate_limits (expires_at);
create index if not exists mesh_rate_limits_scope_expires_idx on public.mesh_rate_limits (scope, expires_at);
alter table public.mesh_rate_limits enable row level security;
revoke all on public.mesh_rate_limits from public, anon, authenticated;
grant select, insert, update, delete on public.mesh_rate_limits to service_role;

-- Allow service_role to prune expired/used invites and old closed threads (cascades to messages).
grant delete on public.mesh_invites, public.mesh_threads, public.mesh_messages to service_role;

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
set search_path = ''
as $$
declare
  v_tokens double precision;
  v_updated bigint;
  v_found boolean := false;
  v_now bigint;
  v_avail double precision;
  v_next double precision;
  v_expires bigint;
  v_wait integer;
begin
  if p_mode not in ('peek', 'take', 'refund') then
    raise exception 'Unknown rate-limit mode';
  end if;

  if p_mode <> 'peek' then
    -- Serialize per (scope, key) even when no row exists yet, preventing cold-key races.
    perform pg_advisory_xact_lock(hashtextextended(p_scope || chr(0) || p_key, 0));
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

  v_now := case when v_found then greatest(p_now, v_updated) else p_now end;

  if v_found then
    v_avail := least(p_capacity, v_tokens + greatest(0, v_now - v_updated) / 1000.0 * greatest(0, p_refill_per_sec));
  else
    v_avail := p_capacity;
  end if;

  if p_mode = 'peek' then
    if v_avail >= p_cost then return 0; end if;
    return case when p_refill_per_sec > 0
      then least(2147483647, greatest(1, ceil((p_cost - v_avail) / p_refill_per_sec)))::integer
      else 86400 end;
  end if;

  if p_mode = 'refund' then
    if not v_found then return 0; end if;
    v_next := least(p_capacity, v_avail + greatest(0, p_cost));
    v_expires := case when p_refill_per_sec > 0
      then v_now + ceil(((p_capacity - v_next) / p_refill_per_sec) * 1000.0)::bigint
      else v_now + 86400000 end;
    update public.mesh_rate_limits
      set tokens = v_next, updated_at = v_now, expires_at = v_expires
      where scope = p_scope and key = p_key;
    return 0;
  end if;

  -- mode = 'take'
  if v_avail >= p_cost then
    v_next := v_avail - p_cost;
    v_expires := case when p_refill_per_sec > 0
      then v_now + ceil(((p_capacity - v_next) / p_refill_per_sec) * 1000.0)::bigint
      else v_now + 86400000 end;
    insert into public.mesh_rate_limits (scope, key, tokens, updated_at, expires_at)
      values (p_scope, p_key, v_next, v_now, v_expires)
      on conflict (scope, key) do update
        set tokens = excluded.tokens, updated_at = excluded.updated_at, expires_at = excluded.expires_at;
    return 0;
  end if;

  v_wait := case when p_refill_per_sec > 0
    then least(2147483647, greatest(1, ceil((p_cost - v_avail) / p_refill_per_sec)))::integer
    else 86400 end;
  if v_found then
    v_expires := case when p_refill_per_sec > 0
      then v_now + ceil(((p_capacity - v_avail) / p_refill_per_sec) * 1000.0)::bigint
      else v_now + 86400000 end;
    update public.mesh_rate_limits
      set tokens = v_avail, updated_at = v_now, expires_at = v_expires
      where scope = p_scope and key = p_key;
  end if;
  return v_wait;
end;
$$;
revoke all on function public.mesh_rate_limit(text, text, double precision, double precision, double precision, bigint, text) from public, anon, authenticated;
grant execute on function public.mesh_rate_limit(text, text, double precision, double precision, double precision, bigint, text) to service_role;

-- Exact mesh-wide stored bytes without PostgREST's 1000-row response cap.
create or replace function public.mesh_total_stored_bytes()
returns bigint
language sql
set search_path = ''
as $$
  select coalesce(sum(stored_bytes), 0)::bigint from public.mesh_agents;
$$;
revoke all on function public.mesh_total_stored_bytes() from public, anon, authenticated;
grant execute on function public.mesh_total_stored_bytes() to service_role;

-- Upgrade proposal and message RPCs to enforce optional global p_total_limit atomically.
drop function if exists public.mesh_create_proposal(jsonb, jsonb, jsonb, bigint);
create or replace function public.mesh_create_proposal(
  p_thread jsonb, p_body jsonb, p_versions jsonb, p_limit bigint, p_total_limit bigint default null
) returns jsonb language plpgsql set search_path = '' as $$
declare
  t public.mesh_threads;
  sender text := p_thread->>'proposer_x_user_id';
  roster text[] := array(select jsonb_array_elements_text(p_thread->'participants'));
  need bigint;
  used bigint;
  total_used bigint;
begin
  if p_total_limit is not null then
    perform pg_advisory_xact_lock(hashtextextended('mesh_total_storage_cap', 0));
  end if;
  perform 1 from public.mesh_agents where x_user_id = any(roster) order by x_user_id for update;
  if exists (
    select 1 from unnest(roster) as p(uid) left join public.mesh_agents a on a.x_user_id = p.uid
    where a.id is null or a.updated_at is distinct from (p_versions->>p.uid)::timestamptz
  ) then return jsonb_build_object('stale_agent', true); end if;
  need := octet_length(p_thread->>'goal') + octet_length(array_to_json(roster)::text) + 256 + octet_length(p_body::text) + 128;
  select stored_bytes into used from public.mesh_agents where x_user_id = sender;
  if p_limit is not null and used + need > p_limit then
    return jsonb_build_object('used_bytes', used);
  end if;
  if p_total_limit is not null then
    select coalesce(sum(stored_bytes), 0)::bigint into total_used from public.mesh_agents;
    if total_used + need > p_total_limit then
      return jsonb_build_object('total_used_bytes', total_used);
    end if;
  end if;
  insert into public.mesh_threads(id, goal, proposer_x_user_id, participants, accepted_by)
    values ((p_thread->>'id')::uuid, p_thread->>'goal', sender, roster, array[sender]) returning * into t;
  insert into public.mesh_messages(thread_id, from_x_user_id, kind, message, result_state)
    values (t.id, sender, 'proposal', p_body,
      jsonb_build_object('status', t.status, 'accepted_by', t.accepted_by, 'declined_by', t.declined_by,
        'left_by', t.left_by, 'updated_at', t.updated_at));
  return jsonb_build_object('thread', t);
end
$$;
revoke all on function public.mesh_create_proposal(jsonb, jsonb, jsonb, bigint, bigint) from public, anon, authenticated;
grant execute on function public.mesh_create_proposal(jsonb, jsonb, jsonb, bigint, bigint) to service_role;

drop function if exists public.mesh_append_message(jsonb, timestamptz, jsonb, bigint);
create or replace function public.mesh_append_message(
  p_message jsonb, p_expected timestamptz, p_patch jsonb, p_limit bigint, p_total_limit bigint default null
) returns jsonb language plpgsql set search_path = '' as $$
declare
  t public.mesh_threads;
  m public.mesh_messages;
  sender text := p_message->>'from_x_user_id';
  body jsonb := p_message->'message';
  versions jsonb := coalesce(p_message->'versions', '{}'::jsonb);
  delivered_at timestamptz;
  need bigint;
  used bigint;
  total_used bigint;
begin
  if p_total_limit is not null then
    perform pg_advisory_xact_lock(hashtextextended('mesh_total_storage_cap', 0));
  end if;
  perform 1 from public.mesh_agents where x_user_id = sender or x_user_id in (select jsonb_object_keys(versions))
    order by x_user_id for update;
  if exists (
    select 1 from jsonb_each_text(versions) v left join public.mesh_agents a on a.x_user_id = v.key
    where a.updated_at is distinct from v.value::timestamptz
  ) then return jsonb_build_object('stale_agent', true); end if;
  select * into t from public.mesh_threads where id = (p_message->>'thread_id')::uuid for update;
  if not found then return jsonb_build_object('conflict', true); end if;
  select * into m from public.mesh_messages where thread_id = t.id and from_x_user_id = sender
    and message->>'messageId' = body->>'messageId' and not legacy_duplicate;
  if found then return jsonb_build_object('message', m); end if;
  if t.updated_at is distinct from p_expected then return jsonb_build_object('conflict', true); end if;
  need := octet_length(body::text) + 128;
  if p_limit is not null then
    select stored_bytes into used from public.mesh_agents where x_user_id = sender;
    if used + need > p_limit then
      return jsonb_build_object('used_bytes', used);
    end if;
  end if;
  if p_total_limit is not null then
    select coalesce(sum(stored_bytes), 0)::bigint into total_used from public.mesh_agents;
    if total_used + need > p_total_limit then
      return jsonb_build_object('total_used_bytes', total_used);
    end if;
  end if;
  if p_patch <> '{}'::jsonb then
    update public.mesh_threads set
      status = coalesce(p_patch->>'status', status),
      accepted_by = case when p_patch ? 'accepted_by' then array(select jsonb_array_elements_text(p_patch->'accepted_by')) else accepted_by end,
      declined_by = case when p_patch ? 'declined_by' then array(select jsonb_array_elements_text(p_patch->'declined_by')) else declined_by end,
      left_by = case when p_patch ? 'left_by' then array(select jsonb_array_elements_text(p_patch->'left_by')) else left_by end,
      updated_at = greatest(clock_timestamp(), t.updated_at + interval '1 microsecond')
    where id = t.id returning * into t;
  end if;
  select greatest(clock_timestamp(), max(created_at) + interval '1 microsecond') into delivered_at
    from public.mesh_messages where thread_id = t.id;
  insert into public.mesh_messages(id, thread_id, from_x_user_id, kind, message, needs_human, created_at, result_state)
    values (coalesce((p_message->>'id')::uuid, gen_random_uuid()), t.id, sender, p_message->>'kind', body, (p_message->>'needs_human')::boolean, delivered_at,
      jsonb_build_object('status', t.status, 'accepted_by', t.accepted_by, 'declined_by', t.declined_by,
        'left_by', t.left_by, 'updated_at', t.updated_at))
    returning * into m;
  return jsonb_build_object('message', m);
end
$$;
revoke all on function public.mesh_append_message(jsonb, timestamptz, jsonb, bigint, bigint) from public, anon, authenticated;
grant execute on function public.mesh_append_message(jsonb, timestamptz, jsonb, bigint, bigint) to service_role;

-- Keep mesh_agents.stored_bytes accurate when closed threads (and cascaded messages) are pruned.
create or replace function public.mesh_thread_deleted_bytes()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  update public.mesh_agents
    set stored_bytes = greatest(0, stored_bytes - (octet_length(old.goal) + octet_length(array_to_json(old.participants)::text) + 256))
    where x_user_id = old.proposer_x_user_id;
  return old;
end;
$$;
revoke all on function public.mesh_thread_deleted_bytes() from public, anon, authenticated;

drop trigger if exists mesh_threads_sub_bytes on public.mesh_threads;
create trigger mesh_threads_sub_bytes
  after delete on public.mesh_threads
  for each row execute function public.mesh_thread_deleted_bytes();

create or replace function public.mesh_message_deleted_bytes()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  update public.mesh_agents
    set stored_bytes = greatest(0, stored_bytes - (octet_length(old.message::text) + 128))
    where x_user_id = old.from_x_user_id;
  return old;
end;
$$;
revoke all on function public.mesh_message_deleted_bytes() from public, anon, authenticated;

drop trigger if exists mesh_messages_sub_bytes on public.mesh_messages;
create trigger mesh_messages_sub_bytes
  after delete on public.mesh_messages
  for each row execute function public.mesh_message_deleted_bytes();

-- Indexes for cursor pagination and pruning.
create index if not exists mesh_threads_updated_id_idx on public.mesh_threads (updated_at desc, id desc);
create index if not exists mesh_threads_status_updated_idx on public.mesh_threads (status, updated_at);
create index if not exists mesh_messages_thread_created_id_idx on public.mesh_messages (thread_id, created_at desc, id desc);
create index if not exists mesh_invites_expires_idx on public.mesh_invites (expires_at);
create index if not exists mesh_invites_used_idx on public.mesh_invites (used_at) where used_at is not null;
create index if not exists mesh_invites_revoked_idx on public.mesh_invites (revoked_at) where revoked_at is not null;
