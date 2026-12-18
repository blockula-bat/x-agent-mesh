-- x-agent-mesh Neon Postgres migration 0005: inbox seen watermarks, typed handoff links,
-- structured scope and counter-proposals. Applied idempotently by scripts/migrate-neon.mjs.

alter table mesh_threads
  add column if not exists scope jsonb,
  add column if not exists scope_version integer not null default 1,
  add column if not exists counter_count integer not null default 0,
  add column if not exists handoff jsonb;

-- Allow message kind 'counter'. The original CHECK was created inline; drop whatever check
-- constraint covers kind, then add the widened one under a fixed name.
do $$
declare c text;
begin
  for c in
    select conname from pg_constraint
     where conrelid = 'mesh_messages'::regclass and contype = 'c'
       and pg_get_constraintdef(oid) like '%kind%'
  loop
    execute format('alter table mesh_messages drop constraint %I', c);
  end loop;
  alter table mesh_messages add constraint mesh_messages_kind_check
    check (kind in ('proposal', 'accept', 'decline', 'update', 'escalation', 'payment_draft', 'status', 'counter'));
end $$;

create table if not exists mesh_thread_seen (
  x_user_id text not null,
  thread_id uuid not null references mesh_threads(id) on delete cascade,
  seen_at timestamptz not null,
  primary key (x_user_id, thread_id)
);

create or replace function mesh_insert_thread(
  p_thread jsonb,
  p_thread_bytes integer,
  p_proposal jsonb default null,
  p_msg_bytes integer default 0,
  p_limit bigint default null,
  p_total_limit bigint default null
) returns jsonb
language plpgsql
as $$
declare
  t mesh_threads;
  sender text := p_thread->>'proposer_x_user_id';
  roster text[] := array(select jsonb_array_elements_text(p_thread->'participants'));
  accepted text[] := array(select jsonb_array_elements_text(p_thread->'accepted_by'));
  versions jsonb := p_proposal->'versions';
  need bigint := p_thread_bytes + case when p_proposal is not null then coalesce(p_msg_bytes, 0) else 0 end;
  used bigint;
  total_used bigint;
  stamp timestamptz;
  msg_stamp timestamptz;
begin
  if p_total_limit is not null then
    perform pg_advisory_xact_lock(hashtextextended('mesh_total_storage_cap', 0));
  end if;

  if p_proposal is not null then
    perform 1 from mesh_agents where x_user_id = any(roster) or x_user_id = sender order by x_user_id for update;
    if exists (
      select 1
        from unnest(roster) as p(uid)
        left join mesh_agents a on a.x_user_id = p.uid
       where a.id is null or a.updated_at is distinct from (versions->>p.uid)::timestamptz
    ) then
      return jsonb_build_object('stale_agent', true);
    end if;
  else
    perform 1 from mesh_agents where x_user_id = sender for update;
  end if;

  select coalesce(stored_bytes, 0) into used from mesh_agents where x_user_id = sender;
  used := coalesce(used, 0);

  if p_limit is not null and used + need > p_limit then
    return jsonb_build_object('used_bytes', used);
  end if;

  if p_total_limit is not null then
    select coalesce(sum(stored_bytes), 0)::bigint into total_used from mesh_agents;
    if total_used + need > p_total_limit then
      return jsonb_build_object('total_used_bytes', total_used);
    end if;
  end if;

  select mesh_next_ts(max(updated_at)) into stamp from mesh_threads;

  insert into mesh_threads (
    id, goal, proposer_x_user_id, participants, accepted_by, status, byte_size, created_at, updated_at, scope, handoff
  ) values (
    coalesce((p_proposal->>'id')::uuid, (p_thread->>'id')::uuid, gen_random_uuid()),
    p_thread->>'goal',
    sender,
    roster,
    accepted,
    coalesce(p_thread->>'status', 'proposed'),
    p_thread_bytes,
    stamp,
    stamp,
    case when jsonb_typeof(p_thread->'scope') = 'object' then p_thread->'scope' else null end,
    case when jsonb_typeof(p_thread->'handoff') = 'object' then p_thread->'handoff' else null end
  ) returning * into t;

  if p_proposal is not null then
    msg_stamp := mesh_next_ts(stamp);
    insert into mesh_messages (
      id, thread_id, from_x_user_id, kind, message, needs_human, byte_size, created_at, result_state
    ) values (
      gen_random_uuid(),
      t.id,
      sender,
      'proposal',
      p_proposal->'message',
      false,
      p_msg_bytes,
      msg_stamp,
      jsonb_build_object(
        'status', t.status,
        'accepted_by', t.accepted_by,
        'declined_by', t.declined_by,
        'left_by', t.left_by,
        'updated_at', t.updated_at
      )
    );
  end if;

  update mesh_agents
     set stored_bytes = stored_bytes + need
   where x_user_id = sender;

  return jsonb_build_object('thread', to_jsonb(t));
end;
$$;

create or replace function mesh_insert_message(
  p_message jsonb,
  p_msg_bytes integer,
  p_expected timestamptz default null,
  p_patch jsonb default null,
  p_versions jsonb default null,
  p_limit bigint default null,
  p_total_limit bigint default null
) returns jsonb
language plpgsql
as $$
declare
  t mesh_threads;
  m mesh_messages;
  tid uuid := (p_message->>'thread_id')::uuid;
  sender text := p_message->>'from_x_user_id';
  body jsonb := p_message->'message';
  msg_id text := case when jsonb_typeof(body->'messageId') = 'string' then body->>'messageId' else null end;
  has_transition boolean := p_expected is not null;
  used bigint;
  total_used bigint;
  delivered_at timestamptz;
  v_result_state jsonb;
begin
  if p_total_limit is not null then
    perform pg_advisory_xact_lock(hashtextextended('mesh_total_storage_cap', 0));
  end if;

  -- Lock agents in a consistent order before the thread (matches mesh_register / reclaim).
  perform 1 from mesh_agents
   where x_user_id = sender
      or (p_versions is not null and x_user_id in (select jsonb_object_keys(p_versions)))
   order by x_user_id
   for update;

  select * into t from mesh_threads where id = tid for update;

  -- Dedupe check first: a replay of an already-recorded messageId returns the original row.
  if msg_id is not null then
    select * into m from mesh_messages
     where thread_id = tid
       and from_x_user_id = sender
       and jsonb_typeof(message->'messageId') = 'string'
       and message->>'messageId' = msg_id
       and not legacy_duplicate;
    if found then
      return jsonb_build_object('message', to_jsonb(m));
    end if;
  end if;

  if p_versions is not null then
    if exists (
      select 1
        from jsonb_each_text(p_versions) v
        left join mesh_agents a on a.x_user_id = v.key
       where a.id is null or a.updated_at is distinct from v.value::timestamptz
    ) then
      return jsonb_build_object('stale_agent', true);
    end if;
  end if;

  if has_transition then
    if t.id is null or t.updated_at is distinct from p_expected then
      return jsonb_build_object('conflict', true);
    end if;
  end if;

  select coalesce(stored_bytes, 0) into used from mesh_agents where x_user_id = sender;
  used := coalesce(used, 0);

  if p_limit is not null and used + p_msg_bytes > p_limit then
    return jsonb_build_object('used_bytes', used);
  end if;

  if p_total_limit is not null then
    select coalesce(sum(stored_bytes), 0)::bigint into total_used from mesh_agents;
    if total_used + p_msg_bytes > p_total_limit then
      return jsonb_build_object('total_used_bytes', total_used);
    end if;
  end if;

  -- Every new message bumps updated_at (even when the patch is empty), so threads with fresh messages sort as recently updated.
  if has_transition then
    update mesh_threads
       set status = coalesce(p_patch->>'status', status),
           accepted_by = case when p_patch ? 'accepted_by' then array(select jsonb_array_elements_text(p_patch->'accepted_by')) else accepted_by end,
           declined_by = case when p_patch ? 'declined_by' then array(select jsonb_array_elements_text(p_patch->'declined_by')) else declined_by end,
           left_by = case when p_patch ? 'left_by' then array(select jsonb_array_elements_text(p_patch->'left_by')) else left_by end,
           goal = coalesce(p_patch->>'goal', goal),
           scope = case when p_patch ? 'scope' then case when jsonb_typeof(p_patch->'scope') = 'null' then null else p_patch->'scope' end else scope end,
           scope_version = coalesce((p_patch->>'scope_version')::integer, scope_version),
           counter_count = coalesce((p_patch->>'counter_count')::integer, counter_count),
           updated_at = mesh_next_ts((select max(updated_at) from mesh_threads))
     where id = t.id
     returning * into t;
  end if;

  if has_transition then
    v_result_state := jsonb_build_object(
      'status', t.status,
      'accepted_by', t.accepted_by,
      'declined_by', t.declined_by,
      'left_by', t.left_by,
      'updated_at', t.updated_at
    );
  elsif p_message ? 'result_state' and p_message->'result_state' <> 'null'::jsonb then
    v_result_state := p_message->'result_state';
  else
    v_result_state := null;
  end if;

  select mesh_next_ts(max(created_at)) into delivered_at
    from mesh_messages
   where thread_id = tid;

  insert into mesh_messages (
    id, thread_id, from_x_user_id, kind, message, needs_human, byte_size, created_at, result_state
  ) values (
    coalesce((p_message->>'id')::uuid, gen_random_uuid()),
    tid,
    sender,
    p_message->>'kind',
    body,
    coalesce((p_message->>'needs_human')::boolean, false),
    p_msg_bytes,
    delivered_at,
    v_result_state
  ) returning * into m;

  update mesh_agents
     set stored_bytes = stored_bytes + p_msg_bytes
   where x_user_id = sender;

  return jsonb_build_object('message', to_jsonb(m));
end;
$$;
