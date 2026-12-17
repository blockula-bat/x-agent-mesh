-- Optional Supabase store. NOT APPLIED ANYWHERE.
-- Reapply privileges on upgrade, including projects that already ran the invite migration.
revoke all on public.mesh_agents, public.mesh_threads, public.mesh_messages,
  public.mesh_invites, public.mesh_admin_audit from public, anon, authenticated;
revoke all on sequence public.mesh_admin_audit_id_seq from public, anon, authenticated;
grant select, insert, update on public.mesh_agents, public.mesh_threads, public.mesh_messages, public.mesh_invites to service_role;
grant select, insert on public.mesh_admin_audit to service_role;
grant usage on sequence public.mesh_admin_audit_id_seq to service_role;

-- Lock both registrations before claiming an invite. A constraint violation rolls the
-- entire call back, including the claim and any retirement.
create or replace function public.mesh_register(
  p_mode text, p_agent jsonb, p_guard jsonb, p_expected timestamptz
) returns jsonb language plpgsql set search_path = '' as $$
declare
  target text := p_agent->>'x_user_id';
  retiring text := p_guard->'retire'->>'x_user_id';
  invitation uuid := (p_guard->'invite'->>'id')::uuid;
  a public.mesh_agents;
  stamp timestamptz;
begin
  perform 1 from public.mesh_agents where x_user_id in (target, retiring) order by x_user_id for update;
  select * into a from public.mesh_agents where x_user_id = target;
  if p_mode = 'create' then
    if found then return jsonb_build_object('error', 'stale_agent'); end if;
  elsif p_mode in ('rotate', 'reclaim') then
    if not found or a.updated_at is distinct from p_expected or a.ban_reason is not null
       or (p_mode = 'reclaim' and a.x_verified) then
      return jsonb_build_object('error', 'stale_agent');
    end if;
  else
    raise exception 'Unknown registration mode';
  end if;
  if retiring is not null and not exists (
    select 1 from public.mesh_agents where x_user_id = retiring and x_user_id <> target
      and updated_at = (p_guard->'retire'->>'updated_at')::timestamptz
      and lower(x_handle) = lower(p_agent->>'x_handle') and not x_verified and ban_reason is null
  ) then return jsonb_build_object('error', 'handle_taken'); end if;
  -- Refuse duplicates even if the older handle migration found legacy duplicates and
  -- could not build the unique index. Serialize claims for that case.
  perform pg_advisory_xact_lock(hashtextextended(lower(p_agent->>'x_handle'), 0));
  if exists (select 1 from public.mesh_agents where lower(x_handle) = lower(p_agent->>'x_handle')
      and x_user_id <> target and x_user_id is distinct from retiring) then
    return jsonb_build_object('error', 'handle_taken');
  end if;
  if invitation is not null then
    update public.mesh_invites set used_at = clock_timestamp(), used_by_x_user_id = target
      where id = invitation and used_at is null and revoked_at is null and expires_at > clock_timestamp()
        and (x_user_id is null or x_user_id = target)
        and (x_handle is null or lower(x_handle) = lower(p_agent->>'x_handle'));
    if not found then return jsonb_build_object('error', 'invite_unavailable'); end if;
  end if;
  if retiring is not null then
    update public.mesh_agents set x_handle = '~retired-' || id::text, api_key_hash = null, owner_opt_in = false,
      updated_at = greatest(clock_timestamp(), updated_at + interval '1 microsecond') where x_user_id = retiring;
  end if;
  if p_mode = 'create' then
    insert into public.mesh_agents(x_user_id, x_handle, agent_card_url, display_name, owner_opt_in, opted_in_at, api_key_hash)
      values (target, p_agent->>'x_handle', p_agent->>'agent_card_url', p_agent->>'display_name', true,
        (p_agent->>'opted_in_at')::timestamptz, p_agent->>'api_key_hash') returning * into a;
  else
    stamp := greatest(clock_timestamp(), a.updated_at + interval '1 microsecond');
    update public.mesh_agents set
      id = case when p_mode = 'reclaim' then gen_random_uuid() else id end,
      x_handle = p_agent->>'x_handle', agent_card_url = p_agent->>'agent_card_url', display_name = p_agent->>'display_name',
      owner_opt_in = true, opted_in_at = (p_agent->>'opted_in_at')::timestamptz, api_key_hash = p_agent->>'api_key_hash',
      x_verified = p_mode = 'rotate' and a.x_verified and lower(a.x_handle) = lower(p_agent->>'x_handle'),
      created_at = case when p_mode = 'reclaim' or p_agent ? 'created_at' then stamp else created_at end,
      updated_at = stamp
    where x_user_id = target returning * into a;
  end if;
  return jsonb_build_object('agent', a);
end
$$;
revoke all on function public.mesh_register(text, jsonb, jsonb, timestamptz) from public, anon, authenticated;
grant execute on function public.mesh_register(text, jsonb, jsonb, timestamptz) to service_role;

-- A new registration UUID ends the old agent's access, including to closed threads.
-- Only open threads change status. Keep the original participants for history and usage.
create or replace function public.mesh_leave_on_reclaim() returns trigger
language plpgsql set search_path = '' as $$
declare
  t public.mesh_threads;
  remaining text[];
begin
  for t in select * from public.mesh_threads
      where participants @> array[old.x_user_id]
        and not (old.x_user_id = any(left_by) or old.x_user_id = any(declined_by))
      order by id for update
  loop
    t.left_by := array_append(t.left_by, old.x_user_id);
    t.accepted_by := array_remove(t.accepted_by, old.x_user_id);
    remaining := array(select p from unnest(t.participants) p
      where p <> t.proposer_x_user_id and not (p = any(t.left_by) or p = any(t.declined_by)));
    if t.status in ('proposed', 'active', 'input_required') and cardinality(remaining) = 0 then
      t.status := 'declined';
    elsif t.status = 'proposed' and remaining <@ t.accepted_by then
      t.status := 'active';
    end if;
    update public.mesh_threads set left_by = t.left_by, accepted_by = t.accepted_by,
      status = t.status, updated_at = greatest(clock_timestamp(), t.updated_at + interval '1 microsecond')
      where id = t.id;
  end loop;
  return new;
end
$$;
revoke all on function public.mesh_leave_on_reclaim() from public, anon, authenticated;
create or replace trigger mesh_leave_on_reclaim after update of id on public.mesh_agents
  for each row when (old.id is distinct from new.id) execute function public.mesh_leave_on_reclaim();

-- A proposal and its first message must both fit the sender's quota and commit together.
create or replace function public.mesh_create_proposal(
  p_thread jsonb, p_body jsonb, p_versions jsonb, p_limit bigint
) returns jsonb language plpgsql set search_path = '' as $$
declare
  t public.mesh_threads;
  sender text := p_thread->>'proposer_x_user_id';
  roster text[] := array(select jsonb_array_elements_text(p_thread->'participants'));
  used bigint;
begin
  perform 1 from public.mesh_agents where x_user_id = any(roster) order by x_user_id for update;
  if exists (
    select 1 from unnest(roster) as p(uid) left join public.mesh_agents a on a.x_user_id = p.uid
    where a.id is null or a.updated_at is distinct from (p_versions->>p.uid)::timestamptz
  ) then return jsonb_build_object('stale_agent', true); end if;
  select stored_bytes into used from public.mesh_agents where x_user_id = sender;
  if p_limit is not null and used + octet_length(p_thread->>'goal') + octet_length(array_to_json(roster)::text)
      + 256 + octet_length(p_body::text) + 128 > p_limit then
    return jsonb_build_object('used_bytes', used);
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
revoke all on function public.mesh_create_proposal(jsonb, jsonb, jsonb, bigint) from public, anon, authenticated;
grant execute on function public.mesh_create_proposal(jsonb, jsonb, jsonb, bigint) to service_role;

-- Replace the original RPC for installations that already have the replay index.
-- Lock agents in a consistent order before the thread (also used by reclaim).
-- Check replay before quota or transitions, and commit the state change,
-- message and existing usage trigger together. Only the service role may call this RPC.
create or replace function public.mesh_append_message(
  p_message jsonb, p_expected timestamptz, p_patch jsonb, p_limit bigint
) returns jsonb language plpgsql set search_path = '' as $$
declare
  t public.mesh_threads;
  m public.mesh_messages;
  sender text := p_message->>'from_x_user_id';
  body jsonb := p_message->'message';
  versions jsonb := coalesce(p_message->'versions', '{}'::jsonb);
  delivered_at timestamptz;
  used bigint;
begin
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
  if p_limit is not null then
    select stored_bytes into used from public.mesh_agents where x_user_id = sender;
    if used + octet_length(body::text) + 128 > p_limit then
      return jsonb_build_object('used_bytes', used);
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
  -- Even a clock adjustment cannot move a later delivery into a replay's history.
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

revoke all on function public.mesh_append_message(jsonb, timestamptz, jsonb, bigint) from public, anon, authenticated;
grant execute on function public.mesh_append_message(jsonb, timestamptz, jsonb, bigint) to service_role;
