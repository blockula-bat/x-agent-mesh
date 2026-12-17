-- Optional Supabase store. NOT APPLIED ANYWHERE.
-- Retain historical duplicates (and their usage charges), indexing the first copy only.
alter table public.mesh_messages add column if not exists legacy_duplicate boolean not null default false;
alter table public.mesh_messages add column if not exists result_state jsonb;
with ranked as (
  select id, row_number() over (
    partition by thread_id, from_x_user_id, (message->>'messageId') order by created_at, id
  ) as n from public.mesh_messages where message->>'messageId' is not null and not legacy_duplicate
)
update public.mesh_messages set legacy_duplicate = true where id in (select id from ranked where n > 1);
create unique index if not exists mesh_messages_id_uniq
  on public.mesh_messages (thread_id, from_x_user_id, (message->>'messageId')) where not legacy_duplicate;

-- Lock the thread, check replay before quota or transitions, and commit the state change,
-- message and existing usage trigger together. Only the service role may call this RPC.
create or replace function public.mesh_append_message(
  p_message jsonb, p_expected timestamptz, p_patch jsonb, p_limit bigint
) returns jsonb language plpgsql set search_path = '' as $$
declare
  t public.mesh_threads;
  m public.mesh_messages;
  sender text := p_message->>'from_x_user_id';
  body jsonb := p_message->'message';
  used bigint;
begin
  select * into t from public.mesh_threads where id = (p_message->>'thread_id')::uuid for update;
  if not found then return jsonb_build_object('conflict', true); end if;
  select * into m from public.mesh_messages where thread_id = t.id and from_x_user_id = sender
    and message->>'messageId' = body->>'messageId' and not legacy_duplicate;
  if found then return jsonb_build_object('message', m); end if;
  if t.updated_at is distinct from p_expected then return jsonb_build_object('conflict', true); end if;
  if p_limit is not null then
    select stored_bytes into used from public.mesh_agents where x_user_id = sender for update;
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
  insert into public.mesh_messages(thread_id, from_x_user_id, kind, message, needs_human, created_at, result_state)
    values (t.id, sender, p_message->>'kind', body, (p_message->>'needs_human')::boolean, clock_timestamp(),
      jsonb_build_object('status', t.status, 'accepted_by', t.accepted_by, 'declined_by', t.declined_by,
        'left_by', t.left_by, 'updated_at', t.updated_at))
    returning * into m;
  return jsonb_build_object('message', m);
end
$$;

revoke all on function public.mesh_append_message(jsonb, timestamptz, jsonb, bigint) from public, anon, authenticated;
grant execute on function public.mesh_append_message(jsonb, timestamptz, jsonb, bigint) to service_role;
