-- Security hardening: shared analysis throttling and bounded user text.
create schema if not exists private;
revoke all on schema private from public, anon, authenticated;

create table if not exists private.analysis_rate_limits (
  user_id uuid not null,
  client_key text not null,
  window_start timestamptz not null,
  request_count integer not null default 0 check (request_count >= 0),
  primary key (user_id, client_key, window_start)
);
alter table private.analysis_rate_limits enable row level security;
drop policy if exists analysis_rate_limits_owner on private.analysis_rate_limits;
create policy analysis_rate_limits_owner on private.analysis_rate_limits for all to authenticated using (user_id = (select auth.uid())) with check (user_id = (select auth.uid()));
revoke all on table private.analysis_rate_limits from public, anon;
grant usage on schema private to authenticated;
grant select, insert, update, delete on table private.analysis_rate_limits to authenticated;

create or replace function public.consume_analysis_rate_limit(
  p_client_key text,
  p_limit integer default 12,
  p_window_seconds integer default 60
) returns boolean
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_user_id uuid := auth.uid();
  v_window_start timestamptz;
  v_count integer;
begin
  if v_user_id is null then
    raise exception 'authentication required' using errcode = '42501';
  end if;
  if p_client_key is null or length(p_client_key) < 1 or length(p_client_key) > 128 then
    raise exception 'invalid client key' using errcode = '22023';
  end if;
  if p_limit < 1 or p_limit > 100 or p_window_seconds < 1 or p_window_seconds > 3600 then
    raise exception 'invalid rate limit configuration' using errcode = '22023';
  end if;
  v_window_start := to_timestamp(floor(extract(epoch from now()) / p_window_seconds) * p_window_seconds);
  insert into private.analysis_rate_limits(user_id, client_key, window_start, request_count)
  values (v_user_id, p_client_key, v_window_start, 1)
  on conflict (user_id, client_key, window_start)
  do update set request_count = private.analysis_rate_limits.request_count + 1
  returning request_count into v_count;
  delete from private.analysis_rate_limits
  where user_id = v_user_id and window_start < now() - interval '2 hours';
  return v_count <= p_limit;
end;
$$;
revoke all on function public.consume_analysis_rate_limit(text, integer, integer) from public, anon;
grant execute on function public.consume_analysis_rate_limit(text, integer, integer) to authenticated;

alter table public.analyst_notes drop constraint if exists analyst_notes_body_length_check;
alter table public.incidents drop constraint if exists incidents_title_length_check;
alter table public.incidents drop constraint if exists incidents_description_length_check;
alter table public.captures drop constraint if exists captures_filename_length_check;

alter table public.analyst_notes
  add constraint analyst_notes_body_length_check check (char_length(body) between 1 and 5000);
alter table public.incidents
  add constraint incidents_title_length_check check (char_length(title) between 1 and 200),
  add constraint incidents_description_length_check check (description is null or char_length(description) <= 4000);
alter table public.captures
  add constraint captures_filename_length_check check (char_length(original_filename) between 1 and 255);
