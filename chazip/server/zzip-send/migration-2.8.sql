-- zzip-send 2.8: per-IP-hash byte limit and shorter life for large links.
-- NOT APPLIED. Needs the owner's approval (the project also hosts another system).
--
-- Order of rollout:
--   1. apply this migration (adds zzip_send_create_v3; the old zzip_send_create
--      stays, so the running function version keeps working);
--   2. deploy server/zzip-send/index.ts (calls zzip_send_create_v3);
--   3. after the deploy is confirmed, drop the old function (step at the end,
--      kept commented out).
-- Touches only public.zzip_send* objects; nothing in storage.*, no other tables.

begin;

-- p_ip_hash:   today's hash of the caller's IP (stored in the new row).
-- p_ip_hashes: the same IP's hashes for today and the previous days a live link
--              can have been made on (the hash changes every UTC day); used only
--              to sum the caller's live bytes. Must contain p_ip_hash.
create function public.zzip_send_create_v3(
  p_id text, p_expires_in int, p_max int, p_size bigint, p_token_hash text,
  p_ip_hash text, p_ip_hashes text[], p_rate int, p_quota bigint,
  p_ip_quota bigint, p_large_size bigint, p_large_max_expires int)
returns text language plpgsql security definer set search_path = '' as $$
declare used bigint; ip_used bigint;
begin
  if p_ip_hashes is null or cardinality(p_ip_hashes) < 1 or cardinality(p_ip_hashes) > 16
     or not (p_ip_hash = any(p_ip_hashes)) then
    return 'params';
  end if;
  -- large links live at most p_large_max_expires seconds (the function caps it first)
  if p_size > p_large_size and p_expires_in > p_large_max_expires then
    return 'params';
  end if;

  perform pg_advisory_xact_lock(hashtext('zzip_send_create'));

  if (select count(*) from public.zzip_send
       where ip_hash = p_ip_hash and created > now() - interval '1 hour') >= p_rate then
    return 'rate';
  end if;

  -- per IP hash: declared bytes of its live links (download/purge kill a link
  -- whose real object size differs from the declared one)
  select coalesce(sum(z.size), 0) into ip_used
    from public.zzip_send z
   where z.ip_hash = any(p_ip_hashes) and z.expires > now();
  if ip_used + p_size > p_ip_quota then
    return 'ipquota';
  end if;

  -- global: real stored bytes + links whose upload URL may still be used (as in v2)
  select coalesce(sum(coalesce((o.metadata->>'size')::bigint, 0)), 0) into used
    from storage.objects o where o.bucket_id = 'zzip-send';
  used := used + (select coalesce(sum(z.size), 0) from public.zzip_send z
                   where z.created > now() - interval '2 hours 15 minutes'
                     and not exists (select 1 from storage.objects o
                                      where o.bucket_id = 'zzip-send' and o.name = z.id));
  if used + p_size > p_quota then
    return 'quota';
  end if;

  insert into public.zzip_send (id, expires, max_downloads, size, delete_token_hash, ip_hash)
  values (p_id, now() + make_interval(secs => p_expires_in), p_max, p_size, p_token_hash, p_ip_hash);
  return 'ok';
end $$;

revoke execute on function public.zzip_send_create_v3(text, int, int, bigint, text, text, text[], int, bigint, bigint, bigint, int)
  from public, anon, authenticated;
grant execute on function public.zzip_send_create_v3(text, int, int, bigint, text, text, text[], int, bigint, bigint, bigint, int)
  to service_role;

-- The existing index zzip_send_ip_idx (ip_hash, created) serves both the rate
-- check and the ip_hash = any(...) sum; no new index.

commit;

-- Step 3, ONLY after index.ts 2.8 is deployed and working:
-- drop function public.zzip_send_create(text, int, int, bigint, text, text, int, bigint);
