-- Ejecutar una vez en un proyecto nuevo. La única entrada de la app es la RPC del servidor.
create schema if not exists amigo;
revoke all on schema amigo from public, anon, authenticated;

create table amigo.games (
  code text primary key,
  title text not null check (char_length(title) between 1 and 60),
  budget integer check (budget between 0 and 99999999),
  exchange_date date,
  admin_hash text not null,
  created_at timestamptz not null default now(),
  drawn_at timestamptz
);
create table amigo.members (
  id uuid primary key default gen_random_uuid(),
  game text not null references amigo.games on delete cascade,
  name text not null check (char_length(name) between 1 and 36),
  name_key text not null,
  revision integer not null default 1,
  password_hash text,
  revealed_at timestamptz,
  unique(game,name_key),
  unique(game,id)
);
create table amigo.assignments (
  game text not null,
  giver uuid not null,
  recipient uuid not null,
  primary key (game,giver),
  unique (game,recipient),
  check (giver <> recipient),
  foreign key (game,giver) references amigo.members(game,id) on delete cascade,
  foreign key (game,recipient) references amigo.members(game,id) on delete cascade
);
create table amigo.exclusions (
  game text not null references amigo.games on delete cascade,
  a uuid not null,
  b uuid not null,
  primary key (game,a,b),
  check (a < b),
  foreign key (game,a) references amigo.members(game,id) on delete cascade,
  foreign key (game,b) references amigo.members(game,id) on delete cascade
);
create table amigo.attempts (
  bucket text primary key, hits int not null, expires timestamptz not null
);
create index attempts_expiry on amigo.attempts(expires);
alter table amigo.games enable row level security;
alter table amigo.members enable row level security;
alter table amigo.assignments enable row level security;
alter table amigo.attempts enable row level security;
revoke all on all tables in schema amigo from public, anon, authenticated;

-- p se construye exclusivamente en server/core.mjs tras verificar firmas y sesiones.
create or replace function public.amigo_api(p jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  op text := p->>'op';
  c text := p->>'code';
  g amigo.games%rowtype;
  m amigo.members%rowtype;
  roster jsonb;
  result jsonb;
  ids uuid[];
  n integer;
  target_name text;
  excluded jsonb;
  attempt integer;
  valid_cycle boolean;
begin
  if op = 'limit' then
    delete from amigo.attempts where expires < now();
    insert into amigo.attempts values(p->>'bucket',1,now()+interval '10 minutes')
      on conflict (bucket) do update set hits=amigo.attempts.hits+1 returning hits into n;
    return to_jsonb(n);
  end if;
  if op = 'create' then
    insert into amigo.games(code,title,budget,exchange_date,admin_hash)
      values(c,p->>'title',(p->>'budget')::int,(p->>'date')::date,p->>'hash');
    insert into amigo.members(game,name,name_key)
      select c,v->>'name',v->>'key' from jsonb_array_elements(p->'names') v;
    get diagnostics n = row_count;
    if n not between 3 and 40 then raise exception 'BAD_SIZE'; end if;
    return '{}'::jsonb;
  end if;
  -- La misma fila serializa el sorteo, las altas y las recuperaciones.
  if op in ('join','reset','draw','add','remove','reveal','exclude','allow') then
    select * into g from amigo.games where code=c for update;
  else
    select * into g from amigo.games where code=c;
  end if;
  if g.code is null then raise exception 'INVALID_ACCESS'; end if;
  if op = 'credentials' then
    if p->>'role' = 'admin' then return jsonb_build_object('hash',g.admin_hash); end if;
    select * into m from amigo.members where game=c and name_key=p->>'key';
    return jsonb_build_object('id',m.id,'rev',m.revision,'hash',m.password_hash);
  end if;
  if op in ('invite','join','player','reveal') then
    select * into m from amigo.members where game=c and id=(p->>'id')::uuid
      and revision=(p->>'rev')::int;
    if m.id is null then raise exception 'OLD_LINK'; end if;
    if op='invite' then
      return jsonb_build_object('name',m.name,'title',g.title,'registered',m.password_hash is not null);
    end if;
    if op='join' then
      if m.password_hash is not null then raise exception 'TAKEN'; end if;
      update amigo.members set password_hash=p->>'hash' where id=m.id;
      return '{}'::jsonb;
    end if;
    if m.password_hash is null then raise exception 'INVALID_ACCESS'; end if;
  end if;
  if op in ('add','remove','draw','exclude','allow') and g.drawn_at is not null then raise exception 'LOCKED'; end if;
  if op='add' then
    if (select count(*) from amigo.members where game=c)>=40 then raise exception 'BAD_SIZE'; end if;
    insert into amigo.members(game,name,name_key) values(c,p->>'name',p->>'key');
    return '{}'::jsonb;
  elsif op='remove' then
    if (select count(*) from amigo.members where game=c)<=3 then raise exception 'BAD_SIZE'; end if;
    delete from amigo.members where game=c and id=(p->>'id')::uuid;
    return '{}'::jsonb;
  elsif op in ('exclude','allow') then
    if (p->>'a')::uuid = (p->>'b')::uuid then raise exception 'INVALID_ACCESS'; end if;
    if op='exclude' then
      insert into amigo.exclusions(game,a,b) values(c,least((p->>'a')::uuid,(p->>'b')::uuid),greatest((p->>'a')::uuid,(p->>'b')::uuid)) on conflict do nothing;
    else
      delete from amigo.exclusions where game=c and a=least((p->>'a')::uuid,(p->>'b')::uuid) and b=greatest((p->>'a')::uuid,(p->>'b')::uuid);
    end if;
    return '{}'::jsonb;
  elsif op='reset' then
    update amigo.members set password_hash=null, revision=revision+1
      where game=c and id=(p->>'id')::uuid and revision=(p->>'rev')::int;
    if not found then raise exception 'OLD_LINK'; end if;
    return '{}'::jsonb;
  elsif op='draw' then
    select array_agg(id order by gen_random_uuid()), count(*) filter(where password_hash is null)
      into ids,n from amigo.members where game=c;
    if n>0 or coalesce(cardinality(ids),0)<3 then raise exception 'NOT_READY'; end if;
    for attempt in 1..2000 loop
      select array_agg(id order by gen_random_uuid()) into ids from amigo.members where game=c;
      select not exists (
        select 1 from generate_subscripts(ids,1) i
        join amigo.exclusions e on e.game=c
          and e.a=least(ids[i],ids[1+(i % cardinality(ids))])
          and e.b=greatest(ids[i],ids[1+(i % cardinality(ids))])
      ) into valid_cycle;
      exit when valid_cycle;
    end loop;
    if not coalesce(valid_cycle,false) then raise exception 'NO_ASSIGNMENT'; end if;
    -- El círculo cerrado garantiza un destinatario distinto para cada integrante.
    insert into amigo.assignments(game,giver,recipient)
      select c,ids[i],ids[1+(i % cardinality(ids))] from generate_subscripts(ids,1) i;
    update amigo.games set drawn_at=now() where code=c;
    return '{}'::jsonb;
  end if;
  result := jsonb_build_object('title',g.title,'code',c,'date',g.exchange_date,
    'budget',g.budget,'drawn',g.drawn_at is not null);
  if op='admin' then
    select jsonb_agg(jsonb_build_object('id',x.id,'name',x.name,'rev',x.revision,
      'joined',x.password_hash is not null,'seen',x.revealed_at is not null) order by x.name_key)
      into roster from amigo.members x where x.game=c;
    select coalesce(jsonb_agg(jsonb_build_object('a',a,'b',b)), '[]'::jsonb) into excluded from amigo.exclusions where game=c;
    return result || jsonb_build_object('members',roster,'exclusions',excluded);
  end if;
  if op='results' then
    if g.drawn_at is null then raise exception 'NOT_READY'; end if;
    select coalesce(jsonb_agg(jsonb_build_object('id',gm.id,'name',gm.name,'target',recipient.name) order by gm.name_key),'[]'::jsonb)
      into roster from amigo.assignments a
      join amigo.members gm on gm.game=a.game and gm.id=a.giver
      join amigo.members recipient on recipient.game=a.game and recipient.id=a.recipient
      where a.game=c;
    return jsonb_build_object('results',roster);
  end if;
  if op in ('player','reveal') then
    if op='reveal' then
      if g.drawn_at is null then raise exception 'NOT_READY'; end if;
      update amigo.members set revealed_at=coalesce(revealed_at,now()) where id=m.id;
      select b.name into strict target_name from amigo.assignments a join amigo.members b
        on b.game=a.game and b.id=a.recipient where a.game=c and a.giver=m.id;
    end if;
    select jsonb_agg(name order by name_key) filter (where id<>m.id),
      count(*) filter(where password_hash is not null) into roster,n from amigo.members where game=c;
    return result || jsonb_build_object('name',m.name,'others',roster,'joined',n,
      'seen',m.revealed_at is not null or op='reveal','target',target_name);
  end if;
  raise exception 'INVALID_ACCESS';
end;
$$;
revoke all on function public.amigo_api(jsonb) from public, anon, authenticated;
grant execute on function public.amigo_api(jsonb) to service_role;
