-- 栖页图书借阅管理：Supabase 初始化脚本
-- 在 Supabase 项目的 SQL Editor 中整份执行一次。
-- 注意：此脚本会创建 public.profiles/books/loans 表及相关策略和函数；请在新项目或已备份的项目执行。

begin;

create table if not exists public.profiles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  email text not null default '',
  display_name text not null default '',
  phone text,
  role text not null default 'reader' check (role in ('admin','staff','reader')),
  account_status text not null default 'pending' check (account_status in ('pending','active','rejected')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.books (
  id uuid primary key default gen_random_uuid(),
  title text not null check (length(trim(title)) > 0),
  author text not null default '',
  category text not null default '未分类',
  isbn text not null default '',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.loans (
  id uuid primary key default gen_random_uuid(),
  book_id uuid not null references public.books(id) on delete restrict,
  reader_id uuid not null references public.profiles(user_id) on delete restrict,
  checked_out_by uuid not null references public.profiles(user_id) on delete restrict,
  checked_out_at timestamptz not null default now(),
  due_date date not null,
  returned_at timestamptz,
  created_at timestamptz not null default now()
);

create index if not exists loans_reader_id_idx on public.loans(reader_id);
create index if not exists loans_book_id_idx on public.loans(book_id);
create index if not exists loans_due_date_open_idx on public.loans(due_date) where returned_at is null;
create unique index if not exists loans_one_open_loan_per_book_idx on public.loans(book_id) where returned_at is null;

create or replace function public.touch_updated_at()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.updated_at := now();
  return new;
end;
$$;

 drop trigger if exists profiles_touch_updated_at on public.profiles;
create trigger profiles_touch_updated_at before update on public.profiles
for each row execute function public.touch_updated_at();
drop trigger if exists books_touch_updated_at on public.books;
create trigger books_touch_updated_at before update on public.books
for each row execute function public.touch_updated_at();

-- Auth 注册时只创建待审核读者；客户端不能通过 user metadata 申请管理员或工作人员身份。
create or replace function public.on_auth_user_created()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles(user_id, email, display_name, role, account_status)
  values (
    new.id,
    coalesce(new.email, ''),
    coalesce(nullif(trim(new.raw_user_meta_data ->> 'display_name'), ''), split_part(coalesce(new.email, ''), '@', 1)),
    'reader',
    'pending'
  )
  on conflict (user_id) do update set email = excluded.email;
  return new;
end;
$$;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
for each row execute function public.on_auth_user_created();

-- 仅供 RLS 策略调用的身份判断函数，避免 profiles 策略递归。
create or replace function public.current_role()
returns text
language sql
stable
security definer
set search_path = ''
as $$
  select p.role
  from public.profiles p
  where p.user_id = (select auth.uid())
    and p.account_status = 'active'
  limit 1
$$;

create or replace function public.is_staff_or_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select coalesce(public.current_role() in ('admin','staff'), false)
$$;

create or replace function public.is_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select coalesce(public.current_role() = 'admin', false)
$$;

revoke all on function public.touch_updated_at() from public, anon, authenticated;
revoke all on function public.on_auth_user_created() from public, anon, authenticated;
revoke all on function public.current_role() from public, anon;
revoke all on function public.is_staff_or_admin() from public, anon;
revoke all on function public.is_admin() from public, anon;
grant execute on function public.current_role() to authenticated;
grant execute on function public.is_staff_or_admin() to authenticated;
grant execute on function public.is_admin() to authenticated;

alter table public.profiles enable row level security;
alter table public.books enable row level security;
alter table public.loans enable row level security;

-- 权限从最小集合开始；读者不能直接写 profiles / loans。
revoke all on table public.profiles, public.books, public.loans from anon, authenticated;
grant select on table public.profiles, public.books, public.loans to authenticated;
grant insert, update, delete on table public.books to authenticated;

-- 个人只能读取自己的资料；管理员可看全部；工作人员可看读者目录。
drop policy if exists profiles_select_self on public.profiles;
create policy profiles_select_self on public.profiles
for select to authenticated
using (user_id = (select auth.uid()));
drop policy if exists profiles_select_staff_directory on public.profiles;
create policy profiles_select_staff_directory on public.profiles
for select to authenticated
using (public.is_staff_or_admin());

-- 管理图书仅限已启用的管理员和工作人员；所有已启用账号可查看馆藏。
drop policy if exists books_select_active_members on public.books;
create policy books_select_active_members on public.books
for select to authenticated
using (public.current_role() in ('admin','staff','reader'));
drop policy if exists books_insert_staff on public.books;
create policy books_insert_staff on public.books
for insert to authenticated
with check (public.is_staff_or_admin());
drop policy if exists books_update_staff on public.books;
create policy books_update_staff on public.books
for update to authenticated
using (public.is_staff_or_admin())
with check (public.is_staff_or_admin());
drop policy if exists books_delete_staff on public.books;
create policy books_delete_staff on public.books
for delete to authenticated
using (public.is_staff_or_admin());

-- 工作人员可看所有借阅；读者只能读取自己的借阅记录。
drop policy if exists loans_select_staff on public.loans;
create policy loans_select_staff on public.loans
for select to authenticated
using (public.is_staff_or_admin());
drop policy if exists loans_select_own on public.loans;
create policy loans_select_own on public.loans
for select to authenticated
using (reader_id = (select auth.uid()) and public.current_role() = 'reader');

-- 借书采用单笔数据库事务并锁定图书行；重复借出由锁和唯一索引共同阻止。
create or replace function public.checkout_book(p_book_id uuid, p_reader_id uuid, p_due_date date)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_loan_id uuid;
begin
  if auth.uid() is null or not public.is_staff_or_admin() then
    raise exception '仅已启用的管理员或工作人员可办理借出' using errcode = '42501';
  end if;
  if p_due_date is null or p_due_date < current_date then
    raise exception '应还日期不能早于今天' using errcode = '22023';
  end if;
  if not exists (
    select 1 from public.profiles p
    where p.user_id = p_reader_id and p.role = 'reader' and p.account_status = 'active'
  ) then
    raise exception '读者账号不存在或尚未启用' using errcode = '22023';
  end if;
  perform 1 from public.books b where b.id = p_book_id for update;
  if not found then
    raise exception '图书不存在' using errcode = '22023';
  end if;
  if exists (select 1 from public.loans l where l.book_id = p_book_id and l.returned_at is null) then
    raise exception '这本书已借出，请刷新列表后重试' using errcode = '23505';
  end if;
  insert into public.loans(book_id, reader_id, checked_out_by, due_date)
  values (p_book_id, p_reader_id, auth.uid(), p_due_date)
  returning id into v_loan_id;
  return v_loan_id;
end;
$$;

create or replace function public.return_book(p_loan_id uuid)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  if auth.uid() is null or not public.is_staff_or_admin() then
    raise exception '仅已启用的管理员或工作人员可办理归还' using errcode = '42501';
  end if;
  update public.loans
  set returned_at = now()
  where id = p_loan_id and returned_at is null;
  if not found then
    raise exception '未找到未归还的借阅记录' using errcode = '22023';
  end if;
end;
$$;

-- 管理员审核读者或调整工作人员账号。不可在页面内直接更改身份字段。
create or replace function public.set_member_access(p_user_id uuid, p_role text, p_status text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_old_role text;
begin
  if auth.uid() is null or not public.is_admin() then
    raise exception '仅管理员可审核账号' using errcode = '42501';
  end if;
  if p_role not in ('reader','staff') or p_status not in ('active','pending','rejected') then
    raise exception '账号角色或状态无效' using errcode = '22023';
  end if;
  if p_user_id = auth.uid() then
    raise exception '不能修改当前管理员自己的账号' using errcode = '22023';
  end if;
  select role into v_old_role from public.profiles where user_id = p_user_id for update;
  if not found then
    raise exception '账号不存在' using errcode = '22023';
  end if;
  if v_old_role = 'admin' then
    raise exception '不能通过此入口修改其他管理员' using errcode = '42501';
  end if;
  update public.profiles set role = p_role, account_status = p_status where user_id = p_user_id;
end;
$$;

revoke all on function public.checkout_book(uuid,uuid,date) from public, anon;
revoke all on function public.return_book(uuid) from public, anon;
revoke all on function public.set_member_access(uuid,text,text) from public, anon;
grant execute on function public.checkout_book(uuid,uuid,date) to authenticated;
grant execute on function public.return_book(uuid) to authenticated;
grant execute on function public.set_member_access(uuid,text,text) to authenticated;

commit;

-- 首位管理员开通：
-- 1. 先在应用注册一个管理员专用邮箱，并完成邮箱验证。
-- 2. 在 Supabase SQL Editor 中运行以下语句，将邮箱替换为该账号邮箱（区分大小写无关）：
-- update public.profiles
-- set role = 'admin', account_status = 'active'
-- where lower(email) = lower('替换为管理员邮箱');
-- 3. 核对仅命中一行后，再用该账号登录应用。
-- 不要将 service_role/secret 密钥放入网页；页面只需要 Project URL 和公开 anon/publishable key。
