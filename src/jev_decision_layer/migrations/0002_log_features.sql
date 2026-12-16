alter table records
    add column decided text,
    add column decided_at timestamptz,
    add constraint records_decided_together check ((decided is null) = (decided_at is null)),
    add constraint records_decided_outcome check (decided is null or outcome in ('answered', 'reused')),
    add constraint records_decided_text check (
        decided is null or (char_length(decided) between 1 and 200 and btrim(decided) <> '')
    );

create function records_decision_guard() returns trigger
language plpgsql
as $$
begin
    if TG_OP = 'INSERT' then
        if NEW.decided is not null then
            raise exception 'records.decided must be null when a record is written'
                using errcode = 'check_violation';
        end if;
        if NEW.decided_at is not null then
            raise exception 'records.decided_at must be null when a record is written'
                using errcode = 'check_violation';
        end if;
    elsif OLD.decided is not null then
        if NEW.decided is distinct from OLD.decided then
            raise exception 'records.decided can''t change once it is set'
                using errcode = 'check_violation';
        end if;
        if NEW.decided_at is distinct from OLD.decided_at then
            raise exception 'records.decided_at can''t change once decided is set'
                using errcode = 'check_violation';
        end if;
    end if;
    return NEW;
end
$$;

create trigger records_decision_guard_insert
    before insert on records
    for each row execute function records_decision_guard();

create trigger records_decision_guard_update
    before update on records
    for each row execute function records_decision_guard();

create function record_decision(p_id bigint, p_caller text, p_decided text) returns text
language plpgsql
security definer
set search_path = pg_catalog, public, pg_temp
as $$
declare
    v_caller text;
    v_outcome text;
    v_decided text;
begin
    update records set decided = p_decided, decided_at = now()
        where id = p_id and caller = p_caller and outcome in ('answered', 'reused')
            and decided is null;
    if found then
        return 'recorded';
    end if;
    select caller, outcome, decided into v_caller, v_outcome, v_decided
        from records where id = p_id;
    if not found then
        return 'missing';
    end if;
    if v_caller is distinct from p_caller then
        return 'other_caller';
    end if;
    if v_outcome not in ('answered', 'reused') then
        return 'not_answered';
    end if;
    if v_decided = p_decided then
        return 'same';
    end if;
    return 'already';
end
$$;

revoke all on function record_decision(bigint, text, text) from public;
grant execute on function record_decision(bigint, text, text) to jev_runtime;

create table spend_days (
    day date primary key,
    cost_usd numeric(14, 9) not null check (cost_usd >= 0)
);

insert into spend_days (day, cost_usd)
    select (written_at at time zone 'UTC')::date, sum(cost_usd)
    from records
    where cost_usd is not null
    group by 1;

create function records_count_spend() returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public, pg_temp
as $$
begin
    if NEW.cost_usd is not null then
        insert into spend_days (day, cost_usd)
            values ((now() at time zone 'UTC')::date, NEW.cost_usd)
            on conflict (day) do update set cost_usd = spend_days.cost_usd + excluded.cost_usd;
    end if;
    return null;
end
$$;

create trigger records_count_spend
    after insert on records
    for each row execute function records_count_spend();

create table labels (
    id bigint generated always as identity primary key,
    record_id bigint not null references records(id),
    question text not null,
    label text not null,
    labeller text not null,
    labelled_at timestamptz not null default now(),
    constraint labels_question_text check (btrim(question) <> ''),
    constraint labels_label_text check (btrim(label) <> ''),
    constraint labels_labeller_text check (btrim(labeller) <> '')
);

create index labels_record_question on labels(record_id, question);

revoke all on spend_days, labels from public;
grant select on spend_days to jev_runtime, jev_read;
grant select on labels to jev_read;
grant select on sequence labels_id_seq to jev_read;
revoke usage on sequence records_id_seq from jev_runtime;
