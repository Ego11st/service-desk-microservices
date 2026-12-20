#!/usr/bin/env python3
"""Compare the active PostgreSQL schema with db/schema.sql on the local stand."""
import hashlib
import json
import re
import uuid

from reliability import active_db, now, require, verify_project_directory
from smoke import ROOT, compose_exec


def normalize_dump(dump):
    # Recent pg_dump versions add a random psql restriction key. Ignore only
    # the paired framing directives; keep the actual schema, owners and grants.
    lines = dump.splitlines()
    directives = [(index, re.fullmatch(r'\\(restrict|unrestrict) ([A-Za-z0-9]+)', line))
                  for index, line in enumerate(lines) if line.startswith(('\\restrict ', '\\unrestrict '))]
    if directives:
        require(len(directives) == 2, 'Unexpected pg_dump restriction directives')
        (start, first), (end, last) = directives
        require(first and last and first[1] == 'restrict' and last[1] == 'unrestrict'
                and first[2] == last[2], 'Invalid pg_dump restriction key pair')
        lines = [line for index, line in enumerate(lines) if index not in (start, end)]
    require(any(line.startswith('CREATE TABLE public.') for line in lines), 'No public tables in schema dump')
    return '\n'.join(lines).strip() + '\n'


def digest(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def canonicalize_check_casts(dump):
    # PostgreSQL 16 can deparse these two CHECK expressions differently after
    # pg_restore: casting the varchar array to text[] or casting each varchar
    # literal to text. Only normalize that exact, equivalent expression shape.
    # Keep the constraint name, column, comparison, literal values and order.
    pattern = re.compile(
        r"(?m)^(?P<prefix>    CONSTRAINT (?:desk_users_role_check CHECK \(\(\(role\)|"
        r"tickets_status_check CHECK \(\(\(status\))::text = ANY \()"
        r"\(ARRAY\[(?P<items>'[a-z0-9_-]+'::character varying"
        r"(?:, '[a-z0-9_-]+'::character varying)*)\]\)::text\[\]"
        r"(?P<suffix>\)\)\),?)$"
    )

    def replace(match):
        items = ', '.join(f'({item})::text' for item in match['items'].split(', '))
        return match['prefix'] + 'ARRAY[' + items + ']' + match['suffix']

    # Limit the transformation to the two CREATE TABLE blocks in pg_dump.
    tables = re.compile(r'(?ms)^CREATE TABLE public\.(?:desk_users|tickets) \(\n.*?^\);$')
    return tables.sub(lambda table: pattern.sub(replace, table.group()), dump)


def schema_dump(target, database):
    return normalize_dump(compose_exec(target, ['pg_dump', '-U', 'postgres', '-w', '-d', database,
                                                 '--schema-only', '--encoding=UTF8']))


def compare_schema(target, source, reference, report):
    # The reference is a fresh database on the same server/version, using the
    # actual source file. Never apply the reference DDL to the active database.
    # Normalize before subprocess text-mode stdin adds platform line endings.
    # main() still hashes the original file bytes for evidence.
    source = source.replace('\r\n', '\n').replace('\r', '\n')
    report['stage'] = 'create reference'
    compose_exec(target, ['createdb', '-U', 'postgres', '-w', '--template=template0', reference])
    report['reference_created'] = True
    try:
        report['stage'] = 'apply source'
        compose_exec(target, ['psql', '-Xq', '-U', 'postgres', '-w', '-d', reference, '-v', 'ON_ERROR_STOP=1'],
                     'REVOKE CREATE ON SCHEMA public FROM PUBLIC;\n' + source)
        report['stage'] = 'compare schema-only dumps'
        expected_dump = schema_dump(target, reference)
        actual_dump = schema_dump(target, 'desk')
        expected = canonicalize_check_casts(expected_dump)
        actual = canonicalize_check_casts(actual_dump)
        report['comparison'] = {'expected_dump_sha256': digest(expected_dump),
                                'actual_dump_sha256': digest(actual_dump),
                                'dump_text_equal': expected_dump == actual_dump,
                                'expected_sha256': digest(expected), 'actual_sha256': digest(actual),
                                'expected_lines': len(expected.splitlines()), 'actual_lines': len(actual.splitlines()),
                                'equal': expected == actual}
        require(expected == actual, 'Active database schema differs from db/schema.sql')
        report['stage'] = 'confirm active route'
        require(active_db() == target, 'Active database changed during schema verification')
    finally:
        # Drop only the uniquely named reference successfully created by this run.
        try:
            compose_exec(target, ['dropdb', '-U', 'postgres', '-w', reference])
            report['reference_removed'] = True
        except Exception as error:
            report['cleanup_error_type'] = type(error).__name__
            raise


def main():
    run_id = uuid.uuid4().hex
    folder = ROOT / 'evidence/t09'
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f'schema-{run_id}.json'
    reference = 'qa_schema_' + run_id
    report = {'started_utc': now(), 'status': 'running', 'stage': 'verify project',
              'reference_database': reference, 'reference_created': False, 'reference_removed': False}

    def save():
        temporary = path.with_suffix('.json.tmp')
        temporary.write_text(json.dumps(report, indent=2), encoding='utf-8')
        temporary.replace(path)

    save()
    try:
        verify_project_directory()
        target = active_db()
        report['active_service'] = target
        source = (ROOT / 'db/schema.sql').read_bytes()
        report['source_sha256'] = hashlib.sha256(source).hexdigest()
        compare_schema(target, source.decode('utf-8-sig'), reference, report)
        report['status'] = 'pass'
        report['stage'] = 'complete'
        print('PASS: active database schema matches db/schema.sql', flush=True)
    except (Exception, KeyboardInterrupt) as error:
        report['status'] = 'fail'
        report['error_type'] = type(error).__name__
        print('FAIL: schema verification at', report['stage'], flush=True)
        raise
    finally:
        report['finished_utc'] = now()
        save()
        print('Evidence:', path.relative_to(ROOT), flush=True)


if __name__ == '__main__':
    main()
