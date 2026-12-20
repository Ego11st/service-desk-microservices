#!/usr/bin/env python3
"""Verify role permissions against a dedicated running local Service Desk."""
import argparse
import json
import secrets
import uuid
from datetime import datetime, timezone

import smoke
from smoke import ROOT, req, auth_token


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('base', nargs='?', default=smoke.BASE)
    args = parser.parse_args()
    smoke.BASE = args.base.rstrip('/')
    admin = auth_token()
    test_users = []
    test_tickets = []
    checks = []
    prefix = 't04-' + uuid.uuid4().hex[:12]
    report = {'started_utc': datetime.now(timezone.utc).isoformat(), 'status': 'fail', 'checks': checks}

    def check(label, path, method='GET', body=None, expected=200, token=None):
        value, _ = req(path, method, body, expected=expected, token=token)
        checks.append({'check': label, 'http_status': expected})
        print(f'{label}: HTTP {expected}', flush=True)
        return value

    def create_account(role):
        username = prefix + '-' + role
        password = secrets.token_urlsafe(24)
        account = check('admin creates ' + role, 'users', 'POST',
                        {'username': username, 'password': password, 'role': role}, 201, admin)
        test_users.append(account['id'])
        assert account['role'] == role and account['active']
        assert not {'password', 'password_hash', 'token_hash'} & account.keys()
        return account, password

    def login(account, password, expected=200):
        result = check(account['username'] + ' login', 'auth/login', 'POST',
                       {'username': account['username'], 'password': password}, expected)
        if expected == 200:
            assert result['user']['id'] == account['id']
            return result['access_token']

    def create_ticket(token, label):
        ticket = check(label, 'tickets', 'POST', {'title': prefix + ' ' + label, 'status': 'open'}, 201, token)
        test_tickets.append(ticket['id'])
        return ticket

    try:
        who = check('administrator identity', 'auth/me', token=admin)
        assert who['role'] == 'admin'
        check('public hello', 'hello')
        check('anonymous read denied', 'tickets', expected=401)
        check('anonymous create denied', 'tickets', 'POST', {'title': prefix}, 401)
        check('anonymous administration denied', 'users', expected=401)

        viewer, viewer_password = create_account('viewer')
        operator, operator_password = create_account('operator')
        listed = check('administrator lists accounts', 'users', token=admin)
        assert {viewer['id'], operator['id']} <= {account['id'] for account in listed}
        assert all(not {'password', 'password_hash', 'token_hash'} & account.keys() for account in listed)
        check('duplicate username rejected', 'users', 'POST',
              {'username': viewer['username'], 'password': secrets.token_urlsafe(24), 'role': 'viewer'}, 409, admin)
        viewer_token = login(viewer, viewer_password)
        second_viewer_token = login(viewer, viewer_password)
        operator_token = login(operator, operator_password)
        login(viewer, secrets.token_urlsafe(24), 401)

        for role, token in [('viewer', viewer_token), ('operator', operator_token)]:
            check(role + ' reads tickets', 'tickets', token=token)
            check(role + ' reads notifications', 'notifications', token=token)
            check(role + ' diagnostics denied', 'diagnostics', expected=403, token=token)
            check(role + ' user list denied', 'users', expected=403, token=token)
            check(role + ' user creation denied', 'users', 'POST',
                  {'username': prefix + '-forbidden', 'password': secrets.token_urlsafe(24), 'role': 'admin'}, 403, token)
            check(role + ' cannot elevate own role', 'users/' + str(viewer['id'] if role == 'viewer' else operator['id']),
                  'PUT', {'role': 'admin', 'active': True}, 403, token)
        check('viewer creates ticket denied', 'tickets', 'POST', {'title': prefix}, 403, viewer_token)

        ticket = create_ticket(operator_token, 'operator creates ticket')
        path = 'tickets/' + str(ticket['id'])
        update = {'title': ticket['title'] + ' changed', 'status': 'closed'}
        check('viewer updates denied', path, 'PUT', update, 403, viewer_token)
        check('viewer deletes denied', path, 'DELETE', expected=403, token=viewer_token)
        updated = check('operator updates ticket', path, 'PUT', update, 200, operator_token)
        assert updated['title'] == update['title'] and updated['status'] == 'closed'
        check('operator deletes denied', path, 'DELETE', expected=403, token=operator_token)
        own = create_ticket(admin, 'admin creates ticket')
        check('admin updates ticket', 'tickets/' + str(own['id']), 'PUT', {'title': own['title'], 'status': 'closed'}, 200, admin)
        check('admin diagnostics', 'diagnostics', token=admin)
        check('admin deletes ticket', path, 'DELETE', expected=204, token=admin)
        test_tickets.remove(ticket['id'])

        viewer_path = 'users/' + str(viewer['id'])
        changed = check('administrator changes viewer role', viewer_path, 'PUT', {'role': 'operator', 'active': True}, 200, admin)
        assert changed['role'] == 'operator'
        check('old viewer token revoked', 'tickets', expected=401, token=viewer_token)
        check('second viewer session revoked', 'tickets', expected=401, token=second_viewer_token)
        promoted_token = login(changed, viewer_password)
        promoted = check('new permissions visible', 'auth/me', token=promoted_token)
        assert promoted['role'] == 'operator' and 'tickets:create' in promoted['permissions'] and 'users:manage' not in promoted['permissions']
        create_ticket(promoted_token, 'promoted operator creates ticket')

        new_password = secrets.token_urlsafe(24)
        check('administrator resets password', viewer_path, 'PUT',
              {'role': 'operator', 'active': True, 'password': new_password}, 200, admin)
        check('old token revoked after password reset', 'tickets', expected=401, token=promoted_token)
        login(changed, viewer_password, 401)
        reset_token = login(changed, new_password)
        disabled = check('administrator disables user', viewer_path, 'PUT', {'role': 'operator', 'active': False}, 200, admin)
        assert not disabled['active']
        check('disabled user token denied', 'tickets', expected=401, token=reset_token)
        login(disabled, new_password, 401)
        reenabled = check('administrator re-enables user', viewer_path, 'PUT', {'role': 'viewer', 'active': True}, 200, admin)
        reenabled_token = login(reenabled, new_password)
        check('re-enabled viewer reads', 'tickets', token=reenabled_token)
        check('re-enabled viewer cannot write', 'tickets', 'POST', {'title': prefix}, 403, reenabled_token)
        check('logout', 'auth/logout', 'POST', expected=204, token=reenabled_token)
        check('logged-out token denied', 'tickets', expected=401, token=reenabled_token)
        report['status'] = 'pass'
    finally:
        # Leave demonstration accounts disabled and remove only test tickets.
        cleanup_errors = []
        for ticket_id in test_tickets:
            try:
                req('tickets/' + str(ticket_id), 'DELETE', expected=204, token=admin)
            except Exception:
                cleanup_errors.append(f'ticket {ticket_id}')
        for user_id in test_users:
            try:
                req('users/' + str(user_id), 'PUT', {'role': 'viewer', 'active': False}, token=admin)
            except Exception:
                cleanup_errors.append(f'user {user_id}')
        try:
            req('auth/logout', 'POST', expected=204, token=admin)
        except Exception:
            cleanup_errors.append('administrator session')
        smoke.AUTH_TOKEN = None
        report['cleanup_errors'] = cleanup_errors
        if cleanup_errors:
            report['status'] = 'fail'
        report['finished_utc'] = datetime.now(timezone.utc).isoformat()
        evidence = ROOT / 'evidence'
        evidence.mkdir(exist_ok=True)
        (evidence / 'rbac.json').write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    if report['status'] != 'pass':
        raise RuntimeError('RBAC checks or cleanup failed; see evidence/rbac.json')
    print('PASS: role permissions, user management and session revocation')


if __name__ == '__main__':
    main()
