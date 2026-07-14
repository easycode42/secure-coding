"""보안 요구사항 검증 테스트.

체크리스트(secure_coding_checklist.csv) 항목을 코드 수준에서 검증한다.
실행: DATABASE_PATH=/tmp/test.db ADMIN_PASSWORD=AdminPass123! .venv/bin/pytest tests/ -v
"""
import os
import re
import tempfile

os.environ.setdefault('DATABASE_PATH', os.path.join(tempfile.mkdtemp(), 'test.db'))
os.environ.setdefault('ADMIN_PASSWORD', 'AdminPass123!')

import pytest  # noqa: E402

import app as app_module  # noqa: E402
from app import app, query_db  # noqa: E402


@pytest.fixture()
def client():
    app.config['TESTING'] = True
    with app.test_client() as c:
        yield c


def get_csrf(client, path):
    resp = client.get(path, follow_redirects=True)
    m = re.search(rb'name="csrf_token" value="([^"]+)"', resp.data)
    assert m, f'{path} 페이지에 CSRF 토큰이 없음'
    return m.group(1).decode()


def register(client, username, password='Password123'):
    token = get_csrf(client, '/register')
    return client.post('/register', data={
        'csrf_token': token, 'username': username,
        'password': password, 'password2': password})


def login(client, username, password='Password123'):
    token = get_csrf(client, '/login')
    return client.post('/login', data={
        'csrf_token': token, 'username': username, 'password': password},
        follow_redirects=True)


def logout(client):
    token = get_csrf(client, '/')
    client.post('/logout', data={'csrf_token': token})


def create_product(client, title='테스트 상품', description='설명입니다', price='10000'):
    token = get_csrf(client, '/product/new')
    resp = client.post('/product/new', data={
        'csrf_token': token, 'title': title,
        'description': description, 'price': price})
    assert resp.status_code == 302
    return resp.headers['Location'].rsplit('/', 1)[-1]


# ---------------------------------------------------------------------------
# 인증/세션
# ---------------------------------------------------------------------------
def test_password_stored_hashed(client):
    register(client, 'hashuser1')
    with app.app_context():
        row = query_db("SELECT password_hash FROM user WHERE username = ?",
                       ('hashuser1',), one=True)
    assert row['password_hash'] != 'Password123'
    assert row['password_hash'].startswith(('pbkdf2:', 'scrypt:'))


def test_weak_password_rejected(client):
    resp = register(client, 'weakpwuser')
    # 숫자 없는 비밀번호
    token = get_csrf(client, '/register')
    resp = client.post('/register', data={
        'csrf_token': token, 'username': 'weakpwuser2',
        'password': 'onlyletters', 'password2': 'onlyletters'},
        follow_redirects=True)
    assert '영문자와 숫자'.encode() in resp.data
    with app.app_context():
        assert query_db("SELECT 1 FROM user WHERE username = ?",
                        ('weakpwuser2',), one=True) is None


def test_invalid_username_rejected(client):
    token = get_csrf(client, '/register')
    resp = client.post('/register', data={
        'csrf_token': token, 'username': '<script>alert(1)</script>',
        'password': 'Password123', 'password2': 'Password123'},
        follow_redirects=True)
    assert '사용자명은'.encode() in resp.data


def test_login_uniform_error_message(client):
    register(client, 'msguser1')
    r1 = login(client, 'msguser1', 'WrongPass123')     # 존재하는 계정, 틀린 비번
    r2 = login(client, 'no_such_user_xx', 'WrongPass123')  # 없는 계정
    msg = '아이디 또는 비밀번호가 올바르지 않습니다'.encode()
    assert msg in r1.data and msg in r2.data


def test_login_lockout_after_failures(client):
    register(client, 'lockuser1')
    for _ in range(5):
        login(client, 'lockuser1', 'WrongPass999')
    resp = login(client, 'lockuser1', 'Password123')  # 올바른 비번도 잠금
    assert '너무 많습니다'.encode() in resp.data


def test_session_cookie_flags(client):
    register(client, 'cookieuser1')
    token = get_csrf(client, '/login')
    resp = client.post('/login', data={
        'csrf_token': token, 'username': 'cookieuser1', 'password': 'Password123'})
    cookie = resp.headers.get('Set-Cookie', '')
    assert 'HttpOnly' in cookie
    assert 'SameSite=Lax' in cookie


def test_protected_page_requires_login(client):
    for path in ('/dashboard', '/profile', '/transfer', '/chats', '/product/new'):
        resp = client.get(path)
        assert resp.status_code == 302 and '/login' in resp.headers['Location']


# ---------------------------------------------------------------------------
# CSRF
# ---------------------------------------------------------------------------
def test_post_without_csrf_rejected(client):
    resp = client.post('/register', data={
        'username': 'csrfuser1', 'password': 'Password123',
        'password2': 'Password123'})
    assert resp.status_code == 400
    with app.app_context():
        assert query_db("SELECT 1 FROM user WHERE username = ?",
                        ('csrfuser1',), one=True) is None


# ---------------------------------------------------------------------------
# XSS / SQL 인젝션
# ---------------------------------------------------------------------------
def test_stored_xss_escaped(client):
    register(client, 'xssuser1')
    login(client, 'xssuser1')
    pid = create_product(client, title='<script>alert(1)</script>',
                         description='<img src=x onerror=alert(1)>')
    resp = client.get(f'/product/{pid}')
    assert b'<script>alert(1)</script>' not in resp.data
    assert b'&lt;script&gt;' in resp.data
    assert b'<img src=x onerror' not in resp.data


def test_sql_injection_in_search(client):
    register(client, 'sqliuser1')
    login(client, 'sqliuser1')
    create_product(client, title='정상상품')
    resp = client.get("/search?q=' OR '1'='1")
    assert resp.status_code == 200
    assert '정상상품'.encode() not in resp.data  # 전체 덤프되지 않음


def test_sql_injection_in_login(client):
    resp_get = client.get('/login')
    token = re.search(rb'name="csrf_token" value="([^"]+)"', resp_get.data).group(1).decode()
    resp = client.post('/login', data={
        'csrf_token': token, 'username': "admin' --", 'password': 'x'},
        follow_redirects=True)
    assert '올바르지 않습니다'.encode() in resp.data


def test_csp_header_present(client):
    resp = client.get('/')
    csp = resp.headers.get('Content-Security-Policy', '')
    assert "script-src 'self'" in csp
    assert resp.headers.get('X-Frame-Options') == 'DENY'
    assert resp.headers.get('X-Content-Type-Options') == 'nosniff'


# ---------------------------------------------------------------------------
# 접근 제어 (IDOR)
# ---------------------------------------------------------------------------
def test_cannot_edit_others_product(client):
    register(client, 'owner1')
    login(client, 'owner1')
    pid = create_product(client)
    logout(client)

    register(client, 'attacker1')
    login(client, 'attacker1')
    assert client.get(f'/product/{pid}/edit').status_code == 403
    token = get_csrf(client, '/dashboard')
    resp = client.post(f'/product/{pid}/delete', data={'csrf_token': token})
    assert resp.status_code == 403


def test_admin_page_forbidden_for_user(client):
    register(client, 'normal1')
    login(client, 'normal1')
    assert client.get('/admin').status_code == 403
    assert client.get('/admin/users').status_code == 403


def test_admin_can_access(client):
    login(client, 'admin', os.environ['ADMIN_PASSWORD'])
    assert client.get('/admin').status_code == 200


# ---------------------------------------------------------------------------
# 송금
# ---------------------------------------------------------------------------
def test_transfer_negative_amount_rejected(client):
    register(client, 'payer1')
    register(client, 'payee1')
    login(client, 'payer1')
    token = get_csrf(client, '/transfer')
    client.post('/transfer', data={
        'csrf_token': token, 'receiver': 'payee1', 'amount': '-5000', 'memo': ''})
    with app.app_context():
        payer = query_db("SELECT balance FROM user WHERE username='payer1'", one=True)
        payee = query_db("SELECT balance FROM user WHERE username='payee1'", one=True)
    assert payer['balance'] == 1_000_000
    assert payee['balance'] == 1_000_000


def test_transfer_insufficient_balance_rejected(client):
    register(client, 'poor1')
    register(client, 'rich1')
    login(client, 'poor1')
    token = get_csrf(client, '/transfer')
    resp = client.post('/transfer', data={
        'csrf_token': token, 'receiver': 'rich1', 'amount': '9999999',
        'memo': ''}, follow_redirects=True)
    assert '잔액이 부족'.encode() in resp.data or '사이의 정수'.encode() in resp.data
    with app.app_context():
        poor = query_db("SELECT balance FROM user WHERE username='poor1'", one=True)
    assert poor['balance'] == 1_000_000


def test_transfer_success(client):
    register(client, 'sender1')
    register(client, 'receiver1')
    login(client, 'sender1')
    token = get_csrf(client, '/transfer')
    client.post('/transfer', data={
        'csrf_token': token, 'receiver': 'receiver1', 'amount': '30000',
        'memo': '테스트'})
    with app.app_context():
        s = query_db("SELECT balance FROM user WHERE username='sender1'", one=True)
        r = query_db("SELECT balance FROM user WHERE username='receiver1'", one=True)
    assert s['balance'] == 970_000
    assert r['balance'] == 1_030_000


def test_transfer_to_self_rejected(client):
    register(client, 'selfpay1')
    login(client, 'selfpay1')
    token = get_csrf(client, '/transfer')
    resp = client.post('/transfer', data={
        'csrf_token': token, 'receiver': 'selfpay1', 'amount': '1000',
        'memo': ''}, follow_redirects=True)
    assert '자기 자신'.encode() in resp.data


# ---------------------------------------------------------------------------
# 신고
# ---------------------------------------------------------------------------
def _report(client, target_type, target_id, reason='규정 위반 상품으로 의심됩니다'):
    token = get_csrf(client, '/report')
    return client.post('/report', data={
        'csrf_token': token, 'target_type': target_type,
        'target_id': target_id, 'reason': reason}, follow_redirects=True)


def test_duplicate_report_rejected(client):
    register(client, 'seller_r1')
    login(client, 'seller_r1')
    pid = create_product(client)
    logout(client)
    register(client, 'reporter_r1')
    login(client, 'reporter_r1')
    _report(client, 'product', pid)
    resp = _report(client, 'product', pid)
    assert '이미 신고한'.encode() in resp.data


def test_product_blocked_after_threshold(client):
    register(client, 'seller_t1')
    login(client, 'seller_t1')
    pid = create_product(client, title='신고대상상품')
    logout(client)
    for i in range(5):
        name = f'reporter_t{i}'
        register(client, name)
        login(client, name)
        _report(client, 'product', pid)
        logout(client)
    with app.app_context():
        row = query_db("SELECT status FROM product WHERE id = ?", (pid,), one=True)
    assert row['status'] == 'blocked'
    # 차단된 상품은 다른 사용자에게 404
    register(client, 'viewer_t1')
    login(client, 'viewer_t1')
    assert client.get(f'/product/{pid}').status_code == 404


def test_user_dormant_after_threshold(client):
    register(client, 'baduser_u1')
    with app.app_context():
        bad = query_db("SELECT id FROM user WHERE username='baduser_u1'", one=True)
    for i in range(5):
        name = f'reporter_u{i}'
        register(client, name)
        login(client, name)
        _report(client, 'user', bad['id'], reason='사기 의심 사용자입니다 신고합니다')
        logout(client)
    with app.app_context():
        row = query_db("SELECT status FROM user WHERE id = ?", (bad['id'],), one=True)
    assert row['status'] == 'dormant'
    # 휴면 계정 로그인 차단
    resp = login(client, 'baduser_u1')
    assert '휴면 계정'.encode() in resp.data


def test_report_self_rejected(client):
    register(client, 'selfrep1')
    login(client, 'selfrep1')
    with app.app_context():
        me = query_db("SELECT id FROM user WHERE username='selfrep1'", one=True)
    resp = _report(client, 'user', me['id'], reason='자기 자신 신고 시도입니다')
    assert '자기 자신'.encode() in resp.data


# ---------------------------------------------------------------------------
# 입력 검증
# ---------------------------------------------------------------------------
def test_invalid_price_rejected(client):
    register(client, 'priceuser1')
    login(client, 'priceuser1')
    token = get_csrf(client, '/product/new')
    for bad in ('-100', 'abc', '999999999999'):
        resp = client.post('/product/new', data={
            'csrf_token': token, 'title': '가격테스트', 'description': '설명',
            'price': bad}, follow_redirects=True)
        assert '가격은'.encode() in resp.data


def test_error_page_hides_internals(client):
    resp = client.get('/no/such/page')
    assert resp.status_code == 404
    assert b'Traceback' not in resp.data
