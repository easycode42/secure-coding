"""Tiny Second-hand Shopping Platform (Secure Coding 과제)

베이스 스켈레톤(ugonfor/secure-coding)의 보안 약점을 제거하고
최소 요구사항(회원/상품/채팅/신고/송금/검색/관리자)을 구현한 Flask 애플리케이션.
"""
import functools
import os
import re
import sqlite3
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for)
from flask_socketio import SocketIO, emit, join_room
from flask_wtf import CSRFProtect
from flask_wtf.csrf import CSRFError
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, 'instance')
UPLOAD_DIR = os.path.join(BASE_DIR, 'static', 'uploads')
DATABASE = os.environ.get('DATABASE_PATH', os.path.join(INSTANCE_DIR, 'market.db'))

os.makedirs(INSTANCE_DIR, exist_ok=True)
os.makedirs(UPLOAD_DIR, exist_ok=True)


def load_secret_key():
    """SECRET_KEY를 환경변수 또는 instance/secret_key 파일에서 로드.
    (하드코딩된 'secret!' 키 제거 — 세션 위조 방지)"""
    env_key = os.environ.get('SECRET_KEY')
    if env_key:
        return env_key
    key_path = os.path.join(INSTANCE_DIR, 'secret_key')
    if os.path.exists(key_path):
        with open(key_path, 'r') as f:
            return f.read().strip()
    key = os.urandom(32).hex()
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        f.write(key)
    return key


app = Flask(__name__)
app.config.update(
    SECRET_KEY=load_secret_key(),
    # 세션 쿠키 보호: JS 접근 차단 + SameSite로 CSRF 완화 + (HTTPS 환경) Secure 플래그
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.environ.get('COOKIE_SECURE', '0') == '1',
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,  # 업로드 2MB 제한
)

csrf = CSRFProtect(app)  # 모든 POST 요청에 CSRF 토큰 검증
socketio = SocketIO(app)

# ---------------------------------------------------------------------------
# 입력 검증 규칙 / 정책 상수
# ---------------------------------------------------------------------------
USERNAME_RE = re.compile(r'^[A-Za-z0-9_]{4,20}$')
PASSWORD_MIN_LEN = 8
TITLE_MAX = 100
DESC_MAX = 2000
BIO_MAX = 500
REASON_MIN, REASON_MAX = 10, 500
CHAT_MAX = 500
PRICE_MAX = 100_000_000
TRANSFER_MAX = 10_000_000
SEARCH_MAX = 100
START_BALANCE = 1_000_000

REPORT_THRESHOLD_PRODUCT = 5   # 누적 신고 5회 → 상품 차단
REPORT_THRESHOLD_USER = 5      # 누적 신고 5회 → 휴면 계정 전환

# 로그인 실패 잠금: 5회 실패 시 5분 잠금 (온라인 무차별 대입 방어)
LOGIN_MAX_FAILS = 5
LOGIN_LOCK_SECONDS = 300
_login_fails = defaultdict(deque)   # key: (ip, username) -> 실패 시각 목록

# 채팅 도배 방지: 10초에 10건 초과 시 거부
CHAT_RATE_COUNT = 10
CHAT_RATE_WINDOW = 10
_chat_times = defaultdict(deque)    # key: user_id -> 전송 시각 목록

ALLOWED_IMAGE_EXT = {'png', 'jpg', 'jpeg', 'gif', 'webp'}
IMAGE_MAGIC = (
    (b'\x89PNG\r\n\x1a\n', 'png'),
    (b'\xff\xd8\xff', 'jpg'),
    (b'GIF87a', 'gif'),
    (b'GIF89a', 'gif'),
)


def now_str():
    return datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')


# ---------------------------------------------------------------------------
# 데이터베이스
# ---------------------------------------------------------------------------
def get_db():
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA foreign_keys = ON')
    return db


@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, '_database', None)
    if db is not None:
        db.close()


def query_db(query, args=(), one=False):
    cur = get_db().execute(query, args)
    rv = cur.fetchall()
    cur.close()
    return (rv[0] if rv else None) if one else rv


def init_db():
    with app.app_context():
        db = get_db()
        db.executescript("""
            CREATE TABLE IF NOT EXISTS user (
                id TEXT PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                bio TEXT NOT NULL DEFAULT '',
                role TEXT NOT NULL DEFAULT 'user',        -- 'user' | 'admin'
                status TEXT NOT NULL DEFAULT 'active',    -- 'active' | 'dormant'
                balance INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS product (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                price INTEGER NOT NULL,
                image TEXT,
                seller_id TEXT NOT NULL REFERENCES user(id),
                status TEXT NOT NULL DEFAULT 'active',    -- 'active' | 'blocked'
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS report (
                id TEXT PRIMARY KEY,
                reporter_id TEXT NOT NULL REFERENCES user(id),
                target_type TEXT NOT NULL,                -- 'user' | 'product'
                target_id TEXT NOT NULL,
                reason TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',   -- 'pending' | 'accepted' | 'rejected'
                created_at TEXT NOT NULL,
                UNIQUE(reporter_id, target_type, target_id)  -- 중복 신고 방지
            );
            CREATE TABLE IF NOT EXISTS transfer (
                id TEXT PRIMARY KEY,
                sender_id TEXT NOT NULL REFERENCES user(id),
                receiver_id TEXT NOT NULL REFERENCES user(id),
                amount INTEGER NOT NULL,
                memo TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS chat_message (
                id TEXT PRIMARY KEY,
                room TEXT NOT NULL,
                sender_id TEXT NOT NULL REFERENCES user(id),
                content TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_chat_room ON chat_message(room, created_at);
            CREATE TABLE IF NOT EXISTS audit_log (
                id TEXT PRIMARY KEY,
                actor_id TEXT,
                action TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
        """)
        db.commit()
        ensure_admin(db)


def ensure_admin(db):
    """관리자 계정이 없으면 생성. 비밀번호는 환경변수 또는 랜덤 생성 후 1회 출력."""
    row = db.execute("SELECT 1 FROM user WHERE role = 'admin'").fetchone()
    if row:
        return
    password = os.environ.get('ADMIN_PASSWORD')
    generated = False
    if not password:
        password = uuid.uuid4().hex[:12]
        generated = True
    db.execute(
        "INSERT INTO user (id, username, password_hash, role, balance, created_at)"
        " VALUES (?, ?, ?, 'admin', ?, ?)",
        (str(uuid.uuid4()), 'admin', generate_password_hash(password),
         START_BALANCE, now_str()))
    db.commit()
    if generated:
        print(f"[init] 관리자 계정 생성됨 — username: admin / password: {password}")
        print("[init] 최초 로그인 후 비밀번호를 변경하세요.")


def log_event(actor_id, action, detail=''):
    db = get_db()
    db.execute(
        "INSERT INTO audit_log (id, actor_id, action, detail, created_at)"
        " VALUES (?, ?, ?, ?, ?)",
        (str(uuid.uuid4()), actor_id, action, detail, now_str()))
    db.commit()


# ---------------------------------------------------------------------------
# 인증/인가 공통 처리
# ---------------------------------------------------------------------------
@app.before_request
def load_current_user():
    g.user = None
    user_id = session.get('user_id')
    if user_id is None:
        return
    user = query_db("SELECT * FROM user WHERE id = ?", (user_id,), one=True)
    if user is None or user['status'] == 'dormant':
        # 삭제/휴면 처리된 계정의 세션은 즉시 무효화
        session.clear()
        if user is not None:
            flash('휴면 계정으로 전환되어 로그아웃되었습니다. 관리자에게 문의하세요.')
        return
    g.user = user


def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash('로그인이 필요합니다.')
            return redirect(url_for('login'))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash('로그인이 필요합니다.')
            return redirect(url_for('login'))
        if g.user['role'] != 'admin':
            abort(403)  # 인가 실패는 403으로 통일
        return view(*args, **kwargs)
    return wrapped


@app.after_request
def set_security_headers(resp):
    # 인라인 스크립트를 금지하는 CSP — 저장/반사 XSS의 실행을 이중으로 차단
    resp.headers['Content-Security-Policy'] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self' ws: wss:; "
        "frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['X-Frame-Options'] = 'DENY'
    resp.headers['Referrer-Policy'] = 'same-origin'
    return resp


# ---------------------------------------------------------------------------
# 회원 가입 / 로그인 / 로그아웃
# ---------------------------------------------------------------------------
def validate_password(pw):
    if len(pw) < PASSWORD_MIN_LEN or len(pw) > 72:
        return '비밀번호는 8자 이상 72자 이하여야 합니다.'
    if not re.search(r'[A-Za-z]', pw) or not re.search(r'\d', pw):
        return '비밀번호는 영문자와 숫자를 모두 포함해야 합니다.'
    return None


@app.route('/')
def index():
    if g.user:
        return redirect(url_for('dashboard'))
    return render_template('index.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        password2 = request.form.get('password2', '')
        if not USERNAME_RE.match(username):
            flash('사용자명은 영문/숫자/밑줄 4~20자여야 합니다.')
            return redirect(url_for('register'))
        err = validate_password(password)
        if err:
            flash(err)
            return redirect(url_for('register'))
        if password != password2:
            flash('비밀번호 확인이 일치하지 않습니다.')
            return redirect(url_for('register'))
        db = get_db()
        try:
            db.execute(
                "INSERT INTO user (id, username, password_hash, balance, created_at)"
                " VALUES (?, ?, ?, ?, ?)",
                (str(uuid.uuid4()), username,
                 generate_password_hash(password),  # 평문 저장 금지: salt+해시
                 START_BALANCE, now_str()))
            db.commit()
        except sqlite3.IntegrityError:
            flash('이미 존재하는 사용자명입니다.')
            return redirect(url_for('register'))
        flash('회원가입이 완료되었습니다. 로그인 해주세요.')
        return redirect(url_for('login'))
    return render_template('register.html')


def _login_key():
    return (request.remote_addr or '?', request.form.get('username', ''))


def _login_locked(key):
    fails = _login_fails[key]
    now = time.time()
    while fails and now - fails[0] > LOGIN_LOCK_SECONDS:
        fails.popleft()
    return len(fails) >= LOGIN_MAX_FAILS


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        key = _login_key()
        if _login_locked(key):
            log_event(None, 'login.locked', f'username={username}')
            flash('로그인 시도가 너무 많습니다. 5분 후 다시 시도해주세요.')
            return redirect(url_for('login'))
        user = query_db("SELECT * FROM user WHERE username = ?", (username,), one=True)
        # 해시 비교 — 비밀번호를 SQL 조건으로 직접 조회하지 않음
        if user is None or not check_password_hash(user['password_hash'], password):
            _login_fails[key].append(time.time())
            log_event(None, 'login.fail', f'username={username}')
            # 계정 존재 여부를 구분할 수 없는 동일한 오류 메시지
            flash('아이디 또는 비밀번호가 올바르지 않습니다.')
            return redirect(url_for('login'))
        if user['status'] == 'dormant':
            flash('휴면 계정입니다. 관리자에게 문의하세요.')
            return redirect(url_for('login'))
        _login_fails.pop(key, None)
        session.clear()           # 세션 고정(fixation) 방지: 로그인 시 세션 재발급
        session.permanent = True  # 30분 만료 적용
        session['user_id'] = user['id']
        log_event(user['id'], 'login.success', '')
        flash('로그인 성공!')
        return redirect(url_for('dashboard'))
    return render_template('login.html')


@app.route('/logout', methods=['POST'])
def logout():
    session.clear()
    flash('로그아웃되었습니다.')
    return redirect(url_for('index'))


# ---------------------------------------------------------------------------
# 대시보드 / 검색
# ---------------------------------------------------------------------------
@app.route('/dashboard')
@login_required
def dashboard():
    products = query_db(
        "SELECT p.*, u.username AS seller_name FROM product p"
        " JOIN user u ON u.id = p.seller_id"
        " WHERE p.status = 'active' ORDER BY p.created_at DESC LIMIT 60")
    recent_chat = query_db(
        "SELECT c.content, c.created_at, u.username FROM chat_message c"
        " JOIN user u ON u.id = c.sender_id"
        " WHERE c.room = 'global' ORDER BY c.created_at DESC LIMIT 30")
    return render_template('dashboard.html', products=products,
                           recent_chat=list(reversed(recent_chat)))


@app.route('/search')
@login_required
def search():
    q = request.args.get('q', '').strip()[:SEARCH_MAX]
    products = []
    if q:
        # LIKE 와일드카드 이스케이프 + 파라미터 바인딩 (SQL 인젝션 방지)
        like = '%' + q.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'
        products = query_db(
            "SELECT p.*, u.username AS seller_name FROM product p"
            " JOIN user u ON u.id = p.seller_id"
            " WHERE p.status = 'active' AND (p.title LIKE ? ESCAPE '\\'"
            "       OR p.description LIKE ? ESCAPE '\\')"
            " ORDER BY p.created_at DESC LIMIT 60", (like, like))
    return render_template('search.html', q=q, products=products)


# ---------------------------------------------------------------------------
# 프로필 (마이페이지 / 사용자 조회)
# ---------------------------------------------------------------------------
@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    db = get_db()
    if request.method == 'POST':
        bio = request.form.get('bio', '').strip()
        if len(bio) > BIO_MAX:
            flash(f'소개글은 {BIO_MAX}자 이하여야 합니다.')
            return redirect(url_for('profile'))
        db.execute("UPDATE user SET bio = ? WHERE id = ?", (bio, g.user['id']))
        db.commit()
        flash('프로필이 업데이트되었습니다.')
        return redirect(url_for('profile'))
    my_products = query_db(
        "SELECT * FROM product WHERE seller_id = ? ORDER BY created_at DESC",
        (g.user['id'],))
    return render_template('profile.html', user=g.user, my_products=my_products)


@app.route('/profile/password', methods=['POST'])
@login_required
def change_password():
    current = request.form.get('current_password', '')
    new = request.form.get('new_password', '')
    new2 = request.form.get('new_password2', '')
    # 민감 작업(비밀번호 변경)은 현재 비밀번호로 재인증
    if not check_password_hash(g.user['password_hash'], current):
        flash('현재 비밀번호가 올바르지 않습니다.')
        return redirect(url_for('profile'))
    err = validate_password(new)
    if err:
        flash(err)
        return redirect(url_for('profile'))
    if new != new2:
        flash('새 비밀번호 확인이 일치하지 않습니다.')
        return redirect(url_for('profile'))
    db = get_db()
    db.execute("UPDATE user SET password_hash = ? WHERE id = ?",
               (generate_password_hash(new), g.user['id']))
    db.commit()
    log_event(g.user['id'], 'password.change', '')
    flash('비밀번호가 변경되었습니다.')
    return redirect(url_for('profile'))


@app.route('/user/<user_id>')
@login_required
def user_profile(user_id):
    user = query_db("SELECT * FROM user WHERE id = ?", (user_id,), one=True)
    if user is None:
        abort(404)
    products = query_db(
        "SELECT * FROM product WHERE seller_id = ? AND status = 'active'"
        " ORDER BY created_at DESC", (user_id,))
    return render_template('user_profile.html', target=user, products=products)


# ---------------------------------------------------------------------------
# 상품
# ---------------------------------------------------------------------------
def parse_price(raw):
    try:
        price = int(raw)
    except (TypeError, ValueError):
        return None
    if price < 0 or price > PRICE_MAX:
        return None
    return price


def save_image(file):
    """업로드 이미지 검증 후 저장. 반환: (파일명 또는 None, 오류메시지 또는 None)."""
    if not file or not file.filename:
        return None, None
    ext = file.filename.rsplit('.', 1)[-1].lower() if '.' in file.filename else ''
    if ext not in ALLOWED_IMAGE_EXT:
        return None, '이미지는 png/jpg/jpeg/gif/webp 형식만 허용됩니다.'
    head = file.read(16)
    file.seek(0)
    # 확장자 위조 방지: 매직 바이트로 실제 이미지인지 확인
    if ext == 'webp':
        ok = head[:4] == b'RIFF' and head[8:12] == b'WEBP'
    else:
        ok = any(head.startswith(m) for m, _ in IMAGE_MAGIC)
    if not ok:
        return None, '이미지 파일 형식이 올바르지 않습니다.'
    # 사용자 입력 파일명을 쓰지 않고 서버에서 난수 이름 생성 (경로 조작 방지)
    name = f"{uuid.uuid4().hex}.{ext}"
    file.save(os.path.join(UPLOAD_DIR, name))
    return name, None


def delete_image(name):
    if not name:
        return
    path = os.path.join(UPLOAD_DIR, os.path.basename(name))
    if os.path.exists(path):
        os.remove(path)


def validate_product_form():
    title = request.form.get('title', '').strip()
    description = request.form.get('description', '').strip()
    price = parse_price(request.form.get('price'))
    if not title or len(title) > TITLE_MAX:
        return None, f'상품명은 1~{TITLE_MAX}자여야 합니다.'
    if not description or len(description) > DESC_MAX:
        return None, f'상품 설명은 1~{DESC_MAX}자여야 합니다.'
    if price is None:
        return None, f'가격은 0 ~ {PRICE_MAX:,} 사이의 정수여야 합니다.'
    return (title, description, price), None


@app.route('/product/new', methods=['GET', 'POST'])
@login_required
def new_product():
    if request.method == 'POST':
        fields, err = validate_product_form()
        if err:
            flash(err)
            return redirect(url_for('new_product'))
        image, err = save_image(request.files.get('image'))
        if err:
            flash(err)
            return redirect(url_for('new_product'))
        title, description, price = fields
        db = get_db()
        product_id = str(uuid.uuid4())
        db.execute(
            "INSERT INTO product (id, title, description, price, image, seller_id, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (product_id, title, description, price, image, g.user['id'], now_str()))
        db.commit()
        flash('상품이 등록되었습니다.')
        return redirect(url_for('view_product', product_id=product_id))
    return render_template('new_product.html')


@app.route('/product/<product_id>')
@login_required
def view_product(product_id):
    product = query_db("SELECT * FROM product WHERE id = ?", (product_id,), one=True)
    if product is None:
        abort(404)
    is_manager = g.user['id'] == product['seller_id'] or g.user['role'] == 'admin'
    # 차단된 상품은 판매자/관리자 외에는 볼 수 없음
    if product['status'] == 'blocked' and not is_manager:
        abort(404)
    seller = query_db("SELECT * FROM user WHERE id = ?", (product['seller_id'],), one=True)
    return render_template('view_product.html', product=product, seller=seller,
                           is_manager=is_manager)


def get_own_product_or_403(product_id):
    product = query_db("SELECT * FROM product WHERE id = ?", (product_id,), one=True)
    if product is None:
        abort(404)
    # 소유자 검증 (IDOR 방지): 본인 또는 관리자만 수정/삭제 가능
    if product['seller_id'] != g.user['id'] and g.user['role'] != 'admin':
        abort(403)
    return product


@app.route('/product/<product_id>/edit', methods=['GET', 'POST'])
@login_required
def edit_product(product_id):
    product = get_own_product_or_403(product_id)
    if request.method == 'POST':
        fields, err = validate_product_form()
        if err:
            flash(err)
            return redirect(url_for('edit_product', product_id=product_id))
        image, err = save_image(request.files.get('image'))
        if err:
            flash(err)
            return redirect(url_for('edit_product', product_id=product_id))
        title, description, price = fields
        db = get_db()
        if image:
            delete_image(product['image'])
            db.execute("UPDATE product SET image = ? WHERE id = ?", (image, product_id))
        db.execute(
            "UPDATE product SET title = ?, description = ?, price = ? WHERE id = ?",
            (title, description, price, product_id))
        db.commit()
        flash('상품이 수정되었습니다.')
        return redirect(url_for('view_product', product_id=product_id))
    return render_template('edit_product.html', product=product)


@app.route('/product/<product_id>/delete', methods=['POST'])
@login_required
def delete_product(product_id):
    product = get_own_product_or_403(product_id)
    db = get_db()
    delete_image(product['image'])
    db.execute("DELETE FROM report WHERE target_type = 'product' AND target_id = ?",
               (product_id,))
    db.execute("DELETE FROM product WHERE id = ?", (product_id,))
    db.commit()
    log_event(g.user['id'], 'product.delete', f'product={product_id}')
    flash('상품이 삭제되었습니다.')
    return redirect(url_for('dashboard'))


# ---------------------------------------------------------------------------
# 신고
# ---------------------------------------------------------------------------
@app.route('/report', methods=['GET', 'POST'])
@login_required
def report():
    if request.method == 'POST':
        target_type = request.form.get('target_type', '')
        target_id = request.form.get('target_id', '').strip()
        reason = request.form.get('reason', '').strip()
        if target_type not in ('user', 'product'):
            flash('신고 대상 유형이 올바르지 않습니다.')
            return redirect(url_for('report'))
        if not (REASON_MIN <= len(reason) <= REASON_MAX):
            flash(f'신고 사유는 {REASON_MIN}~{REASON_MAX}자로 작성해주세요.')
            return redirect(url_for('report'))
        if target_type == 'user':
            target = query_db("SELECT id FROM user WHERE id = ?", (target_id,), one=True)
            if target and target['id'] == g.user['id']:
                flash('자기 자신은 신고할 수 없습니다.')
                return redirect(url_for('report'))
        else:
            target = query_db("SELECT id, seller_id FROM product WHERE id = ?",
                              (target_id,), one=True)
            if target and target['seller_id'] == g.user['id']:
                flash('자신의 상품은 신고할 수 없습니다.')
                return redirect(url_for('report'))
        if target is None:
            flash('신고 대상을 찾을 수 없습니다.')
            return redirect(url_for('report'))
        db = get_db()
        try:
            db.execute(
                "INSERT INTO report (id, reporter_id, target_type, target_id, reason, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (str(uuid.uuid4()), g.user['id'], target_type, target_id, reason, now_str()))
            db.commit()
        except sqlite3.IntegrityError:
            flash('이미 신고한 대상입니다.')  # 동일 대상 반복 신고 방지
            return redirect(url_for('report'))
        log_event(g.user['id'], 'report.submit', f'{target_type}={target_id}')
        apply_report_threshold(target_type, target_id)
        flash('신고가 접수되었습니다.')
        return redirect(url_for('dashboard'))
    target_type = request.args.get('type', '')
    target_id = request.args.get('id', '')
    return render_template('report.html', target_type=target_type, target_id=target_id)


def apply_report_threshold(target_type, target_id):
    """누적 신고 수가 임계값에 도달하면 자동 제재."""
    db = get_db()
    count = query_db(
        "SELECT COUNT(*) AS c FROM report WHERE target_type = ? AND target_id = ?"
        " AND status != 'rejected'", (target_type, target_id), one=True)['c']
    if target_type == 'product' and count >= REPORT_THRESHOLD_PRODUCT:
        db.execute("UPDATE product SET status = 'blocked' WHERE id = ?", (target_id,))
        db.commit()
        log_event(None, 'product.auto_block', f'product={target_id} reports={count}')
    elif target_type == 'user' and count >= REPORT_THRESHOLD_USER:
        # 관리자 계정은 자동 휴면 대상에서 제외
        db.execute("UPDATE user SET status = 'dormant' WHERE id = ? AND role = 'user'",
                   (target_id,))
        db.commit()
        log_event(None, 'user.auto_dormant', f'user={target_id} reports={count}')


# ---------------------------------------------------------------------------
# 송금
# ---------------------------------------------------------------------------
@app.route('/transfer', methods=['GET', 'POST'])
@login_required
def transfer():
    if request.method == 'POST':
        receiver_name = request.form.get('receiver', '').strip()
        memo = request.form.get('memo', '').strip()[:100]
        try:
            amount = int(request.form.get('amount', ''))
        except ValueError:
            amount = -1
        # 금액은 서버에서 검증: 양의 정수 + 상한 (음수 송금으로 잔액 탈취 불가)
        if amount <= 0 or amount > TRANSFER_MAX:
            flash(f'송금액은 1 ~ {TRANSFER_MAX:,} 사이의 정수여야 합니다.')
            return redirect(url_for('transfer'))
        receiver = query_db(
            "SELECT * FROM user WHERE username = ? AND status = 'active'",
            (receiver_name,), one=True)
        if receiver is None:
            flash('받는 사용자를 찾을 수 없습니다.')
            return redirect(url_for('transfer'))
        if receiver['id'] == g.user['id']:
            flash('자기 자신에게는 송금할 수 없습니다.')
            return redirect(url_for('transfer'))
        db = get_db()
        # 원자적 차감: 조건부 UPDATE로 잔액 부족/동시 요청 경합 방지
        cur = db.execute(
            "UPDATE user SET balance = balance - ? WHERE id = ? AND balance >= ?",
            (amount, g.user['id'], amount))
        if cur.rowcount == 0:
            db.rollback()
            flash('잔액이 부족합니다.')
            return redirect(url_for('transfer'))
        db.execute("UPDATE user SET balance = balance + ? WHERE id = ?",
                   (amount, receiver['id']))
        db.execute(
            "INSERT INTO transfer (id, sender_id, receiver_id, amount, memo, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (str(uuid.uuid4()), g.user['id'], receiver['id'], amount, memo, now_str()))
        db.commit()
        log_event(g.user['id'], 'transfer', f'to={receiver["id"]} amount={amount}')
        flash(f'{receiver_name}님에게 {amount:,}P를 송금했습니다.')
        return redirect(url_for('transfer'))
    history = query_db(
        "SELECT t.*, s.username AS sender_name, r.username AS receiver_name"
        " FROM transfer t JOIN user s ON s.id = t.sender_id"
        " JOIN user r ON r.id = t.receiver_id"
        " WHERE t.sender_id = ? OR t.receiver_id = ?"
        " ORDER BY t.created_at DESC LIMIT 50", (g.user['id'], g.user['id']))
    to = request.args.get('to', '')[:20]
    return render_template('transfer.html', history=history, prefill_to=to)


# ---------------------------------------------------------------------------
# 1:1 채팅
# ---------------------------------------------------------------------------
def dm_room(a, b):
    return 'dm-' + '-'.join(sorted([a, b]))


@app.route('/chats')
@login_required
def chat_list():
    # 내가 참여한 DM 방 이름('dm-<uuid1>-<uuid2>', uuid는 36자 고정)에서 상대 ID 추출
    rooms = query_db(
        "SELECT DISTINCT room FROM chat_message"
        " WHERE room LIKE 'dm-%' AND room LIKE '%' || ? || '%'", (g.user['id'],))
    peer_ids = set()
    for r in rooms:
        body = r['room'][3:]
        a, b = body[:36], body[37:]
        if a == g.user['id']:
            peer_ids.add(b)
        elif b == g.user['id']:
            peer_ids.add(a)
    peers = []
    if peer_ids:
        placeholders = ','.join('?' * len(peer_ids))
        peers = query_db(
            f"SELECT id, username FROM user WHERE id IN ({placeholders})",
            tuple(peer_ids))
    return render_template('chat_list.html', peers=peers)


@app.route('/chat/<peer_id>')
@login_required
def chat_room(peer_id):
    peer = query_db("SELECT id, username FROM user WHERE id = ?", (peer_id,), one=True)
    if peer is None or peer['id'] == g.user['id']:
        abort(404)
    room = dm_room(g.user['id'], peer_id)
    messages = query_db(
        "SELECT c.content, c.created_at, u.username, c.sender_id FROM chat_message c"
        " JOIN user u ON u.id = c.sender_id WHERE c.room = ?"
        " ORDER BY c.created_at ASC LIMIT 200", (room,))
    return render_template('chat_room.html', peer=peer, messages=messages)


# ---------------------------------------------------------------------------
# 관리자
# ---------------------------------------------------------------------------
@app.route('/admin')
@admin_required
def admin_dashboard():
    stats = {
        'users': query_db("SELECT COUNT(*) AS c FROM user", one=True)['c'],
        'dormant': query_db("SELECT COUNT(*) AS c FROM user WHERE status='dormant'", one=True)['c'],
        'products': query_db("SELECT COUNT(*) AS c FROM product", one=True)['c'],
        'blocked': query_db("SELECT COUNT(*) AS c FROM product WHERE status='blocked'", one=True)['c'],
        'reports': query_db("SELECT COUNT(*) AS c FROM report WHERE status='pending'", one=True)['c'],
    }
    logs = query_db("SELECT * FROM audit_log ORDER BY created_at DESC LIMIT 30")
    return render_template('admin/dashboard.html', stats=stats, logs=logs)


@app.route('/admin/users')
@admin_required
def admin_users():
    users = query_db(
        "SELECT u.*, (SELECT COUNT(*) FROM report r WHERE r.target_type='user'"
        "  AND r.target_id = u.id AND r.status != 'rejected') AS report_count"
        " FROM user u ORDER BY u.created_at DESC")
    return render_template('admin/users.html', users=users)


@app.route('/admin/users/<user_id>/status', methods=['POST'])
@admin_required
def admin_user_status(user_id):
    action = request.form.get('action')
    user = query_db("SELECT * FROM user WHERE id = ?", (user_id,), one=True)
    if user is None:
        abort(404)
    if user['role'] == 'admin':
        flash('관리자 계정은 상태를 변경할 수 없습니다.')
        return redirect(url_for('admin_users'))
    db = get_db()
    if action == 'dormant':
        db.execute("UPDATE user SET status = 'dormant' WHERE id = ?", (user_id,))
    elif action == 'activate':
        db.execute("UPDATE user SET status = 'active' WHERE id = ?", (user_id,))
    else:
        abort(400)
    db.commit()
    log_event(g.user['id'], f'admin.user.{action}', f'user={user_id}')
    flash('사용자 상태가 변경되었습니다.')
    return redirect(url_for('admin_users'))


@app.route('/admin/products')
@admin_required
def admin_products():
    products = query_db(
        "SELECT p.*, u.username AS seller_name,"
        " (SELECT COUNT(*) FROM report r WHERE r.target_type='product'"
        "  AND r.target_id = p.id AND r.status != 'rejected') AS report_count"
        " FROM product p JOIN user u ON u.id = p.seller_id ORDER BY p.created_at DESC")
    return render_template('admin/products.html', products=products)


@app.route('/admin/products/<product_id>/status', methods=['POST'])
@admin_required
def admin_product_status(product_id):
    action = request.form.get('action')
    product = query_db("SELECT * FROM product WHERE id = ?", (product_id,), one=True)
    if product is None:
        abort(404)
    db = get_db()
    if action == 'block':
        db.execute("UPDATE product SET status = 'blocked' WHERE id = ?", (product_id,))
    elif action == 'unblock':
        db.execute("UPDATE product SET status = 'active' WHERE id = ?", (product_id,))
    elif action == 'delete':
        delete_image(product['image'])
        db.execute("DELETE FROM report WHERE target_type='product' AND target_id = ?",
                   (product_id,))
        db.execute("DELETE FROM product WHERE id = ?", (product_id,))
    else:
        abort(400)
    db.commit()
    log_event(g.user['id'], f'admin.product.{action}', f'product={product_id}')
    flash('상품 상태가 변경되었습니다.')
    return redirect(url_for('admin_products'))


@app.route('/admin/reports')
@admin_required
def admin_reports():
    reports = query_db(
        "SELECT r.*, u.username AS reporter_name FROM report r"
        " JOIN user u ON u.id = r.reporter_id ORDER BY"
        " CASE r.status WHEN 'pending' THEN 0 ELSE 1 END, r.created_at DESC")
    return render_template('admin/reports.html', reports=reports)


@app.route('/admin/reports/<report_id>/resolve', methods=['POST'])
@admin_required
def admin_resolve_report(report_id):
    action = request.form.get('action')
    rep = query_db("SELECT * FROM report WHERE id = ?", (report_id,), one=True)
    if rep is None:
        abort(404)
    if action not in ('accepted', 'rejected'):
        abort(400)
    db = get_db()
    db.execute("UPDATE report SET status = ? WHERE id = ?", (action, report_id))
    if action == 'accepted':
        if rep['target_type'] == 'product':
            db.execute("UPDATE product SET status = 'blocked' WHERE id = ?",
                       (rep['target_id'],))
        else:
            db.execute("UPDATE user SET status = 'dormant' WHERE id = ? AND role='user'",
                       (rep['target_id'],))
    db.commit()
    log_event(g.user['id'], f'admin.report.{action}', f'report={report_id}')
    flash('신고가 처리되었습니다.')
    return redirect(url_for('admin_reports'))


# ---------------------------------------------------------------------------
# Socket.IO (전체 채팅 / 1:1 채팅)
# ---------------------------------------------------------------------------
def socket_user():
    """소켓 이벤트에서 세션 기반으로 사용자 인증 (클라이언트가 보낸 이름은 신뢰하지 않음)."""
    user_id = session.get('user_id')
    if not user_id:
        return None
    return query_db(
        "SELECT * FROM user WHERE id = ? AND status = 'active'", (user_id,), one=True)


def chat_rate_limited(user_id):
    times = _chat_times[user_id]
    now = time.time()
    while times and now - times[0] > CHAT_RATE_WINDOW:
        times.popleft()
    if len(times) >= CHAT_RATE_COUNT:
        return True
    times.append(now)
    return False


def clean_message(data):
    if not isinstance(data, dict):
        return None
    msg = data.get('message')
    if not isinstance(msg, str):
        return None
    msg = msg.strip()
    if not msg or len(msg) > CHAT_MAX:
        return None
    return msg


@socketio.on('connect')
def on_connect():
    if socket_user() is None:
        return False  # 미인증 연결 거부


@socketio.on('send_message')
def handle_global_message(data):
    user = socket_user()
    if user is None:
        return
    msg = clean_message(data)
    if msg is None:
        emit('error_message', {'error': '메시지는 1~500자여야 합니다.'})
        return
    if chat_rate_limited(user['id']):
        emit('error_message', {'error': '메시지를 너무 자주 보내고 있습니다.'})
        return
    db = get_db()
    db.execute(
        "INSERT INTO chat_message (id, room, sender_id, content, created_at)"
        " VALUES (?, 'global', ?, ?, ?)",
        (str(uuid.uuid4()), user['id'], msg, now_str()))
    db.commit()
    emit('message', {'username': user['username'], 'message': msg,
                     'message_id': str(uuid.uuid4())}, broadcast=True)


@socketio.on('join_dm')
def handle_join_dm(data):
    user = socket_user()
    if user is None or not isinstance(data, dict):
        return
    peer_id = data.get('peer_id', '')
    peer = query_db("SELECT id FROM user WHERE id = ?", (peer_id,), one=True)
    if peer is None or peer_id == user['id']:
        return
    # 본인이 속한 방에만 join 가능 (타인 간 DM 도청 불가)
    join_room(dm_room(user['id'], peer_id))


@socketio.on('dm_message')
def handle_dm_message(data):
    user = socket_user()
    if user is None or not isinstance(data, dict):
        return
    peer_id = data.get('peer_id', '')
    peer = query_db("SELECT id FROM user WHERE id = ?", (peer_id,), one=True)
    if peer is None or peer_id == user['id']:
        return
    msg = clean_message(data)
    if msg is None:
        emit('error_message', {'error': '메시지는 1~500자여야 합니다.'})
        return
    if chat_rate_limited(user['id']):
        emit('error_message', {'error': '메시지를 너무 자주 보내고 있습니다.'})
        return
    room = dm_room(user['id'], peer_id)
    db = get_db()
    db.execute(
        "INSERT INTO chat_message (id, room, sender_id, content, created_at)"
        " VALUES (?, ?, ?, ?, ?)",
        (str(uuid.uuid4()), room, user['id'], msg, now_str()))
    db.commit()
    emit('dm_message', {'username': user['username'], 'sender_id': user['id'],
                        'message': msg}, to=room)


# ---------------------------------------------------------------------------
# 오류 처리 (내부 정보 비노출)
# ---------------------------------------------------------------------------
@app.errorhandler(CSRFError)
def handle_csrf_error(e):
    return render_template('error.html', code=400,
                           message='요청 검증에 실패했습니다. 다시 시도해주세요.'), 400


@app.errorhandler(400)
def bad_request(e):
    return render_template('error.html', code=400, message='잘못된 요청입니다.'), 400


@app.errorhandler(403)
def forbidden(e):
    return render_template('error.html', code=403, message='접근 권한이 없습니다.'), 403


@app.errorhandler(404)
def not_found(e):
    return render_template('error.html', code=404, message='페이지를 찾을 수 없습니다.'), 404


@app.errorhandler(413)
def too_large(e):
    return render_template('error.html', code=413,
                           message='업로드 용량 제한(2MB)을 초과했습니다.'), 413


@app.errorhandler(500)
def server_error(e):
    # 스택 트레이스 등 내부 정보는 사용자에게 노출하지 않음
    return render_template('error.html', code=500,
                           message='서버 오류가 발생했습니다.'), 500


init_db()

if __name__ == '__main__':
    # debug=True 금지: Werkzeug 디버거 콘솔(RCE) 및 스택 트레이스 노출 방지
    # allow_unsafe_werkzeug는 로컬 개발 실행용 — 운영 배포는 README의 gunicorn+HTTPS 안내 참조
    socketio.run(app, host='127.0.0.1', port=5000, debug=False,
                 allow_unsafe_werkzeug=True)
