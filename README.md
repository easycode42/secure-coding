# Tiny Second-hand Shopping Platform

화이트햇스쿨 4기 Secure Coding 과제 — 보안 약점을 최소화한 중고거래 플랫폼입니다.
[ugonfor/secure-coding](https://github.com/ugonfor/secure-coding) 스켈레톤을 기반으로,
스켈레톤에 존재하던 보안 약점을 제거하고 최소 요구사항 전체를 구현했습니다.

## 주요 기능

| 분류 | 기능 |
|---|---|
| 사용자 | 회원가입, 로그인/로그아웃, 마이페이지(소개글·비밀번호 변경), 사용자 프로필 조회 |
| 상품 | 등록(이미지 업로드), 조회, 상세 페이지, 수정/삭제(소유자만), 검색 |
| 소통 | 전체 실시간 채팅, 1:1 채팅 (Socket.IO) |
| 신고 | 상품/사용자 신고, 누적 5회 시 상품 자동 차단·사용자 자동 휴면 전환 |
| 송금 | 사용자 간 포인트 송금(가입 시 1,000,000P 지급), 거래 내역 |
| 관리자 | 통계 대시보드, 사용자(휴면/활성), 상품(차단/삭제), 신고 처리, 감사 로그 |

## 환경 설정 및 실행 방법

Linux(Ubuntu) / WSL 기준. Python 3.9 이상이 필요합니다.

### 1) conda 사용 (권장 — 수업 기준)

```bash
git clone <this-repository>
cd secure-coding
conda env create -f enviroments.yaml
conda activate secure_coding
```

### 2) venv 사용

```bash
git clone <this-repository>
cd secure-coding
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 서버 실행

```bash
# 관리자 비밀번호를 지정하여 실행 (지정하지 않으면 랜덤 생성 후 콘솔에 1회 출력)
ADMIN_PASSWORD='원하는비밀번호' python app.py
```

- 접속: http://127.0.0.1:5000
- 최초 실행 시 `instance/market.db`(SQLite)와 관리자 계정(`admin`)이 자동 생성됩니다.
- `SECRET_KEY`는 환경변수 또는 `instance/secret_key` 파일(자동 생성, 권한 600)에서 로드됩니다.

### 외부 공개 테스트 (선택)

```bash
sudo snap install ngrok
ngrok http 5000
```

### 테스트 실행

```bash
pip install pytest
DATABASE_PATH=/tmp/test.db ADMIN_PASSWORD='AdminPass123!' python -m pytest tests/ -v
```

보안 체크리스트 항목(비밀번호 해싱, CSRF, XSS, SQLi, IDOR, 로그인 잠금, 송금 검증,
신고 임계값 등)을 검증하는 25개의 테스트가 포함되어 있습니다.

## 적용한 보안 조치 요약

| # | 약점 (스켈레톤/개발 중 발견) | 조치 |
|---|---|---|
| 1 | 비밀번호 평문 저장 | Werkzeug `generate_password_hash` (salt 포함 해시) |
| 2 | 하드코딩 SECRET_KEY(`'secret!'`) | 환경변수/전용 파일(권한 600)에서 로드, 랜덤 생성 |
| 3 | CSRF 방어 부재 | Flask-WTF `CSRFProtect` — 모든 POST 폼에 토큰 |
| 4 | 세션 보호 미비 | HttpOnly·SameSite=Lax·(HTTPS 시) Secure, 30분 만료, 로그인 시 세션 재발급(고정 방지) |
| 5 | 로그인 무차별 대입 가능 | 5회 실패 시 5분 잠금, 계정 존재 여부 비노출 오류 메시지 |
| 6 | 채팅 사용자명 클라이언트 신뢰(위장 가능) | Socket.IO 이벤트에서 서버 세션 기준 인증·이름 부여 |
| 7 | XSS (상품/채팅/프로필 입력) | Jinja2 자동 이스케이프 + 채팅은 `textContent` 렌더링 + CSP(`script-src 'self'`, 인라인 금지) |
| 8 | SQL 인젝션 | 전 쿼리 파라미터 바인딩, LIKE 와일드카드 이스케이프 |
| 9 | 접근 제어 부재 (IDOR) | 로그인/관리자 데코레이터, 상품 수정·삭제 시 소유자 검증 |
| 10 | 가격을 TEXT로 저장(검증 없음) | 정수형 + 범위 검증(0~1억) |
| 11 | 파일 업로드 검증 부재 | 확장자+매직바이트 검증, 난수 파일명, 2MB 제한 |
| 12 | 송금 로직 부정 조작 | 양의 정수·상한 검증, 조건부 UPDATE로 원자적 차감(음수/잔액초과/경합 차단) |
| 13 | 신고 남용 | 중복 신고 방지(UNIQUE), 자기 신고 금지, 사유 길이 검증, 관리자 검토 |
| 14 | `debug=True` (Werkzeug 콘솔 RCE) | `debug=False`, 커스텀 오류 페이지(내부 정보 비노출) |
| 15 | 보안 헤더 부재 | CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy |
| 16 | 외부 CDN 스크립트 의존 | Socket.IO 클라이언트 로컬 서빙 (CSP `script-src 'self'` 유지) |

자세한 내용은 제출 보고서와 `secure_coding_checklist.csv`를 참고하세요.

## 운영 배포 시 주의

- `python app.py`는 개발용 서버입니다. 운영 환경에서는 `gunicorn -k eventlet -w 1 app:app`
  등 WSGI 서버 + 리버스 프록시(HTTPS 종단) 뒤에서 실행하세요.
- HTTPS 환경에서는 `COOKIE_SECURE=1` 환경변수로 Secure 쿠키를 활성화하세요.
- `ADMIN_PASSWORD`, `SECRET_KEY`는 환경변수로 주입하는 것을 권장합니다.

## 프로젝트 구조

```
app.py                     # 애플리케이션 전체 (라우트/DB/SocketIO/보안 설정)
templates/                 # Jinja2 템플릿 (admin/ 포함)
static/css, static/js      # 외부 CSS/JS (CSP 인라인 금지 대응)
static/uploads/            # 상품 이미지 (난수 파일명)
tests/test_security.py     # 보안 요구사항 검증 테스트 25종
secure_coding_checklist.csv# 보안 체크리스트 (점검 결과 포함)
enviroments.yaml           # conda 환경 정의
requirements.txt           # pip 의존성
```
