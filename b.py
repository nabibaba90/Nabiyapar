#!/usr/bin/env python3
# b.py - Tam sürüm (CSP fix + assets servis + mevcut güvenlik katmanları)
# Çalıştır: python b.py

from flask import Flask, request, jsonify, Response, send_from_directory, session
import requests
from functools import wraps
import time
import threading
import re
import os
import logging
from collections import defaultdict
from urllib.parse import urlparse
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# crypto helpers (PBKDF2 fallback)
import hashlib
import hmac
import binascii

# optional redis
try:
    import redis
    REDIS_AVAILABLE = True
except Exception:
    REDIS_AVAILABLE = False

# ----------------- CONFIG -----------------
SECRET_KEY = os.environ.get('SECRET_KEY',
    '9f3a7b2e0d5c1a8e6f4b2c9d1e7a8f3c9b6d1e2f0a3b4c5d6e7f8a9b0c1d2e3'
)

VIP_CREDENTIALS = {
    'username': os.environ.get('VIP_USERNAME', 'keneviz'),
    'password': os.environ.get('VIP_PASSWORD', 'U7#v9qLr8z!p2Xg6Ew@t4sY1mN0c8Rz5')
}
FREE_CREDENTIALS = {
    'username': os.environ.get('FREE_USERNAME', 'free_user'),
    'password': os.environ.get('FREE_PASSWORD', 'F9$y2Kp7!zQ4mR6bT1wX3vS8nH5cL0a')
}

RATE_LIMIT_PER_MINUTE = int(os.environ.get('RATE_LIMIT_PER_MINUTE', '15'))
BLOCK_SECONDS = int(os.environ.get('BLOCK_SECONDS', '300'))
GLOBAL_REQUEST_THRESHOLD_10S = int(os.environ.get('GLOBAL_REQUEST_THRESHOLD_10S', '1500'))
MAX_CONCURRENT_REQUESTS = int(os.environ.get('MAX_CONCURRENT_REQUESTS', '100'))

ALLOWED_OUTBOUND_HOSTS = os.environ.get('ALLOWED_OUTBOUND_HOSTS', 'ezelnabapi.onrender.com').split(',')

REDIS_URL = os.environ.get('REDIS_URL', 'redis://127.0.0.1:6379/0')

# ----------------- APP SETUP -----------------
app = Flask(__name__, static_folder='static')
app.secret_key = SECRET_KEY
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=False  # HTTPS varsa True yap
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger('b_py_full')

# ----------------- HTTP SESSION WITH RETRIES -----------------
session_requests = requests.Session()
retries = Retry(total=2, backoff_factor=0.3, status_forcelist=(500, 502, 503, 504))
session_requests.mount('https://', HTTPAdapter(max_retries=retries))
session_requests.mount('http://', HTTPAdapter(max_retries=retries))

# ----------------- STORAGE: Redis veya In-memory fallback -----------------
if REDIS_AVAILABLE:
    try:
        redis_client = redis.from_url(REDIS_URL, decode_responses=True)
        redis_client.ping()
        logger.info('Redis bağlantısı başarılı, rate-limit Redis üzerinden çalışacak.')
        USE_REDIS = True
    except Exception as e:
        logger.warning('Redis kullanılamıyor, in-memory fallback. Hata: %s', e)
        redis_client = None
        USE_REDIS = False
else:
    redis_client = None
    USE_REDIS = False
    logger.info('redis kütüphanesi bulunamadı, in-memory fallback.')

# in-memory
lock = threading.Lock()
requests_by_ip = defaultdict(list)
blocked_ips = {}
recent_global_requests = []
concurrent_semaphore = threading.BoundedSemaphore(value=MAX_CONCURRENT_REQUESTS)

# ----------------- PASSWORD HASHING (PBKDF2 fallback) -----------------
PBKDF2_ITERATIONS = int(os.environ.get('PBKDF2_ITERATIONS', '100000'))

def _pbkdf2_hmac_fallback(password: bytes, salt: bytes, iterations: int = PBKDF2_ITERATIONS) -> bytes:
    if iterations <= 0:
        raise ValueError('Invalid iterations')
    block = 1
    int_block = block.to_bytes(4, 'big')
    u = hmac.new(password, salt + int_block, hashlib.sha256).digest()
    result = bytearray(u)
    for _ in range(1, iterations):
        u = hmac.new(password, u, hashlib.sha256).digest()
        for i in range(len(result)):
            result[i] ^= u[i]
    return bytes(result)

def hash_password(password: str, salt=None, iterations: int = PBKDF2_ITERATIONS) -> str:
    if salt is None:
        salt = os.urandom(16)
    pwd = password.encode('utf-8')
    dk = _pbkdf2_hmac_fallback(pwd, salt, iterations)
    return f"{iterations}${binascii.hexlify(salt).decode()}${binascii.hexlify(dk).decode()}"

def verify_password_hash(stored: str, password: str) -> bool:
    try:
        parts = stored.split('$')
        iterations = int(parts[0])
        salt = binascii.unhexlify(parts[1])
        expected = parts[2]
        pwd = password.encode('utf-8')
        dk = _pbkdf2_hmac_fallback(pwd, salt, iterations)
        return hmac.compare_digest(binascii.hexlify(dk).decode(), expected)
    except Exception:
        return False

VIP_PASSWORD_HASH = hash_password(VIP_CREDENTIALS['password'])
FREE_PASSWORD_HASH = hash_password(FREE_CREDENTIALS['password'])

def verify_password(username, password):
    if username == VIP_CREDENTIALS['username']:
        return verify_password_hash(VIP_PASSWORD_HASH, password)
    if username == FREE_CREDENTIALS['username']:
        return verify_password_hash(FREE_PASSWORD_HASH, password)
    return False

# ----------------- VALIDATION HELPERS -----------------
re_digits = re.compile(r"^\d+$")
re_safe_domain = re.compile(r"^[a-zA-Z0-9.-]+$")
re_safe_simple = re.compile(r"^[\w @._-]+$")

def is_valid_tc(tc: str) -> bool:
    return bool(tc and re_digits.match(tc) and len(tc) == 11)

def is_valid_gsm(gsm: str) -> bool:
    return bool(gsm and re_digits.match(gsm) and 9 <= len(gsm) <= 15)

def is_safe_domain(domain: str) -> bool:
    if not domain or '://' in domain:
        return False
    return bool(re_safe_domain.match(domain))

def safe_param(s: str, max_len=200) -> bool:
    return bool(s is not None and len(s) <= max_len and re_safe_simple.match(s))

# ----------------- RATE LIMIT HELPERS -----------------
def get_remote_addr():
    xff = request.headers.get('X-Forwarded-For', '')
    if xff:
        return xff.split(',')[0].strip()
    return request.remote_addr or 'unknown'

def is_blocked(ip):
    now = int(time.time())
    if USE_REDIS:
        b = redis_client.get(f"blocked:{ip}")
        return bool(b)
    else:
        expiry = blocked_ips.get(ip)
        if expiry and expiry > now:
            return True
        if expiry and expiry <= now:
            with lock:
                blocked_ips.pop(ip, None)
        return False

def record_request(ip):
    now = int(time.time())
    if USE_REDIS:
        key = f"rl:{ip}"
        pipe = redis_client.pipeline()
        pipe.incr(key, 1)
        pipe.expire(key, 60)
        pipe.execute()
        redis_client.incr("global:10s", 1)
        redis_client.expire("global:10s", 10)
    else:
        with lock:
            lst = requests_by_ip[ip]
            lst.append(now)
            while lst and lst[0] < now - 60:
                lst.pop(0)
            recent_global_requests.append(now)
            while recent_global_requests and recent_global_requests[0] < now - 10:
                recent_global_requests.pop(0)

def rate_limit_exceeded(ip):
    if USE_REDIS:
        count = redis_client.get(f"rl:{ip}")
        try:
            c = int(count or 0)
        except:
            c = 0
        return c > RATE_LIMIT_PER_MINUTE
    else:
        with lock:
            lst = requests_by_ip[ip]
            now = int(time.time())
            while lst and lst[0] < now - 60:
                lst.pop(0)
            return len(lst) > RATE_LIMIT_PER_MINUTE

def too_many_global_requests():
    if USE_REDIS:
        val = redis_client.get("global:10s")
        try:
            return int(val or 0) > GLOBAL_REQUEST_THRESHOLD_10S
        except:
            return False
    else:
        with lock:
            return len(recent_global_requests) > GLOBAL_REQUEST_THRESHOLD_10S

def temporary_block(ip):
    if USE_REDIS:
        redis_client.setex(f"blocked:{ip}", BLOCK_SECONDS, "1")
    else:
        with lock:
            blocked_ips[ip] = int(time.time()) + BLOCK_SECONDS
    logger.warning("IP %s geçici olarak engellendi (%d sn)", ip, BLOCK_SECONDS)

# ----------------- DECORATORS -----------------
def rate_limit(f):
    @wraps(f)
    def wrapped(*args, **kwargs):
        ip = get_remote_addr()
        if is_blocked(ip):
            return jsonify({'error': 'IP geçici olarak engellendi'}), 403

        record_request(ip)

        if too_many_global_requests():
            logger.error('Global request threshold exceeded — returning 503')
            return jsonify({'error': 'Sunucu yoğunluğu tespit edildi, lütfen daha sonra tekrar deneyin.'}), 503

        if rate_limit_exceeded(ip):
            temporary_block(ip)
            return jsonify({'error': f'Rate limit aşıldı. IP {BLOCK_SECONDS} saniye engellendi.'}), 429

        ua = (request.headers.get('User-Agent') or '').lower()
        suspicious_ua_signs = ['curl/', 'python-requests', 'bot', 'wget', 'scrapy', 'libwww-perl']
        if any(s in ua for s in suspicious_ua_signs) and not session.get('user'):
            logger.info("Suspicious UA from %s: %s", ip, ua)
            if USE_REDIS:
                val = int(redis_client.get(f"rl:{ip}") or 0)
                if val > max(2, RATE_LIMIT_PER_MINUTE // 2):
                    temporary_block(ip)
                    return jsonify({'error': 'Otomatik istek tespit edildi. IP engellendi.'}), 429
            else:
                with lock:
                    if len(requests_by_ip[ip]) > max(2, RATE_LIMIT_PER_MINUTE // 2):
                        temporary_block(ip)
                        return jsonify({'error': 'Otomatik istek tespit edildi. IP engellendi.'}), 429

        acquired = concurrent_semaphore.acquire(blocking=False)
        if not acquired:
            return jsonify({'error': 'Sunucu meşgul. Lütfen tekrar deneyin.'}), 503

        try:
            return f(*args, **kwargs)
        finally:
            concurrent_semaphore.release()
    return wrapped

def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if 'user' not in session:
            return jsonify({'success': False, 'message': 'Giriş gerekli'}), 401
        return f(*args, **kwargs)
    return wrapper

# ----------------- SECURITY HEADERS (CSP güncellendi) -----------------
@app.after_request
def set_security_headers(response):
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'no-referrer-when-downgrade'
    # ÖNEMLİ: inline onclick vs. için 'unsafe-inline' eklendi, bazı CDN'ler için jsdelivr eklendi
    # Eğer Tailwind CDN eval kullanırsa diye 'unsafe-eval' de eklendi (gerekirse kaldırılabilir).
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; "
        "font-src 'self' https://fonts.gstatic.com https://cdnjs.cloudflare.com; "
        "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdn.tailwindcss.com https://cdnjs.cloudflare.com https://cdn.jsdelivr.net; "
        "img-src 'self' data: blob:; "
        "connect-src 'self' https://ezelnabapi.onrender.com;"
    )
    response.headers['Server'] = 'secure-server'
    return response

# ----------------- UTIL: Safe outbound request -----------------
def fetch_api_get(base_url, params=None):
    try:
        parsed = urlparse(base_url)
        host = parsed.hostname
        if host not in ALLOWED_OUTBOUND_HOSTS:
            logger.warning("Outbound host not allowed: %s", host)
            return jsonify({'error': 'Dış API isteği reddedildi (host izinsiz).'}), 403

        resp = session_requests.get(base_url, params=params, timeout=12)
        resp.raise_for_status()
        content_type = resp.headers.get('Content-Type', 'text/html')
        return Response(resp.content, mimetype=content_type)
    except Exception as e:
        logger.exception("Dış API isteği hatası")
        return jsonify({'error': 'Dış API isteğinde hata oluştu.', 'message': str(e)}), 500

# ----------------- STATIC / ASSETS SERVIS -----------------
# Eğer frontend .js/.css dosyalarını /static altına koyduysan, Flask zaten servis eder.
# templates altındaki yardımcı dosyaları da /assets ile servis edelim:
@app.route('/assets/<path:filename>')
@rate_limit
def assets(filename):
    return send_from_directory('templates', filename)

@app.route('/static/<path:filename>')
@rate_limit
def static_files(filename):
    return send_from_directory(app.static_folder, filename)

# ----------------- ROUTES -----------------
@app.route('/')
@rate_limit
def index():
    user = session.get('user')
    if user:
        return send_from_directory('templates', 'index.html')
    return send_from_directory('templates', 'login.html')

@app.route('/login')
@rate_limit
def login_page():
    return send_from_directory('templates', 'login.html')

@app.route('/sorgu.html')
@rate_limit
def sorgu_html():
    return send_from_directory('templates', 'sorgu.html')

@app.route('/abonelik.html')
@rate_limit
def abonelik_html():
    return send_from_directory('templates', 'abonelik.html')

# ---------- Auth / user / stats ----------
@app.route('/api/login', methods=['POST'])
@rate_limit
def api_login():
    data = request.get_json() or {}
    username = (data.get('username') or '').strip()
    password = (data.get('password') or '').strip()
    free_flag = data.get('free', False)

    if free_flag:
        session['user'] = {'username': FREE_CREDENTIALS['username'], 'role': 'free'}
        session.permanent = True
        return jsonify({'success': True, 'role': 'free', 'username': FREE_CREDENTIALS['username']})

    if verify_password(username, password):
        role = 'vip' if username == VIP_CREDENTIALS['username'] else 'free'
        session['user'] = {'username': username, 'role': role}
        session.permanent = True
        return jsonify({'success': True, 'role': role, 'username': username})

    return jsonify({'success': False, 'message': 'Kullanıcı adı veya şifre hatalı'}), 401

@app.route('/api/user', methods=['GET'])
@rate_limit
def api_user():
    u = session.get('user')
    if not u:
        return jsonify({'logged_in': False}), 200
    return jsonify({'logged_in': True, 'username': u.get('username'), 'role': u.get('role')}), 200

@app.route('/api/logout', methods=['POST'])
@rate_limit
def api_logout():
    session.pop('user', None)
    return jsonify({'success': True}), 200

@app.route('/api/stats', methods=['GET'])
@rate_limit
def api_stats():
    data = {
        'queries': 1234567,
        'active': 312,
        'premium': 42
    }
    return jsonify(data)

# ----------------- api_sorgu (TÜM MAPPING) -----------------
@app.route('/api/sorgu', methods=['POST'])
@rate_limit
def api_sorgu():
    data = request.json or {}
    api_name = data.get('api')

    PREMIUM_APIS = {
        'e_kurs', 'prem_ad', 'prem_adres', 'sgk_pro', 'vergi_levhasi', 'facebook',
        'diploma', 'internet', 'personel', 'interpol', 'sehit', 'arac_parca',
        'arac_borc', 'lgs_2', 'vesika', 'ehliyet', 'mhrs_randevu'
    }

    if api_name in PREMIUM_APIS:
        u = session.get('user')
        if not u or u.get('role') != 'vip':
            return jsonify({'error': 'Bu sorgu sadece VIP kullanıcılar içindir.'}), 403

    base = 'https://ezelnabapi.onrender.com/ezelnabi/'

    # --- FULL MAPPING START ---
    if api_name == 'tc_sorgulama':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error': 'Geçersiz TC'}), 400
        return fetch_api_get(base + 'tc_sorgulama', params={'tc': tc})

    elif api_name == 'tc_pro_sorgulama':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error': 'Geçersiz TC'}), 400
        return fetch_api_get(base + 'tc_pro_sorgulama', params={'tc': tc})

    elif api_name == 'hayat_hikayesi':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error': 'Geçersiz TC'}), 400
        return fetch_api_get(base + 'hayat_hikayesi', params={'tc': tc})

    elif api_name == 'ad_soyad':
        ad = (data.get('ad') or '').strip()
        soyad = (data.get('soyad') or '').strip()
        il = (data.get('il') or '').strip()
        ilce = (data.get('ilce') or '').strip()
        if not all(safe_param(x,100) for x in (ad, soyad, il, ilce)): return jsonify({'error':'Geçersiz giriş'}),400
        return fetch_api_get(base + 'ad_soyad', params={'ad':ad,'soyad':soyad,'il':il,'ilce':ilce})

    elif api_name == 'ad_soyad_pro':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error': 'Geçersiz TC'}), 400
        return fetch_api_get(base + 'ad_soyad_pro', params={'tc': tc})

    elif api_name == 'is_yeri':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'is_yeri', params={'tc':tc})

    elif api_name == 'vergi_no':
        vergi = (data.get('vergi') or '').strip()
        if not vergi or len(vergi)>50: return jsonify({'error':'Geçersiz vergi numarası'}),400
        return fetch_api_get(base + 'vergi_no', params={'vergi':vergi})

    elif api_name == 'yas':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'yas', params={'tc':tc})

    elif api_name == 'tc_gsm':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'tc_gsm', params={'tc':tc})

    elif api_name == 'gsm_tc':
        gsm = (data.get('gsm') or '').strip()
        if not is_valid_gsm(gsm): return jsonify({'error':'Geçersiz GSM'}),400
        return fetch_api_get(base + 'gsm_tc', params={'gsm':gsm})

    elif api_name == 'adres':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'adres', params={'tc':tc})

    elif api_name == 'hane':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'hane', params={'tc':tc})

    elif api_name == 'apartman':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'apartman', params={'tc':tc})

    elif api_name == 'ada_parsel':
        il = (data.get('il') or '').strip()
        ada = (data.get('ada') or '').strip()
        parsel = (data.get('parsel') or '').strip()
        if not all(safe_param(x,100) for x in (il,ada,parsel)): return jsonify({'error':'Geçersiz giriş'}),400
        return fetch_api_get(base + 'ada_parsel', params={'il':il,'ada':ada,'parsel':parsel})

    elif api_name == 'adi_il_ilce':
        ad = (data.get('ad') or '').strip()
        il = (data.get('il') or '').strip()
        ilce = (data.get('ilce') or '').strip()
        if not all(safe_param(x,100) for x in (ad,il,ilce)): return jsonify({'error':'Geçersiz giriş'}),400
        return fetch_api_get(base + 'adi_il_ilce', params={'ad':ad,'il':il,'ilce':ilce})

    elif api_name == 'aile':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'aile', params={'tc':tc})

    elif api_name == 'aile_pro':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'aile_pro', params={'tc':tc})

    elif api_name == 'es':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'es', params={'tc':tc})

    elif api_name == 'sulale':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'sulale', params={'tc':tc})

    elif api_name == 'lgs':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'lgs', params={'tc':tc})

    elif api_name == 'e_kurs':
        tc = (data.get('tc') or '').strip()
        okulno = (data.get('okulno') or '').strip()
        if not is_valid_tc(tc) or not safe_param(okulno,50): return jsonify({'error':'Geçersiz giriş'}),400
        return fetch_api_get(base + 'e_kurs', params={'tc':tc,'okulno':okulno})

    elif api_name == 'ip':
        domain = (data.get('domain') or '').strip()
        if not is_safe_domain(domain): return jsonify({'error':'Geçersiz domain'}),400
        return fetch_api_get(base + 'ip', params={'domain':domain})

    elif api_name == 'dns':
        domain = (data.get('domain') or '').strip()
        if not is_safe_domain(domain): return jsonify({'error':'Geçersiz domain'}),400
        return fetch_api_get(base + 'dns', params={'domain':domain})

    elif api_name == 'whois':
        domain = (data.get('domain') or '').strip()
        if not is_safe_domain(domain): return jsonify({'error':'Geçersiz domain'}),400
        return fetch_api_get(base + 'whois', params={'domain':domain})

    elif api_name == 'subdomain':
        url_input = (data.get('url') or '').strip()
        if not safe_param(url_input,200): return jsonify({'error':'Geçersiz URL parametresi'}),400
        return fetch_api_get(base + 'subdomain', params={'url':url_input})

    elif api_name == 'leak':
        query = (data.get('query') or '').strip()
        if not safe_param(query,200): return jsonify({'error':'Geçersiz sorgu'}),400
        return fetch_api_get(base + 'leak', params={'query':query})

    elif api_name == 'telegram':
        kullanici = (data.get('kullanici') or '').strip()
        if not safe_param(kullanici,50): return jsonify({'error':'Geçersiz kullanıcı'}),400
        return fetch_api_get(base + 'telegram', params={'kullanici':kullanici})

    elif api_name == 'sifre_encrypt':
        method = (data.get('method') or '').strip()
        password = (data.get('password') or '').strip()
        if not safe_param(method,50) or len(password)>200: return jsonify({'error':'Geçersiz giriş'}),400
        return fetch_api_get(base + 'sifre_encrypt', params={'method':method,'password':password})

    elif api_name == 'prem_ad':
        ad = (data.get('ad') or '').strip()
        il = (data.get('il') or '').strip()
        ilce = (data.get('ilce') or '').strip()
        if not all(safe_param(x,100) for x in (ad,il,ilce)): return jsonify({'error':'Geçersiz giriş'}),400
        return fetch_api_get(base + 'prem_ad', params={'ad':ad,'il':il,'ilce':ilce})

    elif api_name == 'mhrs_randevu':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'mhrs_randevu', params={'tc':tc})

    elif api_name == 'prem_adres':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'prem_adres', params={'tc':tc})

    elif api_name == 'sgk_pro':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'sgk_pro', params={'tc':tc})

    elif api_name == 'vergi_levhasi':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'vergi_levhasi', params={'tc':tc})

    elif api_name == 'facebook':
        numara = (data.get('numara') or '').strip()
        if not safe_param(numara,50): return jsonify({'error':'Geçersiz numara'}),400
        return fetch_api_get(base + 'facebook', params={'numara':numara})

    elif api_name == 'diploma':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'diploma', params={'tc':tc})

    elif api_name == 'basvuru':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'basvuru', params={'tc':tc})

    elif api_name == 'nobetci_eczane':
        il = (data.get('il') or '').strip()
        ilce = (data.get('ilce') or '').strip()
        if not all(safe_param(x,100) for x in (il,ilce)): return jsonify({'error':'Geçersiz giriş'}),400
        return fetch_api_get(base + 'nobetci_eczane', params={'il':il,'ilce':ilce})

    elif api_name == 'randevu':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'randevu', params={'tc':tc})

    elif api_name == 'internet':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'internet', params={'tc':tc})

    elif api_name == 'personel':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'personel', params={'tc':tc})

    elif api_name == 'interpol':
        ad = (data.get('ad') or '').strip()
        soyad = (data.get('soyad') or '').strip()
        if not all(safe_param(x,100) for x in (ad,soyad)): return jsonify({'error':'Geçersiz giriş'}),400
        return fetch_api_get(base + 'interpol', params={'ad':ad,'soyad':soyad})

    elif api_name == 'sehit':
        ad = (data.get('ad') or '').strip()
        soyad = (data.get('soyad') or '').strip()
        if not all(safe_param(x,100) for x in (ad,soyad)): return jsonify({'error':'Geçersiz giriş'}),400
        return fetch_api_get(base + 'sehit', params={'ad':ad,'soyad':soyad})

    elif api_name == 'arac_parca':
        plaka = (data.get('plaka') or '').strip()
        if not safe_param(plaka,20): return jsonify({'error':'Geçersiz plaka'}),400
        return fetch_api_get(base + 'arac_parca', params={'plaka':plaka})

    elif api_name == 'universite':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'universite', params={'tc':tc})

    elif api_name == 'sertifika':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'sertifika', params={'tc':tc})

    elif api_name == 'nude':
        return fetch_api_get(base + 'nude', params={})

    elif api_name == 'arac_borc':
        plaka = (data.get('plaka') or '').strip()
        if not safe_param(plaka,20): return jsonify({'error':'Geçersiz plaka'}),400
        return fetch_api_get(base + 'arac_borc', params={'plaka':plaka})

    elif api_name == 'lgs_2':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'lgs_2', params={'tc':tc})

    elif api_name == 'muhalle':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'muhalle', params={'tc':tc})

    elif api_name == 'vesika':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'vesika', params={'tc':tc})

    elif api_name == 'ehliyet':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'ehliyet', params={'tc':tc})

    elif api_name == 'hava_durumu':
        sehir = (data.get('sehir') or '').strip()
        if not safe_param(sehir,100): return jsonify({'error':'Geçersiz şehir'}),400
        return fetch_api_get(base + 'havadurumu', params={'sehir':sehir})

    elif api_name == 'email':
        email = (data.get('email') or '').strip()
        if not safe_param(email,200): return jsonify({'error':'Geçersiz email'}),400
        return fetch_api_get(base + 'email', params={'email':email})

    elif api_name == 'boy':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'boy', params={'tc':tc})

    elif api_name == 'ayak_no':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'ayak_no', params={'tc':tc})

    elif api_name == 'cm':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'cm', params={'tc':tc})

    elif api_name == 'burc':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'burc', params={'tc':tc})

    elif api_name == 'cocuk':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'cocuk', params={'tc':tc})

    elif api_name == 'imei':
        imei = (data.get('imei') or '').strip()
        if not re_digits.match(imei) or len(imei) < 6 or len(imei) > 20:
            return jsonify({'error':'Geçersiz IMEI'}),400
        return fetch_api_get(base + 'imei', params={'imei':imei})

    elif api_name == 'baba':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'baba', params={'tc':tc})

    elif api_name == 'anne':
        tc = (data.get('tc') or '').strip()
        if not is_valid_tc(tc): return jsonify({'error':'Geçersiz TC'}),400
        return fetch_api_get(base + 'anne', params={'tc':tc})

    elif api_name == 'operator':
        gsm = (data.get('gsm') or '').strip()
        if not is_valid_gsm(gsm): return jsonify({'error':'Geçersiz GSM'}),400
        return fetch_api_get(base + 'operator', params={'gsm':gsm})

    # --- FULL MAPPING END ---
    else:
        return jsonify({'error':'Bilinmeyen API'}), 400

# ----------------- RUN -----------------
if __name__ == '__main__':
    app.run(debug=False, host='0.0.0.0', port=int(os.environ.get('PORT', 5000)))
