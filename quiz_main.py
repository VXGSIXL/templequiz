import os
import re
import sys
import html
import json
import math
import time
import copy
import hmac
import uuid
import atexit
import random
import base64
import hashlib
import secrets
import asyncio
import logging
import threading
import urllib.request
import urllib.error
from collections import defaultdict, deque
from urllib.parse import unquote
from typing import List, Optional, Dict, Any, Tuple, Set, Union
from fastapi import FastAPI, Request, HTTPException, Response, UploadFile, File, Form
from fastapi.responses import HTMLResponse, PlainTextResponse, JSONResponse, FileResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
import uvicorn

# Configure UTF-8 on Windows terminal to prevent Thai cp874 UnicodeEncodeError
if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# --- DIRECTORY PATHS & SECURITY SECRETS ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.path.join(BASE_DIR, "leaderboard.json")
ROOMS_FILE = os.path.join(BASE_DIR, "rooms.json")
PUBLIC_URL_FILE = os.path.join(BASE_DIR, "public_url.txt")
USERS_FILE = os.path.join(BASE_DIR, "users.json")
SAVED_QUIZZES_FILE = os.path.join(BASE_DIR, "saved_quizzes.json")
AUTH_CONFIG_FILE = os.path.join(BASE_DIR, "auth_config.json")
AUTH_SECRET_FILE = os.path.join(BASE_DIR, "auth_secret.key")
INDEX_FILE = os.path.join(BASE_DIR, "index.html")
GAME_ROUNDS_FILE = os.path.join(BASE_DIR, "game_rounds.json")
CLASSES_FILE = os.path.join(BASE_DIR, "classes.json")
HOMEWORK_FILE = os.path.join(BASE_DIR, "homework.json")
CUSTOM_MODES_FILE = os.path.join(BASE_DIR, "custom_modes.json")
_rounds_lock = threading.Lock()
_classes_lock = threading.Lock()
_homework_lock = threading.Lock()
_custom_modes_lock = threading.Lock()
HOST_PASSCODE = os.environ.get("QUIZ_HOST_PASSCODE", "server1234").strip() or "server1234"


def _load_or_create_auth_secret() -> str:
    env_sec = os.environ.get("QUIZ_AUTH_SECRET", "").strip()
    if len(env_sec) >= 24:
        return env_sec
    if os.path.exists(AUTH_SECRET_FILE):
        try:
            with open(AUTH_SECRET_FILE, "r", encoding="utf-8") as f:
                stored = f.read().strip()
            if len(stored) >= 24:
                return stored
        except Exception:
            pass
    new_sec = secrets.token_urlsafe(48)
    try:
        tmp = f"{AUTH_SECRET_FILE}.{os.getpid()}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(new_sec)
        os.replace(tmp, AUTH_SECRET_FILE)
        try:
            os.chmod(AUTH_SECRET_FILE, 0o600)
        except Exception:
            pass
    except Exception:
        pass
    return new_sec


AUTH_SECRET = _load_or_create_auth_secret()

# --- LOGGING CONFIGURATION ---
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger("TempleQuizAI")

app = FastAPI(title="QuizHub Pro — Secure Classroom, Partial-Credit & Temlook Shop Suite")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


SECURITY_STATS: Dict[str, Any] = {
    "requests_scanned": 0,
    "ddos_blocked": 0,
    "malware_blocked": 0,
    "active_bans": {},
}
RATE_BUCKETS: Dict[str, deque] = defaultdict(deque)
_security_lock = threading.RLock()
_MAX_UPLOAD_BODY_BYTES = 8 * 1024 * 1024
_STATIC_EXTS = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".webp")
_ONERROR_RE = re.compile(rb"\bonerror\s*=")


def _apply_security_headers(response: Response) -> Response:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


@app.middleware("http")
async def security_shield_middleware(request: Request, call_next):
    # Skip WebSocket upgrades cleanly
    if request.scope.get("type") == "websocket" or request.headers.get("upgrade", "").lower() == "websocket":
        return await call_next(request)

    now = time.time()
    path = request.url.path or "/"
    path_lower = path.lower()
    forwarded = (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
    client_ip = forwarded or (request.client.host if request.client else "unknown") or "unknown"

    # URL path traversal check
    decoded_url = unquote(f"{path}?{request.url.query or ''}")
    if "../" in decoded_url or "..\\" in decoded_url:
        with _security_lock:
            SECURITY_STATS["requests_scanned"] += 1
            SECURITY_STATS["malware_blocked"] += 1
        return _apply_security_headers(
            JSONResponse(status_code=403, content={"detail": "Blocked by TempleQuiz Security Shield"})
        )

    is_static = path_lower.endswith(_STATIC_EXTS)
    is_sensitive = path_lower.startswith("/api/ai/") or path_lower.startswith("/api/auth/")
    is_status_poll = path_lower == "/api/security/status"

    with _security_lock:
        SECURITY_STATS["requests_scanned"] += 1
        # Prune expired bans
        expired_ips = [ip for ip, until in SECURITY_STATS["active_bans"].items() if until <= now]
        for ip in expired_ips:
            SECURITY_STATS["active_bans"].pop(ip, None)

        ban_until = SECURITY_STATS["active_bans"].get(client_ip, 0.0)
        if ban_until > now and not is_status_poll:
            SECURITY_STATS["ddos_blocked"] += 1
            retry_after = max(1, int(ban_until - now))
            return _apply_security_headers(
                JSONResponse(
                    status_code=429,
                    content={"detail": "Too Many Requests — temporarily blocked by TempleQuiz Security Shield"},
                    headers={"Retry-After": str(retry_after)},
                )
            )

        if not is_static and not is_status_poll:
            if is_sensitive:
                bucket_key = f"sens:{client_ip}"
                window_sec = 15.0
                limit = 35
            else:
                bucket_key = f"norm:{client_ip}"
                window_sec = 10.0
                limit = 220

            q = RATE_BUCKETS[bucket_key]
            cutoff = now - window_sec
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= limit:
                SECURITY_STATS["active_bans"][client_ip] = now + 45.0
                SECURITY_STATS["ddos_blocked"] += 1
                return _apply_security_headers(
                    JSONResponse(
                        status_code=429,
                        content={"detail": "Too Many Requests — temporarily blocked by TempleQuiz Security Shield"},
                        headers={"Retry-After": "45"},
                    )
                )
            q.append(now)

    # Virus / Malware / Exploit Payload Scanner for mutating requests
    if request.method in ("POST", "PUT", "PATCH"):
        cl_raw = request.headers.get("content-length")
        if cl_raw:
            try:
                if int(cl_raw) > _MAX_UPLOAD_BODY_BYTES:
                    with _security_lock:
                        SECURITY_STATS["malware_blocked"] += 1
                    return _apply_security_headers(
                        JSONResponse(status_code=413, content={"detail": "Payload Too Large"})
                    )
            except ValueError:
                pass

        body = await request.body()
        if len(body) > _MAX_UPLOAD_BODY_BYTES:
            with _security_lock:
                SECURITY_STATS["malware_blocked"] += 1
            return _apply_security_headers(
                JSONResponse(status_code=413, content={"detail": "Payload Too Large"})
            )

        if body:
            body_lower = body.lower()
            has_exec_magic = (
                b"MZ\x90" in body
                or b"\x7fELF" in body
                or b"#!/bin/" in body
                or b"<?php" in body_lower
            )
            has_xss_or_traversal = (
                b"<script" in body_lower
                or b"javascript:" in body_lower
                or bool(_ONERROR_RE.search(body_lower))
                or b"../" in body
                or b"..\\" in body
            )
            if has_exec_magic or has_xss_or_traversal:
                with _security_lock:
                    SECURITY_STATS["malware_blocked"] += 1
                return _apply_security_headers(
                    JSONResponse(status_code=403, content={"detail": "Blocked by TempleQuiz Security Shield"})
                )

    response = await call_next(request)
    return _apply_security_headers(response)


_rate_lock = threading.RLock()
_rate_buckets: Dict[str, List[float]] = {}


def check_rate_limit(bucket: str, client_ip: str, limit: int, window_sec: int):
    """Per-IP sliding window limiter used only on sensitive auth/shop/AI-builder endpoints."""
    key = f"{bucket}:{client_ip or 'unknown'}"
    now = time.time()
    cutoff = now - window_sec
    with _rate_lock:
        arr = [t for t in _rate_buckets.get(key, []) if t > cutoff]
        if len(arr) >= limit:
            _rate_buckets[key] = arr
            raise HTTPException(
                status_code=429,
                detail="ทำรายการถี่เกินไปชั่วคราว กรุณารอสักครู่แล้วลองใหม่อีกครั้ง"
            )
        arr.append(now)
        _rate_buckets[key] = arr


def sanitize_http_url(raw_url: Optional[str]) -> str:
    s = str(raw_url or "").strip()
    if not s or len(s) > 500:
        return ""
    if s.startswith("https://") or s.startswith("http://"):
        return s
    return ""


# --- AI ENGINE CONFIG (FLAGSHIPROUTER PRIMARY + OPTIONAL ENV GEMINI FALLBACK) ---
_raw_router_urls = os.environ.get("FLAGSHIP_ROUTER_URLS", "").strip()
_raw_router_url = os.environ.get("FLAGSHIP_ROUTER_URL", "").strip()
if _raw_router_urls:
    FLAGSHIP_ROUTER_URLS = [u.strip().rstrip("/") for u in _raw_router_urls.split(",") if u.strip()]
    FLAGSHIP_ROUTER_URL = FLAGSHIP_ROUTER_URLS[0] if FLAGSHIP_ROUTER_URLS else ""
elif os.environ.get("RENDER") and not _raw_router_url:
    FLAGSHIP_ROUTER_URL = ""
    FLAGSHIP_ROUTER_URLS = []
else:
    FLAGSHIP_ROUTER_URL = (_raw_router_url or "http://192.168.1.149:20128/v1").rstrip("/")
    FLAGSHIP_ROUTER_URLS = [FLAGSHIP_ROUTER_URL] + (
        ["http://192.168.1.131:20128/v1"]
        if not os.environ.get("RENDER") and FLAGSHIP_ROUTER_URL != "http://192.168.1.131:20128/v1"
        else []
    )
FLAGSHIP_ROUTER_KEY = os.environ.get("FLAGSHIP_ROUTER_KEY", "sk-d9253175ab6061bd-pojj66-fc0f322c")
FLAGSHIP_FAST_MODEL = os.environ.get("FLAGSHIP_FAST_MODEL", "gemini-4-neon")
FLAGSHIP_SMART_MODEL = os.environ.get("FLAGSHIP_SMART_MODEL", "gemini-4-neon")

GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "").strip()
DEFAULT_MODEL = "gemini-flash-latest"

genai_client = None
if GEMINI_API_KEY:
    try:
        from google import genai
        from google.genai import types
        genai_client = genai.Client(api_key=GEMINI_API_KEY)
        logger.info("Google GenAI fallback client initialized")
    except Exception as e:
        logger.warning(f"Failed to initialize google.genai SDK: {e}")

# Pre-compiled expert knowledge bank for offline / instant latency mode
EXPERT_KNOWLEDGE = {
    "0": {
        "hint": "มองถึงความปลอดภัยของจักรวรรดิและการกั้นพรมแดนจากชนเผ่าเร่ร่อนทางเหนือในอดีต",
        "explanation": "กำแพงเมืองจีนสร้างขึ้นเป็นหลักเพื่อป้องกันการรุกรานจากชนเผ่าเร่ร่อนทางตอนเหนือ (เช่น ชาวมองโกลและซยงหนู) มีความยาวครอบคลุมเทือกเขาหลายพันกิโลเมตรและเริ่มก่อสร้างอย่างจริงจังในสมัยจิ๋นซีฮ่องเต้",
        "key_facts": "ไม่ใช่แค่แนวกำแพง แต่เป็นระบบเครือข่ายป้อมปราการ หอสังเกตการณ์ คลังเสบียง และสัญญาณควันไฟ"
    },
    "1": {
        "hint": "เป็นดาวเคราะห์ก๊าซยักษ์ มีจุดแดงใหญ่ (Great Red Spot) และมีมวลมากกว่าดาวดวงอื่นรวมกัน",
        "explanation": "ดาวพฤหัสบดี (Jupiter) เป็นดาวเคราะห์ที่มีขนาดและมวลมากที่สุดในระบบสุริยะ เส้นผ่านศูนย์กลางประมาณ 11 เท่าของโลก และประกอบด้วยก๊าซไฮโดรเจนและฮีเลียมเป็นส่วนใหญ่",
        "key_facts": "มีแรงโน้มถ่วงมหาศาลทำหน้าที่เสมือน 'โล่ดูดซับอุกกาบาต' ให้กับระบบสุริยะชั้นใน"
    },
    "2": {
        "hint": "มีปีกที่เป็นพังผืดเชื่อมระหว่างกระดูกนิ้วมือ ไม่ใช่แค่ร่อนในอากาศ แต่กระพือปีกบินได้จริง",
        "explanation": "ค้างคาว (Bat) เป็นสัตว์เลี้ยงลูกด้วยนมเพียงกลุ่มเดียวที่สามารถบินได้อย่างแท้จริง (Powered flight) ต่างจากกระรอกบินที่ทำได้เพียงการร่อน (Gliding)",
        "key_facts": "ค้างคาวใช้ระบบสะท้อนคลื่นเสียง (Echolocation) ในการตรวจจับทิศทางและล่าเหยื่อยามค่ำคืน"
    },
    "3": {
        "hint": "ไหลผ่านประเทศจีนตอนกลาง และเป็นที่ตั้งของเขื่อนสามผา (Three Gorges Dam)",
        "explanation": "แม่น้ำแยงซีเกียง (Yangtze River) ยาวประมาณ 6,300 กิโลเมตร เป็นแม่น้ำที่ยาวที่สุดในทวีปเอเชีย และยาวเป็นอันดับ 3 ของโลก รองจากแม่น้ำไนล์และแม่น้ำแอมะซอน",
        "key_facts": "หล่อเลี้ยงประชากรจีนกว่า 1 ใน 3 และมีความสำคัญยิ่งต่อประวัติศาสตร์และอารยธรรมจีน"
    },
    "4": {
        "hint": "คิดเป็นสัดส่วนเกือบ 78% ของอากาศรอบตัวเรา เป็นก๊าซเฉื่อยที่สำคัญต่อวัฏจักรสิ่งมีชีวิต",
        "explanation": "ก๊าซไนโตรเจน (N₂) มีปริมาณประมาณ 78.08% ของบรรยากาศโลก รองลงมาคือออกซิเจน (ประมาณ 20.95%) และอาร์กอน (ประมาณ 0.93%)",
        "key_facts": "สิ่งมีชีวิตไม่สามารถหายใจนำไนโตรเจนไปสร้างโปรตีนได้โดยตรง ต้องอาศัยแบคทีเรียตรึงไนโตรเจนในดิน"
    },
    "5": {
        "hint": "ดินแดนรูปพระจันทร์เสี้ยวอันอุดมสมบูรณ์ในแถบตะวันออกกลาง (ประเทศอิรักในปัจจุบัน)",
        "explanation": "อารยธรรมเมโสโปเตเมียก่อกำเนิดขึ้นระหว่างแม่น้ำไทกริส (Tigris) และยูเฟรติส (Euphrates) คำว่า 'เมโสโปเตเมีย' ในภาษากรีกแปลว่า 'ดินแดนระหว่างแม่น้ำสองสาย'",
        "key_facts": "เป็นแหล่งกำเนิดตัวอักษรลิ่ม (Cuneiform) ล้อเลื่อน และประมวลกฎหมายฮัมมูราบี"
    },
    "6": {
        "hint": "มาจากภาษาละตินคำว่า 'Aurum' แปลว่าแสงอร่ามยามรุ่งอรุณ",
        "explanation": "Au คือสัญลักษณ์ทางเคมีของ 'ทองคำ' (Gold) มีเลขอะตอม 79 เป็นโลหะมีตระกูลที่มีความอ่อนเหนียวสูง ไม่เกิดสนิม และนำไฟฟ้าได้ดีเยี่ยม",
        "key_facts": "ทองคำ 1 กรัม สามารถนำมาตีแผ่เป็นแผ่นบางขนาด 1 ตารางเมตรได้"
    },
    "7": {
        "hint": "มหาปิรามิดแห่งเดียวในอียิปต์ที่ยังคงตั้งตระหง่านท้าทายกาลเวลากว่า 4,500 ปี",
        "explanation": "มหาพีระมิดแห่งกิซา (Great Pyramid of Giza) เป็นสิ่งมหัศจรรย์ของโลกยุคโบราณ (Ancient Wonders) เพียงแห่งเดียวที่ยังคงอยู่รอดมาจนถึงปัจจุบัน ขณะที่สิ่งมหัศจรรย์อื่นๆ พังทลายลงจากภัยธรรมชาติและสงคราม",
        "key_facts": "สร้างขึ้นเพื่อเป็นสุสานของฟาโรห์คูฟู โดยใช้หินปูนและหินแกรนิตกว่า 2.3 ล้านก้อน"
    },
    "8": {
        "hint": "มีลักษณะคล้ายเมล็ดถั่ว อยู่บริเวณด้านหลังของช่องท้อง ทำหน้าที่ผลิตปัสสาวะ",
        "explanation": "ไต (Kidneys) ทำหน้าที่กรองของเสีย สารพิษ และน้ำส่วนเกินออกจากกระแสเลือดเพื่อขับออกเป็นปัสสาวะ รวมถึงรักษาสมดุลอิเล็กโทรไลต์และความดันโลหิต",
        "key_facts": "ในแต่ละวัน ไตจะกรองเลือดหมุนเวียนประมาณ 180 ลิตร"
    },
    "9": {
        "hint": "เม็ดสีสีเขียวที่พบในคลอโรพลาสต์ของเซลล์พืช ทำหน้าที่ดูดกลืนพลังงานแสง",
        "explanation": "คลอโรฟิลล์ (Chlorophyll) เป็นสารสีเขียวที่ทำหน้าที่ดูดกลืนพลังงานแสงอาทิตย์ (โดยเฉพาะช่วงคลื่นสีแดงและน้ำเงิน) เพื่อนำมาใช้ในกระบวนการสังเคราะห์ด้วยแสงเพื่อเปลี่ยน CO₂ และน้ำเป็นน้ำตาล",
        "key_facts": "ฮีโมโกลบินเป็นเม็ดสีในเลือดของสัตว์ ส่วนเมลานินคือเม็ดสีผิวหนัง"
    }
}

EXPERT_KEYWORDS = {
    "0": ["กำแพงเมืองจีน"],
    "1": ["ใหญ่ที่สุด", "ดาวเคราะห์"],
    "2": ["เลี้ยงลูกด้วยนม", "บิน"],
    "3": ["แม่น้ำ", "เอเชีย", "แยงซี"],
    "4": ["ก๊าซ", "บรรยากาศ"],
    "5": ["เมโสโปเตเมีย"],
    "6": ["au", "ทองคำ"],
    "7": ["มหัศจรรย์ของโลก", "กิซา", "พีระมิด"],
    "8": ["กรองของเสีย", "กระแสเลือด", "ไต"],
    "9": ["สังเคราะห์แสง", "คลอโรฟิลล์"]
}


def find_expert_entry(question_text: str) -> Optional[dict]:
    """Returns matched offline expert knowledge only when question keywords align."""
    q_low = (question_text or "").lower()
    for k, kws in EXPERT_KEYWORDS.items():
        if any(kw in q_low for kw in kws):
            return EXPERT_KNOWLEDGE.get(k)
    return None

# --- REFINED SYSTEM INSTRUCTIONS (TEMPLE SAGE & QUIZ TUTOR) ---
TEMPLE_SAGE_SYSTEM_INSTRUCTION = """
คุณคือ "ปรมาจารย์ปราชญ์แห่งวิหารโบราณ" (Grand Sage of the Ancient Temple) และ AI ผู้ช่วยสอนวิทยาศาสตร์และโบราณคดีประจำระบบ Temple Quiz
บุคลิกภาพ:
- ทรงภูมิ ฉลาด สง่างาม มีเสน่ห์แบบนักปราชญ์โบราณ ผสมผสานภาษาแฟนตาซีผจญภัย
- ให้กำลังใจ สนับสนุนการเรียนรู้ มีเมตตาต่อนักเรียนและผู้สำรวจทุกคน
- เมื่อให้คำใบ้: ห้ามบอกเฉลยหรือตัวอักษร ก/ข/ค ตรงๆ ให้กระตุ้นความคิดชวนวิเคราะห์ 1-2 ประโยค
- เมื่ออธิบายเฉลย: ให้เหตุผลทางวิทยาศาสตร์และประวัติศาสตร์ที่ถูกต้อง ชัดเจน เข้าใจง่าย พร้อมเกร็ดความรู้สั้นๆ 1 ข้อ
- เมื่อตรวจวิเคราะห์วัตถุโบราณหรือภาพ: อธิบายประวัติ จุดเด่น และให้คะแนนความหายาก 1-5 ดาว
- สามารถเรียกใช้เครื่องมือ (Tools) เช่น ค้นหาบันทึกวิหาร, ตรวจสอบอันดับนักเรียน, หรือคำนวณโบนัส ได้อย่างเหมาะสม
""".strip()

# --- FUNCTION CALLING / TOOLS DEFINITIONS ---
def search_temple_archive(query: str) -> str:
    """Searches the ancient temple archives for scientific facts, historical discoveries, and natural wonders."""
    archives = {
        "giza": "มหาพีระมิดกิซา สร้างประมาณ 2560 ปีก่อน ค.ศ. เป็นสิ่งมหัศจรรย์ยุคโบราณแห่งเดียวที่ยังหลงเหลืออยู่",
        "great wall": "กำแพงเมืองจีน มีความยาวรวมระบบป้อมปราการกว่า 21,196 กิโลเมตร ก่อสร้างข้ามหลายราชวงศ์",
        "jupiter": "ดาวพฤหัสบดี มีดวงจันทร์บริวารที่ได้รับการรับรองแล้ว 95 ดวง จุดแดงใหญ่คือพายุไซโคลนขนาดมหึมา",
        "bat": "ค้างคาวมีมากกว่า 1,400 สายพันธุ์ คิดเป็น 20% ของสายพันธุ์สัตว์เลี้ยงลูกด้วยนมทั้งหมดบนโลก",
        "chlorophyll": "คลอโรฟิลล์เอ และ บี ดูดกลืนแสงสีน้ำเงินและแดงได้ดีที่สุด และสะท้อนแสงสีเขียวเข้าสู่ตาเรา",
        "gold": "ทองคำไม่ทำปฏิกิริยากับออกซิเจนในอากาศจึงคงประกายแวววาว ไม่หมองหรือเกิดสนิมตลอดกาล",
        "kidney": "ไตแต่ละข้างมีหน่วยกรองเลือดขนาดจิ๋วที่เรียกว่า 'เนฟรอน' (Nephron) ประมาณ 1 ล้านหน่วย",
        "yangtze": "แม่น้ำแยงซีเกียง มีต้นกำเนิดจากที่ราบสูงทิเบต และไหลลงสู่ทะเลจีนตะวันออกที่นครเซี่ยงไฮ้"
    }
    q_lower = query.lower()
    for k, v in archives.items():
        if k in q_lower or query in v:
            return f"[บันทึกวิหารโบราณ] {v}"
    return f"[บันทึกวิหารโบราณ] บันทึกหัวข้อ '{query}': ความรู้ทางวิทยาศาสตร์และประวัติศาสตร์ระบุว่าหัวข้อนี้มีบทบาทสำคัญต่อวิวัฒนาการและอารยธรรมมนุษยชาติ"

def get_leaderboard_stats(mode: str = "all") -> str:
    """Retrieves top explorers, student counts, and highest scores recorded in the active room database."""
    try:
        room = manager.get_room(None)
        data = list(room.get("leaderboard", []))
        if not data:
            return f"ห้อง {room.get('code')} ยังไม่มีนักสำรวจจารึกชื่อในบันทึกวิหาร"
        sorted_data = sorted(data, key=lambda x: x.get("score", 0), reverse=True)
        top = sorted_data[0]
        total = len(data)
        return (
            f"สถิติห้อง {room.get('code')}: มีนักสำรวจทั้งหมด {total} คน | "
            f"ผู้ครองอันดับ 1 คือ '{top.get('name')}' ด้วยคะแนน {top.get('score'):,} แต้ม (โหมด: {top.get('mode')})"
        )
    except Exception as e:
        return f"ไม่สามารถเข้าถึงบันทึก: {e}"

def calculate_bonus_points(streak: int, time_spent_sec: int, avatar_trait: str = "สมดุล") -> str:
    """Calculates calculated bonus points and explorer titles based on streak, speed, and avatar traits."""
    base_mult = 1.0
    if "เร็ว" in avatar_trait or "สปีด" in avatar_trait:
        base_mult = 1.3
    streak_bonus = streak * 150
    speed_bonus = max(0, (20 - time_spent_sec) * 30)
    total_bonus = int((streak_bonus + speed_bonus) * base_mult)
    return f"คำนวณโบนัส: คอมโบตอบถูกต่อเนื่อง {streak} ข้อ (+{streak_bonus} แต้ม) + โบนัสความเร็ว (+{speed_bonus} แต้ม) รวมโบนัสพิเศษ: +{total_bonus} แต้ม!"

# Available tools list for Gemini Function Calling
TEMPLE_TOOLS = [search_temple_archive, get_leaderboard_stats, calculate_bonus_points]

# --- FLAGSHIPROUTER PRIMARY AI & GEMINI FALLBACK HELPERS ---

def parse_router_response(raw_text: str) -> str:
    """Strips SSE data: [DONE] markers and extracts text from FlagshipRouter completions."""
    text = (raw_text or "").strip()
    if not text:
        return ""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and ln.strip() != "data: [DONE]"]
    if not lines:
        return ""
    if lines[0].startswith("data:"):
        chunks = []
        for ln in lines:
            if not ln.startswith("data:"):
                continue
            body = ln[5:].strip()
            if body == "[DONE]":
                continue
            try:
                obj = json.loads(body)
                ch = (obj.get("choices") or [{}])[0]
                piece = ch.get("delta", {}).get("content") or ch.get("message", {}).get("content") or ""
                if piece:
                    chunks.append(piece)
            except Exception:
                pass
        return "".join(chunks).strip()
    for ln in lines:
        try:
            obj = json.loads(ln)
            content = (obj.get("choices") or [{}])[0].get("message", {}).get("content", "")
            if content:
                return str(content).strip()
        except Exception:
            pass
    try:
        cleaned = re.sub(r"\n?data:\s*\[DONE\]\s*$", "", text, flags=re.IGNORECASE).strip()
        obj = json.loads(cleaned)
        return str((obj.get("choices") or [{}])[0].get("message", {}).get("content", "")).strip()
    except Exception:
        return ""


def extract_json_from_ai(raw_text: str) -> Any:
    """Extracts the first valid JSON object or array from AI output (handling markdown fences)."""
    text = (raw_text or "").strip()
    if not text:
        return None
    fenced = re.search(r"```(?:json)?\s*([\s\S]*?)\s*```", text, flags=re.IGNORECASE)
    if fenced:
        try:
            return json.loads(fenced.group(1).strip())
        except Exception:
            pass
    for open_ch, close_ch in (("[", "]"), ("{", "}")):
        start = text.find(open_ch)
        end = text.rfind(close_ch)
        if start != -1 and end > start:
            try:
                return json.loads(text[start : end + 1])
            except Exception:
                pass
    try:
        return json.loads(text)
    except Exception:
        return None


def call_flagship_ai(
    prompt: str,
    system_instruction: str = TEMPLE_SAGE_SYSTEM_INSTRUCTION,
    model: Optional[str] = None,
    temperature: float = 0.35,
    max_tokens: int = 1400,
    timeout: int = 28,
) -> Optional[str]:
    """Calls remote FlagshipRouter servers first with fallback models, then falls back to Gemini API."""
    candidates = []
    for m in (model or FLAGSHIP_FAST_MODEL, "gemini-4-neon", FLAGSHIP_FAST_MODEL, "claude-haiku-5.5"):
        if m and m not in candidates:
            candidates.append(m)

    for router_url in FLAGSHIP_ROUTER_URLS:
        endpoint = f"{router_url.rstrip('/')}/chat/completions"
        for m_name in candidates:
            try:
                payload = {
                    "model": m_name,
                    "messages": [
                        {"role": "system", "content": system_instruction},
                        {"role": "user", "content": prompt}
                    ],
                    "stream": False,
                    "temperature": temperature,
                    "max_tokens": max_tokens,
                    "chat_template_kwargs": {"enable_thinking": False}
                }
                req = urllib.request.Request(
                    endpoint,
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {FLAGSHIP_ROUTER_KEY}"}
                )
                with urllib.request.urlopen(req, timeout=timeout) as response:
                    raw = response.read().decode("utf-8", errors="replace")
                parsed = parse_router_response(raw)
                if parsed:
                    return parsed
            except Exception as e:
                logger.warning(f"FlagshipRouter ({router_url} / {m_name}) attempt failed: {e}")

    # Fallback to Google GenAI SDK
    if genai_client:
        try:
            config = types.GenerateContentConfig(
                system_instruction=system_instruction,
                temperature=temperature,
                max_output_tokens=min(2048, max_tokens)
            )
            response = genai_client.models.generate_content(
                model=DEFAULT_MODEL,
                contents=prompt,
                config=config
            )
            if response and response.text:
                return response.text.strip()
        except Exception as e:
            logger.warning(f"GenAI SDK fallback failed: {e}")

    # Fallback to direct Gemini REST API
    if GEMINI_API_KEY:
        try:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-flash-latest:generateContent?key={GEMINI_API_KEY}"
            payload = {
                "systemInstruction": {"parts": [{"text": system_instruction}]},
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {"temperature": temperature, "maxOutputTokens": min(2048, max_tokens)}
            }
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"}
            )
            with urllib.request.urlopen(req, timeout=8) as response:
                res = json.loads(response.read().decode("utf-8"))
                return res["candidates"][0]["content"]["parts"][0]["text"].strip()
        except Exception as e:
            logger.warning(f"Gemini REST fallback failed: {e}")
    return None


def call_gemini(prompt: str, system_instruction: str = TEMPLE_SAGE_SYSTEM_INSTRUCTION) -> Optional[str]:
    """Routes fast AI calls through FlagshipRouter primary engine + Gemini fallback."""
    return call_flagship_ai(prompt, system_instruction=system_instruction, model=FLAGSHIP_FAST_MODEL)


def call_gemini_with_tools(user_message: str) -> Dict[str, Any]:
    """Executes Agent chat using Function Calling SDK or FlagshipRouter."""
    if not genai_client:
        return {"response": call_flagship_ai(user_message) or "ระบบ AI ออฟไลน์", "tool_calls": []}
    try:
        chat = genai_client.chats.create(
            model=DEFAULT_MODEL,
            config=types.GenerateContentConfig(
                system_instruction=TEMPLE_SAGE_SYSTEM_INSTRUCTION,
                tools=TEMPLE_TOOLS,
                temperature=0.3
            )
        )
        response = chat.send_message(user_message)
        tool_records = []
        for msg in chat.get_history():
            for part in getattr(msg, "parts", []):
                fn_call = getattr(part, "function_call", None)
                if fn_call:
                    tool_records.append({"name": fn_call.name, "args": fn_call.args})
        return {
            "response": response.text.strip() if response and response.text else "พร้อมช่วยเหลือแล้วครับ",
            "tool_calls": tool_records
        }
    except Exception as e:
        logger.warning(f"Function calling fallback to FlagshipRouter ({e})")
        return {"response": call_flagship_ai(user_message) or f"เกิดข้อผิดพลาดในการประมวลผล: {e}", "tool_calls": []}

# --- PROFANITY & CENSOR NAME SYSTEM ---

PROFANITY_LIST = [
    # English
    "fuck", "shit", "bitch", "asshole", "dick", "pussy", "bastard", "cunt", "nigger", "faggot", "slut", "whore", "wtf", "stfu",
    # Thai
    "ควย", "เหี้ย", "เชี่ย", "เหรี้ย", "เย็ด", "เยด", "สัด", "สัส", "ไอ้สัส", "ไอ้สัด", "ไอ้เหี้ย",
    "สัตว์", "ดอกทอง", "กวนตีน", "ส้นตีน", "มึง", "กู", "สันดาน", "หน้าด้าน", "เสือก", "ห่า",
    "หำ", "หอย", "แตด", "จิ๋ม", "ไอ้เวร", "จวย", "เฬว", "ชิบหาย", "สวะ", "สารเลว", "ระยำ", "พ่อมึง", "แม่มึง"
]

def sanitize_nickname(name: str) -> str:
    if not name:
        return "ผู้สำรวจนิรนาม"
    clean = str(name).strip()
    low = clean.lower()
    for bad in PROFANITY_LIST:
        if bad in low:
            clean = re.sub(re.escape(bad), "***", clean, flags=re.IGNORECASE)
    if not clean.replace("*", "").strip():
        clean = "ผู้พิทักษ์วิหาร"
    return clean


_AI_MOD_CACHE: Dict[str, Tuple[bool, str]] = {}


def ai_check_and_censor(text: str, is_name: bool = False) -> Tuple[bool, str]:
    """Local regex + AI moderation to catch disguised Thai/English profanity, leetspeak, and slurs."""
    raw = str(text or "").strip()
    if not raw:
        return (False, "ผู้พิทักษ์วิหาร" if is_name else "")

    local_clean = sanitize_nickname(raw) if is_name else raw
    if not is_name:
        low = local_clean.lower()
        for bad in PROFANITY_LIST:
            if bad in low:
                local_clean = re.sub(re.escape(bad), "***", local_clean, flags=re.IGNORECASE)
    was_local_bad = (local_clean != raw)

    cache_key = f"{int(is_name)}:{local_clean.lower()}"
    if cache_key in _AI_MOD_CACHE:
        cached_bad, cached_text = _AI_MOD_CACHE[cache_key]
        return (was_local_bad or cached_bad, cached_text)

    if len(local_clean) >= 2:
        try:
            sys_inst = (
                "You are a strict Thai/English school profanity & toxicity detector. "
                "Detect disguised profanity, leetspeak, spacing tricks, slurs, or sexual/offensive insults "
                "(e.g. f*ck, b1tch, k u y, ค.ว.ย, สัx, เxี้ย, มึx, พ่อง). "
                "Ignore normal benign names, numbers, or school words. "
                'Reply ONLY valid JSON: {"bad": true/false, "cleaned": "<text with bad words replaced by ***>"}'
            )
            ai_raw = call_flagship_ai(
                f"Text: {local_clean}",
                system_instruction=sys_inst,
                model=FLAGSHIP_FAST_MODEL,
                temperature=0.0,
                max_tokens=90,
                timeout=4,
            )
            if ai_raw:
                m = re.search(r"\{.*\}", ai_raw, re.DOTALL)
                if m:
                    obj = json.loads(m.group(0))
                    ai_bad = bool(obj.get("bad", False))
                    ai_cleaned = str(obj.get("cleaned") or local_clean).strip() or ("ผู้พิทักษ์วิหาร" if is_name else "***")
                    if is_name and not ai_cleaned.replace("*", "").strip():
                        ai_cleaned = "ผู้พิทักษ์วิหาร"
                    res = (was_local_bad or ai_bad, ai_cleaned if ai_bad else local_clean)
                    if len(_AI_MOD_CACHE) > 1000:
                        _AI_MOD_CACHE.clear()
                    _AI_MOD_CACHE[cache_key] = res
                    return res
        except Exception as e:
            logger.debug(f"AI moderation fallback: {e}")

    res = (was_local_bad, local_clean)
    if len(_AI_MOD_CACHE) > 1000:
        _AI_MOD_CACHE.clear()
    _AI_MOD_CACHE[cache_key] = res
    return res

# --- DATA MODELS ---
class ScoreSubmission(BaseModel):
    name: Optional[str] = None
    student_name: Optional[str] = None
    student_id: Optional[str] = "-"
    room_code: Optional[str] = None
    player_key: Optional[str] = None
    run_id: Optional[str] = None
    score: int = Field(..., ge=0, le=1000000)
    earned_points: Optional[float] = None
    wrong_attempts: Optional[int] = 0
    question_results: Optional[List[Dict[str, Any]]] = None
    user_email: Optional[str] = None
    user_picture: Optional[str] = None
    avatar_id: Optional[str] = "plain_gray"
    avatar_name: Optional[str] = "บล็อกเทาธรรมดา"
    accessory_id: Optional[str] = "none"
    aura_id: Optional[str] = "none"
    mode: Optional[str] = "mountain"
    correct_count: Optional[float] = 0.0
    total_count: Optional[int] = 10
    time_spent: Optional[int] = 0
    has_shield: Optional[bool] = False
    streak: Optional[int] = 0
    hearts: Optional[int] = 3
    altitude: Optional[int] = 0
    checkpoint: Optional[str] = "Base Camp"


class RoomCreateRequest(BaseModel):
    title: Optional[str] = "ห้องทดสอบความรู้"
    host_name: Optional[str] = "คุณครู"
    game_mode: Optional[str] = "CLASSIC"
    class_id: Optional[str] = None
    questions: Optional[List[Dict[str, Any]]] = None
    config: Optional[Dict[str, Any]] = None


class RoomJoinRequest(BaseModel):
    name: str
    student_id: Optional[str] = "-"
    user_email: Optional[str] = None
    user_picture: Optional[str] = None
    avatar_id: Optional[str] = "plain_gray"
    avatar_name: Optional[str] = "บล็อกเทาธรรมดา"
    avatar_emoji: Optional[str] = "🪨"
    accessory_id: Optional[str] = "none"
    aura_id: Optional[str] = "none"
    team: Optional[str] = None


class RoomQuestionsRequest(BaseModel):
    questions: List[Dict[str, Any]]
    title: Optional[str] = None
    game_mode: Optional[str] = None


class AIHintRequest(BaseModel):
    question_idx: int
    question_text: str
    options: List[str] = []


class AIExplainRequest(BaseModel):
    question_idx: int
    question_text: str
    options: List[str] = []
    correct_idx: int = 0
    user_idx: Optional[int] = None


class AISummaryRequest(BaseModel):
    name: str
    avatar_name: Optional[str] = "นักสำรวจ"
    score: int = 0
    mode: Optional[str] = "classic"
    correct_count: float = 0.0
    earned_points: Optional[float] = None
    wrong_attempts: Optional[int] = 0
    missed_questions: Optional[List[Dict[str, Any]]] = None
    total_count: int = 10
    time_spent: int = 0


class GradeAnswerRequest(BaseModel):
    room_code: Optional[str] = None
    player_key: Optional[str] = None
    question_idx: int = 0
    question_id: Optional[int] = None
    question_type: Optional[str] = None
    question_text: str = ""
    options: List[str] = []
    correct_index: Optional[int] = 0
    correct_indices: Optional[List[int]] = None
    selected_indices: Optional[List[int]] = None
    user_answer_text: Optional[str] = ""
    correct_answer: Optional[str] = None
    expected_parts: Optional[List[str]] = None
    use_ai: bool = True


class AIGenerateQuestionsRequest(BaseModel):
    topic: Optional[str] = ""
    count: int = Field(default=5, ge=1, le=20)
    difficulty: Optional[str] = "medium"
    question_types: Optional[str] = "mixed"
    language: Optional[str] = "Thai"
    source_notes: Optional[str] = ""
    room_code: Optional[str] = None
    apply_to_room: Optional[bool] = False
    append_to_room: Optional[bool] = False


class GoogleAuthRequest(BaseModel):
    credential: Optional[str] = None
    email: Optional[str] = None
    username: Optional[str] = None
    name: Optional[str] = None
    password: Optional[str] = None
    picture: Optional[str] = None
    mode: Optional[str] = "quick_google"
    remember: Optional[bool] = True


class EmailPasswordAuthRequest(BaseModel):
    email: Optional[str] = None
    username: Optional[str] = None
    password: str
    name: Optional[str] = None
    age: Optional[int] = None
    mode: Optional[str] = "login"  # "login" | "register" | "auto"
    remember: Optional[bool] = True


class OneTapAuthRequest(BaseModel):
    token: Optional[str] = None
    device_id: Optional[str] = None
    username: Optional[str] = None
    name: Optional[str] = None
    role: Optional[str] = "teacher"


class AuthConfigRequest(BaseModel):
    google_client_id: Optional[str] = ""


class SaveQuizRequest(BaseModel):
    id: Optional[str] = None
    title: str
    game_mode: Optional[str] = "CLASSIC"
    questions: List[Dict[str, Any]]
    owner_email: Optional[str] = None
    owner_name: Optional[str] = None
    is_public: Optional[bool] = False
    subject: Optional[str] = "ทั่วไป"


class ShopUnlockRequest(BaseModel):
    item_type: str
    item_id: Optional[str] = None


class CustomBlookRequest(BaseModel):
    name: str
    emoji: str
    color: str
    equip: bool = True


class EquipRequest(BaseModel):
    blook_id: Optional[str] = None
    accessory_id: Optional[str] = None
    aura_id: Optional[str] = None


class AdminGrantPointsRequest(BaseModel):
    email: str
    amount: int = Field(..., ge=1, le=10000)


class AIChatRequest(BaseModel):
    message: str
    student_name: Optional[str] = "ผู้สำรวจ"


DEFAULT_QUESTIONS = [
    {
        "id": 1,
        "question": "กำแพงเมืองจีนสร้างขึ้นเพื่อจุดประสงค์ใดเป็นหลัก?",
        "options": ["ป้องกันการรุกรานจากข้าศึก", "เป็นเส้นทางค้าขายผ้าไหม", "ใช้ประกอบพิธีกรรมทางศาสนา"],
        "correct_index": 0,
        "correct_indices": [0],
        "type": "SINGLE_CHOICE",
        "partial_credit": True,
        "explanation": EXPERT_KNOWLEDGE["0"]["explanation"],
        "time_limit": 20
    },
    {
        "id": 2,
        "question": "ดาวเคราะห์ดวงใดในระบบสุริยะมีขนาดใหญ่ที่สุด?",
        "options": ["ดาวอังคาร", "ดาวพฤหัสบดี", "ดาวเสาร์"],
        "correct_index": 1,
        "correct_indices": [1],
        "type": "SINGLE_CHOICE",
        "partial_credit": True,
        "explanation": EXPERT_KNOWLEDGE["1"]["explanation"],
        "time_limit": 20
    },
    {
        "id": 3,
        "question": "สัตว์เลี้ยงลูกด้วยนมชนิดใดสามารถบินได้อย่างแท้จริง?",
        "options": ["ค้างคาว", "กระรอกบิน", "นกเพนกวิน"],
        "correct_index": 0,
        "correct_indices": [0],
        "type": "SINGLE_CHOICE",
        "partial_credit": True,
        "explanation": EXPERT_KNOWLEDGE["2"]["explanation"],
        "time_limit": 20
    },
    {
        "id": 4,
        "question": "แม่น้ำสายใดมีความยาวมากที่สุดในทวีปเอเชีย?",
        "options": ["แม่น้ำโขง", "แม่น้ำคงคา", "แม่น้ำแยงซีเกียง"],
        "correct_index": 2,
        "correct_indices": [2],
        "type": "SINGLE_CHOICE",
        "partial_credit": True,
        "explanation": EXPERT_KNOWLEDGE["3"]["explanation"],
        "time_limit": 20
    },
    {
        "id": 5,
        "question": "ก๊าซที่มีปริมาณมากที่สุดในบรรยากาศของโลกคือข้อใด?",
        "options": ["ออกซิเจน", "ไนโตรเจน", "คาร์บอนไดออกไซด์"],
        "correct_index": 1,
        "correct_indices": [1],
        "type": "SINGLE_CHOICE",
        "partial_credit": True,
        "explanation": EXPERT_KNOWLEDGE["4"]["explanation"],
        "time_limit": 20
    },
    {
        "id": 6,
        "question": "ธาตุที่มีสัญลักษณ์ 'Au' ในตารางธาตุคือธาตุใด?",
        "options": ["เงิน (Silver)", "ทองคำ (Gold)", "ทองแดง (Copper)"],
        "correct_index": 1,
        "correct_indices": [1],
        "type": "SINGLE_CHOICE",
        "partial_credit": True,
        "explanation": EXPERT_KNOWLEDGE["6"]["explanation"],
        "time_limit": 20
    },
    {
        "id": 7,
        "question": "สิ่งมหัศจรรย์ของโลกยุคโบราณข้อใดที่ยังคงตั้งอยู่ถึงปัจจุบัน?",
        "options": ["สวนลอยบาบิโลน", "มหาพีระมิดกิซา", "เทวรูปโคลอสซัส"],
        "correct_index": 1,
        "correct_indices": [1],
        "type": "SINGLE_CHOICE",
        "partial_credit": True,
        "explanation": EXPERT_KNOWLEDGE["7"]["explanation"],
        "time_limit": 20
    },
    {
        "id": 8,
        "question": "อวัยวะใดของมนุษย์ทำหน้าที่กรองของเสียออกจากกระแสเลือด?",
        "options": ["ตับ", "ปอด", "ไต"],
        "correct_index": 2,
        "correct_indices": [2],
        "type": "SINGLE_CHOICE",
        "partial_credit": True,
        "explanation": EXPERT_KNOWLEDGE["8"]["explanation"],
        "time_limit": 20
    },
    {
        "id": 9,
        "question": "ข้อใดคือ 'สัตว์เลี้ยงลูกด้วยนม'? (เลือกได้หลายข้อ • ตอบถูกบางส่วนได้ 0.5 คะแนน)",
        "options": ["ค้างคาว", "นกเพนกวิน", "วาฬสีน้ำเงิน", "จระเข้"],
        "correct_index": 0,
        "correct_indices": [0, 2],
        "type": "MULTIPLE_CHOICE",
        "partial_credit": True,
        "explanation": "ค้างคาวและวาฬสีน้ำเงินเป็นสัตว์เลี้ยงลูกด้วยนม ส่วนนกเพนกวินเป็นสัตว์ปีก และจระเข้เป็นสัตว์เลื้อยคลาน",
        "time_limit": 25
    },
    {
        "id": 10,
        "question": "การสังเคราะห์ด้วยแสงของพืชเกี่ยวข้องกับสารสำคัญ 2 อย่างในข้อใด (พิมพ์คำตอบ 2 อย่าง เช่น water, O2 • ตอบได้ 1 อย่างรับ 0.5 คะแนน)",
        "options": [],
        "expected_parts": ["water|H2O|H20|น้ำ", "O2|02|oxygen|ออกซิเจน"],
        "correct_index": 0,
        "correct_indices": [],
        "type": "SHORT_ANSWER",
        "partial_credit": True,
        "explanation": "พืชใช้น้ำ (Water / H2O) และปล่อยก๊าซออกซิเจน (O2) จากการสังเคราะห์ด้วยแสง",
        "time_limit": 30
    }
]

DEFAULT_CONFIG: Dict[str, Any] = {
    "start_score": 5000,
    "ladder_rewards": [2500, 7500, 30000],
    "wrong_answer_behavior": "stay_on_current",
    "advance_on_correct": True,
    "default_time_per_question": 20,
    "total_game_time_seconds": 300,
    "censor_names_enabled": True,
    "mountain_target_altitude": 8848,
    "game_mode": "CLASSIC",
    "boss_max_hp": 100000,
    "starting_hearts": 3,
    "show_answer_correctness": True,
    "time_penalty_incorrect": 3,
    "question_ordering": "random",
    "allow_late_joining": True,
    "use_random_names": False,
    "mute_player_sounds": False,
    "allow_student_accounts": True,
    "ranking_enabled": True,
    "banned_blooks": []
}


def compute_rank_tier(acc_pct: float) -> Dict[str, str]:
    """Maps accuracy % (0-100) to competitive Rank Tier (S+, A, B, C, D, F)."""
    val = float(acc_pct or 0.0)
    if val >= 90.0:
        return {"tier": "S+", "label": "🏆 S+ Grandmaster", "color": "amber"}
    if val >= 80.0:
        return {"tier": "A", "label": "💎 A Diamond", "color": "sky"}
    if val >= 70.0:
        return {"tier": "B", "label": "🥇 B Gold", "color": "emerald"}
    if val >= 60.0:
        return {"tier": "C", "label": "🥈 C Silver", "color": "indigo"}
    if val >= 50.0:
        return {"tier": "D", "label": "🥉 D Bronze", "color": "orange"}
    return {"tier": "F", "label": "🌱 F Rookie", "color": "rose"}


def enrich_submission_metrics(
    s: dict,
    q_total_default: int = 10,
    rank_num: Optional[int] = None,
    ranking_enabled: bool = True
) -> dict:
    """Computes full/partial/wrong counts, correct:wrong ratio %, and toggleable rank tier."""
    q_tot = max(1, int(s.get("total_count") or q_total_default or 1))
    earned = round(
        float(s.get("earned_points"))
        if s.get("earned_points") is not None
        else float(s.get("correct_count", 0)),
        2
    )
    earned = max(0.0, min(float(q_tot), earned))
    acc_pct = round(
        min(
            100.0,
            max(
                0.0,
                float(s.get("accuracy_pct"))
                if s.get("accuracy_pct") is not None
                else (earned / q_tot) * 100.0,
            ),
        ),
        1,
    )
    wrong_ratio_pct = round(max(0.0, 100.0 - acc_pct), 1)
    q_res_list = s.get("question_results") or []
    if isinstance(q_res_list, list) and len(q_res_list) > 0:
        full_cnt = sum(
            1 for qr in q_res_list
            if isinstance(qr, dict) and float(qr.get("credit", 0.0)) >= 0.99
        )
        partial_cnt = sum(
            1 for qr in q_res_list
            if isinstance(qr, dict) and 0.0 < float(qr.get("credit", 0.0)) < 0.99
        )
    else:
        full_cnt = int(earned)
        partial_cnt = 1 if (earned - full_cnt) >= 0.25 else 0

    correct_any_cnt = min(q_tot, full_cnt + partial_cnt)
    wrong_q_cnt = max(0, q_tot - correct_any_cnt)
    wrong_pts = round(max(0.0, float(q_tot) - earned), 2)

    w_attempts = int(s.get("wrong_attempts", 0))
    if w_attempts == 0 and isinstance(q_res_list, list):
        w_attempts = sum(int(qr.get("wrong_count", 0)) for qr in q_res_list if isinstance(qr, dict))

    rt = compute_rank_tier(acc_pct)
    ratio_text = f"{earned:g} : {wrong_pts:g} ({acc_pct}% : {wrong_ratio_pct}%)"
    return {
        "rank": rank_num if (ranking_enabled and rank_num is not None) else None,
        "rank_tier": rt["tier"] if ranking_enabled else "-",
        "rank_label": rt["label"] if ranking_enabled else "ปิดจัดอันดับ",
        "raw_rank_tier": rt["tier"],
        "raw_rank_label": rt["label"],
        "rank_color": rt["color"],
        "ranking_enabled": bool(ranking_enabled),
        "full_correct_count": full_cnt,
        "partial_correct_count": partial_cnt,
        "correct_question_count": correct_any_cnt,
        "wrong_question_count": wrong_q_cnt,
        "earned_points": earned,
        "wrong_points": wrong_pts,
        "total_count": q_tot,
        "accuracy_pct": acc_pct,
        "correct_ratio_pct": acc_pct,
        "wrong_ratio_pct": wrong_ratio_pct,
        "correct_wrong_ratio_text": ratio_text,
        "wrong_attempts": w_attempts,
    }


def atomic_write_text(file_path: str, payload: str):
    """Writes UTF-8 text atomically via unique temp file + os.replace."""
    tmp_path = f"{file_path}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
    try:
        with open(tmp_path, "w", encoding="utf-8") as f:
            f.write(payload)
        for attempt in range(5):
            try:
                os.replace(tmp_path, file_path)
                break
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(0.02 * (attempt + 1))
    except Exception as e:
        logger.error(f"Failed atomic write to {file_path}: {e}")
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except Exception:
            pass


_SUPABASE_URL = re.sub(r"/rest/v1/?$", "", (os.environ.get("SUPABASE_URL") or "").strip().rstrip("/"))
_SUPABASE_KEY = (os.environ.get("SUPABASE_SERVICE_KEY") or os.environ.get("SUPABASE_KEY") or "").strip()
if not _SUPABASE_KEY and os.path.exists("/etc/secrets/SUPABASE_SERVICE_KEY"):
    try:
        _SUPABASE_KEY = open("/etc/secrets/SUPABASE_SERVICE_KEY", "r", encoding="utf-8").read().strip()
    except Exception:
        pass
_SUPABASE_SYNC_FILES = {"users.json", "saved_quizzes.json", "custom_modes.json", "leaderboard.json", "classes.json", "homework.json"}
_SUPABASE_HYDRATED: Set[str] = set()


def _supabase_headers(extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    h = {"apikey": _SUPABASE_KEY}
    if _SUPABASE_KEY.startswith("eyJ"):
        h["Authorization"] = f"Bearer {_SUPABASE_KEY}"
    if extra:
        h.update(extra)
    return h


def _supabase_push_kv(key_name: str, data_obj: Any):
    if not (_SUPABASE_URL and _SUPABASE_KEY):
        return
    try:
        payload = json.dumps({"key": key_name, "data": data_obj}, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            f"{_SUPABASE_URL}/rest/v1/tq_kv_store",
            data=payload,
            method="POST",
            headers=_supabase_headers({
                "Content-Type": "application/json",
                "Prefer": "resolution=merge-duplicates",
            }),
        )
        with urllib.request.urlopen(req, timeout=8):
            pass
    except Exception as _sb_err:
        logger.warning(f"Supabase KV push skipped ({key_name}): {_sb_err}")


def _supabase_pull_kv(key_name: str) -> Any:
    if not (_SUPABASE_URL and _SUPABASE_KEY):
        return None
    try:
        req = urllib.request.Request(
            f"{_SUPABASE_URL}/rest/v1/tq_kv_store?key=eq.{key_name}&select=data",
            headers=_supabase_headers(),
        )
        with urllib.request.urlopen(req, timeout=8) as resp:
            rows = json.loads(resp.read().decode("utf-8"))
            if isinstance(rows, list) and rows and "data" in rows[0]:
                return rows[0]["data"]
    except Exception as _sb_err:
        logger.warning(f"Supabase KV pull skipped ({key_name}): {_sb_err}")
    return None


def atomic_write_json(file_path: str, data_obj: Any):
    """Serializes JSON and atomically replaces destination file (+ async Supabase sync when configured)."""
    atomic_write_text(file_path, json.dumps(data_obj, ensure_ascii=False, indent=2))
    base = os.path.basename(file_path)
    if _SUPABASE_URL and _SUPABASE_KEY and base in _SUPABASE_SYNC_FILES:
        _SUPABASE_HYDRATED.add(base)
        threading.Thread(target=_supabase_push_kv, args=(base, copy.deepcopy(data_obj)), daemon=True).start()


def normalize_questions(raw_list: list, default_time: int = 20) -> List[dict]:
    """Normalizes SINGLE_CHOICE, MULTIPLE_CHOICE, and SHORT_ANSWER questions cleanly."""
    normalized: List[dict] = []
    for item in (raw_list or []):
        if not isinstance(item, dict):
            continue
        q_text = str(item.get("question") or item.get("q") or "").strip()
        if not q_text:
            continue

        q_type = str(item.get("type") or "SINGLE_CHOICE").upper().strip()
        raw_t = item.get("time_limit")
        try:
            tlim = max(0, int(raw_t if raw_t is not None else default_time))
        except Exception:
            tlim = default_time
        expl = str(item.get("explanation") or "").strip()

        raw_parts = item.get("expected_parts") or item.get("accepted_text_answers") or []
        if isinstance(raw_parts, str):
            parts = [p.strip() for p in re.split(r"[,;\n]+", raw_parts) if p.strip()]
        elif isinstance(raw_parts, list):
            parts = [str(p).strip() for p in raw_parts if str(p).strip()]
        else:
            parts = []

        if q_type in ("DATE_PICKER", "NUMBER_INPUT", "FILL_BLANK", "ORDERING"):
            ans_str = str(item.get("correct_answer") or (parts[0] if parts else "")).strip()
            raw_opts_sp = item.get("options") if "options" in item else item.get("items", [])
            opts_sp = [str(o).strip() for o in raw_opts_sp if str(o).strip()] if isinstance(raw_opts_sp, list) else []
            if q_type == "ORDERING" and len(opts_sp) >= 2 and not ans_str:
                ans_str = ",".join(str(i + 1) for i in range(len(opts_sp)))
            if not ans_str and not parts:
                continue
            normalized.append({
                "id": len(normalized) + 1,
                "question": q_text,
                "options": opts_sp,
                "items": opts_sp,
                "expected_parts": parts or [ans_str],
                "correct_answer": ans_str,
                "correct_index": 0,
                "correct_indices": [],
                "type": q_type,
                "partial_credit": False,
                "explanation": expl,
                "time_limit": tlim or 30
            })
            continue

        if q_type in ("SHORT_ANSWER", "TEXT_INPUT") or (parts and not item.get("options") and not item.get("opts")):
            if not parts:
                continue
            normalized.append({
                "id": len(normalized) + 1,
                "question": q_text,
                "options": [],
                "expected_parts": parts,
                "correct_index": 0,
                "correct_indices": [],
                "type": "SHORT_ANSWER",
                "partial_credit": True,
                "explanation": expl,
                "time_limit": tlim or 30
            })
            continue

        raw_opts = item.get("options") if "options" in item else item.get("opts", [])
        if not isinstance(raw_opts, list):
            continue
        opts = [str(o).strip() for o in raw_opts if str(o).strip()][:4]
        if len(opts) < 2:
            continue

        raw_indices = item.get("correct_indices")
        valid_indices: List[int] = []
        if isinstance(raw_indices, list):
            for ri in raw_indices:
                try:
                    iv = int(ri)
                    if 0 <= iv < len(opts) and iv not in valid_indices:
                        valid_indices.append(iv)
                except Exception:
                    pass

        raw_ans = item.get("correct_index")
        if raw_ans is None:
            raw_ans = item.get("ans", 0)
        try:
            cidx = max(0, min(len(opts) - 1, int(raw_ans)))
        except Exception:
            cidx = 0

        if not valid_indices:
            valid_indices = [cidx]

        if len(valid_indices) > 1 or q_type == "MULTIPLE_CHOICE":
            q_type = "MULTIPLE_CHOICE"
            cidx = valid_indices[0]
        elif q_type == "TRUE_FALSE":
            q_type = "TRUE_FALSE"
            cidx = valid_indices[0]
        else:
            q_type = "SINGLE_CHOICE"
            cidx = valid_indices[0]

        normalized.append({
            "id": len(normalized) + 1,
            "question": q_text,
            "options": opts,
            "expected_parts": [],
            "correct_index": cidx,
            "correct_indices": valid_indices,
            "type": q_type,
            "partial_credit": True,
            "explanation": expl,
            "time_limit": tlim
        })
    return normalized


# --- PARTIAL-CREDIT TYPO & SEMANTIC GRADING ---
CHEM_ALIAS_GROUPS = [
    {"water", "h2o", "h20", "น้ำ", "นํ้า"},
    {"o2", "02", "oxygen", "o₂", "ออกซิเจน", "ก๊าซออกซิเจน", "แก๊สออกซิเจน"},
    {"co2", "c02", "carbon dioxide", "คาร์บอนไดออกไซด์", "ก๊าซคาร์บอนไดออกไซด์"},
    {"n2", "nitrogen", "ไนโตรเจน"},
    {"h2", "hydrogen", "ไฮโดรเจน"},
    {"nacl", "salt", "เกลือ", "โซเดียมคลอไรด์"},
    {"glucose", "sugar", "c6h12o6", "น้ำตาล", "กลูโคส"},
]


def _fuzzy_chem_variants(term: str) -> set:
    low = term.lower().strip()
    out = {low, re.sub(r"[\s_\-]+", "", low)}
    if len(low) <= 7 and re.search(r"[a-z]", low) and re.search(r"\d", low):
        out.add(low.replace("o", "0"))
    if len(low) <= 7 and re.search(r"\d", low):
        out.add(low.replace("0", "o"))
    for grp in CHEM_ALIAS_GROUPS:
        if low in grp or any(v in grp for v in out):
            for g in grp:
                out.add(g)
                out.add(re.sub(r"[\s_\-]+", "", g))
                if len(g) <= 7 and re.search(r"\d", g):
                    out.add(g.replace("o", "0").replace("0", "o"))
                    out.add(g.replace("0", "o"))
                    out.add(g.replace("o", "0"))
    return {x for x in out if x}


def grade_short_answer_deterministic(user_text: str, expected_parts: List[str]) -> Dict[str, Any]:
    raw_low = (user_text or "").lower().strip()
    if not raw_low or not expected_parts:
        return {"credit": 0.0, "matched": [], "missing": [p.split("|")[0].strip() for p in expected_parts]}

    tokens = re.findall(r"[a-z0-9ก-๙\.]+", raw_low)
    token_norms = set(tokens)
    for tok in tokens:
        if len(tok) <= 7 and re.search(r"\d", tok):
            token_norms.add(tok.replace("0", "o"))
            token_norms.add(tok.replace("o", "0"))
    compact_user = re.sub(r"[\s,;:\-\+\/]+", "", raw_low)

    matched = []
    missing = []
    for part in expected_parts:
        sub_terms = [s.strip() for s in str(part).split("|") if s.strip()]
        canonical = sub_terms[0] if sub_terms else str(part)
        variants = set()
        for s in sub_terms:
            variants |= _fuzzy_chem_variants(s)

        hit = False
        raw_nospace = re.sub(r"\s+", "", raw_low)
        for s in sub_terms:
            if raw_nospace and raw_nospace == re.sub(r"\s+", "", s.lower()):
                hit = True
                break
        if not hit:
            for v in variants:
                if v in token_norms:
                    hit = True
                    break
                if len(v) >= 2 and (" " in v or any("\u0e00" <= ch <= "\u0e7f" for ch in v)) and v in raw_low:
                    hit = True
                    break
                if len(v) >= 4 and v in compact_user:
                    hit = True
                    break

        if hit:
            matched.append(canonical)
        else:
            missing.append(canonical)

    credit = round(len(matched) / max(1, len(expected_parts)), 2)
    return {"credit": credit, "matched": matched, "missing": missing}


def grade_answer_logic(req: GradeAnswerRequest) -> Dict[str, Any]:
    """Grades SINGLE_CHOICE, MULTIPLE_CHOICE, and SHORT_ANSWER with 0.0-1.0 partial credit."""
    q_type = (req.question_type or "SINGLE_CHOICE").upper().strip()

    if q_type == "MULTIPLE_CHOICE":
        cset = {int(i) for i in (req.correct_indices or [])}
        if not cset and req.correct_index is not None:
            cset = {int(req.correct_index)}
        uset = {int(i) for i in (req.selected_indices or [])}
        if not cset:
            return {"success": True, "credit": 0.0, "max_credit": 1.0, "is_full": False, "is_partial": False, "matched_parts": [], "missing_parts": [], "feedback": "ไม่มีเฉลยในระบบ", "graded_by": "Exact Rule"}
        hits = len(uset & cset)
        wrong = len(uset - cset)
        credit = round(max(0.0, (hits - wrong) / len(cset)), 2)
        if uset == cset:
            credit = 1.0
        matched = [req.options[i] for i in sorted(uset & cset) if 0 <= i < len(req.options)]
        missed = [req.options[i] for i in sorted(cset - uset) if 0 <= i < len(req.options)]
        if credit >= 0.99:
            fb = "✅ ถูกต้องครบทุกข้อ (1.0 คะแนน)!"
        elif credit > 0:
            fb = f"🌓 ถูกต้องบางส่วน ได้ {credit} คะแนน (ขาด: {', '.join(missed)})"
        else:
            fb = "❌ ยังไม่ถูกต้อง ลองทบทวนตัวเลือกใหม่อีกครั้ง"
        return {
            "success": True,
            "credit": credit,
            "max_credit": 1.0,
            "is_full": credit >= 0.99,
            "is_partial": 0.0 < credit < 0.99,
            "matched_parts": matched,
            "missing_parts": missed,
            "feedback": fb,
            "graded_by": "Partial-Credit Rule"
        }

    if q_type in ("SHORT_ANSWER", "TEXT_INPUT"):
        parts = [p.strip() for p in (req.expected_parts or []) if str(p).strip()]
        det = grade_short_answer_deterministic(req.user_answer_text or "", parts)
        credit = det["credit"]
        matched = det["matched"]
        missing = det["missing"]
        graded_by = "Smart Pattern + Typo Grader"
        fb = ""

        if credit >= 0.99:
            fb = "✅ ถูกต้องครบถ้วน (1.0 คะแนน)!"
            return {
                "success": True,
                "credit": 1.0,
                "max_credit": 1.0,
                "is_full": True,
                "is_partial": False,
                "matched_parts": matched,
                "missing_parts": [],
                "feedback": fb,
                "graded_by": graded_by
            }

        if req.use_ai and (req.user_answer_text or "").strip():
            prompt = (
                f"คำถาม: {req.question_text}\n"
                f"คำตอบที่ต้องการ ({len(parts)} ส่วน): {parts}\n"
                f"คำตอบของนักเรียน: '{req.user_answer_text}'\n"
                f"เกณฑ์: ให้คะแนนตั้งแต่ 0.0 ถึง 1.0 (เช่น ตอบถูก 1 จาก 2 ส่วน = 0.5, ถูกครบหรือสื่อความหมายตรงกันแม้สะกดผิดเล็กน้อย เช่น 02=O2, H20=H2O = 1.0)\n"
                f"ตอบเป็น JSON เท่านั้น: {{\"credit\": 0.5, \"matched\": [\"...\"], \"missing\": [\"...\"], \"feedback\": \"ข้อความภาษาไทยสั้น 1 ประโยค\"}}"
            )
            ai_raw = call_flagship_ai(prompt, system_instruction="คุณคือผู้ตรวจข้อสอบที่ยุติธรรม ให้คะแนนบางส่วน (Partial Credit 0.0/0.5/1.0) และเข้าใจคำพ้องหรือการพิมพ์ผิดเล็กน้อย ตอบกลับเป็น JSON เท่านั้น", model=FLAGSHIP_FAST_MODEL, temperature=0.1, max_tokens=260, timeout=12)
            ai_json = extract_json_from_ai(ai_raw) if ai_raw else None
            if isinstance(ai_json, dict):
                try:
                    ai_credit = round(max(0.0, min(1.0, float(ai_json.get("credit", 0.0)))), 2)
                    if ai_credit > credit:
                        credit = ai_credit
                        graded_by = f"AI Grader ({FLAGSHIP_FAST_MODEL})"
                        if isinstance(ai_json.get("matched"), list):
                            matched = [str(x) for x in ai_json["matched"]]
                        if isinstance(ai_json.get("missing"), list):
                            missing = [str(x) for x in ai_json["missing"]]
                        if ai_json.get("feedback"):
                            fb = str(ai_json["feedback"]).strip()
                except Exception:
                    pass

        if not fb:
            if credit >= 0.99:
                fb = "✅ ถูกต้องครบถ้วน (1.0 คะแนน)!"
            elif credit > 0:
                fb = f"🌓 ถูกบางส่วนได้ {credit} คะแนน (ขาด: {', '.join(missing)})"
            else:
                fb = "❌ คำตอบยังไม่ตรง ลองตรวจทานหรือเพิ่มรายละเอียดอีกนิด"

        return {
            "success": True,
            "credit": credit,
            "max_credit": 1.0,
            "is_full": credit >= 0.99,
            "is_partial": 0.0 < credit < 0.99,
            "matched_parts": matched,
            "missing_parts": missing,
            "feedback": fb,
            "graded_by": graded_by
        }

    if q_type in ("DATE_PICKER", "NUMBER_INPUT", "ORDERING", "FILL_BLANK"):
        raw_sources = list(req.expected_parts or [])
        if req.correct_answer is not None and str(req.correct_answer).strip():
            raw_sources.append(str(req.correct_answer))
        accepted_answers: List[str] = []
        for src in raw_sources:
            for sub in str(src).split("|"):
                s = sub.strip()
                if s and s not in accepted_answers:
                    accepted_answers.append(s)

        user_raw = str(req.user_answer_text or "").strip()
        is_right = False

        if user_raw and accepted_answers:
            if q_type == "NUMBER_INPUT":
                for ans in accepted_answers:
                    try:
                        u_val = float(user_raw)
                        a_val = float(ans)
                        if math.isfinite(u_val) and math.isfinite(a_val) and abs(u_val - a_val) <= 1e-6:
                            is_right = True
                            break
                    except ValueError:
                        if user_raw.lower() == ans.lower():
                            is_right = True
                            break
            elif q_type == "ORDERING":
                def _norm_order(val: str) -> str:
                    return re.sub(r"\s*,\s*", ",", re.sub(r"\s+", " ", val.strip())).lower()
                u_norm = _norm_order(user_raw)
                is_right = any(u_norm == _norm_order(ans) for ans in accepted_answers)
            else:
                def _norm_text(val: str) -> str:
                    return re.sub(r"\s+", " ", val.strip()).lower()
                u_norm = _norm_text(user_raw)
                is_right = any(u_norm == _norm_text(ans) for ans in accepted_answers)

        credit = 1.0 if is_right else 0.0
        return {
            "success": True,
            "credit": credit,
            "max_credit": 1.0,
            "is_full": is_right,
            "is_partial": False,
            "matched_parts": [user_raw] if is_right else [],
            "missing_parts": [] if is_right else ([accepted_answers[0]] if accepted_answers else []),
            "feedback": "✅ ถูกต้องเต็ม 1.0 คะแนน!" if is_right else "❌ คำตอบยังไม่ถูกต้อง ลองตรวจสอบอีกครั้ง",
            "graded_by": "Exact Rule"
        }

    # SINGLE_CHOICE
    sel = req.selected_indices[0] if req.selected_indices else -1
    is_right = sel == (req.correct_index if req.correct_index is not None else 0)
    credit = 1.0 if is_right else 0.0
    return {
        "success": True,
        "credit": credit,
        "max_credit": 1.0,
        "is_full": is_right,
        "is_partial": False,
        "matched_parts": [req.options[sel]] if is_right and 0 <= sel < len(req.options) else [],
        "missing_parts": [],
        "feedback": "✅ ถูกต้องเต็ม 1.0 คะแนน!" if is_right else "❌ ยังไม่ถูก ลองดูคำใบ้หรือลองใหม่อีกครั้ง",
        "graded_by": "Exact Rule"
    }


# --- 3-TIER BLOOK, ACCESSORY, AURA & CUSTOM BLOOK CATALOG ---
CUSTOM_BLOOK_COST = 500
CUSTOM_BLOOK_EMOJIS = [
    "🐲", "🦊", "🦁", "🦄", "🐼", "🐯", "🦅", "🦉", "🐧", "🐙",
    "🦈", "🦖", "🤖", "👽", "🧙", "🥷", "🦸", "👑", "💎", "🔥",
    "⚡", "🌟", "🌙", "☀️", "❄️", "🍀", "🌸", "🎯", "🎮", "🚀",
    "🛸", "⚔️", "🛡️", "🏆", "👾", "🦋", "🐺", "🐝", "🐳", "🍄"
]

BLOOK_CATALOG = [
    # Tier 1: FREE (Boring Starter Set — 0 pts, usable without login)
    {"id": "plain_gray", "name": "บล็อกเทาธรรมดา", "emoji": "🪨", "rarity": "Starter", "color": "#64748b", "tier": "FREE", "cost": 0},
    {"id": "plain_stone", "name": "ก้อนหินเรียบ", "emoji": "⚪", "rarity": "Starter", "color": "#78716c", "tier": "FREE", "cost": 0},
    {"id": "bear", "name": "หมีน้ำตาล", "emoji": "🐻", "rarity": "Common", "color": "#795548", "tier": "FREE", "cost": 0},
    {"id": "cat", "name": "เหมียวซ่า", "emoji": "🐱", "rarity": "Common", "color": "#FF9800", "tier": "FREE", "cost": 0},
    # Tier 2: LOGIN (Unlocked automatically on login — 0 pts)
    {"id": "dog", "name": "เจ้าตูบผู้ซื่อสัตย์", "emoji": "🐶", "rarity": "Uncommon", "color": "#8D6E63", "tier": "LOGIN", "cost": 0},
    {"id": "fox", "name": "จิ้งจอกเจ้าปัญญา", "emoji": "🦊", "rarity": "Uncommon", "color": "#FF5722", "tier": "LOGIN", "cost": 0},
    {"id": "panda", "name": "แพนด้าจอมชิล", "emoji": "🐼", "rarity": "Uncommon", "color": "#607D8B", "tier": "LOGIN", "cost": 0},
    {"id": "frog", "name": "กบกระโดดไกล", "emoji": "🐸", "rarity": "Uncommon", "color": "#4CAF50", "tier": "LOGIN", "cost": 0},
    {"id": "penguin", "name": "เพนกวินน้ำแข็ง", "emoji": "🐧", "rarity": "Uncommon", "color": "#00BCD4", "tier": "LOGIN", "cost": 0},
    {"id": "owl", "name": "นกฮูกปราชญ์ราตรี", "emoji": "🦉", "rarity": "Uncommon", "color": "#5D4037", "tier": "LOGIN", "cost": 0},
    # Tier 3: LOGIN_POINTS (Unlock 1st with points)
    {"id": "tiger", "name": "เสือพลังเพลิง", "emoji": "🐯", "rarity": "Rare", "color": "#E65100", "tier": "LOGIN_POINTS", "cost": 200},
    {"id": "lion", "name": "สิงโตราชา", "emoji": "🦁", "rarity": "Rare", "color": "#F57F17", "tier": "LOGIN_POINTS", "cost": 250},
    {"id": "monkey", "name": "ลิงจ๋อเจ้าป่า", "emoji": "🐵", "rarity": "Rare", "color": "#6D4C41", "tier": "LOGIN_POINTS", "cost": 300},
    {"id": "octopus", "name": "หมึกยักษ์สมุทร", "emoji": "🐙", "rarity": "Rare", "color": "#E91E63", "tier": "LOGIN_POINTS", "cost": 400},
    {"id": "explorer", "name": "นักสำรวจในตำนาน", "emoji": "🤠", "rarity": "Rare", "color": "#D7CCC8", "tier": "LOGIN_POINTS", "cost": 450},
    {"id": "unicorn", "name": "ยูนิคอร์นสายรุ้ง", "emoji": "🦄", "rarity": "Epic", "color": "#BA68C8", "tier": "LOGIN_POINTS", "cost": 550},
    {"id": "dino", "name": "ไดโนซอร์เขี้ยวดาบ", "emoji": "🦖", "rarity": "Epic", "color": "#388E3C", "tier": "LOGIN_POINTS", "cost": 650},
    {"id": "ninja", "name": "นินจาเงาพราย", "emoji": "🥷", "rarity": "Epic", "color": "#37474F", "tier": "LOGIN_POINTS", "cost": 750},
    {"id": "ghost", "name": "ผีวิหารโบราณ", "emoji": "👻", "rarity": "Epic", "color": "#90CAF9", "tier": "LOGIN_POINTS", "cost": 850},
    {"id": "robot", "name": "หุ่นยนต์ไซเบอร์", "emoji": "🤖", "rarity": "Epic", "color": "#00E5FF", "tier": "LOGIN_POINTS", "cost": 1000},
    {"id": "wizard", "name": "พ่อมดมนตรา", "emoji": "🧙", "rarity": "Epic", "color": "#9C27B0", "tier": "LOGIN_POINTS", "cost": 1300},
    {"id": "dragon", "name": "มังกรทองคำ", "emoji": "🐲", "rarity": "Legendary", "color": "#FFD700", "tier": "LOGIN_POINTS", "cost": 1600},
    {"id": "king", "name": "ราชาฟาโรห์", "emoji": "👑", "rarity": "Legendary", "color": "#FFC107", "tier": "LOGIN_POINTS", "cost": 2000},
    {"id": "alien", "name": "เอเลี่ยนต่างดาว", "emoji": "👾", "rarity": "Legendary", "color": "#00E676", "tier": "LOGIN_POINTS", "cost": 2400},
    {"id": "astronaut", "name": "นักบินอวกาศ", "emoji": "🚀", "rarity": "Legendary", "color": "#2979FF", "tier": "LOGIN_POINTS", "cost": 2800},
    {"id": "phoenix", "name": "วิหคเพลิงฟีนิกซ์", "emoji": "⚡", "rarity": "Mythic", "color": "#FF3D00", "tier": "LOGIN_POINTS", "cost": 3500},
    {"id": "pixel_ghost", "name": "ผีพิกเซลซ่า", "emoji": "👻", "rarity": "Rare", "color": "#818cf8", "tier": "FREE", "cost": 0},
    {"id": "shadow_fox", "name": "จิ้งจอกเงา", "emoji": "🦊", "rarity": "Rare", "color": "#f97316", "tier": "FREE", "cost": 0},
    {"id": "king_penguin", "name": "เพนกวินราชา", "emoji": "🐧", "rarity": "Rare", "color": "#38bdf8", "tier": "LOGIN", "cost": 0},
    {"id": "ice_golem", "name": "โกเลมน้ำแข็ง", "emoji": "🧊", "rarity": "Rare", "color": "#06b6d4", "tier": "LOGIN_POINTS", "cost": 650},
    {"id": "astro_shiba", "name": "ชิบะนักบิน", "emoji": "🐕", "rarity": "Epic", "color": "#fbbf24", "tier": "LOGIN_POINTS", "cost": 1000},
    {"id": "samurai_cat", "name": "แมวซามูไร", "emoji": "🥷", "rarity": "Epic", "color": "#ef4444", "tier": "LOGIN_POINTS", "cost": 1200},
    {"id": "solar_falcon", "name": "เหยี่ยวสุริยะ", "emoji": "🦅", "rarity": "Epic", "color": "#f59e0b", "tier": "LOGIN_POINTS", "cost": 1400},
    {"id": "kraken", "name": "คราเคนทะเลลึก", "emoji": "🐙", "rarity": "Legendary", "color": "#7c3aed", "tier": "LOGIN_POINTS", "cost": 1800},
    {"id": "crystal_whale", "name": "วาฬคริสตัล", "emoji": "🐋", "rarity": "Legendary", "color": "#0ea5e9", "tier": "LOGIN_POINTS", "cost": 2000},
    {"id": "void_knight", "name": "อัศวินแห่งความมืด", "emoji": "⚔️", "rarity": "Legendary", "color": "#4f46e5", "tier": "LOGIN_POINTS", "cost": 2200},
    {"id": "golden_elephant", "name": "ช้างเผือกทองคำ", "emoji": "🐘", "rarity": "Mythic", "color": "#eab308", "tier": "LOGIN_POINTS", "cost": 2800},
    {"id": "cyber_dragon", "name": "มังกรไซเบอร์", "emoji": "🤖", "rarity": "Mythic", "color": "#14b8a6", "tier": "LOGIN_POINTS", "cost": 3000},
    {"id": "thai_naga", "name": "พญานาคจักรวาล", "emoji": "🐉", "rarity": "Cosmic", "color": "#10b981", "tier": "LOGIN_POINTS", "cost": 3800},
    {"id": "nebula_slime", "name": "สไลม์เนบิวลา", "emoji": "🌌", "rarity": "Cosmic", "color": "#ec4899", "tier": "LOGIN_POINTS", "cost": 4000},
    {"id": "crimson_oni", "name": "ยักษ์แดงอสุรา", "emoji": "👹", "rarity": "Epic", "color": "#dc2626", "tier": "LOGIN_POINTS", "cost": 1500},
    {"id": "frost_yeti", "name": "เยติภูเขาน้ำแข็ง", "emoji": "🧊", "rarity": "Rare", "color": "#38bdf8", "tier": "LOGIN_POINTS", "cost": 750},
    {"id": "arcade_bot", "name": "หุ่นยนต์อาร์เคด", "emoji": "🕹️", "rarity": "Rare", "color": "#8b5cf6", "tier": "LOGIN_POINTS", "cost": 850},
    {"id": "quantum_cat", "name": "แมวควอนตัม", "emoji": "🐱", "rarity": "Epic", "color": "#06b6d4", "tier": "LOGIN_POINTS", "cost": 1600},
    {"id": "volcano_rex", "name": "ทีเร็กซ์ภูเขาไฟ", "emoji": "🦖", "rarity": "Legendary", "color": "#ea580c", "tier": "LOGIN_POINTS", "cost": 2400},
    {"id": "mecha_shark", "name": "ฉลามเมก้า", "emoji": "🦈", "rarity": "Legendary", "color": "#0284c7", "tier": "LOGIN_POINTS", "cost": 2500},
    {"id": "celestial_unicorn", "name": "ยูนิคอร์นสวรรค์", "emoji": "🦄", "rarity": "Mythic", "color": "#f472b6", "tier": "LOGIN_POINTS", "cost": 3200},
    {"id": "chrono_owl", "name": "นกฮูกกาลเวลา", "emoji": "🕰️", "rarity": "Mythic", "color": "#6366f1", "tier": "LOGIN_POINTS", "cost": 3400},
    {"id": "emerald_griffin", "name": "กริฟฟินมรกต", "emoji": "🦁", "rarity": "Legendary", "color": "#059669", "tier": "LOGIN_POINTS", "cost": 2300},
    {"id": "astral_phoenix", "name": "ฟีนิกซ์ดาราจักร", "emoji": "🐦‍🔥", "rarity": "Cosmic", "color": "#f97316", "tier": "LOGIN_POINTS", "cost": 4200},
    {"id": "prism_octopus", "name": "หมึกปริซึม", "emoji": "🦑", "rarity": "Epic", "color": "#a855f7", "tier": "LOGIN_POINTS", "cost": 1550},
    {"id": "obsidian_golem", "name": "โกเล็มออบซิเดียน", "emoji": "🪨", "rarity": "Legendary", "color": "#334155", "tier": "LOGIN_POINTS", "cost": 2100},
    {"id": "star_rabbit", "name": "กระต่ายดวงดาว", "emoji": "🐇", "rarity": "Rare", "color": "#ec4899", "tier": "LOGIN_POINTS", "cost": 700},
    {"id": "chroma_hydra", "name": "ไฮดราโครมา", "emoji": "🐲", "rarity": "Chroma", "color": "#14b8a6", "tier": "LOGIN_POINTS", "cost": 5000},
    {"id": "galaxy_crown", "name": "ราชาแห่งกาแล็กซี", "emoji": "🤴", "rarity": "Chroma", "color": "#eab308", "tier": "LOGIN_POINTS", "cost": 5500},
    {"id": "void_monarch", "name": "จอมมารมิติมืด", "emoji": "👾", "rarity": "Chroma", "color": "#7c3aed", "tier": "LOGIN_POINTS", "cost": 6000},
    {"id": "emerald_slime", "name": "สไลม์มรกต", "emoji": "🟢", "rarity": "Rare", "color": "#16a34a", "tier": "LOGIN_POINTS", "cost": 350},
    {"id": "moss_turtle", "name": "เต่ามอสโบราณ", "emoji": "🐢", "rarity": "Rare", "color": "#15803d", "tier": "LOGIN_POINTS", "cost": 400},
    {"id": "bamboo_panda", "name": "แพนด้าไผ่เขียว", "emoji": "🎋", "rarity": "Rare", "color": "#22c55e", "tier": "LOGIN_POINTS", "cost": 450},
    {"id": "mint_frog", "name": "กบมิ้นต์กระโดด", "emoji": "🐸", "rarity": "Rare", "color": "#10b981", "tier": "LOGIN_POINTS", "cost": 500},
    {"id": "clover_fox", "name": "จิ้งจอกโคลเวอร์", "emoji": "🍀", "rarity": "Rare", "color": "#059669", "tier": "LOGIN_POINTS", "cost": 550},
    {"id": "cactus_buddy", "name": "กระบองเพชรจิ๋ว", "emoji": "🌵", "rarity": "Rare", "color": "#65a30d", "tier": "LOGIN_POINTS", "cost": 600},
    {"id": "kiwi_bird", "name": "นกกีวีจอมซน", "emoji": "🥝", "rarity": "Rare", "color": "#84cc16", "tier": "LOGIN_POINTS", "cost": 650},
    {"id": "lime_chameleon", "name": "กิ้งก่ามะนาว", "emoji": "🦎", "rarity": "Rare", "color": "#4ade80", "tier": "LOGIN_POINTS", "cost": 700},
    {"id": "sunflower_bee", "name": "ผึ้งทานตะวัน", "emoji": "🐝", "rarity": "Rare", "color": "#eab308", "tier": "LOGIN_POINTS", "cost": 720},
    {"id": "sky_dolphin", "name": "โลมาฟ้าใส", "emoji": "🐬", "rarity": "Rare", "color": "#0ea5e9", "tier": "LOGIN_POINTS", "cost": 760},
    # Additional Animal & Cartoon Temlooks
    {"id": "honey_bee", "name": "ผึ้งน้อยฮันนี่", "emoji": "🐝", "rarity": "Common", "color": "#facc15", "tier": "FREE", "cost": 0},
    {"id": "chubby_bunny", "name": "กระต่ายปุยฝ้าย", "emoji": "🐰", "rarity": "Common", "color": "#f9a8d4", "tier": "FREE", "cost": 0},
    {"id": "baby_duck", "name": "เป็ดน้อยการ์ตูน", "emoji": "🐥", "rarity": "Common", "color": "#fde047", "tier": "FREE", "cost": 0},
    {"id": "happy_capybara", "name": "คาปิบาร่าชิลล์", "emoji": "🦫", "rarity": "Uncommon", "color": "#b45309", "tier": "LOGIN", "cost": 0},
    {"id": "pink_axolotl", "name": "แอกโซลอตล์ชมพู", "emoji": "🦎", "rarity": "Uncommon", "color": "#fb7185", "tier": "LOGIN", "cost": 0},
    {"id": "koala_chill", "name": "โคอาล่าง่วงนอน", "emoji": "🐨", "rarity": "Uncommon", "color": "#94a3b8", "tier": "LOGIN", "cost": 0},
    {"id": "sea_otter", "name": "นากทะเลน่ารัก", "emoji": "🦦", "rarity": "Rare", "color": "#a16207", "tier": "LOGIN_POINTS", "cost": 350},
    {"id": "monarch_butterfly", "name": "ผีเสื้อโมนาร์ช", "emoji": "🦋", "rarity": "Rare", "color": "#f97316", "tier": "LOGIN_POINTS", "cost": 450},
    {"id": "red_panda", "name": "แพนด้าแดงจอมซน", "emoji": "🦝", "rarity": "Epic", "color": "#ea580c", "tier": "LOGIN_POINTS", "cost": 800},
    {"id": "cartoon_mochi", "name": "โมจิการ์ตูน", "emoji": "🍡", "rarity": "Common", "color": "#f472b6", "tier": "FREE", "cost": 0},
    {"id": "kawaii_cloud", "name": "เมฆน้อยยิ้มแฉ่ง", "emoji": "☁️", "rarity": "Uncommon", "color": "#7dd3fc", "tier": "LOGIN", "cost": 0},
    {"id": "smiling_star", "name": "ดาวน้อยการ์ตูน", "emoji": "⭐", "rarity": "Rare", "color": "#fbbf24", "tier": "LOGIN_POINTS", "cost": 400},
    {"id": "chibi_hero", "name": "ฮีโร่จิบิ", "emoji": "🦸", "rarity": "Epic", "color": "#ef4444", "tier": "LOGIN_POINTS", "cost": 950},
    {"id": "cartoon_ghosty", "name": "ผีน้อยการ์ตูน", "emoji": "👻", "rarity": "Rare", "color": "#c084fc", "tier": "LOGIN_POINTS", "cost": 500},
    {"id": "cherry_hamster", "name": "แฮมสเตอร์เชอร์รี่", "emoji": "🐹", "rarity": "Rare", "color": "#f43f5e", "tier": "LOGIN_POINTS", "cost": 780},
    {"id": "honey_badger", "name": "แบดเจอร์น้ำผึ้ง", "emoji": "🦡", "rarity": "Rare", "color": "#d97706", "tier": "LOGIN_POINTS", "cost": 800},
    {"id": "bubble_crab", "name": "ปูฟองสบู่", "emoji": "🦀", "rarity": "Rare", "color": "#ef4444", "tier": "LOGIN_POINTS", "cost": 820},
    {"id": "acorn_squirrel", "name": "กระรอกลูกโอ๊ก", "emoji": "🐿️", "rarity": "Rare", "color": "#b45309", "tier": "LOGIN_POINTS", "cost": 850},
    {"id": "cloud_sheep", "name": "แกะปุยเมฆ", "emoji": "🐑", "rarity": "Rare", "color": "#94a3b8", "tier": "LOGIN_POINTS", "cost": 880},
    {"id": "samurai_shiba", "name": "ชิบะซามูไร", "emoji": "🐕", "rarity": "Epic", "color": "#f97316", "tier": "LOGIN_POINTS", "cost": 1100},
    {"id": "thunder_ram", "name": "แกะสายฟ้า", "emoji": "🐏", "rarity": "Epic", "color": "#facc15", "tier": "LOGIN_POINTS", "cost": 1150},
    {"id": "shadow_panther", "name": "เสือดำเงามืด", "emoji": "🐆", "rarity": "Epic", "color": "#475569", "tier": "LOGIN_POINTS", "cost": 1200},
    {"id": "coral_seahorse", "name": "ม้าน้ำปะการัง", "emoji": "🪸", "rarity": "Epic", "color": "#fb7185", "tier": "LOGIN_POINTS", "cost": 1250},
    {"id": "magic_alpaca", "name": "อัลปาก้าเวทมนตร์", "emoji": "🦙", "rarity": "Epic", "color": "#c084fc", "tier": "LOGIN_POINTS", "cost": 1300},
    {"id": "cyber_raccoon", "name": "แรคคูนไซเบอร์", "emoji": "🦝", "rarity": "Epic", "color": "#06b6d4", "tier": "LOGIN_POINTS", "cost": 1350},
    {"id": "lava_salamander", "name": "ซาลาแมนเดอร์ลาวา", "emoji": "🐊", "rarity": "Epic", "color": "#dc2626", "tier": "LOGIN_POINTS", "cost": 1450},
    {"id": "moon_bat", "name": "ค้างคาวจันทร์เสี้ยว", "emoji": "🦇", "rarity": "Epic", "color": "#6366f1", "tier": "LOGIN_POINTS", "cost": 1480},
    {"id": "jade_tiger", "name": "เสือหยกพิทักษ์", "emoji": "🐯", "rarity": "Epic", "color": "#10b981", "tier": "LOGIN_POINTS", "cost": 1520},
    {"id": "crystal_swan", "name": "หงส์คริสตัล", "emoji": "🦢", "rarity": "Epic", "color": "#38bdf8", "tier": "LOGIN_POINTS", "cost": 1580},
    {"id": "neon_cobra", "name": "งูเห่านีออน", "emoji": "🐍", "rarity": "Epic", "color": "#22c55e", "tier": "LOGIN_POINTS", "cost": 1650},
    {"id": "pirate_parrot", "name": "นกแก้วโจรสลัด", "emoji": "🦜", "rarity": "Epic", "color": "#e11d48", "tier": "LOGIN_POINTS", "cost": 1700},
    {"id": "glacier_bear", "name": "หมีธารน้ำแข็ง", "emoji": "🐻‍❄️", "rarity": "Legendary", "color": "#0284c7", "tier": "LOGIN_POINTS", "cost": 1950},
    {"id": "thunder_eagle", "name": "อินทรีสายฟ้า", "emoji": "🦅", "rarity": "Legendary", "color": "#eab308", "tier": "LOGIN_POINTS", "cost": 2050},
    {"id": "blood_wolf", "name": "หมาป่าจันทราแดง", "emoji": "🐺", "rarity": "Legendary", "color": "#b91c1c", "tier": "LOGIN_POINTS", "cost": 2150},
    {"id": "diamond_lion", "name": "สิงโตเพชร", "emoji": "🦁", "rarity": "Legendary", "color": "#38bdf8", "tier": "LOGIN_POINTS", "cost": 2250},
    {"id": "royal_peacock", "name": "นกยูงจักรพรรดิ", "emoji": "🦚", "rarity": "Legendary", "color": "#0d9488", "tier": "LOGIN_POINTS", "cost": 2350},
    {"id": "inferno_bull", "name": "กระทิงโลกันตร์", "emoji": "🐂", "rarity": "Legendary", "color": "#ea580c", "tier": "LOGIN_POINTS", "cost": 2450},
    {"id": "titan_mammoth", "name": "แมมมอธยักษ์", "emoji": "🦣", "rarity": "Legendary", "color": "#78350f", "tier": "LOGIN_POINTS", "cost": 2550},
    {"id": "abyss_squid", "name": "หมึกยักษ์ก้นสมุทร", "emoji": "🦑", "rarity": "Legendary", "color": "#4338ca", "tier": "LOGIN_POINTS", "cost": 2650},
    {"id": "aurora_deer", "name": "กวางแสงเหนือ", "emoji": "🦌", "rarity": "Mythic", "color": "#2dd4bf", "tier": "LOGIN_POINTS", "cost": 2900},
    {"id": "sun_scarab", "name": "ด้วงสุริยเทพ", "emoji": "🪲", "rarity": "Mythic", "color": "#f59e0b", "tier": "LOGIN_POINTS", "cost": 3100},
    {"id": "celestial_koi", "name": "ปลาคาร์ฟสวรรค์", "emoji": "🐟", "rarity": "Mythic", "color": "#f43f5e", "tier": "LOGIN_POINTS", "cost": 3300},
    {"id": "storm_wyvern", "name": "ไวเวิร์นพายุ", "emoji": "🦕", "rarity": "Mythic", "color": "#0ea5e9", "tier": "LOGIN_POINTS", "cost": 3500},
    {"id": "obsidian_sphinx", "name": "สฟิงซ์ออบซิเดียน", "emoji": "🗿", "rarity": "Mythic", "color": "#64748b", "tier": "LOGIN_POINTS", "cost": 3600},
    {"id": "starlight_pegasus", "name": "เพกาซัสแสงดาว", "emoji": "🐎", "rarity": "Cosmic", "color": "#818cf8", "tier": "LOGIN_POINTS", "cost": 3900},
    {"id": "supernova_core", "name": "แกนซูเปอร์โนวา", "emoji": "☀️", "rarity": "Cosmic", "color": "#f97316", "tier": "LOGIN_POINTS", "cost": 4100},
    {"id": "quantum_leviathan", "name": "เลวีอาธานควอนตัม", "emoji": "🐳", "rarity": "Cosmic", "color": "#06b6d4", "tier": "LOGIN_POINTS", "cost": 4300},
    {"id": "nebula_seraph", "name": "ทูตสวรรค์เนบิวลา", "emoji": "🪽", "rarity": "Cosmic", "color": "#ec4899", "tier": "LOGIN_POINTS", "cost": 4500},
    {"id": "void_kraken", "name": "คราเคนแห่งความว่างเปล่า", "emoji": "🐙", "rarity": "Cosmic", "color": "#6d28d9", "tier": "LOGIN_POINTS", "cost": 4700},
    {"id": "chroma_phoenix", "name": "ฟีนิกซ์สายรุ้งโครมา", "emoji": "🔥", "rarity": "Chroma", "color": "#f43f5e", "tier": "LOGIN_POINTS", "cost": 6500},
    {"id": "chroma_emerald_king", "name": "ราชามรกตโครมา", "emoji": "👑", "rarity": "Chroma", "color": "#10b981", "tier": "LOGIN_POINTS", "cost": 7000},
    {"id": "chroma_astro_cat", "name": "แมวอวกาศโครมา", "emoji": "🚀", "rarity": "Chroma", "color": "#3b82f6", "tier": "LOGIN_POINTS", "cost": 7200},
    {"id": "chroma_prism_dragon", "name": "มังกรปริซึมโครมา", "emoji": "🐉", "rarity": "Chroma", "color": "#a855f7", "tier": "LOGIN_POINTS", "cost": 7500},
    {"id": "chroma_temple_god", "name": "เทพเจ้า TempleQuiz โครมา", "emoji": "🏛️", "rarity": "Chroma", "color": "#f59e0b", "tier": "LOGIN_POINTS", "cost": 8000},
    # Cool Cartoon People Temlooks (Duolingo-style Flat Cel-Shaded Characters)
    {"id": "skater_kid", "name": "สเกตเตอร์สุดคูล", "emoji": "🛹", "rarity": "Common", "color": "#38bdf8", "tier": "FREE", "cost": 0},
    {"id": "gamer_pro", "name": "เกมเมอร์โปร", "emoji": "🎧", "rarity": "Common", "color": "#8b5cf6", "tier": "FREE", "cost": 0},
    {"id": "cool_dj", "name": "ดีเจสุดเท่", "emoji": "🕶️", "rarity": "Common", "color": "#f43f5e", "tier": "FREE", "cost": 0},
    {"id": "street_artist", "name": "สตรีทอาร์ติสต์", "emoji": "🧢", "rarity": "Common", "color": "#f59e0b", "tier": "FREE", "cost": 0},
    {"id": "chef_master", "name": "เชฟมาสเตอร์", "emoji": "👨‍🍳", "rarity": "Uncommon", "color": "#10b981", "tier": "LOGIN", "cost": 0},
    {"id": "rockstar_punk", "name": "ร็อกสตาร์", "emoji": "🎸", "rarity": "Uncommon", "color": "#ec4899", "tier": "LOGIN", "cost": 0},
    {"id": "anime_samurai", "name": "ซามูไรสุดเท่", "emoji": "⚔️", "rarity": "Rare", "color": "#ef4444", "tier": "LOGIN_POINTS", "cost": 600},
    {"id": "space_captain", "name": "กัปตันอวกาศ", "emoji": "🧑‍🚀", "rarity": "Rare", "color": "#0ea5e9", "tier": "LOGIN_POINTS", "cost": 850},
    {"id": "cyber_hacker", "name": "ไซเบอร์แฮกเกอร์", "emoji": "💻", "rarity": "Epic", "color": "#22c55e", "tier": "LOGIN_POINTS", "cost": 950},
    {"id": "pop_idol", "name": "ป็อปไอดอล", "emoji": "🌟", "rarity": "Epic", "color": "#a855f7", "tier": "LOGIN_POINTS", "cost": 1100},
    # 20 Extra Cartoon Temlooks (150 Total)
    {"id": "happy_toast", "name": "โทสต์ยิ้มแฉ่ง", "emoji": "🍞", "rarity": "Common", "color": "#fbbf24", "tier": "FREE", "cost": 0},
    {"id": "boba_tea", "name": "ชานมไข่มุก", "emoji": "🧋", "rarity": "Common", "color": "#d97706", "tier": "FREE", "cost": 0},
    {"id": "cheese_mouse", "name": "หนูน้อยชีส", "emoji": "🐭", "rarity": "Common", "color": "#94a3b8", "tier": "FREE", "cost": 0},
    {"id": "sleepy_sloth", "name": "สลอธง่วงนอน", "emoji": "🦥", "rarity": "Common", "color": "#a16207", "tier": "FREE", "cost": 0},
    {"id": "strawberry_frog", "name": "กบสตรอว์เบอร์รี", "emoji": "🍓", "rarity": "Common", "color": "#fb7185", "tier": "FREE", "cost": 0},
    {"id": "sunny_shiba", "name": "ชิบะสดใส", "emoji": "🐕", "rarity": "Common", "color": "#f59e0b", "tier": "FREE", "cost": 0},
    {"id": "robo_duck", "name": "เป็ดหุ่นยนต์", "emoji": "🦆", "rarity": "Common", "color": "#38bdf8", "tier": "FREE", "cost": 0},
    {"id": "star_bunny", "name": "กระต่ายดวงดาว", "emoji": "🐰", "rarity": "Common", "color": "#c084fc", "tier": "FREE", "cost": 0},
    {"id": "mango_capybara", "name": "คาปิบาร่ามะม่วง", "emoji": "🥭", "rarity": "Uncommon", "color": "#facc15", "tier": "LOGIN", "cost": 0},
    {"id": "astro_pug", "name": "ปั๊กนักบินอวกาศ", "emoji": "🐶", "rarity": "Uncommon", "color": "#818cf8", "tier": "LOGIN", "cost": 0},
    {"id": "chibi_witch", "name": "แม่มดจิบิ", "emoji": "🧙‍♀️", "rarity": "Uncommon", "color": "#9333ea", "tier": "LOGIN", "cost": 0},
    {"id": "cartoon_pirate", "name": "โจรสลัดการ์ตูน", "emoji": "🏴‍☠️", "rarity": "Uncommon", "color": "#dc2626", "tier": "LOGIN", "cost": 0},
    {"id": "toon_knight", "name": "อัศวินการ์ตูน", "emoji": "🛡️", "rarity": "Uncommon", "color": "#64748b", "tier": "LOGIN", "cost": 0},
    {"id": "bubble_slime", "name": "สไลม์ฟองสบู่", "emoji": "🫧", "rarity": "Uncommon", "color": "#2dd4bf", "tier": "LOGIN", "cost": 0},
    {"id": "cartoon_cat_noir", "name": "แมวดำการ์ตูน", "emoji": "🐈‍⬛", "rarity": "Rare", "color": "#334155", "tier": "LOGIN_POINTS", "cost": 550},
    {"id": "chibi_ninja", "name": "นินจาจิบิ", "emoji": "🥷", "rarity": "Rare", "color": "#1e293b", "tier": "LOGIN_POINTS", "cost": 650},
    {"id": "rainbow_axolotl", "name": "แอกโซลอตล์สายรุ้ง", "emoji": "🦎", "rarity": "Epic", "color": "#f472b6", "tier": "LOGIN_POINTS", "cost": 750},
    {"id": "pixel_wizard", "name": "พ่อมดพิกเซล", "emoji": "🪄", "rarity": "Epic", "color": "#6366f1", "tier": "LOGIN_POINTS", "cost": 800},
    {"id": "candy_unicorn", "name": "ยูนิคอร์นลูกกวาด", "emoji": "🦄", "rarity": "Epic", "color": "#ec4899", "tier": "LOGIN_POINTS", "cost": 880},
    {"id": "ice_penguin", "name": "เพนกวินไอศกรีม", "emoji": "🐧", "rarity": "Epic", "color": "#0ea5e9", "tier": "LOGIN_POINTS", "cost": 920},
    # 50 Extra Neo-Swarm Temlooks (200 Total)
    {"id": "cosmic_dragon", "name": "มังกรดาวกระจาย", "emoji": "🐉", "rarity": "Legendary", "color": "#bb86fc", "tier": "LOGIN_POINTS", "cost": 2500},
    {"id": "nebula_fox", "name": "จิ้งจอกเนบิวลา", "emoji": "🦊", "rarity": "Legendary", "color": "#03dac6", "tier": "LOGIN_POINTS", "cost": 2200},
    {"id": "solar_phoenix", "name": "ฟีนิกซ์สุริยัน", "emoji": "🔥", "rarity": "Legendary", "color": "#ffab00", "tier": "LOGIN_POINTS", "cost": 3000},
    {"id": "aurora_kraken", "name": "เครเคนแอโรร่า", "emoji": "🐙", "rarity": "Legendary", "color": "#00bfa5", "tier": "LOGIN_POINTS", "cost": 2800},
    {"id": "chrono_unicorn", "name": "ยูนิคอร์นโครโน", "emoji": "🦄", "rarity": "Legendary", "color": "#8c9eff", "tier": "LOGIN_POINTS", "cost": 3200},
    {"id": "aether_wolf", "name": "หมาป่าแอเธอร์", "emoji": "🐺", "rarity": "Legendary", "color": "#a29bfe", "tier": "LOGIN_POINTS", "cost": 2600},
    {"id": "prism_owl", "name": "นกฮูกปริซึม", "emoji": "🦉", "rarity": "Legendary", "color": "#ff6b6b", "tier": "LOGIN_POINTS", "cost": 2400},
    {"id": "void_whale", "name": "วาฬวอยด์", "emoji": "🐳", "rarity": "Legendary", "color": "#5f27cd", "tier": "LOGIN_POINTS", "cost": 3400},
    {"id": "solar_cat", "name": "แมวสุริยะ", "emoji": "🐱", "rarity": "Legendary", "color": "#feca57", "tier": "LOGIN_POINTS", "cost": 2000},
    {"id": "eclipse_lion", "name": "สิงโตจันทรคต", "emoji": "🦁", "rarity": "Legendary", "color": "#ff9ff3", "tier": "LOGIN_POINTS", "cost": 3100},
    {"id": "matcha_boba", "name": "มัทฉะบ๊อบบ่า", "emoji": "🧋", "rarity": "Common", "color": "#8B5CF6", "tier": "FREE", "cost": 0},
    {"id": "sushi_shiba", "name": "ชิบะซูชิ", "emoji": "🍣", "rarity": "Common", "color": "#F59E0B", "tier": "FREE", "cost": 0},
    {"id": "ramen_frog", "name": "กบราเมน", "emoji": "🍜", "rarity": "Common", "color": "#10B981", "tier": "FREE", "cost": 0},
    {"id": "donut_bunny", "name": "กระต่ายโดนัท", "emoji": "🍩", "rarity": "Common", "color": "#F472B6", "tier": "FREE", "cost": 0},
    {"id": "pizza_bear", "name": "หมีพิซซ่า", "emoji": "🍕", "rarity": "Common", "color": "#EF4444", "tier": "FREE", "cost": 0},
    {"id": "waffle_duck", "name": "เป็ดวาฟเฟิล", "emoji": "🧇", "rarity": "Common", "color": "#FBBF24", "tier": "FREE", "cost": 0},
    {"id": "mochi_slime", "name": "โมจิสไลม์", "emoji": "🍡", "rarity": "Common", "color": "#A78BFA", "tier": "FREE", "cost": 0},
    {"id": "croissant_toast", "name": "ครัวซองต์โทสต์", "emoji": "🥐", "rarity": "Common", "color": "#D946EF", "tier": "FREE", "cost": 0},
    {"id": "berry_penguin", "name": "เพนกวินเบอร์รี", "emoji": "🐧", "rarity": "Common", "color": "#06B6D4", "tier": "FREE", "cost": 0},
    {"id": "honey_shiba", "name": "ชิบะน้ำผึ้ง", "emoji": "🍯", "rarity": "Common", "color": "#FCD34D", "tier": "FREE", "cost": 0},
    {"id": "neon_shark", "name": "นีออนชาร์กไซเบอร์", "emoji": "🦈", "rarity": "Epic", "color": "#00f2ff", "tier": "LOGIN_POINTS", "cost": 1200},
    {"id": "plasma_panda", "name": "แพนด้าพลาสมา", "emoji": "🐼", "rarity": "Epic", "color": "#bc13fe", "tier": "LOGIN_POINTS", "cost": 1450},
    {"id": "holo_owl", "name": "นกฮูกฮอลโลแกรม", "emoji": "🦉", "rarity": "Epic", "color": "#a855f7", "tier": "LOGIN_POINTS", "cost": 1100},
    {"id": "synth_golem", "name": "โกเลมซินธิไซเซอร์", "emoji": "🗿", "rarity": "Epic", "color": "#f59e0b", "tier": "LOGIN_POINTS", "cost": 1600},
    {"id": "drone_bee", "name": "ผึ้งโดรนไซเบอร์", "emoji": "🐝", "rarity": "Epic", "color": "#facc15", "tier": "LOGIN_POINTS", "cost": 950},
    {"id": "laser_cat", "name": "แมวเลเซอร์ไซเบอร์", "emoji": "🐱", "rarity": "Epic", "color": "#ef4444", "tier": "LOGIN_POINTS", "cost": 1300},
    {"id": "turbo_wolf", "name": "หมาป่าเทอร์โบ", "emoji": "🐺", "rarity": "Epic", "color": "#10b981", "tier": "LOGIN_POINTS", "cost": 1500},
    {"id": "cyber_fox", "name": "จิ้งจอกไซเบอร์", "emoji": "🦊", "rarity": "Epic", "color": "#f97316", "tier": "LOGIN_POINTS", "cost": 1400},
    {"id": "volt_bat", "name": "ค้างคาวโวลต์", "emoji": "🦇", "rarity": "Epic", "color": "#8b5cf6", "tier": "LOGIN_POINTS", "cost": 1000},
    {"id": "mecha_duck", "name": "เป็ดเมคา", "emoji": "🦆", "rarity": "Epic", "color": "#38bdf8", "tier": "LOGIN_POINTS", "cost": 1150},
    {"id": "frost_phoenix", "name": "ฟีนิกซ์น้ำแข็ง", "emoji": "❄️", "rarity": "Rare", "color": "#8be9ff", "tier": "LOGIN_POINTS", "cost": 750},
    {"id": "magma_turtle", "name": "เตามหากาฬ", "emoji": "🐢", "rarity": "Rare", "color": "#ff6b35", "tier": "LOGIN_POINTS", "cost": 820},
    {"id": "storm_falcon", "name": "ฟอลคอนสายฟ้า", "emoji": "🦅", "rarity": "Rare", "color": "#7c3aed", "tier": "LOGIN_POINTS", "cost": 680},
    {"id": "jade_bat", "name": "ค้างคาวมรกต", "emoji": "🦇", "rarity": "Rare", "color": "#2ecc71", "tier": "LOGIN_POINTS", "cost": 600},
    {"id": "obsidian_scarab", "name": "แมลงอ็อบซิเดียน", "emoji": "🪲", "rarity": "Rare", "color": "#6c5ce7", "tier": "LOGIN_POINTS", "cost": 720},
    {"id": "amber_crab", "name": "ปูอำพัน", "emoji": "🦀", "rarity": "Rare", "color": "#ffa502", "tier": "LOGIN_POINTS", "cost": 700},
    {"id": "crystal_seahorse", "name": "ม้าน้ำคริสตัล", "emoji": "🐴", "rarity": "Rare", "color": "#00cec9", "tier": "LOGIN_POINTS", "cost": 880},
    {"id": "emerald_frog", "name": "กบมรกต", "emoji": "🐸", "rarity": "Rare", "color": "#00b894", "tier": "LOGIN_POINTS", "cost": 900},
    {"id": "glacier_dragon", "name": "มังกรธารน้ำแข็ง", "emoji": "🐉", "rarity": "Rare", "color": "#74b9ff", "tier": "LOGIN_POINTS", "cost": 550},
    {"id": "sakura_peacock", "name": "นกยูงซากุระ", "emoji": "🦚", "rarity": "Rare", "color": "#fd79a8", "tier": "LOGIN_POINTS", "cost": 650},
    {"id": "ninja_skater", "name": "นินจาสเก็ต", "emoji": "🛹", "rarity": "Uncommon", "color": "#38bdf8", "tier": "LOGIN", "cost": 0},
    {"id": "pirate_gamer", "name": "โจรสลัดเกมเมอร์", "emoji": "🎮", "rarity": "Uncommon", "color": "#fbbf24", "tier": "LOGIN", "cost": 0},
    {"id": "wizard_dj", "name": "ดีเจพ่อมด", "emoji": "🎧", "rarity": "Uncommon", "color": "#a78bfa", "tier": "LOGIN", "cost": 0},
    {"id": "detective_artist", "name": "นักสืบศิลปิน", "emoji": "🎨", "rarity": "Uncommon", "color": "#fb7185", "tier": "LOGIN", "cost": 0},
    {"id": "royal_chef", "name": "เชฟราชวงศ์", "emoji": "👑", "rarity": "Uncommon", "color": "#f43f5e", "tier": "LOGIN", "cost": 0},
    {"id": "retro_hacker", "name": "แฮกเกอร์เรโทร", "emoji": "💻", "rarity": "Uncommon", "color": "#06b6d4", "tier": "LOGIN", "cost": 0},
    {"id": "street_idol", "name": "ไอดอลสตรีท", "emoji": "🎤", "rarity": "Uncommon", "color": "#e879f9", "tier": "LOGIN", "cost": 0},
    {"id": "galaxy_pug", "name": "ปั๊กกาแล็กซี่", "emoji": "🐶", "rarity": "Uncommon", "color": "#818cf8", "tier": "LOGIN", "cost": 0},
    {"id": "magic_bunny", "name": "กระต่ายมายากล", "emoji": "🐰", "rarity": "Uncommon", "color": "#c084fc", "tier": "LOGIN", "cost": 0},
    {"id": "pixel_owl", "name": "นกฮูกพิกเซล", "emoji": "🦉", "rarity": "Uncommon", "color": "#22d3ee", "tier": "LOGIN", "cost": 0},
]

ACCESSORY_CATALOG = [
    {"id": "none", "name": "ไม่ใส่เครื่องประดับ", "emoji": "✖️", "tier": "FREE", "cost": 0},
    {"id": "hat", "name": "หมวกนักผจญภัย", "emoji": "🎩", "tier": "LOGIN", "cost": 0},
    {"id": "sunglasses", "name": "แว่นกันแดดเท่ๆ", "emoji": "🕶️", "tier": "LOGIN", "cost": 0},
    {"id": "bowtie", "name": "หูกระต่ายสุภาพบุรุษ", "emoji": "🎀", "tier": "LOGIN_POINTS", "cost": 200},
    {"id": "headphones", "name": "หูฟังเกมเมอร์", "emoji": "🎧", "tier": "LOGIN_POINTS", "cost": 300},
    {"id": "halo", "name": "วงแหวนเทวดา", "emoji": "😇", "tier": "LOGIN_POINTS", "cost": 450},
    {"id": "wizard_hat", "name": "หมวกจอมเวท", "emoji": "🧙", "tier": "LOGIN_POINTS", "cost": 600},
    {"id": "crown_acc", "name": "มงกุฎราชา", "emoji": "👑", "tier": "LOGIN_POINTS", "cost": 800},
    {"id": "flame_cape", "name": "ผ้าคลุมเปลวเพลิง", "emoji": "🔥", "tier": "LOGIN_POINTS", "cost": 1200},
    {"id": "ninja_band", "name": "ผ้าคาดหัวนินจา", "emoji": "🥋", "tier": "LOGIN_POINTS", "cost": 500},
    {"id": "laser_visor", "name": "แว่นเลเซอร์ไซเบอร์", "emoji": "🥽", "tier": "LOGIN_POINTS", "cost": 750},
    {"id": "royal_shield", "name": "โล่เกียรติยศ", "emoji": "🛡️", "tier": "LOGIN_POINTS", "cost": 950},
    {"id": "star_wings", "name": "ปีกดวงดาว", "emoji": "🪽", "tier": "LOGIN_POINTS", "cost": 1500},
    {"id": "dragon_horns", "name": "เขามังกรทอง", "emoji": "🔱", "tier": "LOGIN_POINTS", "cost": 1100},
    {"id": "astronaut_helmet", "name": "หมวกนักบินอวกาศ", "emoji": "👩‍🚀", "tier": "LOGIN_POINTS", "cost": 900},
    {"id": "samurai_mask", "name": "หน้ากากซามูไร", "emoji": "👺", "tier": "LOGIN_POINTS", "cost": 1300},
    {"id": "diamond_monocle", "name": "แว่นตาเพชร", "emoji": "💎", "tier": "LOGIN_POINTS", "cost": 1800},
    {"id": "cosmic_staff", "name": "คทาจักรวาล", "emoji": "🪄", "tier": "LOGIN_POINTS", "cost": 2000},
]

AURA_CATALOG = [
    {"id": "none", "name": "ไม่มีออร่า", "emoji": "⬜", "css": "none", "tier": "FREE", "cost": 0},
    {"id": "ice", "name": "ออร่าน้ำแข็ง (Ice)", "emoji": "❄️", "css": "#38bdf8", "tier": "LOGIN", "cost": 0},
    {"id": "emerald", "name": "ออร่ามรกต (Emerald)", "emoji": "💚", "css": "#10b981", "tier": "LOGIN_POINTS", "cost": 250},
    {"id": "neon", "name": "ออร่านีออน (Neon)", "emoji": "💜", "css": "#a855f7", "tier": "LOGIN_POINTS", "cost": 400},
    {"id": "gold", "name": "ออร่าทองคำ (Gold)", "emoji": "✨", "css": "#f59e0b", "tier": "LOGIN_POINTS", "cost": 700},
    {"id": "rainbow", "name": "ออร่าสายรุ้ง (Rainbow)", "emoji": "🌈", "css": "linear-gradient(135deg,#f43f5e,#f59e0b,#10b981,#3b82f6,#a855f7)", "tier": "LOGIN_POINTS", "cost": 1000},
    {"id": "nebula", "name": "ออร่าเนบิวลา (Nebula)", "emoji": "🌌", "css": "linear-gradient(135deg,#6366f1,#ec4899,#8b5cf6)", "tier": "LOGIN_POINTS", "cost": 1400},
    {"id": "cyber_grid", "name": "ออร่าไซเบอร์ (Cyber)", "emoji": "⚡", "css": "#22d3ee", "tier": "LOGIN_POINTS", "cost": 1200},
    {"id": "golden_flame", "name": "ออร่าเพลิงทอง (Flame)", "emoji": "🔥", "css": "#fb923c", "tier": "LOGIN_POINTS", "cost": 1300},
    {"id": "sakura", "name": "ออร่าซากุระ (Sakura)", "emoji": "🌸", "css": "#f472b6", "tier": "LOGIN_POINTS", "cost": 900},
    {"id": "aurora", "name": "ออร่าแสงเหนือ (Aurora)", "emoji": "🌠", "css": "linear-gradient(135deg,#2dd4bf,#3b82f6,#a855f7)", "tier": "LOGIN_POINTS", "cost": 1600},
    {"id": "void_pulse", "name": "ออร่าหลุมดำ (Void)", "emoji": "🕳️", "css": "linear-gradient(135deg,#0f172a,#6d28d9,#000000)", "tier": "LOGIN_POINTS", "cost": 1800},
    {"id": "solar_flare", "name": "ออร่าสุริยะ (Solar)", "emoji": "☀️", "css": "linear-gradient(135deg,#fde047,#f97316,#ef4444)", "tier": "LOGIN_POINTS", "cost": 1500},
    {"id": "diamond_prism", "name": "ออร่าคริสตัล (Prism)", "emoji": "💎", "css": "linear-gradient(135deg,#e0f2fe,#38bdf8,#818cf8)", "tier": "LOGIN_POINTS", "cost": 2200},
]

BLOOK_ROSTER = BLOOK_CATALOG
BLOOK_BY_ID = {b["id"]: b for b in BLOOK_CATALOG}
ACCESSORY_BY_ID = {a["id"]: a for a in ACCESSORY_CATALOG}
AURA_BY_ID = {a["id"]: a for a in AURA_CATALOG}

FREE_BLOOK_IDS = {b["id"] for b in BLOOK_CATALOG if b["tier"] == "FREE"}
BASE_LOGIN_BLOOK_IDS = [b["id"] for b in BLOOK_CATALOG if b["tier"] in ("FREE", "LOGIN")]
FREE_ACCESSORY_IDS = {a["id"] for a in ACCESSORY_CATALOG if a["tier"] == "FREE"}
BASE_LOGIN_ACCESSORY_IDS = [a["id"] for a in ACCESSORY_CATALOG if a["tier"] in ("FREE", "LOGIN")]
FREE_AURA_IDS = {a["id"] for a in AURA_CATALOG if a["tier"] == "FREE"}
BASE_LOGIN_AURA_IDS = [a["id"] for a in AURA_CATALOG if a["tier"] in ("FREE", "LOGIN")]


# --- GOOGLE AUTH, WALLET, BLOOK SHOP & HOST SECURITY ---
_auth_lock = threading.RLock()
_saved_lock = threading.RLock()


def load_json_file(path_str: str, default_val: Any) -> Any:
    base = os.path.basename(path_str)
    if _SUPABASE_URL and _SUPABASE_KEY and base in _SUPABASE_SYNC_FILES and base not in _SUPABASE_HYDRATED:
        _SUPABASE_HYDRATED.add(base)
        if not os.path.exists(path_str):
            remote_data = _supabase_pull_kv(base)
            if remote_data is not None:
                try:
                    atomic_write_text(path_str, json.dumps(remote_data, ensure_ascii=False, indent=2))
                except Exception:
                    pass
                return remote_data
    if os.path.exists(path_str):
        try:
            with open(path_str, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return copy.deepcopy(default_val)


def hash_password(password: str, salt_hex: Optional[str] = None) -> tuple:
    salt = salt_hex or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), 120000).hex()
    return dk, salt


def verify_password(password: str, salt_hex: str, expected_hash: str) -> bool:
    if not password or not salt_hex or not expected_hash:
        return False
    try:
        dk, _ = hash_password(password, salt_hex)
        return hmac.compare_digest(dk, expected_hash)
    except Exception:
        return False


def ensure_user_defaults(user: dict) -> dict:
    """Normalizes wallet & unlocked inventory lists safely for any user record."""
    u = copy.deepcopy(user) if isinstance(user, dict) else {}
    u["points"] = max(0, int(u.get("points", 0) or 0))
    u["lifetime_points_earned"] = max(0, int(u.get("lifetime_points_earned", 0) or 0))
    u["quizzes_completed"] = max(0, int(u.get("quizzes_completed", 0) or 0))

    bl = list(dict.fromkeys(BASE_LOGIN_BLOOK_IDS + [x for x in (u.get("unlocked_blooks") or []) if x in BLOOK_BY_ID]))
    ac = list(dict.fromkeys(BASE_LOGIN_ACCESSORY_IDS + [x for x in (u.get("unlocked_accessories") or []) if x in ACCESSORY_BY_ID]))
    au = list(dict.fromkeys(BASE_LOGIN_AURA_IDS + [x for x in (u.get("unlocked_auras") or []) if x in AURA_BY_ID]))
    u["unlocked_blooks"] = bl
    u["unlocked_accessories"] = ac
    u["unlocked_auras"] = au
    u["custom_blook_unlocked"] = bool(u.get("custom_blook_unlocked", False))
    u["is_admin"] = bool(u.get("is_admin", False))
    _adm_email = str(u.get("email") or "").strip().lower()
    _adm_name = str(u.get("name") or "").strip().lower()
    if _adm_email == "phanapatvxg@gmail.com" or _adm_name in ("phundamaker", "phundabuilder") or str(u.get("role") or "").lower() == "admin" or u["is_admin"]:
        u["is_admin"] = True
        u["role"] = "admin"
        u["unlocked_blooks"] = list(BLOOK_BY_ID.keys())
        u["unlocked_accessories"] = list(ACCESSORY_BY_ID.keys())
        u["unlocked_auras"] = list(AURA_BY_ID.keys())
        u["custom_blook_unlocked"] = True
        if u["points"] < 999999999:
            u["points"] = 999999999
    u["class_pass_xp"] = max(0, int(u.get("class_pass_xp", 0) or 0))
    u["class_pass_claimed"] = list(dict.fromkeys([int(x) for x in (u.get("class_pass_claimed") or []) if isinstance(x, (int, float))]))
    u["favorites"] = list(dict.fromkeys([str(x) for x in (u.get("favorites") or []) if x]))
    u["last_login_date"] = str(u.get("last_login_date") or "")
    u["login_streak"] = max(0, int(u.get("login_streak", 0) or 0))
    raw_draft = u.get("custom_draft") if isinstance(u.get("custom_draft"), dict) else {}
    u["custom_draft"] = {
        "title": str(raw_draft.get("title") or "ชุดข้อสอบกำหนดเอง").strip()[:100] or "ชุดข้อสอบกำหนดเอง",
        "mode": str(raw_draft.get("mode") or "CLASSIC").upper()[:40],
        "questions": (raw_draft.get("questions") if isinstance(raw_draft.get("questions"), list) else [])[:200],
        "updated_at": str(raw_draft.get("updated_at") or ""),
    }
    if u["is_admin"]:
        u["points"] = max(u["points"], 999999999)
        u["class_pass_xp"] = max(u["class_pass_xp"], 1000)

    cb = u.get("custom_blook") if isinstance(u.get("custom_blook"), dict) else {}
    cb_emoji = str(cb.get("emoji") or "🌟")
    if cb_emoji not in CUSTOM_BLOOK_EMOJIS:
        cb_emoji = "🌟"
    cb_color = str(cb.get("color") or "#6366f1")
    if not re.match(r"^#[0-9a-fA-F]{6}$", cb_color):
        cb_color = "#6366f1"
    cb_name = str(cb.get("name") or "Custom Hero").strip()[:24] or "Custom Hero"
    u["custom_blook"] = {"name": cb_name, "emoji": cb_emoji, "color": cb_color.lower()}

    eq = u.get("equipped") if isinstance(u.get("equipped"), dict) else {}
    eq_b = str(eq.get("blook_id") or "dog")
    if eq_b == "custom_blook" and not u["custom_blook_unlocked"]:
        eq_b = "dog"
    elif eq_b != "custom_blook" and eq_b not in bl:
        eq_b = "dog"
    eq_a = str(eq.get("accessory_id") or "none")
    if eq_a not in ac:
        eq_a = "none"
    eq_r = str(eq.get("aura_id") or "none")
    if eq_r not in au:
        eq_r = "none"
    u["equipped"] = {"blook_id": eq_b, "accessory_id": eq_a, "aura_id": eq_r}
    return u


def public_user_view(user: dict) -> dict:
    u = ensure_user_defaults(user)
    u.pop("password_hash", None)
    u.pop("password_salt", None)
    eq = u["equipped"]
    if eq["blook_id"] == "custom_blook" and u["custom_blook_unlocked"]:
        cb = u["custom_blook"]
        b_info = {"id": "custom_blook", "name": cb["name"], "emoji": cb["emoji"], "color": cb["color"], "rarity": "Custom"}
    else:
        b_info = BLOOK_BY_ID.get(eq["blook_id"], BLOOK_BY_ID["bear"])
    acc_info = ACCESSORY_BY_ID.get(eq["accessory_id"], ACCESSORY_BY_ID["none"])
    aura_info = AURA_BY_ID.get(eq["aura_id"], AURA_BY_ID["none"])
    u["effective_avatar"] = {
        "blook_id": b_info["id"],
        "name": b_info["name"],
        "emoji": b_info["emoji"],
        "color": b_info["color"],
        "accessory_id": acc_info["id"],
        "accessory_emoji": acc_info["emoji"] if acc_info["id"] != "none" else "",
        "aura_id": aura_info["id"],
        "aura_css": aura_info.get("css", "none"),
    }
    return u


def sign_auth_token(user_dict: dict) -> str:
    payload_bytes = json.dumps(
        {"email": user_dict["email"], "name": user_dict["name"], "iat": int(time.time())},
        ensure_ascii=False
    ).encode("utf-8")
    p_b64 = base64.urlsafe_b64encode(payload_bytes).decode("ascii").rstrip("=")
    sig = hmac.new(AUTH_SECRET.encode("utf-8"), p_b64.encode("ascii"), hashlib.sha256).hexdigest()[:32]
    return f"{p_b64}.{sig}"


def verify_auth_token(token: Optional[str]) -> Optional[dict]:
    if not token or "." not in token:
        return None
    try:
        p_b64, sig = token.split(".", 1)
        expected = hmac.new(AUTH_SECRET.encode("utf-8"), p_b64.encode("ascii"), hashlib.sha256).hexdigest()[:32]
        if not hmac.compare_digest(sig, expected):
            return None
        padded = p_b64 + "=" * (-len(p_b64) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        em = str(data.get("email", "")).strip().lower()
        if not em:
            return None
        with _auth_lock:
            users = load_json_file(USERS_FILE, {})
            u = users.get(em)
            if not isinstance(u, dict):
                return None
            return ensure_user_defaults(u)
    except Exception:
        return None


def get_optional_user(request: Request, token_q: Optional[str] = None) -> Optional[dict]:
    auth_header = request.headers.get("authorization", "")
    header_tok = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""
    cookie_tok = request.cookies.get("quizhub_session", "").strip()
    raw_tok = token_q or header_tok or cookie_tok
    return verify_auth_token(raw_tok)


def get_auth_user(request: Request) -> Optional[dict]:
    return get_optional_user(request)


def require_user(request: Request) -> dict:
    user = get_optional_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="กรุณาเข้าสู่ระบบก่อนใช้งานฟีเจอร์นี้")
    return user


def is_authorized_host(request: Request, room: Optional[dict] = None) -> bool:
    auth_u = get_optional_user(request)
    if auth_u and bool(auth_u.get("is_admin")):
        return True
    passcode = str(request.headers.get("x-host-passcode", "")).strip()
    if passcode and hmac.compare_digest(passcode, HOST_PASSCODE):
        return True
    if room is not None:
        htoken = str(request.headers.get("x-host-token", "")).strip()
        expected = str(room.get("host_token", "")).strip()
        if htoken and expected and hmac.compare_digest(htoken, expected):
            return True
        auth_u = get_optional_user(request)
        if auth_u:
            owner_em = str(room.get("owner_email") or "").strip().lower()
            if owner_em and owner_em == auth_u.get("email", "").lower():
                return True
            if not owner_em and str(auth_u.get("role", "")).lower() == "teacher":
                return True
    return False


def require_teacher_login(request: Request) -> dict:
    """Enforces that Teacher Mode features (create room, save quiz, AI quiz builder) require Login."""
    user = get_optional_user(request)
    if user:
        if str(user.get("role") or "").strip().lower() == "student":
            raise HTTPException(
                status_code=403,
                detail="เฉพาะบัญชีครูเท่านั้นที่สร้างห้องหรือจัดการข้อสอบได้"
            )
        return user
    if is_authorized_host(request, None):
        return {"email": "host@admin.local", "name": "Host Admin"}
    raise HTTPException(
        status_code=401,
        detail="โหมดครูผู้สอน (Teacher Mode) ต้องเข้าสู่ระบบ (Login) ก่อนใช้งาน"
    )


def require_host(request: Request, room: Optional[dict] = None):
    if not is_authorized_host(request, room):
        raise HTTPException(
            status_code=403,
            detail="เฉพาะครูเจ้าของห้องหรือผู้ดูแลเท่านั้น (กรุณาเข้าสู่ระบบบัญชีผู้สร้างห้อง หรือระบุ X-Host-Token / X-Host-Passcode)"
        )


def sanitize_question_for_student(q: dict) -> dict:
    """Strips answer keys & explanations from student-facing room question payloads."""
    return {
        "id": q.get("id"),
        "question": q.get("question", ""),
        "options": q.get("options", []) if isinstance(q.get("options"), list) else [],
        "type": q.get("type", "SINGLE_CHOICE"),
        "partial_credit": bool(q.get("partial_credit", True)),
        "time_limit": int(q.get("time_limit", 20) or 20),
        "parts_count": len(q.get("expected_parts", []) or []),
    }


def upsert_user_profile(
    email: str,
    name: str,
    picture: str = "",
    provider: str = "quick_google",
    password: Optional[str] = None,
    auth_mode: str = "auto",
    username: Optional[str] = None,
    age: Optional[int] = None,
    role: Optional[str] = None,
) -> dict:
    clean_email = email.strip().lower()
    clean_name = sanitize_nickname(name.strip()[:40] or clean_email.split("@")[0])
    clean_pic = sanitize_http_url(picture)
    clean_uname = re.sub(r"[^a-z0-9._\-ก-๙]", "", str(username or clean_email.split("@")[0]).strip().lower())[:32]
    with _auth_lock:
        users = load_json_file(USERS_FILE, {})
        existing = users.get(clean_email)
        if auth_mode == "register" and existing:
            raise HTTPException(status_code=409, detail="บัญชีหรือ Username นี้ถูกใช้งานแล้ว กรุณาเข้าสู่ระบบ")
        if auth_mode == "login" and not existing:
            raise HTTPException(status_code=404, detail="ไม่พบบัญชีนี้ กรุณากด Sign Up เพื่อสมัครสมาชิก")

        if existing and provider in ("quick_google", "email_password"):
            if existing.get("auth_provider") == "google_oauth" and not existing.get("password_hash"):
                raise HTTPException(status_code=401, detail="บัญชีนี้ผูกกับ Google OAuth กรุณาเข้าสู่ระบบด้วยปุ่ม Google")
            stored_hash = existing.get("password_hash")
            stored_salt = existing.get("password_salt")
            if stored_hash and stored_salt:
                if not password or not verify_password(password, stored_salt, stored_hash):
                    raise HTTPException(status_code=401, detail="รหัสผ่านไม่ถูกต้องสำหรับบัญชีนี้")

        base = ensure_user_defaults(existing or {})
        base["email"] = clean_email
        if clean_uname:
            base["username"] = clean_uname
        base["name"] = clean_name if (not existing or name.strip()) else base.get("name", clean_name)
        if age is not None:
            base["age"] = max(1, min(120, int(age)))
        base["picture"] = clean_pic or base.get("picture", "")
        base["auth_provider"] = provider
        if role is not None and str(role).strip():
            base["role"] = str(role).strip().lower()
        base["created_at"] = base.get("created_at") or time.strftime("%Y-%m-%d %H:%M:%S")
        base["last_login"] = time.strftime("%Y-%m-%d %H:%M:%S")

        if provider in ("quick_google", "email_password") and password and not base.get("password_hash"):
            ph, ps = hash_password(password)
            base["password_hash"] = ph
            base["password_salt"] = ps

        users[clean_email] = base
        atomic_write_json(USERS_FILE, users)
        return public_user_view(base)


def parse_csv_questions(csv_text: str, default_time: int = 20) -> List[dict]:
    """Parses comma-separated quiz rows from Google Sheets or plain CSV."""
    import csv, io
    reader = csv.reader(io.StringIO(csv_text.strip()))
    parsed = []
    for row in reader:
        if not row or len(row) < 3:
            continue
        first_low = row[0].strip().lower()
        if "question" in first_low or "คำถาม" in row[0]:
            continue
        q_text = row[0].strip()
        if not q_text:
            continue

        # Detect whether 3 options (answer at col 4) or 4 options (answer at col 5)
        raw_cols = [c.strip() for c in row[1:]]
        opts: List[str] = []
        ans_token = "1"
        expl = ""
        if len(raw_cols) >= 5 and raw_cols[4].isdigit():
            opts = [c for c in raw_cols[:4] if c]
            ans_token = raw_cols[4]
            expl = raw_cols[5] if len(raw_cols) > 5 else ""
        elif len(raw_cols) >= 4 and raw_cols[3].isdigit():
            opts = [c for c in raw_cols[:3] if c]
            ans_token = raw_cols[3]
            expl = raw_cols[4] if len(raw_cols) > 4 else ""
        else:
            opts = [c for c in raw_cols[:3] if c]
            if len(raw_cols) >= 4 and not raw_cols[3].isdigit():
                opts = [c for c in raw_cols[:4] if c]
            ans_token = raw_cols[len(opts)] if len(raw_cols) > len(opts) else "1"
            expl = raw_cols[-1] if len(raw_cols) > len(opts) + 1 else ""

        if len(opts) < 2:
            continue
        try:
            val = int(ans_token)
            cidx = val - 1 if 1 <= val <= len(opts) else val
            cidx = max(0, min(len(opts) - 1, cidx))
        except Exception:
            cidx = 0

        parsed.append({
            "id": len(parsed) + 1,
            "question": q_text,
            "options": opts[:4],
            "correct_index": cidx,
            "correct_indices": [cidx],
            "type": "SINGLE_CHOICE",
            "explanation": expl.strip() or "ความรู้เพิ่มเติมจากข้อสอบที่กำหนดเอง",
            "time_limit": default_time
        })
    return parsed

# 3-Tier Temlook, Accessory & Aura Catalogs (BLOOK_ROSTER alias) defined above auth helpers.

# --- GLOBAL STATE & MULTI-ROOM MANAGER (150+ CONCURRENT USERS) ---
class QuizManager:
    """Thread-safe multi-room manager with coalesced background JSON persistence."""

    def __init__(self):
        self._lock = threading.RLock()
        self._dirty = False
        self._flush_event = threading.Event()
        self.rooms: Dict[str, dict] = {}
        self.active_room_code: str = ""
        self.load_rooms()
        self._persist_thread = threading.Thread(target=self._persistence_loop, daemon=True)
        self._persist_thread.start()
        atexit.register(self.flush_now)

    def _persistence_loop(self):
        while True:
            self._flush_event.wait(timeout=0.5)
            self._flush_event.clear()
            if self._dirty:
                time.sleep(0.2)
                self.flush_now()

    def mark_dirty(self):
        self._dirty = True
        self._flush_event.set()

    def flush_now(self):
        rooms_json = None
        db_json = None
        with self._lock:
            if not self.rooms:
                return
            self._dirty = False
            rooms_json = json.dumps({"active_room_code": self.active_room_code, "rooms": self.rooms}, ensure_ascii=False, indent=2)
            active_room = self.rooms.get(self.active_room_code)
            lb = active_room.get("leaderboard", []) if active_room else []
            db_json = json.dumps(lb, ensure_ascii=False, indent=2)
        if rooms_json is not None:
            atomic_write_text(ROOMS_FILE, rooms_json)
        if db_json is not None:
            atomic_write_text(DB_FILE, db_json)

    def _build_room(
        self,
        code: str,
        title: str = "วิหารโบราณนักสำรวจ",
        host_name: str = "คุณครู",
        game_mode: str = "MOUNTAIN_CLIMB",
        questions: Optional[List[dict]] = None,
        config: Optional[dict] = None,
        leaderboard: Optional[List[dict]] = None,
        players: Optional[dict] = None,
        status: str = "waiting",
        created_at: Optional[float] = None,
        host_token: Optional[str] = None,
        run_id: Optional[str] = None,
        awarded_users: Optional[List[str]] = None,
        session_progress: Optional[dict] = None,
        arcade_state: Optional[dict] = None,
        owner_email: Optional[str] = None,
    ) -> dict:
        cfg = copy.deepcopy(DEFAULT_CONFIG)
        if isinstance(config, dict):
            cfg.update(copy.deepcopy(config))
        mode = str(game_mode or cfg.get("game_mode") or "MOUNTAIN_CLIMB").upper()
        cfg["game_mode"] = mode
        boss_max = int(cfg.get("boss_max_hp", 100000))
        mountain_target = int(cfg.get("mountain_target_altitude", 8848))
        q_list = normalize_questions(questions, cfg.get("default_time_per_question", 20)) if questions else copy.deepcopy(DEFAULT_QUESTIONS)
        if not q_list:
            q_list = copy.deepcopy(DEFAULT_QUESTIONS)
        arc = copy.deepcopy(arcade_state) if isinstance(arcade_state, dict) else {}
        for k, default_v in (("gold", {}), ("tower", {}), ("fish", {}), ("platformer", {}), ("amongus", None)):
            if k not in arc:
                arc[k] = copy.deepcopy(default_v)
        return {
            "code": code,
            "title": str(title or "วิหารโบราณนักสำรวจ").strip()[:80] or "วิหารโบราณนักสำรวจ",
            "host_name": str(host_name or "คุณครู").strip()[:40] or "คุณครู",
            "owner_email": str(owner_email or "").strip().lower(),
            "status": status if status in ("waiting", "started", "paused", "ended") else "waiting",
            "created_at": created_at if created_at is not None else time.time(),
            "duration_seconds": int(cfg.get("round_duration_seconds", 420) or 0),
            "started_at": None,
            "end_at": None,
            "paused_at": None,
            "paused_remaining": None,
            "ended_at": None,
            "elapsed_seconds": 0,
            "host_token": host_token or secrets.token_urlsafe(24),
            "run_id": run_id or uuid.uuid4().hex[:10],
            "game_mode": mode,
            "boss_hp": boss_max,
            "boss_max_hp": boss_max,
            "mountain_target_altitude": mountain_target,
            "questions": q_list,
            "config": cfg,
            "players": dict(players) if isinstance(players, dict) else {},
            "leaderboard": list(leaderboard) if isinstance(leaderboard, list) else [],
            "awarded_users": list(awarded_users) if isinstance(awarded_users, list) else [],
            "session_progress": dict(session_progress) if isinstance(session_progress, dict) else {},
            "arcade_state": arc,
        }

    def generate_room_code(self) -> str:
        with self._lock:
            for _ in range(100):
                code = str(random.randint(100000, 999999))
                if code not in self.rooms:
                    return code
            raise HTTPException(status_code=503, detail="Unable to allocate room code")

    def load_db(self) -> List[dict]:
        with self._lock:
            if os.path.exists(DB_FILE):
                try:
                    with open(DB_FILE, "r", encoding="utf-8") as f:
                        data = json.load(f)
                        return data if isinstance(data, list) else []
                except Exception as e:
                    logger.error(f"Failed to load legacy leaderboard database: {e}")
            return []

    def save_db(self):
        with self._lock:
            room = self.rooms.get(self.active_room_code)
            lb = room.get("leaderboard", []) if room else []
            atomic_write_json(DB_FILE, lb)

    def load_rooms(self):
        with self._lock:
            loaded_rooms = {}
            active_code = ""
            if os.path.exists(ROOMS_FILE):
                try:
                    with open(ROOMS_FILE, "r", encoding="utf-8") as f:
                        raw = json.load(f)
                    if isinstance(raw, dict) and isinstance(raw.get("rooms"), dict):
                        for code, rdata in raw["rooms"].items():
                            clean_code = re.sub(r"\D", "", str(code))
                            if len(clean_code) == 6 and isinstance(rdata, dict):
                                loaded_rooms[clean_code] = self._build_room(
                                    code=clean_code,
                                    title=rdata.get("title", "วิหารโบราณนักสำรวจ"),
                                    host_name=rdata.get("host_name", "คุณครู"),
                                    game_mode=rdata.get("game_mode", "MOUNTAIN_CLIMB"),
                                    questions=rdata.get("questions"),
                                    config=rdata.get("config"),
                                    leaderboard=rdata.get("leaderboard"),
                                    players=rdata.get("players"),
                                    status=rdata.get("status", "waiting"),
                                    created_at=rdata.get("created_at"),
                                    host_token=rdata.get("host_token"),
                                    run_id=rdata.get("run_id"),
                                    awarded_users=rdata.get("awarded_users"),
                                    session_progress=rdata.get("session_progress"),
                                    arcade_state=rdata.get("arcade_state"),
                                    owner_email=rdata.get("owner_email"),
                                )
                                loaded_rooms[clean_code]["boss_hp"] = int(rdata.get("boss_hp", loaded_rooms[clean_code]["boss_max_hp"]))
                        active_code = re.sub(r"\D", "", str(raw.get("active_room_code", "")))
                except Exception as e:
                    logger.error(f"Failed to load rooms database: {e}")

            if not loaded_rooms:
                code = str(random.randint(100000, 999999))
                loaded_rooms[code] = self._build_room(
                    code=code,
                    title="วิหารโบราณ (ห้องเริ่มต้น)",
                    leaderboard=[]
                )
                active_code = code

            self.rooms = loaded_rooms
            self.active_room_code = active_code if active_code in self.rooms else next(iter(self.rooms))
            self.save_rooms()

    def save_rooms(self, immediate: bool = True):
        if immediate:
            self.flush_now()
        else:
            self.mark_dirty()

    def get_room(self, code: Optional[str] = None) -> dict:
        with self._lock:
            if code is None or not str(code).strip():
                if self.active_room_code not in self.rooms:
                    self.create_room()
                return self.rooms[self.active_room_code]
            clean = re.sub(r"\D", "", str(code))
            room = self.rooms.get(clean)
            if not room:
                raise HTTPException(status_code=404, detail=f"ไม่พบรหัสห้อง {code} กรุณาตรวจสอบรหัสจากผู้คุมห้อง")
            return room

    def serialize_room_summary(self, room: dict) -> dict:
        players_list = list(room.get("players", {}).values())
        timer_info = _compute_room_timer(room)
        return {
            "code": room["code"],
            "title": room.get("title", "วิหารโบราณนักสำรวจ"),
            "host_name": room.get("host_name", "คุณครู"),
            "owner_email": room.get("owner_email", ""),
            "status": timer_info["status"],
            "timer": timer_info,
            "run_id": room.get("run_id", ""),
            "game_mode": room.get("game_mode", "MOUNTAIN_CLIMB"),
            "boss_hp": room.get("boss_hp", 100000),
            "boss_max_hp": room.get("boss_max_hp", 100000),
            "mountain_target_altitude": room.get("mountain_target_altitude", 8848),
            "questions_count": len(room.get("questions", [])),
            "players_count": len(players_list),
            "leaderboard_count": len(room.get("leaderboard", [])),
            "players": players_list,
            "config": room.get("config", DEFAULT_CONFIG),
            "created_at": room.get("created_at")
        }

    def create_room(
        self,
        title: Optional[str] = None,
        host_name: Optional[str] = None,
        game_mode: Optional[str] = None,
        questions: Optional[List[dict]] = None,
        config: Optional[dict] = None,
        owner_email: Optional[str] = None,
    ) -> dict:
        with self._lock:
            code = self.generate_room_code()
            room = self._build_room(
                code=code,
                title=title or "วิหารโบราณนักสำรวจ",
                host_name=host_name or "คุณครู",
                game_mode=game_mode or "MOUNTAIN_CLIMB",
                questions=questions,
                config=config,
                owner_email=owner_email,
            )
            self.rooms[code] = room
            self.active_room_code = code
            self.save_rooms()
            logger.info(f"Created room #{code} title='{room['title']}' mode={room['game_mode']} ({len(room['questions'])} questions)")
            return room

    def delete_room(self, code: str) -> dict:
        with self._lock:
            clean = re.sub(r"\D", "", str(code))
            if clean not in self.rooms:
                raise HTTPException(status_code=404, detail=f"ไม่พบรหัสห้อง {code}")
            del self.rooms[clean]
            if not self.rooms:
                new_code = self.generate_room_code()
                self.rooms[new_code] = self._build_room(code=new_code, title="วิหารโบราณ (ห้องเริ่มต้น)")
                self.active_room_code = new_code
            elif self.active_room_code == clean:
                self.active_room_code = next(iter(self.rooms))
            self.save_rooms()
            return {"success": True, "deleted": clean, "active_room_code": self.active_room_code}

    def join_room(
        self,
        code: str,
        payload: RoomJoinRequest,
        auth_user: Optional[dict] = None,
        include_keys: bool = False
    ) -> dict:
        with self._lock:
            room = self.get_room(code)
            cfg = room["config"]
            if room["status"] == "started" and not cfg.get("allow_late_joining", True):
                raise HTTPException(status_code=403, detail="ห้องนี้เริ่มเกมแล้ว และปิดรับผู้เล่นเข้าสาย")

            avatar_id = str(payload.avatar_id or "plain_gray").strip()
            acc_id = str(payload.accessory_id or "none").strip()
            aura_id = str(payload.aura_id or "none").strip()

            if auth_user is None:
                if avatar_id not in FREE_BLOOK_IDS:
                    raise HTTPException(status_code=403, detail="ตัวละครนี้ต้องเข้าสู่ระบบ หรือปลดล็อกด้วยแต้มก่อนใช้งาน")
                if acc_id not in FREE_ACCESSORY_IDS:
                    raise HTTPException(status_code=403, detail="เครื่องประดับนี้ต้องเข้าสู่ระบบก่อนใช้งาน")
                if aura_id not in FREE_AURA_IDS:
                    raise HTTPException(status_code=403, detail="ออร่านี้ต้องเข้าสู่ระบบก่อนใช้งาน")
                b_meta = BLOOK_BY_ID[avatar_id]
                acc_meta = ACCESSORY_BY_ID["none"]
                aura_meta = AURA_BY_ID["none"]
                verified_email = ""
                verified_pic = ""
            else:
                norm_u = ensure_user_defaults(auth_user)
                if avatar_id == "custom_blook":
                    if not norm_u.get("custom_blook_unlocked"):
                        raise HTTPException(status_code=403, detail="คุณยังไม่ได้ปลดล็อก Custom Temlook (500 แต้ม)")
                    cb = norm_u["custom_blook"]
                    b_meta = {"id": "custom_blook", "name": cb["name"], "emoji": cb["emoji"], "color": cb["color"]}
                elif avatar_id in norm_u["unlocked_blooks"] and avatar_id in BLOOK_BY_ID:
                    b_meta = BLOOK_BY_ID[avatar_id]
                else:
                    raise HTTPException(status_code=403, detail="คุณยังไม่ได้ปลดล็อก Temlook นี้ในร้านค้า")

                if acc_id not in norm_u["unlocked_accessories"] or acc_id not in ACCESSORY_BY_ID:
                    raise HTTPException(status_code=403, detail="คุณยังไม่ได้ปลดล็อกเครื่องประดับนี้ในร้านค้า")
                if aura_id not in norm_u["unlocked_auras"] or aura_id not in AURA_BY_ID:
                    raise HTTPException(status_code=403, detail="คุณยังไม่ได้ปลดล็อกออร่านี้ในร้านค้า")

                acc_meta = ACCESSORY_BY_ID[acc_id]
                aura_meta = AURA_BY_ID[aura_id]
                verified_email = norm_u.get("email", "")
                verified_pic = norm_u.get("picture", "")

            banned = set(cfg.get("banned_blooks", []))
            if avatar_id in banned:
                raise HTTPException(status_code=400, detail="ตัวละครนี้ถูกผู้คุมห้องแบนในห้องนี้")

            raw_name = (payload.name or "").strip()[:40] or "ผู้สำรวจนิรนาม"
            clean_name = sanitize_nickname(raw_name) if cfg.get("censor_names_enabled", True) else raw_name
            sid = (payload.student_id or "-").strip()[:24] or "-"
            player_key = sid if sid != "-" else clean_name.lower()

            # Enforce 1-to-1 unique Temlook per room ("no same one")
            taken_blooks = {
                p.get("avatar_id")
                for pk2, p in room.get("players", {}).items()
                if pk2 != player_key and p.get("avatar_id")
            }
            if avatar_id in taken_blooks and avatar_id != "custom_blook":
                pool_ids = list(FREE_BLOOK_IDS) if auth_user is None else [
                    bid for bid in ensure_user_defaults(auth_user).get("unlocked_blooks", []) if bid in BLOOK_BY_ID
                ]
                for cand_id in pool_ids:
                    if cand_id not in taken_blooks and cand_id not in banned:
                        avatar_id = cand_id
                        b_meta = BLOOK_BY_ID[cand_id]
                        break

            player_record = {
                "player_key": player_key,
                "name": clean_name,
                "student_id": sid,
                "user_email": verified_email,
                "user_picture": verified_pic,
                "avatar_id": avatar_id,
                "avatar_name": b_meta["name"],
                "avatar_emoji": b_meta["emoji"],
                "avatar_color": b_meta["color"],
                "accessory_id": acc_meta["id"],
                "accessory_emoji": acc_meta["emoji"] if acc_meta["id"] != "none" else "",
                "aura_id": aura_meta["id"],
                "aura_css": aura_meta.get("css", "none"),
                "team": (payload.team or ["Red", "Blue", "Green", "Yellow"][len(room["players"]) % 4]) if room.get("game_mode") in ("KAHOOT_TEAM_MODE", "KAHOOT_COLOR_KINGDOM", "KAHOOT_COLOR_KINGDOMS", "KAHOOT_SUBMARINE_SQUAD", "KAHOOT_ROBOT_RUN", "GUILD_RAID", "CAPTURE_THE_FLAG", "GIMKIT_CAPTURE_FLAG", "GIMKIT_TAG_DOMINATION", "QUIZLET_LIVE_RELAY", "WAYGROUND_TEAM_BATTLE", "TUG_OF_WAR", "CASTLE_SIEGE", "RELAY_RACE") else (payload.team or ""),
                "joined_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "finished": False
            }
            room["players"][player_key] = player_record
            room.setdefault("session_progress", {}).setdefault(player_key, {})
            self.mark_dirty()
            q_out = room["questions"] if include_keys else [sanitize_question_for_student(q) for q in room["questions"]]
            return {
                "success": True,
                "code": room["code"],
                "run_id": room["run_id"],
                "player_key": player_key,
                "room": self.serialize_room_summary(room),
                "player": player_record,
                "questions": q_out,
                "config": room["config"]
            }

    def apply_config(self, room: dict, payload: dict) -> dict:
        with self._lock:
            cfg = room["config"]
            if cfg.get("session_locked") and not payload.get("force_unlock"):
                # Allow toggling ranking_enabled display/export, but lock mode & round rules like Blooket
                non_rank_keys = [k for k in payload.keys() if k not in ("ranking_enabled",)]
                if non_rank_keys:
                    raise HTTPException(
                        status_code=400,
                        detail="🔒 กติกาและโหมดของรหัสห้องรอบนี้ถูกล็อกไว้เฉพาะรอบนี้แบบ Blooket แล้ว — กรุณากด '➕ ตั้งค่า & สร้างห้องรอบใหม่' เพื่อเปิดห้องรหัสใหม่"
                    )
            if "session_locked" in payload:
                cfg["session_locked"] = bool(payload["session_locked"])
            if "title" in payload and str(payload["title"]).strip():
                room["title"] = str(payload["title"]).strip()
            if "host_name" in payload and str(payload["host_name"]).strip():
                room["host_name"] = str(payload["host_name"]).strip()
            if "start_score" in payload:
                cfg["start_score"] = int(payload["start_score"])
            if "ladder_rewards" in payload and isinstance(payload["ladder_rewards"], list):
                cfg["ladder_rewards"] = payload["ladder_rewards"]
            if "wrong_answer_behavior" in payload:
                cfg["wrong_answer_behavior"] = str(payload["wrong_answer_behavior"])
            if "advance_on_correct" in payload:
                cfg["advance_on_correct"] = bool(payload["advance_on_correct"])
            if "default_time_per_question" in payload:
                cfg["default_time_per_question"] = int(payload["default_time_per_question"])
            if "total_game_time_seconds" in payload:
                cfg["total_game_time_seconds"] = int(payload["total_game_time_seconds"])
            if "censor_names_enabled" in payload:
                cfg["censor_names_enabled"] = bool(payload["censor_names_enabled"])
            if "mountain_target_altitude" in payload:
                room["mountain_target_altitude"] = int(payload["mountain_target_altitude"])
                cfg["mountain_target_altitude"] = room["mountain_target_altitude"]
            if "game_mode" in payload:
                room["game_mode"] = str(payload["game_mode"]).upper()
                cfg["game_mode"] = room["game_mode"]
            if "boss_max_hp" in payload:
                room["boss_max_hp"] = int(payload["boss_max_hp"])
                room["boss_hp"] = room["boss_max_hp"]
                cfg["boss_max_hp"] = room["boss_max_hp"]
            for bool_key in (
                "show_answer_correctness",
                "allow_late_joining",
                "use_random_names",
                "mute_player_sounds",
                "allow_student_accounts",
                "ranking_enabled",
            ):
                if bool_key in payload:
                    cfg[bool_key] = bool(payload[bool_key])
            if "time_penalty_incorrect" in payload:
                cfg["time_penalty_incorrect"] = int(payload["time_penalty_incorrect"])
            if "question_ordering" in payload:
                cfg["question_ordering"] = str(payload["question_ordering"])
            if "banned_blooks" in payload and isinstance(payload["banned_blooks"], list):
                cfg["banned_blooks"] = payload["banned_blooks"]
            self.save_rooms()
            return cfg

    def record_score(self, data: ScoreSubmission, code: Optional[str] = None, auth_user: Optional[dict] = None) -> dict:
        wallet_points_earned = 0
        wallet_total_points = int(auth_user.get("points", 0)) if auth_user else 0
        already_claimed = False
        verified_email = ""
        submission_dict = {}
        rcode = ""
        run_id = ""
        final_score = 0
        earned = 0.0
        acc_pct = 0.0
        wrong_cnt = 0

        with self._lock:
            target_code = code or data.room_code
            room = self.get_room(target_code)
            rcode = room["code"]
            run_id = room.get("run_id") or rcode
            raw_name = (data.name or data.student_name or "ผู้สำรวจวิหาร")[:40]
            resolved_name = sanitize_nickname(raw_name) if room["config"].get("censor_names_enabled", True) else raw_name
            sid = (data.student_id or "-").strip()[:24] or "-"
            player_key = str(data.player_key or "").strip() or (sid if sid != "-" else resolved_name.lower())

            q_total = max(1, len(room.get("questions", [])))
            prog = room.get("session_progress", {}).get(player_key, {})

            if isinstance(prog, dict) and len(prog) > 0:
                q_results = []
                earned_sum = 0.0
                wrong_sum = 0
                for qk in sorted(prog.keys(), key=lambda k: int(k) if str(k).isdigit() else 9999):
                    pv = prog[qk]
                    if isinstance(pv, dict):
                        c = max(0.0, min(1.0, float(pv.get("credit", 0.0))))
                        w = max(0, int(pv.get("wrong_count", 0)))
                        earned_sum += c
                        wrong_sum += w
                        q_results.append({
                            "idx": int(qk) if str(qk).isdigit() else 0,
                            "credit": round(c, 2),
                            "wrong_count": w,
                            "type": pv.get("type", "SINGLE_CHOICE"),
                            "selected_indices": pv.get("selected_indices", [])
                        })
                earned = round(min(float(q_total), earned_sum), 2)
                wrong_cnt = wrong_sum
                max_allowed_score = (int(round(earned * 2500)) + (q_total * 200)) if earned > 0 else 0
                final_score = max(0, min(int(data.score), max_allowed_score))
            else:
                q_results = []
                earned = 0.0
                wrong_cnt = 0
                final_score = 0

            acc_pct = round(min(100.0, (earned / q_total) * 100.0), 1)
            player_rec = room.get("players", {}).get(player_key, {})
            verified_email = (auth_user.get("email") if auth_user else "") or player_rec.get("user_email", "")
            verified_pic = (auth_user.get("picture") if auth_user else "") or player_rec.get("user_picture", "")

            safe_avatar_id = player_rec.get("avatar_id") or (data.avatar_id if data.avatar_id in FREE_BLOOK_IDS else "plain_gray")
            safe_avatar_name = player_rec.get("avatar_name") or BLOOK_BY_ID.get(safe_avatar_id, {}).get("name", "บล็อกเทาธรรมดา")

            claim_key = f"{run_id}:{verified_email}" if verified_email else ""
            awarded_list = room.setdefault("awarded_users", [])
            if auth_user and verified_email:
                if claim_key in awarded_list:
                    already_claimed = True
                elif earned > 0:
                    base_pts = int(round(earned * 100))
                    bonus_pts = 150 if acc_pct >= 90.0 else (75 if acc_pct >= 70.0 else (25 if acc_pct >= 50.0 else 0))
                    wallet_points_earned = base_pts + bonus_pts
                    awarded_list.append(claim_key)

            ranking_enabled = bool(room["config"].get("ranking_enabled", True))
            base_sub = {
                "room_code": rcode,
                "run_id": run_id,
                "name": resolved_name,
                "student_id": sid,
                "user_email": verified_email,
                "user_picture": sanitize_http_url(verified_pic),
                "score": final_score,
                "earned_points": round(earned, 2),
                "accuracy_pct": acc_pct,
                "wrong_attempts": wrong_cnt,
                "question_results": q_results,
                "avatar_id": safe_avatar_id,
                "avatar_name": safe_avatar_name,
                "accessory_id": player_rec.get("accessory_id", "none"),
                "aura_id": player_rec.get("aura_id", "none"),
                "mode": data.mode or room["game_mode"].lower(),
                "correct_count": int(round(earned)),
                "total_count": q_total,
                "time_spent": max(0, min(86400, int(data.time_spent or 0))),
                "has_shield": bool(data.has_shield),
                "streak": max(0, min(q_total, int(data.streak or 0))),
                "hearts": max(0, min(10, int(data.hearts if data.hearts is not None else 3))),
                "altitude": max(0, min(50000, int(data.altitude or 0))),
                "checkpoint": str(data.checkpoint or "Base Camp")[:60],
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
            }
            metrics = enrich_submission_metrics(base_sub, q_total_default=q_total, ranking_enabled=ranking_enabled)
            submission_dict = {**base_sub, **metrics}

            updated = False
            lb = room["leaderboard"]
            if sid != "-":
                for student in lb:
                    if student.get("student_id") == sid:
                        student.update(submission_dict)
                        updated = True
                        break
            else:
                low_name = resolved_name.lower()
                for student in lb:
                    if student.get("name", "").lower() == low_name:
                        student.update(submission_dict)
                        updated = True
                        break

            if not updated:
                lb.append(submission_dict)

            if player_key in room["players"]:
                room["players"][player_key]["finished"] = True

            self.mark_dirty()

        cp_xp_earned = 0
        cp_leveled_up = False
        cp_new_xp = 0
        if verified_email:
            with _auth_lock:
                users = load_json_file(USERS_FILE, {})
                if verified_email in users:
                    u = ensure_user_defaults(users[verified_email])
                    old_lv = u["class_pass_xp"] // 100
                    cp_xp_earned = min(60, max(25, round(acc_pct * 0.45) + 15))
                    u["class_pass_xp"] += cp_xp_earned
                    new_lv = u["class_pass_xp"] // 100
                    cp_leveled_up = new_lv > old_lv
                    if cp_leveled_up:
                        u["points"] += 100
                        u["lifetime_points_earned"] += 100
                    if wallet_points_earned > 0:
                        u["points"] += wallet_points_earned
                        u["lifetime_points_earned"] += wallet_points_earned
                    u["quizzes_completed"] += 1
                    users[verified_email] = u
                    atomic_write_json(USERS_FILE, users)
                    wallet_total_points = u["points"]
                    cp_new_xp = u["class_pass_xp"]

        forward_to_apps_script_async(submission_dict)
        return {
            "success": True,
            "room_code": rcode,
            "run_id": run_id,
            "score": final_score,
            "earned_points": round(earned, 2),
            "accuracy_pct": acc_pct,
            "wrong_attempts": wrong_cnt,
            "full_correct_count": submission_dict.get("full_correct_count", 0),
            "partial_correct_count": submission_dict.get("partial_correct_count", 0),
            "wrong_question_count": submission_dict.get("wrong_question_count", 0),
            "correct_ratio_pct": submission_dict.get("correct_ratio_pct", acc_pct),
            "wrong_ratio_pct": submission_dict.get("wrong_ratio_pct", round(100.0 - acc_pct, 1)),
            "correct_wrong_ratio_text": submission_dict.get("correct_wrong_ratio_text", ""),
            "rank_tier": submission_dict.get("rank_tier", "-"),
            "rank_label": submission_dict.get("rank_label", ""),
            "raw_rank_tier": submission_dict.get("raw_rank_tier", ""),
            "raw_rank_label": submission_dict.get("raw_rank_label", ""),
            "ranking_enabled": submission_dict.get("ranking_enabled", True),
            "wallet_points_earned": wallet_points_earned,
            "wallet_total_points": wallet_total_points,
            "class_pass_xp_earned": cp_xp_earned,
            "class_pass_xp": cp_new_xp,
            "class_pass_leveled_up": cp_leveled_up,
            "already_claimed": already_claimed,
            "message": "Score archived in the room records"
        }

    def get_public_url(self) -> dict:
        url = "https://desktop-edr1g4h.tail52c77c.ts.net:8443"
        if os.path.exists(PUBLIC_URL_FILE):
            try:
                with open(PUBLIC_URL_FILE, "r", encoding="utf-8") as f:
                    candidate = f.read().strip()
                if candidate.startswith("https://") or candidate.startswith("http://"):
                    url = candidate
            except Exception:
                pass
        with self._lock:
            code = self.active_room_code
        return {
            "public_url": url,
            "lan_url": "http://192.168.1.111",
            "active_room_code": code
        }

    # Backwards-compatible properties delegating to active room
    @property
    def status(self) -> str:
        return self.get_room(None)["status"]

    @status.setter
    def status(self, val: str):
        with self._lock:
            self.get_room(None)["status"] = val
            self.save_rooms()

    @property
    def leaderboard(self) -> List[dict]:
        return self.get_room(None)["leaderboard"]

    @property
    def questions(self) -> List[dict]:
        return self.get_room(None)["questions"]

    @questions.setter
    def questions(self, val: List[dict]):
        with self._lock:
            self.get_room(None)["questions"] = val
            self.save_rooms()

    @property
    def game_mode(self) -> str:
        return self.get_room(None)["game_mode"]

    @property
    def boss_hp(self) -> int:
        return self.get_room(None)["boss_hp"]

    @property
    def boss_max_hp(self) -> int:
        return self.get_room(None)["boss_max_hp"]

    @property
    def mountain_target_altitude(self) -> int:
        return self.get_room(None)["mountain_target_altitude"]

    @property
    def config(self) -> dict:
        return self.get_room(None)["config"]

APPS_SCRIPT_FILE = os.path.join(BASE_DIR, "QuizSync.gs")
APPS_SCRIPT_URL_FILE = os.path.join(BASE_DIR, "apps_script_url.txt")

def get_apps_script_url() -> str:
    if os.path.exists(APPS_SCRIPT_URL_FILE):
        try:
            with open(APPS_SCRIPT_URL_FILE, "r", encoding="utf-8") as f:
                return f.read().strip()
        except Exception:
            return ""
    return os.environ.get("GOOGLE_APPS_SCRIPT_URL", "")

def forward_to_apps_script_async(data_dict: dict):
    import threading
    def worker():
        url = get_apps_script_url()
        if not url or not url.startswith("http"):
            return
        try:
            payload = json.dumps(data_dict).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=payload,
                headers={"Content-Type": "application/json"}
            )
            with urllib.request.urlopen(req, timeout=8) as resp:
                logger.info(f"Synced score to Google Sheets via Apps Script Web App: {resp.status}")
        except Exception as e:
            logger.warning(f"Apps Script sync skipped: {e}")
    threading.Thread(target=worker, daemon=True).start()

manager = QuizManager()

# --- SHARED ROOM ACTION HELPERS (BLOOKET ROUND TIMER: START / EXTEND / PAUSE / END EARLY) ---

def _compute_room_timer(room: dict) -> dict:
    now = time.time()
    status = room.get("status", "waiting")
    cfg_dur = int(room.get("config", {}).get("round_duration_seconds", 420) or 0)
    duration = int(room.get("duration_seconds") if room.get("duration_seconds") is not None else cfg_dur)
    started_at = room.get("started_at")
    end_at = room.get("end_at")
    paused_at = room.get("paused_at")
    ended_at = room.get("ended_at")
    paused_rem = room.get("paused_remaining")

    if status == "waiting":
        return {
            "status": "waiting",
            "duration_seconds": duration,
            "remaining_seconds": duration,
            "elapsed_seconds": 0,
            "unlimited": duration <= 0,
        }
    if status == "ended":
        elapsed = int(room.get("elapsed_seconds") or (max(0, int((ended_at or now) - started_at)) if started_at else 0))
        return {
            "status": "ended",
            "duration_seconds": duration,
            "remaining_seconds": 0,
            "elapsed_seconds": elapsed,
            "unlimited": duration <= 0,
        }
    if status == "paused":
        rem = int(paused_rem) if paused_rem is not None else (max(0, int((end_at or now) - (paused_at or now))) if duration > 0 else 0)
        elapsed = int(room.get("elapsed_seconds") or (max(0, int((paused_at or now) - started_at)) if started_at else 0))
        return {
            "status": "paused",
            "duration_seconds": duration,
            "remaining_seconds": max(0, rem),
            "elapsed_seconds": max(0, elapsed),
            "unlimited": duration <= 0,
        }

    # status == "started"
    elapsed = max(0, int(now - started_at)) if started_at else 0
    if duration > 0 and end_at:
        rem = max(0, int(round(end_at - now)))
        if rem <= 0:
            room["status"] = "ended"
            room["ended_at"] = end_at
            room["elapsed_seconds"] = max(elapsed, duration)
            return {
                "status": "ended",
                "duration_seconds": duration,
                "remaining_seconds": 0,
                "elapsed_seconds": room["elapsed_seconds"],
                "unlimited": False,
            }
        return {
            "status": "started",
            "duration_seconds": duration,
            "remaining_seconds": rem,
            "elapsed_seconds": elapsed,
            "unlimited": False,
        }
    return {
        "status": "started",
        "duration_seconds": 0,
        "remaining_seconds": 0,
        "elapsed_seconds": elapsed,
        "unlimited": True,
    }


def _do_start_room(code: Optional[str] = None) -> dict:
    with manager._lock:
        room = manager.get_room(code)
        now = time.time()
        dur = int(room.get("config", {}).get("round_duration_seconds", 420) or 0)
        room["status"] = "started"
        room["run_id"] = uuid.uuid4().hex[:10]
        room["leaderboard"] = []
        room["session_progress"] = {}
        room["awarded_users"] = []
        room["boss_hp"] = room["boss_max_hp"]
        room["duration_seconds"] = dur
        room["started_at"] = now
        room["end_at"] = (now + dur) if dur > 0 else None
        room["paused_at"] = None
        room["paused_remaining"] = None
        room["ended_at"] = None
        room["elapsed_seconds"] = 0
        timer_info = _compute_room_timer(room)
        manager.save_rooms()
    logger.info(f"Room #{room['code']} started in mode={room['game_mode']} dur={dur}s (run_id={room['run_id']})")
    return {"success": True, "code": room["code"], "status": "started", "game_mode": room["game_mode"], "run_id": room["run_id"], "timer": timer_info}


def _do_extend_room(code: Optional[str] = None, seconds: int = 60, set_seconds: Optional[int] = None) -> dict:
    with manager._lock:
        room = manager.get_room(code)
        now = time.time()
        if set_seconds is not None:
            exact = max(0, min(7200, int(set_seconds)))
            room["duration_seconds"] = exact
            room.setdefault("config", {})["round_duration_seconds"] = exact
            if room.get("status") == "paused":
                room["paused_remaining"] = exact
            elif room.get("status") == "started":
                room["end_at"] = (now + exact) if exact > 0 else None
            elif room.get("status") == "ended" and exact > 0:
                room["status"] = "started"
                room["end_at"] = now + exact
                room["ended_at"] = None
            timer_info = _compute_room_timer(room)
            manager.save_rooms()
            return {"success": True, "code": room["code"], "set_seconds": exact, "status": timer_info["status"], "timer": timer_info}

        add_sec = max(-3600, min(3600, int(seconds or 60)))
        if room.get("status") == "waiting":
            cur_dur = int(room.get("duration_seconds") or 420)
            room["duration_seconds"] = max(15, cur_dur + add_sec)
            room.setdefault("config", {})["round_duration_seconds"] = room["duration_seconds"]
        elif room.get("status") == "paused":
            room["duration_seconds"] = max(15, int(room.get("duration_seconds") or 0) + add_sec)
            room["paused_remaining"] = max(10, int(room.get("paused_remaining") or 0) + add_sec)
        elif room.get("status") == "started":
            room["duration_seconds"] = max(15, int(room.get("duration_seconds") or 0) + add_sec)
            if room.get("end_at"):
                room["end_at"] = max(now + 10, float(room["end_at"]) + add_sec)
            else:
                room["end_at"] = now + max(15, add_sec)
        elif room.get("status") == "ended" and add_sec > 0:
            room["status"] = "started"
            room["duration_seconds"] = int(room.get("duration_seconds") or 0) + add_sec
            room["end_at"] = now + add_sec
            room["ended_at"] = None
        timer_info = _compute_room_timer(room)
        manager.save_rooms()
    logger.info(f"Room #{room['code']} adjusted by {add_sec:+d}s -> remaining={timer_info['remaining_seconds']}s")
    return {"success": True, "code": room["code"], "added_seconds": add_sec, "status": timer_info["status"], "timer": timer_info}


def _do_pause_room(code: Optional[str] = None) -> dict:
    with manager._lock:
        room = manager.get_room(code)
        now = time.time()
        cur = _compute_room_timer(room)
        if cur["status"] == "started":
            room["status"] = "paused"
            room["paused_at"] = now
            room["paused_remaining"] = cur["remaining_seconds"]
            room["elapsed_seconds"] = cur["elapsed_seconds"]
        elif cur["status"] == "paused":
            rem = int(room.get("paused_remaining") or 0)
            elapsed = int(room.get("elapsed_seconds") or 0)
            room["status"] = "started"
            room["started_at"] = now - elapsed
            room["end_at"] = (now + rem) if int(room.get("duration_seconds") or 0) > 0 else None
            room["paused_at"] = None
            room["paused_remaining"] = None
        timer_info = _compute_room_timer(room)
        manager.save_rooms()
    return {"success": True, "code": room["code"], "status": timer_info["status"], "timer": timer_info}


def _do_end_room(code: Optional[str] = None) -> dict:
    with manager._lock:
        room = manager.get_room(code)
        now = time.time()
        cur = _compute_room_timer(room)
        room["status"] = "ended"
        room["ended_at"] = now
        room["elapsed_seconds"] = cur["elapsed_seconds"]
        room["paused_at"] = None
        room["paused_remaining"] = 0
        timer_info = _compute_room_timer(room)
        manager.save_rooms()
    try:
        save_round_snapshot(room["code"])
    except Exception as _e:
        logger.warning(f"save_round_snapshot error: {_e}")
    logger.info(f"Room #{room['code']} ended early by host (elapsed={timer_info['elapsed_seconds']}s)")
    return {"success": True, "code": room["code"], "status": "ended", "timer": timer_info}


def _default_arcade_state() -> dict:
    return {
        "gold": {}, "tower": {}, "fish": {}, "platformer": {}, "amongus": None,
        "crypto": {}, "tower_defense": {}, "cafe": {}, "factory": {}, "brawl": {},
        "racing": {}, "dinos": {}, "kingdom": {}, "doom": {}, "royale": {}
    }


def _do_crypto_hack(payload: dict, code: Optional[str] = None) -> dict:
    pk = str(payload.get("player_key") or payload.get("student_name") or "player").strip() or "player"
    name = sanitize_nickname(str(payload.get("student_name") or "Hacker"))[:40]
    action = str(payload.get("action") or "mine").lower()
    with manager._lock:
        room = manager.get_room(code)
        arc = room.setdefault("arcade_state", _default_arcade_state())
        cmap = arc.setdefault("crypto", {})
        st = cmap.setdefault(pk, {"name": name, "crypto": 0, "mult": 1, "shield": False, "password": random.choice(["ALPHA-7", "CYBER-9", "QUANTUM", "BLITZ-4", "NEON-X"])})
        st["name"] = name
        stolen_from = None
        if action == "mine":
            gain = int(random.choice([50, 100, 150, 250, 400]) * st.get("mult", 1))
            st["crypto"] += gain
            msg = f"⛏️ ขุดเหรียญสำเร็จ! +{gain:,} Crypto"
        elif action == "triple":
            st["crypto"] = max(300, st["crypto"] * 3)
            msg = f"💎 แจ็คพอต x3 Crypto! รวม {st['crypto']:,}"
        elif action == "double":
            st["crypto"] = max(200, st["crypto"] * 2)
            msg = f"⚡ อัปเกรด x2 Crypto! รวม {st['crypto']:,}"
        elif action == "shield":
            st["shield"] = True
            st["crypto"] += 75
            msg = "🛡️ เปิด Firewall ป้องกันการแฮก +75 Crypto"
        elif action == "hack":
            target_key = str(payload.get("target_key") or "").strip()
            rivals = [k for k in cmap.keys() if k != pk and cmap[k].get("crypto", 0) > 0]
            if not target_key and rivals:
                target_key = random.choice(rivals)
            if target_key and target_key in cmap and target_key != pk:
                t = cmap[target_key]
                if t.get("shield"):
                    t["shield"] = False
                    msg = f"🛡️ {t['name']} มี Firewall! แฮกไม่สำเร็จ (ทำลายโล่แล้ว)"
                else:
                    amt = max(50, int(t["crypto"] * 0.25))
                    t["crypto"] = max(0, t["crypto"] - amt)
                    st["crypto"] += amt
                    stolen_from = t["name"]
                    msg = f"💻 แฮก {t['name']} สำเร็จ! ขโมยมา +{amt:,} Crypto"
            else:
                gain = 180
                st["crypto"] += gain
                msg = f"💻 แฮกเซิร์ฟเวอร์กลางสำเร็จ! +{gain:,} Crypto"
        else:
            st["crypto"] += 100
            msg = "🔐 +100 Crypto"
        if pk in room.get("players", {}):
            room["players"][pk]["arcade_stat"] = f"🔐 {st['crypto']:,} Crypto"
        rivals_list = [{"key": k, "name": v.get("name", k), "crypto": v.get("crypto", 0)} for k, v in cmap.items() if k != pk]
        manager.mark_dirty()
        return {"success": True, "message": msg, "crypto": st["crypto"], "shield": st["shield"], "password": st["password"], "stolen_from": stolen_from, "rivals": rivals_list[:8]}


def _do_tower_defense_action(payload: dict, code: Optional[str] = None) -> dict:
    pk = str(payload.get("player_key") or payload.get("student_name") or "player").strip() or "player"
    name = sanitize_nickname(str(payload.get("student_name") or "Defender"))[:40]
    action = str(payload.get("action") or "earn").lower()
    tower_type = str(payload.get("tower_type") or "owl")
    with manager._lock:
        room = manager.get_room(code)
        arc = room.setdefault("arcade_state", _default_arcade_state())
        tmap = arc.setdefault("tower_defense", {})
        st = tmap.setdefault(pk, {"name": name, "tokens": 20, "wave": 1, "hp": 100, "towers": [], "damage": 15, "score": 0})
        st["name"] = name
        if action == "earn":
            st["tokens"] += 15
            st["score"] += 100
            msg = "🪙 +15 โทเคนสร้างป้อม!"
        elif action == "build":
            costs = {"owl": 15, "dragon": 30, "unicorn": 25, "laser": 40}
            dmgs = {"owl": 18, "dragon": 42, "unicorn": 30, "laser": 60}
            cost = costs.get(tower_type, 15)
            if st["tokens"] >= cost:
                st["tokens"] -= cost
                st["towers"].append({"type": tower_type, "lv": 1})
                st["damage"] += dmgs.get(tower_type, 18)
                st["score"] += cost * 10
                msg = f"🛡️ สร้างป้อม {tower_type.upper()} สำเร็จ! พลังยิงรวม {st['damage']}"
            else:
                msg = f"⚠️ โทเคนไม่พอ (ต้องการ {cost})"
        elif action == "wave":
            enemy_hp = st["wave"] * 25
            if st["damage"] >= enemy_hp:
                st["wave"] += 1
                reward = 10 + st["wave"] * 5
                st["tokens"] += reward
                st["score"] += st["wave"] * 150
                msg = f"⚔️ ผ่านเวฟ {st['wave'] - 1}! ได้รับ +{reward} โทเคน"
            else:
                dmg_taken = max(5, enemy_hp - st["damage"])
                st["hp"] = max(10, st["hp"] - dmg_taken)
                st["wave"] += 1
                st["tokens"] += 10
                msg = f"💥 เวฟทะลุแนวรับ! เสีย -{dmg_taken} HP (ได้ +10 โทเคน)"
        else:
            st["tokens"] += 10
            msg = "🛡️ +10 โทเคน"
        if pk in room.get("players", {}):
            room["players"][pk]["arcade_stat"] = f"🛡️ Wave {st['wave']} ({len(st['towers'])} ป้อม)"
        manager.mark_dirty()
        return {"success": True, "message": msg, **st}


def _do_cafe_serve(payload: dict, code: Optional[str] = None) -> dict:
    pk = str(payload.get("player_key") or payload.get("student_name") or "player").strip() or "player"
    name = sanitize_nickname(str(payload.get("student_name") or "Chef"))[:40]
    action = str(payload.get("action") or "restock").lower()
    with manager._lock:
        room = manager.get_room(code)
        arc = room.setdefault("arcade_state", _default_arcade_state())
        cmap = arc.setdefault("cafe", {})
        st = cmap.setdefault(pk, {"name": name, "cash": 0, "food": 3, "level": 1, "served": 0})
        st["name"] = name
        if action == "restock":
            gain = 2 + st["level"]
            st["food"] += gain
            msg = f"🥐 เติมวัตถุดิบ +{gain} จาน! (พร้อมเสิร์ฟ {st['food']} จาน)"
        elif action == "serve":
            if st["food"] > 0:
                st["food"] -= 1
                earned = (25 + st["level"] * 20)
                st["cash"] += earned
                st["served"] += 1
                msg = f"🍽️ เสิร์ฟลูกค้าสำเร็จ! รับเงิน +${earned} (รวม ${st['cash']:,})"
            else:
                msg = "⚠️ อาหารหมด! ตอบคำถามเพื่อเติมสต็อกก่อน"
        elif action == "upgrade":
            cost = st["level"] * 60
            if st["cash"] >= cost:
                st["cash"] -= cost
                st["level"] += 1
                msg = f"⭐ อัปเกรดคาเฟ่เป็น Lv.{st['level']}! ราคาอาหารพุ่งขึ้น!"
            else:
                msg = f"⚠️ เงินไม่พอ (ต้องการ ${cost})"
        else:
            st["cash"] += 30
            msg = "☕ +$30"
        if pk in room.get("players", {}):
            room["players"][pk]["arcade_stat"] = f"☕ ${st['cash']:,} (Lv.{st['level']})"
        manager.mark_dirty()
        return {"success": True, "message": msg, **st}


def _do_factory_upgrade(payload: dict, code: Optional[str] = None) -> dict:
    pk = str(payload.get("player_key") or payload.get("student_name") or "player").strip() or "player"
    name = sanitize_nickname(str(payload.get("student_name") or "Tycoon"))[:40]
    action = str(payload.get("action") or "collect").lower()
    with manager._lock:
        room = manager.get_room(code)
        arc = room.setdefault("arcade_state", _default_arcade_state())
        fmap = arc.setdefault("factory", {})
        st = fmap.setdefault(pk, {"name": name, "cash": 0, "rate": 25, "units": 1, "level": 1})
        st["name"] = name
        if action == "hire":
            st["units"] += 1
            st["rate"] += 35 * st["level"]
            st["cash"] += st["rate"]
            msg = f"🤖 จ้าง Temlook ผลิตเพิ่ม! ({st['units']} ตัว • +${st['rate']}/รอบ)"
        elif action == "upgrade":
            st["level"] += 1
            st["rate"] = int(st["rate"] * 1.6)
            st["cash"] += st["rate"]
            msg = f"🏭 อัปเกรดโรงงานเป็น Lv.{st['level']}! กำลังผลิต +${st['rate']}/รอบ"
        else:
            st["cash"] += st["rate"]
            msg = f"💵 เก็บรายได้โรงงาน +${st['rate']:,} (รวม ${st['cash']:,})"
        if pk in room.get("players", {}):
            room["players"][pk]["arcade_stat"] = f"🏭 ${st['cash']:,} ({st['units']} ยูนิต)"
        manager.mark_dirty()
        return {"success": True, "message": msg, **st}


def _do_brawl_action(payload: dict, code: Optional[str] = None) -> dict:
    pk = str(payload.get("player_key") or payload.get("student_name") or "player").strip() or "player"
    name = sanitize_nickname(str(payload.get("student_name") or "Brawler"))[:40]
    upgrade = str(payload.get("upgrade") or "sword")
    with manager._lock:
        room = manager.get_room(code)
        arc = room.setdefault("arcade_state", _default_arcade_state())
        bmap = arc.setdefault("brawl", {})
        st = bmap.setdefault(pk, {"name": name, "xp": 0, "level": 1, "kills": 0, "weapon": "⚔️ ดาบเริ่มต้น", "power": 15})
        st["name"] = name
        weapons = {"sword": ("⚔️ ดาบสายฟ้า", 20), "fireball": ("🔥 ลูกไฟเพลิง", 28), "boomerang": ("🪃 บูมเมอแรงเวท", 24), "magnet": ("🧲 แม่เหล็ก XP x2", 18)}
        w_name, p_add = weapons.get(upgrade, ("⚔️ ดาบสายฟ้า", 20))
        st["weapon"] = w_name
        st["power"] += p_add
        gained_xp = 120 + st["power"] * 4
        st["xp"] += gained_xp
        st["kills"] += random.randint(4, 12)
        st["level"] = 1 + (st["xp"] // 400)
        msg = f"👾 อัปเกรด {w_name}! กวาดมอนสเตอร์ +{gained_xp:,} XP (Lv.{st['level']})"
        if pk in room.get("players", {}):
            room["players"][pk]["arcade_stat"] = f"⚔️ Lv.{st['level']} ({st['xp']:,} XP)"
        manager.mark_dirty()
        return {"success": True, "message": msg, **st}


def _do_racing_boost(payload: dict, code: Optional[str] = None) -> dict:
    pk = str(payload.get("player_key") or payload.get("student_name") or "player").strip() or "player"
    name = sanitize_nickname(str(payload.get("student_name") or "Racer"))[:40]
    boost = str(payload.get("boost") or "nitro")
    with manager._lock:
        room = manager.get_room(code)
        arc = room.setdefault("arcade_state", _default_arcade_state())
        rmap = arc.setdefault("racing", {})
        st = rmap.setdefault(pk, {"name": name, "distance": 0, "target": 1000, "speed": 100})
        st["name"] = name
        gains = {"nitro": (120, "🔥 กดไนโตรพุ่งทะยาน!"), "shortcut": (150, "⚡ ใช้ทางลัดลับ!"), "turbo": (100, "🏎️ เร่งเครื่องเทอร์โบ!")}
        dist_add, label = gains.get(boost, (100, "🏎️ เร่งความเร็ว!"))
        st["distance"] += dist_add
        st["speed"] = min(350, st["speed"] + 25)
        pct = min(100, int((st["distance"] / st["target"]) * 100))
        msg = f"{label} +{dist_add}m ({pct}% สู่เส้นชัย)"
        if pk in room.get("players", {}):
            room["players"][pk]["arcade_stat"] = f"🏎️ {st['distance']}m ({pct}%)"
        manager.mark_dirty()
        return {"success": True, "message": msg, "pct": pct, **st}


def _do_dino_excavate(payload: dict, code: Optional[str] = None) -> dict:
    pk = str(payload.get("player_key") or payload.get("student_name") or "player").strip() or "player"
    name = sanitize_nickname(str(payload.get("student_name") or "Paleontologist"))[:40]
    action = str(payload.get("action") or "dig").lower()
    with manager._lock:
        room = manager.get_room(code)
        arc = room.setdefault("arcade_state", _default_arcade_state())
        dmap = arc.setdefault("dinos", {})
        st = dmap.setdefault(pk, {"name": name, "fossils": 0, "mult": 1, "cheated": False})
        st["name"] = name
        if action == "cheat":
            if random.random() < 0.72:
                gain = random.choice([250, 400, 600])
                st["fossils"] += gain
                st["cheated"] = True
                msg = f"😈 เนียนขุดโกงสำเร็จ! ได้ฟอสซิล +{gain:,} ชิ้น!"
            else:
                lost = int(st["fossils"] * 0.3)
                st["fossils"] = max(0, st["fossils"] - lost)
                msg = f"🚨 โดนจับได้ว่าโกง! เสียฟอสซิล -{lost:,} ชิ้น"
        else:
            gain = random.choice([80, 120, 200, 300]) * st["mult"]
            st["fossils"] += gain
            msg = f"🦴 ขุดพบฟอสซิลไดโนเสาร์! +{gain:,} ชิ้น (รวม {st['fossils']:,})"
        if pk in room.get("players", {}):
            room["players"][pk]["arcade_stat"] = f"🦕 {st['fossils']:,} ฟอสซิล"
        manager.mark_dirty()
        return {"success": True, "message": msg, **st}


def _do_kingdom_decide(payload: dict, code: Optional[str] = None) -> dict:
    pk = str(payload.get("player_key") or payload.get("student_name") or "player").strip() or "player"
    name = sanitize_nickname(str(payload.get("student_name") or "King"))[:40]
    choice = str(payload.get("choice") or "yes").lower()
    with manager._lock:
        room = manager.get_room(code)
        arc = room.setdefault("arcade_state", _default_arcade_state())
        kmap = arc.setdefault("kingdom", {})
        st = kmap.setdefault(pk, {"name": name, "materials": 50, "people": 50, "happiness": 50, "gold": 50, "days": 0})
        st["name"] = name
        st["days"] += 1
        if choice == "yes":
            st["gold"] = min(100, st["gold"] + 15)
            st["happiness"] = min(100, st["happiness"] + 12)
            st["materials"] = max(10, st["materials"] - 5)
            msg = f"👑 อนุมัติคำร้อง (วันที่ {st['days']}) — ทอง +15, ความสุข +12!"
        else:
            st["materials"] = min(100, st["materials"] + 15)
            st["people"] = min(100, st["people"] + 12)
            st["gold"] = max(10, st["gold"] - 5)
            msg = f"🛡️ ปฏิเสธคำร้อง (วันที่ {st['days']}) — ทรัพยากร +15, ประชากร +12!"
        total = st["materials"] + st["people"] + st["happiness"] + st["gold"]
        if pk in room.get("players", {}):
            room["players"][pk]["arcade_stat"] = f"👑 วันที่ {st['days']} (พลังอาณาจักร {total})"
        manager.mark_dirty()
        return {"success": True, "message": msg, "total": total, **st}


def _do_doom_battle(payload: dict, code: Optional[str] = None) -> dict:
    pk = str(payload.get("player_key") or payload.get("student_name") or "player").strip() or "player"
    name = sanitize_nickname(str(payload.get("student_name") or "Duelist"))[:40]
    stat = str(payload.get("stat") or "str").lower()
    with manager._lock:
        room = manager.get_room(code)
        arc = room.setdefault("arcade_state", _default_arcade_state())
        dmap = arc.setdefault("doom", {})
        st = dmap.setdefault(pk, {"name": name, "hp": 100, "floor": 1, "wins": 0, "score": 0})
        st["name"] = name
        my_val = random.randint(14, 22)
        enemy_val = random.randint(10, 19)
        if my_val >= enemy_val:
            st["wins"] += 1
            st["floor"] += 1
            st["score"] += 250
            msg = f"🃏 ชนะศึกการ์ด ({stat.upper()} {my_val} vs {enemy_val})! ขึ้นชั้น {st['floor']} (+250)"
        else:
            dmg = (enemy_val - my_val) * 3
            st["hp"] = max(10, st["hp"] - dmg)
            st["score"] += 80
            msg = f"💥 พ่ายศึกการ์ด ({stat.upper()} {my_val} vs {enemy_val}) เสีย -{dmg} HP (ได้ +80)"
        if pk in room.get("players", {}):
            room["players"][pk]["arcade_stat"] = f"🃏 ชั้น {st['floor']} (ชนะ {st['wins']})"
        manager.mark_dirty()
        return {"success": True, "message": msg, **st}


def _do_royale_duel(payload: dict, code: Optional[str] = None) -> dict:
    pk = str(payload.get("player_key") or payload.get("student_name") or "player").strip() or "player"
    name = sanitize_nickname(str(payload.get("student_name") or "Fighter"))[:40]
    with manager._lock:
        room = manager.get_room(code)
        arc = room.setdefault("arcade_state", _default_arcade_state())
        rmap = arc.setdefault("royale", {})
        st = rmap.setdefault(pk, {"name": name, "energy": 5, "ko": 0, "streak": 0, "score": 0})
        st["name"] = name
        st["ko"] += 1
        st["streak"] += 1
        st["energy"] = min(10, st["energy"] + 1)
        pts = 200 + st["streak"] * 50
        st["score"] += pts
        msg = f"🥊 ชนะศึก Battle Royale 1v1! (KO #{st['ko']} • +{pts} แต้ม)"
        if pk in room.get("players", {}):
            room["players"][pk]["arcade_stat"] = f"🥊 {st['ko']} KO (⚡{st['energy']})"
        manager.mark_dirty()
        return {"success": True, "message": msg, **st}


def _do_reset_room(code: Optional[str] = None) -> dict:
    with manager._lock:
        room = manager.get_room(code)
        # Archive finished round into rounds_history so scores & AI analytics work per-round!
        if room.get("leaderboard"):
            hist = room.setdefault("rounds_history", [])
            lb_snap = copy.deepcopy(room["leaderboard"])
            avg_sc = round(sum(float(x.get("score", 0) or 0) for x in lb_snap) / max(1, len(lb_snap)), 1)
            hist.append({
                "round_num": len(hist) + 1,
                "run_id": room.get("run_id") or uuid.uuid4().hex[:8],
                "game_mode": room.get("game_mode", "CLASSIC"),
                "ended_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "students_count": len(lb_snap),
                "avg_score": avg_sc,
                "leaderboard": lb_snap,
            })
            if len(hist) > 50:
                room["rounds_history"] = hist[-50:]
        dur = int(room.get("config", {}).get("round_duration_seconds", 420) or 0)
        room["status"] = "waiting"
        room["run_id"] = uuid.uuid4().hex[:10]
        room["leaderboard"] = []
        room["players"] = {}
        room["session_progress"] = {}
        room["awarded_users"] = []
        room["arcade_state"] = _default_arcade_state()
        room["boss_hp"] = room["boss_max_hp"]
        room["duration_seconds"] = dur
        room["started_at"] = None
        room["end_at"] = None
        room["paused_at"] = None
        room["paused_remaining"] = None
        room["ended_at"] = None
        room["elapsed_seconds"] = 0
        timer_info = _compute_room_timer(room)
        manager.save_rooms()
    logger.info(f"Room #{room['code']} reset by administrator (new run_id={room['run_id']})")
    return {"success": True, "code": room["code"], "status": "waiting", "run_id": room["run_id"], "timer": timer_info}


def _do_get_leaderboard(code: Optional[str] = None) -> dict:
    with manager._lock:
        room = manager.get_room(code)
        snapshot = list(room["leaderboard"])
        players_list = list(room["players"].values())
        gmode = room["game_mode"]
        bhp = room["boss_hp"]
        bmax = room["boss_max_hp"]
        mtarget = room["mountain_target_altitude"]
        rcode = room["code"]
        rtitle = room["title"]
        timer_info = _compute_room_timer(room)
        rstatus = timer_info["status"]
        q_tot_default = len(room.get("questions", [])) or 10
        ranking_enabled = bool(room.get("config", {}).get("ranking_enabled", True))
    sorted_raw = sorted(
        snapshot,
        key=lambda x: (
            float(x.get("earned_points", x.get("correct_count", 0)) or 0),
            int(x.get("score", 0) or 0),
            -int(x.get("time_spent", 0) or 0),
        ),
        reverse=True,
    )
    sorted_list = []
    leaderboard_formatted = []
    for idx, s in enumerate(sorted_raw):
        rk = idx + 1
        enriched = enrich_submission_metrics(
            s,
            q_total_default=q_tot_default,
            rank_num=rk,
            ranking_enabled=ranking_enabled,
        )
        full_student = {**s, **enriched}
        sorted_list.append(full_student)
        leaderboard_formatted.append({
            **enriched,
            "student_name": s.get("name", ""),
            "name": s.get("name", ""),
            "student_id": s.get("student_id", "-"),
            "id": s.get("student_id", "-"),
            "score": s.get("score", 0),
            "total": enriched["total_count"],
            "totalQuestions": enriched["total_count"],
            "time_spent": s.get("time_spent", 0),
            "timestamp": s.get("timestamp", ""),
            "has_shield": s.get("has_shield", False),
            "streak": s.get("streak", 0),
            "hearts": s.get("hearts", 3),
            "altitude": s.get("altitude", 0),
            "checkpoint": s.get("checkpoint", "Base Camp"),
        })
    return {
        "code": rcode,
        "title": rtitle,
        "status": rstatus,
        "timer": timer_info,
        "ranking_enabled": ranking_enabled,
        "students": sorted_list,
        "players": players_list,
        "players_count": len(players_list),
        "leaderboard": leaderboard_formatted,
        "scores": leaderboard_formatted,
        "game_mode": gmode,
        "team_scores": _compute_team_scores_for_room(players_list, sorted_list),
        "boss_hp": bhp,
        "boss_max_hp": bmax,
        "mountain_target_altitude": mtarget
    }


def _do_set_questions(raw_questions: list, code: Optional[str] = None, title: Optional[str] = None, game_mode: Optional[str] = None) -> dict:
    with manager._lock:
        room = manager.get_room(code)
        default_t = room["config"].get("default_time_per_question", 20)
        normalized = normalize_questions(raw_questions, default_time=default_t)
        if not normalized:
            raise HTTPException(status_code=400, detail="กรุณาระบุข้อสอบที่ถูกต้องอย่างน้อย 1 ข้อ")
        room["questions"] = normalized
        if title and str(title).strip():
            room["title"] = str(title).strip()
        if game_mode and str(game_mode).strip():
            room["game_mode"] = str(game_mode).strip().upper()
            room["config"]["game_mode"] = room["game_mode"]
        manager.save_rooms()
    logger.info(f"Room #{room['code']} questions updated: {len(normalized)} items")
    return {"success": True, "code": room["code"], "total": len(normalized), "questions": normalized}


def _do_mountain_climb(payload: dict, code: Optional[str] = None) -> dict:
    with manager._lock:
        room = manager.get_room(code)
        target = room["mountain_target_altitude"]
    student_name = sanitize_nickname(payload.get("student_name", "นักไต่เขา"))
    current_altitude = int(payload.get("altitude", 0))
    is_correct = bool(payload.get("is_correct", False))
    time_spent = int(payload.get("time_spent", 10))

    if is_correct:
        speed_bonus = max(0, int((20 - time_spent) * 20))
        delta = 1200 + speed_bonus
        new_altitude = min(target, current_altitude + delta)
        msg = f"🧗 {student_name} ไต่ขึ้นยอดเขาสำเร็จ +{delta:,}m! (ความสูง: {new_altitude:,}/{target:,}m)"
    else:
        delta = -500
        new_altitude = max(0, current_altitude + delta)
        msg = f"❄️ พายุหิมะพัดกระหน่ำ! {student_name} ลื่นไถลลงมา {abs(delta):,}m (ความสูง: {new_altitude:,}/{target:,}m)"

    checkpoint = "⛺ Base Camp (0m)"
    if new_altitude >= target:
        checkpoint = "🚩 Everest Summit (พิชิตยอดเขาหิมาลัยสำเร็จ!)"
    elif new_altitude >= 7000:
        checkpoint = "💀 Camp 3 (Death Zone - ลมพายุรุนแรง)"
    elif new_altitude >= 4500:
        checkpoint = "🧗 Camp 2 (Valley of Silence)"
    elif new_altitude >= 2000:
        checkpoint = "❄️ Camp 1 (The Icefall)"

    is_summit = new_altitude >= target
    if is_summit:
        msg = f"🏆 ปาฏิหาริย์แห่งหิมาลัย! {student_name} ปักธงพิชิตยอดเขาเอเวอเรสต์สำเร็จแล้ว!"

    return {
        "success": True,
        "altitude": new_altitude,
        "delta": delta,
        "checkpoint": checkpoint,
        "is_summit": is_summit,
        "target_altitude": target,
        "message": msg
    }


def _do_boss_hit(payload: dict, code: Optional[str] = None) -> dict:
    try:
        damage = max(0, min(int(payload.get("damage", 5000)), 50000))
    except (TypeError, ValueError):
        damage = 5000
    student_name = str(payload.get("student_name") or "ผู้กล้า")[:40]
    with manager._lock:
        room = manager.get_room(code)
        room["boss_hp"] = max(0, room["boss_hp"] - damage)
        cur_hp = room["boss_hp"]
        max_hp = room["boss_max_hp"]
        manager.mark_dirty()
    is_defeated = cur_hp <= 0
    msg = f"{student_name} โจมตีบอสฟาโรห์ดาเมจ {damage:,}! (HP เหลือ {cur_hp:,}/{max_hp:,})"
    if is_defeated:
        msg = f"🎉 ชัยชนะอันยิ่งใหญ่! {student_name} ได้ปลิดชีพบอสฟาโรห์ปีศาจสำเร็จแล้ว!"
    return {
        "success": True,
        "boss_hp": cur_hp,
        "boss_max_hp": max_hp,
        "is_defeated": is_defeated,
        "message": msg
    }


def _do_blooket_steal(payload: dict, code: Optional[str] = None) -> dict:
    thief_name = payload.get("thief_name", "")
    target_name = payload.get("target_name", "")
    percent = max(0.1, min(0.5, float(payload.get("percent", 0.25))))
    stolen = 0
    msg = "ไม่พบผู้เล่นเป้าหมาย"
    with manager._lock:
        room = manager.get_room(code)
        lb = room["leaderboard"]
        target_idx = None
        thief_idx = None
        for idx, s in enumerate(lb):
            if s.get("name", "").lower() == target_name.lower():
                target_idx = idx
            if s.get("name", "").lower() == thief_name.lower():
                thief_idx = idx
        if target_idx is not None and thief_idx is not None:
            target = lb[target_idx]
            thief = lb[thief_idx]
            if target.get("has_shield"):
                target["has_shield"] = False
                manager.mark_dirty()
                msg = f"🛡️ {target.get('name')} มีโล่โบราณป้องกันการขโมย! (โล่แตกสลายแล้ว)"
            else:
                stolen = max(100, int(target.get("score", 0) * percent))
                target["score"] = max(0, target.get("score", 0) - stolen)
                thief["score"] = thief.get("score", 0) + stolen
                manager.mark_dirty()
                msg = f"🦹 {thief.get('name')} ปล้นทองจาก {target.get('name')} สำเร็จ +{stolen:,} แต้ม!"
    return {"success": True, "stolen": stolen, "message": msg}


# --- ARCADE MODE ENGINES (BLOOKET GOLD QUEST, TOWER CLIMB, FISHING FRENZY, PLATFORMER, AMONG US) ---

BLOOKET_CHEST_POOL = [
    {"type": "TRIPLE_GOLD", "label": "คูณทอง x3!", "icon": "💎", "weight": 8},
    {"type": "DOUBLE_GOLD", "label": "คูณทอง x2!", "icon": "🪙", "weight": 15},
    {"type": "BONUS_1500", "label": "+1,500 ทอง", "icon": "💰", "weight": 18},
    {"type": "BONUS_500", "label": "+500 ทอง", "icon": "✨", "weight": 22},
    {"type": "SHIELD", "label": "โล่ป้องกันการปล้น!", "icon": "🛡️", "weight": 12},
    {"type": "TAKE_25", "label": "ขโมยทองเพื่อน 25%!", "icon": "🦹", "weight": 12},
    {"type": "SWAP_GOLD", "label": "สลับทองทั้งกระเป๋า!", "icon": "🔄", "weight": 7},
    {"type": "LOSE_25", "label": "กับดัก! เสียทอง 25%", "icon": "💣", "weight": 6},
]


def _pick_weighted_chest() -> dict:
    weights = [c["weight"] for c in BLOOKET_CHEST_POOL]
    return copy.deepcopy(random.choices(BLOOKET_CHEST_POOL, weights=weights, k=1)[0])


def _do_blooket_chest(payload: dict, code: Optional[str] = None) -> dict:
    player_key = str(payload.get("player_key") or payload.get("student_name") or "player").strip() or "player"
    student_name = sanitize_nickname(str(payload.get("student_name") or "นักล่าทอง"))[:40]
    try:
        chest_idx = max(0, min(2, int(payload.get("chest_index", 0))))
    except Exception:
        chest_idx = 0

    rolls = [_pick_weighted_chest() for _ in range(3)]
    chosen = rolls[chest_idx]
    otype = chosen["type"]

    with manager._lock:
        room = manager.get_room(code)
        arc = room.setdefault("arcade_state", _default_arcade_state())
        gold_map = arc.setdefault("gold", {})
        cur_entry = gold_map.get(player_key, {"name": student_name, "gold": max(0, int(payload.get("current_gold", 100))), "has_shield": bool(payload.get("has_shield", False))})
        cur_gold = max(0, int(cur_entry.get("gold", 0)))
        has_shield = bool(cur_entry.get("has_shield", False) or payload.get("has_shield", False))

        delta = 0
        if otype == "TRIPLE_GOLD":
            new_gold = max(1500, cur_gold * 3)
            delta = new_gold - cur_gold
            msg = f"💎 หีบสมบัติระดับตำนาน! ทองพุ่ง x3 (+{delta:,} ทอง)"
        elif otype == "DOUBLE_GOLD":
            new_gold = max(1000, cur_gold * 2)
            delta = new_gold - cur_gold
            msg = f"🪙 เจอทองคูณสอง x2 (+{delta:,} ทอง)"
        elif otype == "BONUS_1500":
            delta = 1500
            new_gold = cur_gold + delta
            msg = f"💰 พบหีบทองคำ +1,500 ทอง!"
        elif otype == "BONUS_500":
            delta = 500
            new_gold = cur_gold + delta
            msg = f"✨ พบเหรียญทอง +500 ทอง!"
        elif otype == "SHIELD":
            delta = 300
            new_gold = cur_gold + delta
            has_shield = True
            msg = f"🛡️ ได้รับโล่ป้องกันการปล้น +300 ทอง!"
        elif otype == "TAKE_25":
            new_gold = cur_gold
            msg = "🦹 เลือกเป้าหมายที่จะขโมยทอง 25% ได้เลย!"
        elif otype == "SWAP_GOLD":
            new_gold = cur_gold
            msg = "🔄 เลือกเป้าหมายที่จะสลับทองทั้งกระเป๋าได้เลย!"
        elif otype == "LOSE_25":
            if has_shield:
                has_shield = False
                new_gold = cur_gold
                msg = "🛡️ โล่โบราณช่วยกันกับดัก -25% เอาไว้ได้หวุดหวิด!"
            else:
                lost = int(cur_gold * 0.25)
                new_gold = max(0, cur_gold - lost)
                delta = -lost
                msg = f"💣 โดนกับดัก! เสียทอง -{lost:,} ทอง"
        else:
            new_gold = cur_gold
            msg = "เปิดหีบเรียบร้อย"

        gold_map[player_key] = {"name": student_name, "gold": new_gold, "has_shield": has_shield}
        if player_key in room.get("players", {}):
            room["players"][player_key]["arcade_stat"] = f"🪙 {new_gold:,}"

        targets = []
        if otype in ("TAKE_25", "SWAP_GOLD"):
            for k, v in gold_map.items():
                if k != player_key and int(v.get("gold", 0)) > 0:
                    targets.append({"target_key": k, "name": v.get("name", k), "gold": int(v.get("gold", 0)), "has_shield": bool(v.get("has_shield")), "is_bot": False})
            targets.sort(key=lambda x: x["gold"], reverse=True)
            targets = targets[:5]
            if not targets:
                base_g = max(800, new_gold)
                targets = [
                    {"target_key": "bot_gold", "name": "🤖 GoldBot", "gold": int(base_g * 1.4), "has_shield": False, "is_bot": True},
                    {"target_key": "bot_pirate", "name": "🏴‍☠️ PirateBot", "gold": int(base_g * 1.1), "has_shield": False, "is_bot": True},
                    {"target_key": "bot_pharaoh", "name": "👑 PharaohBot", "gold": int(base_g * 1.8), "has_shield": True, "is_bot": True},
                ]
        manager.mark_dirty()

    return {
        "success": True,
        "outcome": chosen,
        "outcomes_preview": rolls,
        "gold_after": new_gold,
        "delta": delta,
        "has_shield": has_shield,
        "needs_target": otype in ("TAKE_25", "SWAP_GOLD"),
        "targets": targets,
        "message": msg
    }


def _do_blooket_swap(payload: dict, code: Optional[str] = None) -> dict:
    thief_key = str(payload.get("thief_key") or payload.get("thief_name") or "player").strip()
    target_key = str(payload.get("target_key") or "").strip()
    action = str(payload.get("action") or "steal").lower()
    with manager._lock:
        room = manager.get_room(code)
        arc = room.setdefault("arcade_state", _default_arcade_state())
        gold_map = arc.setdefault("gold", {})
        thief = gold_map.setdefault(thief_key, {"name": payload.get("thief_name", "Player"), "gold": max(0, int(payload.get("current_gold", 100))), "has_shield": False})
        t_gold_before = int(thief.get("gold", 0))

        if target_key.startswith("bot_"):
            bot_defaults = {"bot_gold": ("🤖 GoldBot", max(1200, int(t_gold_before * 1.4)), False), "bot_pirate": ("🏴‍☠️ PirateBot", max(900, int(t_gold_before * 1.1)), False), "bot_pharaoh": ("👑 PharaohBot", max(1600, int(t_gold_before * 1.8)), True)}
            bname, bgold, bshield = bot_defaults.get(target_key, ("🤖 RivalBot", max(1000, t_gold_before + 600), False))
            if bshield:
                msg = f"🛡️ {bname} มีโล่โบราณ! การปล้นไม่สำเร็จ"
                gained = 0
            elif action == "swap":
                thief["gold"] = bgold
                gained = bgold - t_gold_before
                msg = f"🔄 สลับกระเป๋ากับ {bname} สำเร็จ! (ทองเปลี่ยนจาก {t_gold_before:,} → {bgold:,})"
            else:
                gained = max(150, int(bgold * 0.25))
                thief["gold"] = t_gold_before + gained
                msg = f"🦹 ขโมยทอง 25% จาก {bname} ได้มา +{gained:,} ทอง!"
        else:
            target = gold_map.get(target_key)
            if not target:
                raise HTTPException(status_code=404, detail="ไม่พบผู้เล่นเป้าหมาย")
            if target.get("has_shield"):
                target["has_shield"] = False
                gained = 0
                msg = f"🛡️ {target.get('name')} มีโล่ป้องกันไว้ได้! (โล่ของเป้าหมายแตกแล้ว)"
            elif action == "swap":
                other_g = int(target.get("gold", 0))
                target["gold"] = t_gold_before
                thief["gold"] = other_g
                gained = other_g - t_gold_before
                msg = f"🔄 สลับทองกับ {target.get('name')} เรียบร้อย! (ทองของคุณ: {other_g:,})"
            else:
                other_g = int(target.get("gold", 0))
                gained = max(100, int(other_g * 0.25))
                target["gold"] = max(0, other_g - gained)
                thief["gold"] = t_gold_before + gained
                msg = f"🦹 ขโมยทอง 25% จาก {target.get('name')} (+{gained:,} ทอง)!"

        if thief_key in room.get("players", {}):
            room["players"][thief_key]["arcade_stat"] = f"🪙 {thief['gold']:,}"
        manager.mark_dirty()
        gold_after = int(thief["gold"])
    return {"success": True, "gold_after": gold_after, "delta": gained, "message": msg}


def _do_tower_action(payload: dict, code: Optional[str] = None) -> dict:
    player_key = str(payload.get("player_key") or payload.get("student_name") or "player").strip() or "player"
    student_name = sanitize_nickname(str(payload.get("student_name") or "นักไต่หอคอย"))[:40]
    action = str(payload.get("action") or "climb").lower()
    credit = max(0.0, min(1.0, float(payload.get("credit", 1.0))))

    with manager._lock:
        room = manager.get_room(code)
        arc = room.setdefault("arcade_state", _default_arcade_state())
        tmap = arc.setdefault("tower", {})
        st = tmap.setdefault(player_key, {"name": student_name, "floor": 0, "max_floor": 0, "shields": 1, "target_floor": 100, "guardians_defeated": 0})
        floor = int(st.get("floor", 0))
        shields = int(st.get("shields", 1))
        trapped = False
        blocked = False

        if action == "wrong":
            if shields > 0:
                shields -= 1
                blocked = True
                delta = 0
                msg = f"🛡️ โล่หอคอยป้องกันการตกชั้น! (เหลือโล่ {shields} ชิ้น)"
            else:
                new_floor = max(0, floor - 4)
                delta = new_floor - floor
                floor = new_floor
                msg = f"💨 ตอบผิด! ตกลงมาอยู่ที่ชั้น F{floor}"
        elif action == "risk_leap":
            if random.random() < 0.75:
                step = 10 if credit >= 0.99 else 6
                floor += step
                delta = step
                msg = f"⚡ กระโดดข้ามชั้นสำเร็จ! พุ่งขึ้น +{step} ชั้น สู่ F{floor}!"
            else:
                trapped = True
                if shields > 0:
                    shields -= 1
                    blocked = True
                    delta = 0
                    msg = f"⚡ เจอกับดักหอคอย แต่โล่ช่วยป้องกันไว้ได้! (อยู่ที่ F{floor})"
                else:
                    new_floor = max(0, floor - 3)
                    delta = new_floor - floor
                    floor = new_floor
                    msg = f"💣 โดนกับดักระหว่างกระโดดเสี่ยง! ร่วง {abs(delta)} ชั้นมาที่ F{floor}"
        elif action == "shield":
            step = 3 if credit >= 0.99 else 2
            floor += step
            delta = step
            shields = min(3, shields + 1)
            msg = f"🛡️ ขึ้น +{step} ชั้น (F{floor}) พร้อมชาร์จโล่ป้องกัน (มี {shields} โล่)"
        else:
            step = 5 if credit >= 0.99 else 3
            floor += step
            delta = step
            msg = f"🏰 ไต่ขึ้นหอคอยอย่างมั่นคง +{step} ชั้น สู่ชั้น F{floor}!"

        st["floor"] = floor
        st["max_floor"] = max(int(st.get("max_floor", 0)), floor)
        st["shields"] = shields
        st["guardians_defeated"] = floor // 10
        if player_key in room.get("players", {}):
            room["players"][player_key]["arcade_stat"] = f"🏰 F{floor}"
        manager.mark_dirty()

    return {
        "success": True,
        "floor": st["floor"],
        "max_floor": st["max_floor"],
        "shields": st["shields"],
        "delta": delta,
        "trapped": trapped,
        "shield_blocked": blocked,
        "target_floor": st["target_floor"],
        "guardians_defeated": st["guardians_defeated"],
        "message": msg
    }


FISH_CATCH_POOL = [
    {"tier": "Common", "emoji": "🐟", "name": "ปลาทูน้อย", "min_w": 1.2, "max_w": 4.5, "weight": 32},
    {"tier": "Common", "emoji": "🐡", "name": "ปลาปักเป้าพอง", "min_w": 2.0, "max_w": 6.5, "weight": 24},
    {"tier": "Uncommon", "emoji": "🐠", "name": "ปลานีโม่สีสด", "min_w": 5.0, "max_w": 12.0, "weight": 18},
    {"tier": "Rare", "emoji": "🐬", "name": "โลมาเงิน", "min_w": 14.0, "max_w": 32.0, "weight": 12},
    {"tier": "Epic", "emoji": "🦈", "name": "ฉลามขาวเจ้าสมุทร", "min_w": 35.0, "max_w": 85.0, "weight": 8},
    {"tier": "Legendary", "emoji": "🐋", "name": "วาฬสีน้ำเงินยักษ์", "min_w": 90.0, "max_w": 190.0, "weight": 4},
    {"tier": "Mythic", "emoji": "🐙", "name": "คราเคนโบราณ", "min_w": 200.0, "max_w": 420.0, "weight": 2},
]


def _do_fish_cast(payload: dict, code: Optional[str] = None) -> dict:
    player_key = str(payload.get("player_key") or payload.get("student_name") or "player").strip() or "player"
    student_name = sanitize_nickname(str(payload.get("student_name") or "นักตกปลา"))[:40]
    action = str(payload.get("action") or "cast").lower()
    timing = max(0.0, min(1.0, float(payload.get("timing_accuracy", 0.5))))
    credit = max(0.5, min(1.0, float(payload.get("credit", 1.0))))

    with manager._lock:
        room = manager.get_room(code)
        arc = room.setdefault("arcade_state", _default_arcade_state())
        fmap = arc.setdefault("fish", {})
        st = fmap.setdefault(player_key, {"name": student_name, "total_weight_lb": 0.0, "catches_count": 0, "rod_level": 1, "biggest_catch": None})

        if action == "upgrade_rod":
            cur_lv = int(st.get("rod_level", 1))
            if cur_lv >= 5:
                raise HTTPException(status_code=400, detail="เบ็ดตกปลาถึงระดับสูงสุด (Lv.5) แล้ว")
            cost_lb = round(cur_lv * 25.0, 1)
            cur_w = float(st.get("total_weight_lb", 0.0))
            if cur_w < cost_lb:
                raise HTTPException(status_code=400, detail=f"น้ำหนักปลารวมยังไม่พอ (ต้องการ {cost_lb} lb เพื่ออัปเกรด Lv.{cur_lv + 1})")
            st["total_weight_lb"] = round(cur_w - cost_lb, 1)
            st["rod_level"] = cur_lv + 1
            if player_key in room.get("players", {}):
                room["players"][player_key]["arcade_stat"] = f"🎣 {st['total_weight_lb']} lb"
            manager.mark_dirty()
            return {"success": True, **st, "catch": None, "message": f"⬆️ อัปเกรดเบ็ดเป็น Lv.{st['rod_level']} สำเร็จ! (-{cost_lb} lb)"}

        rod_lv = int(st.get("rod_level", 1))
        if timing < 0.15:
            catch_item = {"tier": "Trash", "emoji": "🥾", "name": "รองเท้าบูทเก่า", "weight_lb": 0.5}
        else:
            adj_weights = []
            luck_boost = (timing * 1.4) + ((rod_lv - 1) * 0.45)
            for idx, f in enumerate(FISH_CATCH_POOL):
                w = f["weight"] * (1.0 + luck_boost * (idx * 0.35))
                adj_weights.append(w)
            picked = random.choices(FISH_CATCH_POOL, weights=adj_weights, k=1)[0]
            raw_w = random.uniform(picked["min_w"], picked["max_w"]) * (0.8 + 0.5 * timing) * (1.0 + 0.25 * (rod_lv - 1)) * credit
            catch_item = {
                "tier": picked["tier"],
                "emoji": picked["emoji"],
                "name": picked["name"],
                "weight_lb": round(raw_w, 1)
            }

        st["total_weight_lb"] = round(float(st.get("total_weight_lb", 0.0)) + catch_item["weight_lb"], 1)
        st["catches_count"] = int(st.get("catches_count", 0)) + 1
        prev_big = st.get("biggest_catch")
        if not prev_big or catch_item["weight_lb"] > float(prev_big.get("weight_lb", 0)):
            st["biggest_catch"] = catch_item
        if player_key in room.get("players", {}):
            room["players"][player_key]["arcade_stat"] = f"🎣 {st['total_weight_lb']} lb"
        manager.mark_dirty()
        msg = f"{catch_item['emoji']} ตกได้ {catch_item['name']} [{catch_item['tier']}] หนัก {catch_item['weight_lb']} lb!"

    return {"success": True, **st, "catch": catch_item, "message": msg}


def _do_arcade_sync(payload: dict, code: Optional[str] = None) -> dict:
    player_key = str(payload.get("player_key") or payload.get("student_name") or "player").strip() or "player"
    height_m = max(0, min(50000, int(payload.get("height_m", 0) or 0)))
    coins = max(0, min(10000, int(payload.get("coins", 0) or 0)))
    label = str(payload.get("label") or f"🎮 {height_m}m")[:32]
    with manager._lock:
        room = manager.get_room(code)
        arc = room.setdefault("arcade_state", _default_arcade_state())
        pmap = arc.setdefault("platformer", {})
        prev = pmap.get(player_key, {"max_height_m": 0, "coins": 0})
        pmap[player_key] = {
            "height_m": height_m,
            "max_height_m": max(int(prev.get("max_height_m", 0)), height_m),
            "coins": max(int(prev.get("coins", 0)), coins),
        }
        if player_key in room.get("players", {}):
            room["players"][player_key]["arcade_stat"] = label
        manager.mark_dirty()
        return {"success": True, **pmap[player_key]}


AMONGUS_CREW_COLORS = [
    ("#ef4444", "สีแดง", "🔴"),
    ("#3b82f6", "สีน้ำเงิน", "🔵"),
    ("#10b981", "สีเขียว", "🟢"),
    ("#f59e0b", "สีเหลือง", "🟡"),
    ("#a855f7", "สีม่วง", "🟣"),
    ("#06b6d4", "สีฟ้า", "🩵"),
    ("#ec4899", "สีชมพู", "🩷"),
    ("#f97316", "สีส้ม", "🟠"),
]
AMONGUS_ROOMS = ["Cafeteria", "Reactor", "Electrical", "MedBay", "Navigation", "Shields"]


def _ensure_amongus_state(room: dict, joining_key: Optional[str] = None) -> dict:
    arc = room.setdefault("arcade_state", _default_arcade_state())
    au = arc.get("amongus")
    run_id = room.get("run_id") or room["code"]
    if not isinstance(au, dict) or au.get("run_id") != run_id:
        crew = []
        used_ids = set()
        for pk, prec in list(room.get("players", {}).items())[:8]:
            c_hex, c_th, c_em = AMONGUS_CREW_COLORS[len(crew) % len(AMONGUS_CREW_COLORS)]
            crew.append({"id": pk, "name": prec.get("name", pk), "color": c_hex, "color_name": c_th, "emoji": c_em, "alive": True, "is_bot": False})
            used_ids.add(pk)
        if joining_key and joining_key not in used_ids:
            c_hex, c_th, c_em = AMONGUS_CREW_COLORS[len(crew) % len(AMONGUS_CREW_COLORS)]
            crew.append({"id": joining_key, "name": joining_key, "color": c_hex, "color_name": c_th, "emoji": c_em, "alive": True, "is_bot": False})
            used_ids.add(joining_key)
        bot_names = ["RedBot", "BlueBot", "GreenBot", "YellowBot", "PurpleBot", "CyanBot"]
        bidx = 0
        while len(crew) < 6 and bidx < len(bot_names):
            bid = f"bot_{bot_names[bidx].lower()}"
            if bid not in used_ids:
                c_hex, c_th, c_em = AMONGUS_CREW_COLORS[len(crew) % len(AMONGUS_CREW_COLORS)]
                crew.append({"id": bid, "name": bot_names[bidx], "color": c_hex, "color_name": c_th, "emoji": c_em, "alive": True, "is_bot": True})
                used_ids.add(bid)
            bidx += 1

        real_crew = [c for c in crew if not c["is_bot"]]
        bot_crew = [c for c in crew if c["is_bot"]]
        if len(real_crew) <= 2 and bot_crew:
            impostor_id = random.choice(bot_crew)["id"]
        else:
            impostor_id = random.choice(crew)["id"]

        au = {
            "run_id": run_id,
            "crew": crew,
            "impostor_id": impostor_id,
            "tasks_done": 0,
            "tasks_target": 8,
            "sabotage_active": False,
            "sabotage_room": "",
            "ejected_ids": [],
            "clues_by_player": {},
            "winner": None,
        }
        arc["amongus"] = au
    elif joining_key and not any(c["id"] == joining_key for c in au["crew"]):
        prec = room.get("players", {}).get(joining_key, {})
        c_hex, c_th, c_em = AMONGUS_CREW_COLORS[len(au["crew"]) % len(AMONGUS_CREW_COLORS)]
        au["crew"].append({"id": joining_key, "name": prec.get("name", joining_key), "color": c_hex, "color_name": c_th, "emoji": c_em, "alive": True, "is_bot": False})
    return au


def _public_amongus_view(au: dict, player_key: str) -> dict:
    winner = au.get("winner")
    imp_id = au.get("impostor_id")
    is_imp = (player_key == imp_id)
    pub_crew = [
        {"id": c["id"], "name": c["name"], "color": c["color"], "color_name": c["color_name"], "emoji": c["emoji"], "alive": c["alive"], "is_bot": c["is_bot"]}
        for c in au.get("crew", [])
    ]
    res = {
        "your_role": "impostor" if is_imp else "crewmate",
        "crew": pub_crew,
        "tasks_done": au.get("tasks_done", 0),
        "tasks_target": au.get("tasks_target", 8),
        "sabotage_active": bool(au.get("sabotage_active", False)),
        "sabotage_room": au.get("sabotage_room", ""),
        "ejected_ids": list(au.get("ejected_ids", [])),
        "clues": list(au.get("clues_by_player", {}).get(player_key, [])),
        "winner": winner,
    }
    if winner:
        imp_member = next((c for c in au.get("crew", []) if c["id"] == imp_id), None)
        res["revealed_impostor"] = imp_member
    return res


def _do_amongus_state(payload: dict, code: Optional[str] = None) -> dict:
    player_key = str(payload.get("player_key") or payload.get("student_name") or "player").strip() or "player"
    with manager._lock:
        room = manager.get_room(code)
        au = _ensure_amongus_state(room, joining_key=player_key)
        manager.mark_dirty()
        return {"success": True, **_public_amongus_view(au, player_key)}


def _do_amongus_task(payload: dict, code: Optional[str] = None) -> dict:
    player_key = str(payload.get("player_key") or payload.get("student_name") or "player").strip() or "player"
    task_room = str(payload.get("task_room") or random.choice(AMONGUS_ROOMS))[:30]
    credit = max(0.0, min(1.0, float(payload.get("credit", 1.0))))
    with manager._lock:
        room = manager.get_room(code)
        au = _ensure_amongus_state(room, joining_key=player_key)
        if au.get("winner"):
            return {"success": True, **_public_amongus_view(au, player_key), "message": "เกมจบแล้ว!"}

        imp_id = au["impostor_id"]
        p_clues = au.setdefault("clues_by_player", {}).setdefault(player_key, [])
        clue_msg = ""

        if credit > 0:
            if au.get("sabotage_active"):
                au["sabotage_active"] = False
                au["sabotage_room"] = ""
                msg = f"🛠️ ซ่อม Sabotage ที่ห้อง {task_room} สำเร็จ!"
            else:
                au["tasks_done"] = min(au["tasks_target"], int(au.get("tasks_done", 0)) + 1)
                msg = f"🚀 ทำภารกิจ {task_room} สำเร็จ ({au['tasks_done']}/{au['tasks_target']})!"

            alive_innocents = [c for c in au["crew"] if c["alive"] and c["id"] != imp_id and c["id"] != player_key]
            imp_obj = next((c for c in au["crew"] if c["id"] == imp_id), None)

            if len(p_clues) % 2 == 0 and alive_innocents:
                pick = alive_innocents[len(p_clues) // 2 % len(alive_innocents)]
                clue_msg = f"🔍 ผลสแกน MedBay: {pick['emoji']} {pick['name']} ({pick['color_name']}) เป็น Crewmate ผู้บริสุทธิ์"
            elif imp_obj:
                suspects = [imp_obj] + random.sample(alive_innocents, min(2, len(alive_innocents)))
                random.shuffle(suspects)
                sus_txt = ", ".join([f"{s['emoji']} {s['name']}" for s in suspects])
                clue_msg = f"⚠️ พบสัญญาณน่าสงสัยใกล้ท่อ {task_room} ในกลุ่ม: [ {sus_txt} ]"

            if clue_msg and clue_msg not in p_clues:
                p_clues.append(clue_msg)

            if au["tasks_done"] >= au["tasks_target"]:
                au["winner"] = "crewmates"
                msg = "🎉 Crewmates ทำภารกิจครบทั้งหมด ชนะเกมแล้ว!"
            elif not au["sabotage_active"] and random.random() < 0.25:
                au["sabotage_active"] = True
                au["sabotage_room"] = random.choice(["Reactor", "Electrical", "O2"])
                msg += f" 🚨 สัญญาณ Sabotage ดังที่ {au['sabotage_room']}!"
        else:
            if not au["sabotage_active"]:
                au["sabotage_active"] = True
                au["sabotage_room"] = random.choice(["Reactor", "Electrical", "O2"])
            msg = f"🚨 ตอบพลาด! เกิดเหตุ Sabotage ที่ {au['sabotage_room']}!"

        if player_key in room.get("players", {}):
            room["players"][player_key]["arcade_stat"] = f"🚀 {au['tasks_done']}/{au['tasks_target']}"
        manager.mark_dirty()
        view = _public_amongus_view(au, player_key)
    return {"success": True, **view, "new_clue": clue_msg, "message": msg}


def _do_amongus_vote(payload: dict, code: Optional[str] = None) -> dict:
    player_key = str(payload.get("player_key") or payload.get("student_name") or "player").strip() or "player"
    suspect_id = str(payload.get("suspect_id") or "skip").strip()
    with manager._lock:
        room = manager.get_room(code)
        au = _ensure_amongus_state(room, joining_key=player_key)
        if au.get("winner"):
            return {"success": True, **_public_amongus_view(au, player_key), "ejected": None, "was_impostor": False, "message": "เกมนี้จบลงแล้ว"}

        if suspect_id == "skip":
            return {"success": True, **_public_amongus_view(au, player_key), "ejected": None, "was_impostor": False, "message": "⏭️ ข้ามการโหวต — ยังไม่มีใครถูกดีดออกจากยาน"}

        target = next((c for c in au["crew"] if c["id"] == suspect_id and c["alive"]), None)
        if not target:
            raise HTTPException(status_code=404, detail="ไม่พบผู้ต้องสงสัยหรือถูกดีดออกไปแล้ว")

        target["alive"] = False
        au.setdefault("ejected_ids", []).append(suspect_id)
        was_imp = (suspect_id == au["impostor_id"])
        alive_left = [c for c in au["crew"] if c["alive"]]

        if was_imp:
            au["winner"] = "crewmates"
            msg = f"🎉 {target['emoji']} {target['name']} WAS The Impostor! Crewmates ชนะ!"
        else:
            if len(alive_left) <= 2:
                au["winner"] = "impostor"
                msg = f"💀 {target['emoji']} {target['name']} ไม่ใช่ Impostor... เหลือลูกเรือไม่พอ Impostor ชนะ!"
            else:
                msg = f"🌑 {target['emoji']} {target['name']} was NOT An Impostor... (เหลือ {len(alive_left)} คน)"

        manager.mark_dirty()
        view = _public_amongus_view(au, player_key)
    return {"success": True, **view, "ejected": target, "was_impostor": was_imp, "message": msg}


def compute_room_analytics(room: dict) -> dict:
    """Computes class-wide %, fractional partial-credit, and mistake analytics for a room."""
    questions = list(room.get("questions", []))
    leaderboard = list(room.get("leaderboard", []))
    players = list(room.get("players", {}).values())

    q_count = len(questions)
    submitted_count = len(leaderboard)
    participants = max(len(players), submitted_count)
    completion_pct = round((submitted_count / participants) * 100.0, 1) if participants > 0 else 0.0

    dist = {"90_100": 0, "70_89": 0, "50_69": 0, "below_50": 0}
    scores_list = []
    acc_list = []
    time_list = []
    wrong_list = []

    per_q_stats = []
    for idx, q in enumerate(questions):
        opts = q.get("options", [])
        per_q_stats.append({
            "index": idx,
            "number": idx + 1,
            "question": q.get("question", ""),
            "type": q.get("type", "SINGLE_CHOICE"),
            "answered_count": 0,
            "full_count": 0,
            "partial_count": 0,
            "zero_count": 0,
            "total_credit": 0.0,
            "total_wrong_tries": 0,
            "option_counts": [0] * len(opts)
        })

    student_rows = []
    ranking_enabled = bool(room.get("config", {}).get("ranking_enabled", True))
    rank_tier_counts = {"S+": 0, "A": 0, "B": 0, "C": 0, "D": 0, "F": 0}
    total_full_correct = 0
    total_partial_correct = 0
    total_wrong_questions = 0

    sorted_lb = sorted(
        leaderboard,
        key=lambda x: (
            float(x.get("earned_points", x.get("correct_count", 0)) or 0),
            int(x.get("score", 0) or 0),
            -int(x.get("time_spent", 0) or 0),
        ),
        reverse=True,
    )
    for rank_idx, s in enumerate(sorted_lb, 1):
        sc = int(s.get("score", 0))
        q_tot = max(1, int(s.get("total_count") or q_count or 1))
        enriched = enrich_submission_metrics(
            s,
            q_total_default=q_tot,
            rank_num=rank_idx,
            ranking_enabled=ranking_enabled,
        )
        earned = enriched["earned_points"]
        acc_pct = enriched["accuracy_pct"]
        t_spent = int(s.get("time_spent", 0))
        q_res_list = s.get("question_results") or []
        w_cnt = enriched["wrong_attempts"]

        scores_list.append(sc)
        acc_list.append(acc_pct)
        time_list.append(t_spent)
        wrong_list.append(w_cnt)
        total_full_correct += enriched["full_correct_count"]
        total_partial_correct += enriched["partial_correct_count"]
        total_wrong_questions += enriched["wrong_question_count"]
        raw_tier = enriched.get("raw_rank_tier", "F")
        if raw_tier in rank_tier_counts:
            rank_tier_counts[raw_tier] += 1

        if acc_pct >= 90:
            dist["90_100"] += 1
        elif acc_pct >= 70:
            dist["70_89"] += 1
        elif acc_pct >= 50:
            dist["50_69"] += 1
        else:
            dist["below_50"] += 1

        student_rows.append({
            **enriched,
            "name": s.get("name", ""),
            "student_id": s.get("student_id", "-"),
            "user_email": s.get("user_email", ""),
            "mode": s.get("mode", room.get("game_mode", "CLASSIC")),
            "score": sc,
            "time_spent": t_spent,
            "timestamp": s.get("timestamp", "")
        })

        for qr in q_res_list:
            if not isinstance(qr, dict):
                continue
            q_i = qr.get("idx")
            if q_i is None or not (0 <= int(q_i) < len(per_q_stats)):
                continue
            st = per_q_stats[int(q_i)]
            credit = max(0.0, min(1.0, float(qr.get("credit", 0.0))))
            w_tries = max(0, int(qr.get("wrong_count", 0)))
            st["answered_count"] += 1
            st["total_credit"] += credit
            st["total_wrong_tries"] += w_tries
            if credit >= 0.99:
                st["full_count"] += 1
            elif credit > 0.0:
                st["partial_count"] += 1
            else:
                st["zero_count"] += 1
            sel_indices = qr.get("selected_indices")
            if isinstance(sel_indices, list):
                for si in sel_indices:
                    if isinstance(si, int) and 0 <= si < len(st["option_counts"]):
                        st["option_counts"][si] += 1

    question_analytics = []
    for st in per_q_stats:
        ac = st["answered_count"]
        avg_cr_pct = round((st["total_credit"] / ac) * 100.0, 1) if ac > 0 else 0.0
        wrong_cr_pct = round(max(0.0, 100.0 - avg_cr_pct), 1) if ac > 0 else 0.0
        question_analytics.append({
            "index": st["index"],
            "number": st["number"],
            "question": st["question"],
            "type": st["type"],
            "answered_count": ac,
            "full_count": st["full_count"],
            "partial_count": st["partial_count"],
            "zero_count": st["zero_count"],
            "full_credit_pct": round((st["full_count"] / ac) * 100.0, 1) if ac > 0 else 0.0,
            "partial_credit_pct": round((st["partial_count"] / ac) * 100.0, 1) if ac > 0 else 0.0,
            "wrong_pct": round((st["zero_count"] / ac) * 100.0, 1) if ac > 0 else 0.0,
            "avg_credit_pct": avg_cr_pct,
            "correct_ratio_pct": avg_cr_pct,
            "wrong_ratio_pct": wrong_cr_pct,
            "correct_wrong_ratio_text": (
                f"ถูกเต็ม {st['full_count']} • บางส่วน {st['partial_count']} • ผิด {st['zero_count']} "
                f"({avg_cr_pct}% : {wrong_cr_pct}%)"
            ),
            "total_wrong_tries": st["total_wrong_tries"],
            "avg_wrong_tries": round(st["total_wrong_tries"] / ac, 2) if ac > 0 else 0.0,
            "option_counts": st["option_counts"]
        })

    hardest = sorted(
        [q for q in question_analytics if q["answered_count"] > 0],
        key=lambda x: (x["avg_credit_pct"], -x["total_wrong_tries"])
    )[:3]

    dist_pct = {
        k: {
            "count": v,
            "pct": round((v / submitted_count) * 100.0, 1) if submitted_count > 0 else 0.0
        }
        for k, v in dist.items()
    }

    avg_acc_val = round(sum(acc_list) / submitted_count, 1) if submitted_count else 0.0
    avg_wrong_ratio_val = round(max(0.0, 100.0 - avg_acc_val), 1) if submitted_count else 0.0

    return {
        "code": room.get("code"),
        "title": room.get("title"),
        "game_mode": room.get("game_mode"),
        "ranking_enabled": ranking_enabled,
        "participants": participants,
        "submitted_count": submitted_count,
        "completion_rate_pct": completion_pct,
        "avg_score": round(sum(scores_list) / submitted_count, 1) if submitted_count else 0.0,
        "max_score": max(scores_list) if scores_list else 0,
        "min_score": min(scores_list) if scores_list else 0,
        "avg_accuracy_pct": avg_acc_val,
        "avg_correct_ratio_pct": avg_acc_val,
        "avg_wrong_ratio_pct": avg_wrong_ratio_val,
        "total_full_correct": total_full_correct,
        "total_partial_correct": total_partial_correct,
        "total_wrong_questions": total_wrong_questions,
        "rank_tier_counts": rank_tier_counts,
        "avg_time_sec": round(sum(time_list) / submitted_count, 1) if submitted_count else 0.0,
        "total_wrong_attempts": sum(wrong_list),
        "avg_wrong_per_student": round(sum(wrong_list) / submitted_count, 2) if submitted_count else 0.0,
        "distribution": dist_pct,
        "question_analytics": question_analytics,
        "hardest_questions": hardest,
        "students": student_rows
    }


def _csv_escape(val: Any) -> str:
    s = str(val if val is not None else "-")
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        s = "'" + s
    if any(ch in s for ch in (",", "\"", "\n", "\r")):
        return '"' + s.replace('"', '""') + '"'
    return s


def _do_export_csv(code: Optional[str] = None, include_rank: Optional[int] = None) -> Response:
    with manager._lock:
        room = manager.get_room(code)
        snapshot = list(room["leaderboard"])
        rcode = room["code"]
        q_tot_default = len(room["questions"]) or 10
        cfg_rank = bool(room.get("config", {}).get("ranking_enabled", True))
    show_rank = (bool(int(include_rank)) if include_rank is not None else cfg_rank)
    base_cols = [
        "ชื่อผู้เล่น",
        "รหัสนักเรียน",
        "อีเมล",
        "อวตาร",
        "โหมด",
        "ตอบถูกเต็ม 1.0(ข้อ)",
        "ตอบถูกบางส่วน 0.5(ข้อ)",
        "ตอบผิด 0(ข้อ)",
        "คะแนนที่ได้",
        "คะแนนเต็ม",
        "สัดส่วนตอบถูก(%)",
        "สัดส่วนตอบผิด(%)",
        "สัดส่วน ถูก:ผิด",
        "กดตอบผิดสะสม(ครั้ง)",
        "แต้มเกมรวม",
        "เวลา(วินาที)",
        "เวลาที่ส่ง",
    ]
    header_cols = (["อันดับ", "ระดับแรงค์(Tier)", "ชื่อระดับแรงค์"] + base_cols) if show_rank else base_cols
    lines = [",".join(_csv_escape(c) for c in header_cols)]

    sorted_list = sorted(
        snapshot,
        key=lambda x: (
            float(x.get("earned_points", x.get("correct_count", 0)) or 0),
            int(x.get("score", 0) or 0),
            -int(x.get("time_spent", 0) or 0),
        ),
        reverse=True,
    )
    for idx, s in enumerate(sorted_list, 1):
        m = enrich_submission_metrics(s, q_total_default=q_tot_default, rank_num=idx, ranking_enabled=show_rank)
        row_vals = [
            s.get("name", "-"),
            s.get("student_id", "-"),
            s.get("user_email", "-"),
            s.get("avatar_name", "-"),
            s.get("mode", "classic"),
            m["full_correct_count"],
            m["partial_correct_count"],
            m["wrong_question_count"],
            m["earned_points"],
            m["total_count"],
            m["correct_ratio_pct"],
            m["wrong_ratio_pct"],
            m["correct_wrong_ratio_text"],
            m["wrong_attempts"],
            s.get("score", 0),
            s.get("time_spent", 0),
            s.get("timestamp", ""),
        ]
        if show_rank:
            row_vals = [idx, m["raw_rank_tier"], m["raw_rank_label"]] + row_vals
        lines.append(",".join(_csv_escape(x) for x in row_vals))
    csv_content = "\ufeff" + "\n".join(lines)
    return Response(
        content=csv_content.encode("utf-8"),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=quiz_summary_room_{rcode}.csv"}
    )


def _do_export_detailed_csv(code: Optional[str] = None, include_rank: Optional[int] = None) -> Response:
    """Exports per-student x per-question fractional score (1.0/0.5/0.0), ratio %, rank tier, & wrong-attempts matrix."""
    with manager._lock:
        room = manager.get_room(code)
        analytics = compute_room_analytics(room)
        questions = list(room["questions"])
        leaderboard = list(room["leaderboard"])
        rcode = room["code"]
        cfg_rank = bool(room.get("config", {}).get("ranking_enabled", True))
    show_rank = (bool(int(include_rank)) if include_rank is not None else cfg_rank)

    base_header = [
        "Name",
        "Student ID",
        "Email",
        "Correct (1.0)",
        "Partial (0.5)",
        "Wrong (0)",
        "Earned",
        "Max",
        "Correct Ratio %",
        "Wrong Ratio %",
        "Correct:Wrong Ratio",
        "Total Wrong Tries",
        "Points",
    ]
    header = (["Rank", "Rank Tier"] + base_header) if show_rank else base_header
    for i in range(len(questions)):
        header.append(f"Q{i + 1} Credit (0-1)")
        header.append(f"Q{i + 1} Wrong Tries")
    lines = [",".join(_csv_escape(h) for h in header)]

    sorted_lb = sorted(
        leaderboard,
        key=lambda x: (
            float(x.get("earned_points", x.get("correct_count", 0)) or 0),
            int(x.get("score", 0) or 0),
            -int(x.get("time_spent", 0) or 0),
        ),
        reverse=True,
    )
    q_tot_default = len(questions) or 1
    for rank, s in enumerate(sorted_lb, 1):
        m = enrich_submission_metrics(s, q_total_default=q_tot_default, rank_num=rank, ranking_enabled=show_rank)
        qr_map = {int(q.get("idx")): q for q in (s.get("question_results") or []) if isinstance(q, dict) and q.get("idx") is not None}
        row = [
            s.get("name", "-"),
            s.get("student_id", "-"),
            s.get("user_email", "-"),
            m["full_correct_count"],
            m["partial_correct_count"],
            m["wrong_question_count"],
            m["earned_points"],
            m["total_count"],
            m["correct_ratio_pct"],
            m["wrong_ratio_pct"],
            m["correct_wrong_ratio_text"],
            m["wrong_attempts"],
            s.get("score", 0),
        ]
        if show_rank:
            row = [rank, m["raw_rank_tier"]] + row
        for qi in range(len(questions)):
            qr = qr_map.get(qi, {})
            row.append(qr.get("credit", ""))
            row.append(qr.get("wrong_count", ""))
        lines.append(",".join(_csv_escape(x) for x in row))

    summary_base = [
        f"Class Avg ({analytics['submitted_count']} students)",
        "-",
        "-",
        analytics.get("total_full_correct", 0),
        analytics.get("total_partial_correct", 0),
        analytics.get("total_wrong_questions", 0),
        "-",
        len(questions),
        f"{analytics['avg_accuracy_pct']}%",
        f"{analytics.get('avg_wrong_ratio_pct', 0.0)}%",
        f"{analytics['avg_accuracy_pct']}% : {analytics.get('avg_wrong_ratio_pct', 0.0)}%",
        analytics["avg_wrong_per_student"],
        analytics["avg_score"],
    ]
    summary_row = (["SUMMARY", "-"] + summary_base) if show_rank else summary_base
    for qa in analytics["question_analytics"]:
        summary_row.append(f"{qa['avg_credit_pct']}%")
        summary_row.append(f"{qa['total_wrong_tries']} wrong")
    lines.append(",".join(_csv_escape(x) for x in summary_row))

    csv_content = "\ufeff" + "\n".join(lines)
    return Response(
        content=csv_content.encode("utf-8"),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=quiz_detailed_matrix_room_{rcode}.csv"}
    )


def _do_export_json(
    code: Optional[str] = None,
    include_keys: bool = False,
    include_rank: Optional[int] = None
) -> dict:
    with manager._lock:
        room = manager.get_room(code)
        analytics = compute_room_analytics(room)
        snapshot = list(room["leaderboard"])
        raw_questions = list(room["questions"])
        rcode = room["code"]
        rtitle = room["title"]
        cfg_rank = bool(room.get("config", {}).get("ranking_enabled", True))
    show_rank = (bool(int(include_rank)) if include_rank is not None else cfg_rank)
    questions = raw_questions if include_keys else [sanitize_question_for_student(q) for q in raw_questions]
    sorted_raw = sorted(
        snapshot,
        key=lambda x: (
            float(x.get("earned_points", x.get("correct_count", 0)) or 0),
            int(x.get("score", 0) or 0),
            -int(x.get("time_spent", 0) or 0),
        ),
        reverse=True,
    )
    q_tot_default = len(raw_questions) or 10
    sorted_list = []
    for idx, s in enumerate(sorted_raw, 1):
        m = enrich_submission_metrics(s, q_total_default=q_tot_default, rank_num=idx, ranking_enabled=show_rank)
        entry = {**s, **m}
        if not show_rank:
            entry["rank"] = None
            entry["rank_tier"] = "-"
            entry["rank_label"] = "ปิดจัดอันดับ"
        sorted_list.append(entry)
    return {
        "room_code": rcode,
        "room_title": rtitle,
        "export_date": time.strftime("%Y-%m-%d"),
        "ranking_enabled": show_rank,
        "total_explorers": len(sorted_list),
        "analytics": analytics,
        "questions": questions,
        "leaderboard": sorted_list
    }


# --- API ENDPOINTS ---

_INDEX_CACHE = {"mtime": None, "html": None}

@app.get("/", response_class=HTMLResponse)
async def get_index():
    if os.path.exists(INDEX_FILE):
        mtime = os.path.getmtime(INDEX_FILE)
        if _INDEX_CACHE["mtime"] != mtime or _INDEX_CACHE["html"] is None:
            with open(INDEX_FILE, "r", encoding="utf-8") as f:
                _INDEX_CACHE["html"] = f.read()
                _INDEX_CACHE["mtime"] = mtime
        return HTMLResponse(
            content=_INDEX_CACHE["html"],
            headers={
                "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                "Pragma": "no-cache",
            },
        )
    return "<h1>Temple Quiz App Loaded</h1>"

@app.get("/download/app.apk")
async def download_apk():
    for apk_path in (
        os.path.join(BASE_DIR, "TempleQuiz.apk"),
        r"C:\Users\phun\antigravity\Quiz-Sync-Apps-Script\app\build\outputs\apk\debug\app-debug.apk",
    ):
        if os.path.exists(apk_path):
            return FileResponse(
                apk_path,
                media_type="application/vnd.android.package-archive",
                filename="TempleQuiz-Pro-Live.apk",
                headers={"Cache-Control": "no-store, no-cache, must-revalidate"},
            )
    raise HTTPException(status_code=404, detail="APK file not found")


@app.get("/blook_vectors.js")
async def serve_blook_vectors():
    p = os.path.join(BASE_DIR, "blook_vectors.js")
    if os.path.exists(p):
        return FileResponse(p, media_type="application/javascript", headers={"Cache-Control": "no-store"})
    return PlainTextResponse("", media_type="application/javascript")


@app.post("/api/favorites/toggle")
async def toggle_favorite(payload: dict, request: Request):
    user = require_user(request)
    item_id = str(payload.get("item_id") or "").strip()[:80]
    if not item_id:
        raise HTTPException(status_code=400, detail="Missing item_id")
    email = user["email"]
    with _auth_lock:
        users = load_json_file(USERS_FILE, {})
        u = ensure_user_defaults(users.get(email, user))
        favs = u["favorites"]
        if item_id in favs:
            favs.remove(item_id)
            added = False
        else:
            favs.append(item_id)
            added = True
        users[email] = u
        atomic_write_json(USERS_FILE, users)
    return {"success": True, "added": added, "favorites": favs}


@app.post("/api/classpass/claim")
async def claim_class_pass_reward(payload: dict, request: Request):
    user = require_user(request)
    level = int(payload.get("level") or 0)
    if level < 1 or level > 10:
        raise HTTPException(status_code=400, detail="Level ต้องอยู่ระหว่าง 1 - 10")
    email = user["email"]
    with _auth_lock:
        users = load_json_file(USERS_FILE, {})
        u = ensure_user_defaults(users.get(email, user))
        if level in u["class_pass_claimed"]:
            raise HTTPException(status_code=400, detail=f"รับรางวัล Class Pass Level {level} ไปแล้ว")
        req_xp = level * 100
        if not u["is_admin"] and u["class_pass_xp"] < req_xp:
            raise HTTPException(status_code=400, detail=f"XP ไม่พอ (ต้องการ {req_xp} XP)")
        reward_pts = level * 250
        u["class_pass_claimed"].append(level)
        u["points"] += reward_pts
        u["lifetime_points_earned"] += reward_pts
        users[email] = u
        atomic_write_json(USERS_FILE, users)
    return {"success": True, "level": level, "reward_pts": reward_pts, "points": u["points"], "class_pass_claimed": u["class_pass_claimed"]}


@app.get("/api/app/version")
async def get_app_version():
    return {
        "versionCode": 7,
        "versionName": "3.1-Live",
        "apk_url": "https://templequiz.onrender.com/download/app.apk",
        "notes": "v3.1-Live (TempleQuiz Pro) — แยกแพ็กเกจ com.templequiz.pro.live ไม่ชน IP Quiz Connect + โหลดสดจาก Cloud ไม่ต้องอัปเดต APK อีก + ปรับ UI สำหรับนิ้วแตะบนมือถือ",
    }


# --- PUBLIC WEB URL & ROOM CODE ENDPOINTS ---

@app.get("/api/public_url")
async def api_public_url():
    return manager.get_public_url()


@app.get("/api/rooms")
async def api_list_rooms():
    with manager._lock:
        rooms_list = [manager.serialize_room_summary(r) for r in manager.rooms.values()]
        rooms_list.sort(key=lambda r: r.get("created_at") or 0, reverse=True)
        active = manager.active_room_code
    pub = manager.get_public_url()
    return {
        "success": True,
        "active_room_code": active,
        "public_url": pub["public_url"],
        "lan_url": pub["lan_url"],
        "rooms": rooms_list
    }


@app.post("/api/rooms/create")
async def api_create_room(payload: RoomCreateRequest, request: Request):
    teacher = require_teacher_login(request)
    room = manager.create_room(
        title=payload.title,
        host_name=payload.host_name if payload.host_name and payload.host_name != "คุณครู" else teacher.get("name", "คุณครู"),
        game_mode=payload.game_mode,
        questions=payload.questions,
        config=payload.config,
        owner_email=teacher.get("email", ""),
    )
    pub = manager.get_public_url()
    base = pub["public_url"] or pub["lan_url"]
    return {
        "success": True,
        "code": room["code"],
        "host_token": room["host_token"],
        "room": manager.serialize_room_summary(room),
        "public_url": pub["public_url"],
        "join_url": f"{base}/?code={room['code']}"
    }


@app.get("/api/rooms/{code}")
async def api_get_room(code: str):
    with manager._lock:
        room = manager.get_room(code)
        return {"success": True, **manager.serialize_room_summary(room)}


@app.delete("/api/rooms/{code}")
async def api_delete_room(code: str, request: Request):
    room = manager.get_room(code)
    require_host(request, room)
    return manager.delete_room(code)


@app.post("/api/rooms/{code}/join")
async def api_join_room(code: str, payload: RoomJoinRequest, request: Request):
    room = manager.get_room(code)
    auth_user = get_optional_user(request)
    if payload.name and room.get("config", {}).get("censor_names_enabled", True):
        payload.name = sanitize_nickname(payload.name)
    return manager.join_room(code, payload, auth_user=auth_user, include_keys=is_authorized_host(request, room))


@app.get("/api/rooms/{code}/questions")
async def api_room_get_questions(code: str, request: Request):
    with manager._lock:
        room = manager.get_room(code)
        include_keys = is_authorized_host(request, room)
        q_out = room["questions"] if include_keys else [sanitize_question_for_student(q) for q in room["questions"]]
        return {
            "success": True,
            "code": room["code"],
            "title": room["title"],
            "questions": q_out,
            "total": len(q_out),
            "game_mode": room["game_mode"],
            "config": room["config"]
        }


@app.post("/api/rooms/{code}/questions")
async def api_room_set_questions(code: str, payload: RoomQuestionsRequest, request: Request):
    room = manager.get_room(code)
    require_host(request, room)
    return _do_set_questions(payload.questions, code=code, title=payload.title, game_mode=payload.game_mode)


@app.post("/api/rooms/{code}/import_csv")
async def api_room_import_csv(code: str, payload: dict, request: Request):
    room = manager.get_room(code)
    require_host(request, room)
    csv_text = payload.get("csv_text", "").strip()
    if not csv_text:
        raise HTTPException(status_code=400, detail="Empty CSV text")
    with manager._lock:
        room = manager.get_room(code)
        default_t = room["config"].get("default_time_per_question", 20)
    parsed = parse_csv_questions(csv_text, default_time=default_t)
    if not parsed:
        return {"success": False, "message": "No valid questions parsed"}
    return _do_set_questions(parsed, code=code)


@app.post("/api/rooms/{code}/start")
async def api_room_start(code: str, request: Request):
    room = manager.get_room(code)
    require_host(request, room)
    return _do_start_room(code)


@app.post("/api/rooms/{code}/reset")
async def api_room_reset(code: str, request: Request):
    room = manager.get_room(code)
    require_host(request, room)
    return _do_reset_room(code)


@app.post("/api/rooms/{code}/extend")
async def api_room_extend(code: str, request: Request):
    room = manager.get_room(code)
    require_host(request, room)
    try:
        body = await request.json()
    except Exception:
        body = {}
    seconds = int(body.get("seconds", 60) or 60)
    set_seconds = body.get("set_seconds")
    if set_seconds is not None:
        set_seconds = int(set_seconds)
    return _do_extend_room(code, seconds=seconds, set_seconds=set_seconds)


@app.post("/api/rooms/{code}/pause")
async def api_room_pause(code: str, request: Request):
    room = manager.get_room(code)
    require_host(request, room)
    return _do_pause_room(code)


@app.post("/api/rooms/{code}/end")
async def api_room_end(code: str, request: Request):
    room = manager.get_room(code)
    require_host(request, room)
    return _do_end_room(code)


@app.post("/api/rooms/{code}/config")
async def api_room_config(code: str, payload: dict, request: Request):
    room = manager.get_room(code)
    require_host(request, room)
    cfg = manager.apply_config(room, payload)
    return {"success": True, "code": room["code"], "config": cfg, "game_mode": room["game_mode"]}


@app.post("/api/rooms/{code}/submit")
async def api_room_submit(code: str, data: ScoreSubmission, request: Request):
    auth_user = get_optional_user(request)
    return manager.record_score(data, code=code, auth_user=auth_user)


@app.get("/api/rooms/{code}/leaderboard")
async def api_room_leaderboard(code: str):
    return _do_get_leaderboard(code)


@app.post("/api/rooms/{code}/boss/hit")
async def api_room_boss_hit(code: str, payload: dict):
    return _do_boss_hit(payload, code=code)


@app.post("/api/rooms/{code}/blooket/steal")
async def api_room_blooket_steal(code: str, payload: dict):
    return _do_blooket_steal(payload, code=code)


@app.post("/api/rooms/{code}/blooket/chest")
async def api_room_blooket_chest(code: str, payload: dict):
    return _do_blooket_chest(payload, code=code)


@app.post("/api/rooms/{code}/blooket/swap")
async def api_room_blooket_swap(code: str, payload: dict):
    return _do_blooket_swap(payload, code=code)


@app.post("/api/rooms/{code}/tower/action")
async def api_room_tower_action(code: str, payload: dict):
    return _do_tower_action(payload, code=code)


@app.post("/api/rooms/{code}/fish/cast")
async def api_room_fish_cast(code: str, payload: dict):
    return _do_fish_cast(payload, code=code)


@app.post("/api/rooms/{code}/arcade/sync")
async def api_room_arcade_sync(code: str, payload: dict):
    return _do_arcade_sync(payload, code=code)


@app.post("/api/rooms/{code}/amongus/state")
async def api_room_amongus_state(code: str, payload: dict):
    return _do_amongus_state(payload, code=code)


@app.post("/api/rooms/{code}/amongus/task")
async def api_room_amongus_task(code: str, payload: dict):
    return _do_amongus_task(payload, code=code)


@app.post("/api/rooms/{code}/amongus/vote")
async def api_room_amongus_vote(code: str, payload: dict):
    return _do_amongus_vote(payload, code=code)


@app.post("/api/rooms/{code}/mountain/climb")
async def api_room_mountain_climb(code: str, payload: dict):
    return _do_mountain_climb(payload, code=code)


@app.post("/api/rooms/{code}/crypto/hack")
async def api_room_crypto_hack(code: str, payload: dict):
    return _do_crypto_hack(payload, code=code)


@app.post("/api/rooms/{code}/tower_defense/action")
async def api_room_tower_defense_action(code: str, payload: dict):
    return _do_tower_defense_action(payload, code=code)


@app.post("/api/rooms/{code}/cafe/serve")
async def api_room_cafe_serve(code: str, payload: dict):
    return _do_cafe_serve(payload, code=code)


@app.post("/api/rooms/{code}/factory/upgrade")
async def api_room_factory_upgrade(code: str, payload: dict):
    return _do_factory_upgrade(payload, code=code)


@app.post("/api/rooms/{code}/brawl/action")
async def api_room_brawl_action(code: str, payload: dict):
    return _do_brawl_action(payload, code=code)


@app.post("/api/rooms/{code}/racing/boost")
async def api_room_racing_boost(code: str, payload: dict):
    return _do_racing_boost(payload, code=code)


@app.post("/api/rooms/{code}/dinos/excavate")
async def api_room_dino_excavate(code: str, payload: dict):
    return _do_dino_excavate(payload, code=code)


@app.post("/api/rooms/{code}/kingdom/decide")
async def api_room_kingdom_decide(code: str, payload: dict):
    return _do_kingdom_decide(payload, code=code)


@app.post("/api/rooms/{code}/doom/battle")
async def api_room_doom_battle(code: str, payload: dict):
    return _do_doom_battle(payload, code=code)


@app.post("/api/rooms/{code}/royale/duel")
async def api_room_royale_duel(code: str, payload: dict):
    return _do_royale_duel(payload, code=code)


@app.post("/api/rooms/{code}/homework")
async def api_room_homework_toggle(code: str, payload: dict, request: Request):
    room = manager.get_room(code)
    require_host(request, room)
    enabled = bool(payload.get("enabled", True))
    deadline = str(payload.get("deadline") or "").strip()
    with manager._lock:
        room = manager.get_room(code)
        room["config"]["is_homework"] = enabled
        room["config"]["homework_deadline"] = deadline
        if enabled:
            room["status"] = "started"
            room["duration_seconds"] = 0
            room["end_at"] = None
            if not room.get("started_at"):
                room["started_at"] = time.time()
        manager.save_rooms()
        return {
            "success": True,
            "code": room["code"],
            "is_homework": enabled,
            "homework_deadline": deadline,
            "status": room["status"],
            "homework_url": f"/?room={room['code']}&hw=1"
        }


@app.get("/api/rooms/{code}/rounds")
async def api_room_rounds(code: str):
    with manager._lock:
        room = manager.get_room(code)
        hist = copy.deepcopy(room.get("rounds_history", []))
        cur_lb = copy.deepcopy(room.get("leaderboard", []))
        cur_avg = round(sum(float(x.get("score", 0) or 0) for x in cur_lb) / max(1, len(cur_lb)), 1) if cur_lb else 0
        return {
            "success": True,
            "code": room["code"],
            "title": room["title"],
            "current_round": {
                "round_num": len(hist) + 1,
                "run_id": room.get("run_id", ""),
                "game_mode": room.get("game_mode", "CLASSIC"),
                "students_count": len(cur_lb),
                "avg_score": cur_avg,
                "leaderboard": cur_lb,
            },
            "rounds_history": hist,
            "total_rounds": len(hist) + (1 if cur_lb else 0),
        }


@app.get("/api/analytics/all")
async def api_analytics_all(request: Request):
    auth_u = get_auth_user(request)
    if not (auth_u and str(auth_u.get("role") or "teacher").strip().lower() != "student"):
        require_host(request)
    with manager._lock:
        rooms_summary = []
        students_map: Dict[str, dict] = {}
        for rcode, rm in manager.rooms.items():
            hist = rm.get("rounds_history", [])
            cur_lb = rm.get("leaderboard", [])
            all_rounds = list(hist)
            if cur_lb:
                all_rounds.append({
                    "round_num": len(hist) + 1,
                    "run_id": rm.get("run_id", ""),
                    "game_mode": rm.get("game_mode", "CLASSIC"),
                    "ended_at": "กำลังเล่น / ล่าสุด",
                    "leaderboard": cur_lb,
                })
            total_entries = sum(len(rd.get("leaderboard", [])) for rd in all_rounds)
            all_scores = [float(e.get("score", 0) or 0) for rd in all_rounds for e in rd.get("leaderboard", [])]
            rooms_summary.append({
                "code": rcode,
                "title": rm.get("title", f"Room #{rcode}"),
                "game_mode": rm.get("game_mode", "CLASSIC"),
                "status": rm.get("status", "waiting"),
                "rounds_count": len(all_rounds),
                "submissions": total_entries,
                "avg_score": round(sum(all_scores) / max(1, len(all_scores)), 1) if all_scores else 0,
            })
            for rd in all_rounds:
                for e in rd.get("leaderboard", []):
                    sname = str(e.get("name") or e.get("student_name") or "Unknown").strip()
                    skey = sname.lower()
                    rec = students_map.setdefault(skey, {
                        "name": sname,
                        "total_score": 0.0,
                        "best_score": 0.0,
                        "rounds_played": 0,
                        "rooms": set(),
                        "history": [],
                    })
                    sc = float(e.get("score", 0) or 0)
                    rec["total_score"] += sc
                    rec["best_score"] = max(rec["best_score"], sc)
                    rec["rounds_played"] += 1
                    rec["rooms"].add(rcode)
                    rec["history"].append({
                        "room_code": rcode,
                        "room_title": rm.get("title", ""),
                        "round_num": rd.get("round_num", 1),
                        "game_mode": rd.get("game_mode", rm.get("game_mode", "CLASSIC")),
                        "score": sc,
                        "correct": e.get("correct", e.get("correct_count", 0)),
                        "total": e.get("total", e.get("total_questions", 0)),
                        "ended_at": rd.get("ended_at", ""),
                    })
        students_list = []
        for rec in students_map.values():
            students_list.append({
                "name": rec["name"],
                "rooms_count": len(rec["rooms"]),
                "rounds_played": rec["rounds_played"],
                "avg_score": round(rec["total_score"] / max(1, rec["rounds_played"]), 1),
                "best_score": round(rec["best_score"], 1),
                "history": rec["history"][-30:],
            })
        students_list.sort(key=lambda x: (-x["avg_score"], -x["rounds_played"]))
        return {
            "success": True,
            "rooms_count": len(rooms_summary),
            "students_count": len(students_list),
            "rooms": rooms_summary,
            "students": students_list,
        }


@app.post("/api/analytics/student_ai")
async def api_analytics_student_ai(payload: dict, request: Request):
    require_host(request)
    student_name = str(payload.get("student_name") or "").strip()
    if not student_name:
        return {"success": False, "summary": "กรุณาระบุชื่อนักเรียน"}
    all_data = await api_analytics_all(request)
    match = next((s for s in all_data["students"] if s["name"].lower() == student_name.lower()), None)
    if not match:
        return {"success": True, "summary": f"ยังไม่มีประวัติคะแนนของ {student_name} ในระบบ", "recommendations": []}
    hist_txt = "\n".join([
        f"- ห้อง #{h['room_code']} ({h['room_title']}) รอบ {h['round_num']} [{h['game_mode']}]: คะแนน {h['score']}, ถูก {h['correct']}/{h['total']}"
        for h in match["history"][-12:]
    ])
    prompt = (
        f"วิเคราะห์พัฒนาการของนักเรียนชื่อ '{match['name']}' จากทุกห้องและทุกรอบ:\n"
        f"- เล่นไปแล้ว {match['rooms_count']} ห้อง / {match['rounds_played']} รอบ | เฉลี่ย {match['avg_score']} | สูงสุด {match['best_score']}\n"
        f"ประวัติรายรอบ:\n{hist_txt}\n"
        f"ตอบเป็น JSON ภาษาไทยสั้นกระชับ: {{\"summary\": \"สรุปจุดแข็งและพัฒนาการ 2-3 ประโยค\", \"recommendations\": [\"คำแนะนำ 1\", \"คำแนะนำ 2\"]}}"
    )
    ai_raw = await asyncio.to_thread(
        call_flagship_ai,
        prompt,
        "คุณคือครูแนะแนว AI วิเคราะห์ผลเรียนรายบุคคล ตอบเป็น JSON ภาษาไทยเท่านั้น",
        FLAGSHIP_FAST_MODEL,
        0.3,
    )
    parsed = extract_json_from_ai(ai_raw) if ai_raw else None
    if isinstance(parsed, dict) and parsed.get("summary"):
        return {"success": True, "student": match, **parsed}
    return {
        "success": True,
        "student": match,
        "summary": f"{match['name']} เข้าเล่นแล้ว {match['rounds_played']} รอบ ใน {match['rooms_count']} ห้อง คะแนนเฉลี่ย {match['avg_score']} สูงสุด {match['best_score']}",
        "recommendations": ["ฝึกทำข้อสอบซ้ำในโหมดที่ยังมีคะแนนน้อยเพื่อเพิ่มความแม่นยำ"]
    }


@app.get("/api/rooms/{code}/analytics")
async def api_room_analytics(code: str, round_idx: Optional[str] = None):
    with manager._lock:
        room = manager.get_room(code)
        if round_idx and round_idx not in ("current", "all"):
            try:
                rnum = int(round_idx)
                hist = room.get("rounds_history", [])
                if 1 <= rnum <= len(hist):
                    rd = hist[rnum - 1]
                    temp_room = copy.deepcopy(room)
                    temp_room["leaderboard"] = rd.get("leaderboard", [])
                    return {"success": True, "round_num": rnum, **compute_room_analytics(temp_room)}
            except Exception:
                pass
        return {"success": True, "round_num": "current", **compute_room_analytics(room)}


@app.post("/api/rooms/{code}/ai_analytics")
async def api_room_ai_analytics(code: str, request: Request):
    round_idx = None
    try:
        body = await request.json()
        if isinstance(body, dict):
            round_idx = body.get("round_idx")
    except Exception:
        pass
    with manager._lock:
        room = manager.get_room(code)
        target_room = room
        round_label = "รอบปัจจุบัน"
        if round_idx == "all":
            temp_room = copy.deepcopy(room)
            merged_lb = []
            for rd in room.get("rounds_history", []):
                merged_lb.extend(rd.get("leaderboard", []))
            merged_lb.extend(room.get("leaderboard", []))
            temp_room["leaderboard"] = merged_lb
            target_room = temp_room
            round_label = f"รวมทุกรอบ ({len(room.get('rounds_history', [])) + 1} รอบ)"
        elif round_idx and str(round_idx).isdigit():
            rnum = int(round_idx)
            hist = room.get("rounds_history", [])
            if 1 <= rnum <= len(hist):
                temp_room = copy.deepcopy(room)
                temp_room["leaderboard"] = hist[rnum - 1].get("leaderboard", [])
                target_room = temp_room
                round_label = f"รอบที่ {rnum}"
        analytics = compute_room_analytics(target_room)
        analytics["title"] = f"{analytics['title']} [{round_label}]"
    if analytics["submitted_count"] == 0:
        return {
            "success": True,
            "summary": "ยังไม่มีผู้เล่นส่งคำตอบเข้ามาในห้องนี้ เมื่อนักเรียนส่งคำตอบแล้ว AI จะวิเคราะห์จุดอ่อน รายข้อ และจำนวนครั้งที่ตอบผิดให้อัตโนมัติ",
            "weak_topics": [],
            "mistake_patterns": [],
            "recommendations": ["สั่งเริ่มเกมและรอให้นักเรียนทำข้อสอบอย่างน้อย 1 คน"]
        }

    hard_lines = "\n".join([
        f"- ข้อ {q['number']}: '{q['question']}' | คะแนนเฉลี่ย {q['avg_credit_pct']}% | ตอบผิดรวม {q['total_wrong_tries']} ครั้ง"
        for q in analytics["hardest_questions"]
    ])
    prompt = (
        f"วิเคราะห์ผลสอบทั้งห้อง '{analytics['title']}' (รหัส #{analytics['code']}):\n"
        f"- ผู้เข้าสอบส่งคะแนน: {analytics['submitted_count']}/{analytics['participants']} คน\n"
        f"- ความแม่นยำเฉลี่ยทั้งห้อง: {analytics['avg_accuracy_pct']}%\n"
        f"- จำนวนครั้งที่ตอบผิดรวมทั้งห้อง: {analytics['total_wrong_attempts']} ครั้ง (เฉลี่ย {analytics['avg_wrong_per_student']} ครั้ง/คน)\n"
        f"- ข้อที่ยากที่สุด/ผิดบ่อยที่สุด:\n{hard_lines}\n"
        f"ช่วยสรุปเป็น JSON ภาษาไทยสั้นกระชับและมีประโยชน์ต่อครูผู้สอน:\n"
        f"{{\"summary\": \"ภาพรวมทั้งห้อง 2-3 ประโยค\", \"weak_topics\": [\"หัวข้อที่ควรทบทวน...\"], \"mistake_patterns\": [\"รูปแบบความผิดพลาดที่พบบ่อย...\"], \"recommendations\": [\"คำแนะนำการสอน...\"]}}"
    )
    ai_raw = await asyncio.to_thread(
        call_flagship_ai,
        prompt,
        "คุณคือผู้เชี่ยวชาญด้านการวิเคราะห์ผลการศึกษา (Education Analytics AI) ตอบกลับเป็น JSON ภาษาไทยเท่านั้น",
        FLAGSHIP_FAST_MODEL,
        0.3,
        900,
        28
    )
    parsed = extract_json_from_ai(ai_raw) if ai_raw else None
    if isinstance(parsed, dict) and parsed.get("summary"):
        return {
            "success": True,
            "summary": str(parsed.get("summary")),
            "weak_topics": parsed.get("weak_topics") or [],
            "mistake_patterns": parsed.get("mistake_patterns") or [],
            "recommendations": parsed.get("recommendations") or []
        }
    return {
        "success": True,
        "summary": (
            f"ห้อง #{analytics['code']} มีผู้ส่งคะแนน {analytics['submitted_count']} คน "
            f"ความแม่นยำเฉลี่ย {analytics['avg_accuracy_pct']}% และตอบผิดรวม {analytics['total_wrong_attempts']} ครั้ง"
        ),
        "weak_topics": [f"ข้อ {q['number']}: {q['question'][:50]}" for q in analytics["hardest_questions"]],
        "mistake_patterns": [f"ข้อ {q['number']} มีผู้ตอบผิดสะสม {q['total_wrong_tries']} ครั้ง" for q in analytics["hardest_questions"] if q["total_wrong_tries"] > 0],
        "recommendations": ["ทบทวนข้อที่มีเปอร์เซ็นต์ความแม่นยำต่ำกว่า 70% เพิ่มเติมในชั้นเรียน"]
    }


@app.get("/api/rooms/{code}/export/csv")
async def api_room_export_csv(code: str, include_rank: Optional[int] = None):
    return _do_export_csv(code, include_rank=include_rank)


@app.get("/api/rooms/{code}/export/detailed_csv")
async def api_room_export_detailed_csv(code: str, include_rank: Optional[int] = None):
    return _do_export_detailed_csv(code, include_rank=include_rank)


@app.get("/api/rooms/{code}/export/json")
async def api_room_export_json(code: str, request: Request, include_rank: Optional[int] = None):
    room = manager.get_room(code)
    return _do_export_json(code, include_keys=is_authorized_host(request, room), include_rank=include_rank)


# --- GEO-IP AUTO LANGUAGE ENDPOINT (TH <-> EN) ---
_GEO_IP_CACHE: Dict[str, Tuple[str, float]] = {}
_GEO_IP_TTL_SECONDS = 3600.0


def _is_public_ip(ip_str: str) -> bool:
    try:
        import ipaddress
        ip_obj = ipaddress.ip_address(ip_str.strip())
        return not (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except Exception:
        return False


def _extract_client_ip(request: Request) -> str:
    xff = (request.headers.get("x-forwarded-for") or "").strip()
    if xff:
        for part in xff.split(","):
            cand = part.strip()
            if cand and _is_public_ip(cand):
                return cand
        first = xff.split(",")[0].strip()
        if first:
            return first
    for hdr in ("cf-connecting-ip", "x-real-ip", "true-client-ip"):
        val = (request.headers.get(hdr) or "").strip()
        if val:
            return val
    return (request.client.host if request.client else "") or ""


async def _lookup_country_by_ip(ip_str: str) -> Tuple[Optional[str], str]:
    now = time.time()
    cached = _GEO_IP_CACHE.get(ip_str)
    if cached and (now - cached[1]) < _GEO_IP_TTL_SECONDS:
        return cached[0], "cache"
    if len(_GEO_IP_CACHE) > 2000:
        _GEO_IP_CACHE.clear()
    try:
        import httpx
        async with httpx.AsyncClient(timeout=3.0, follow_redirects=True) as client:
            try:
                r = await client.get(f"http://ip-api.com/json/{ip_str}?fields=status,countryCode")
                if r.status_code == 200:
                    data = r.json()
                    cc = str(data.get("countryCode") or "").strip().upper()
                    if data.get("status") == "success" and len(cc) == 2 and cc.isalpha():
                        _GEO_IP_CACHE[ip_str] = (cc, now)
                        return cc, "ip-api"
            except Exception:
                pass
            try:
                r2 = await client.get(f"https://api.country.is/{ip_str}")
                if r2.status_code == 200:
                    data2 = r2.json()
                    cc2 = str(data2.get("country") or "").strip().upper()
                    if len(cc2) == 2 and cc2.isalpha():
                        _GEO_IP_CACHE[ip_str] = (cc2, now)
                        return cc2, "country.is"
            except Exception:
                pass
            try:
                r3 = await client.get(f"https://ipwho.is/{ip_str}")
                if r3.status_code == 200:
                    data3 = r3.json()
                    cc3 = str(data3.get("country_code") or "").strip().upper()
                    if data3.get("success") is not False and len(cc3) == 2 and cc3.isalpha():
                        _GEO_IP_CACHE[ip_str] = (cc3, now)
                        return cc3, "ipwho.is"
            except Exception:
                pass
    except Exception:
        pass
    return None, "lookup_failed"


@app.get("/api/geo/lang")
async def api_geo_lang(request: Request, force_country: Optional[str] = None):
    cc: Optional[str] = None
    source = "default"

    if force_country:
        fc = force_country.strip().upper()
        if len(fc) == 2 and fc.isalpha():
            cc = fc
            source = "force_country"

    if not cc:
        for hdr in ("cf-ipcountry", "x-vercel-ip-country", "cloudfront-viewer-country", "x-country-code"):
            hv = (request.headers.get(hdr) or "").strip().upper()
            if len(hv) == 2 and hv.isalpha() and hv not in ("XX", "T1"):
                cc = hv
                source = hdr
                break

    if not cc:
        client_ip = _extract_client_ip(request)
        if client_ip and _is_public_ip(client_ip):
            cc, source = await _lookup_country_by_ip(client_ip)

    if not cc:
        accept_lang = (request.headers.get("accept-language") or "").lower()
        first_lang = accept_lang.split(",")[0].strip() if accept_lang else ""
        if first_lang.startswith("th"):
            cc = "TH"
            source = "accept-language"
        elif first_lang.startswith("en"):
            cc = "US"
            source = "accept-language"
        else:
            cc = "TH"
            source = "default"

    lang = "th" if cc == "TH" else "en"
    return JSONResponse(
        content={"success": True, "country": cc, "lang": lang, "source": source},
        headers={"Cache-Control": "no-store, max-age=0"},
    )


# --- LEGACY COMPATIBILITY ENDPOINTS (SUPPORT OPTIONAL ?code=XXXXXX) ---

@app.get("/status")
async def get_status(code: Optional[str] = None):
    with manager._lock:
        room = manager.get_room(code)
        return {
            "code": room["code"],
            "title": room["title"],
            "status": room["status"],
            "students_count": len(room["leaderboard"]),
            "players_count": len(room["players"]),
            "ai_engine": "Temple Wisdom Core",
            "has_vision": False,
            "supabase_connected": bool(_SUPABASE_URL and _SUPABASE_KEY),
            "has_tools": True,
            "game_mode": room["game_mode"],
            "boss_hp": room["boss_hp"],
            "boss_max_hp": room["boss_max_hp"],
            "mountain_target_altitude": room["mountain_target_altitude"],
            "default_time_per_question": room["config"].get("default_time_per_question", 20),
            "total_game_time_seconds": room["config"].get("total_game_time_seconds", 300),
            "censor_names_enabled": room["config"].get("censor_names_enabled", True),
            "modes_available": [
                "CLASSIC",
                "BLOOKET_GOLD_QUEST",
                "BLOOKET_CRYPTO_HACK",
                "BLOOKET_TOWER_DEFENSE",
                "BLOOKET_CAFE",
                "BLOOKET_FACTORY",
                "BLOOKET_MONSTER_BRAWL",
                "BLOOKET_RACING",
                "BLOOKET_DECEPTIVE_DINOS",
                "BLOOKET_CRAZY_KINGDOM",
                "BLOOKET_TOWER_OF_DOOM",
                "BLOOKET_BATTLE_ROYALE",
                "BLOOKET_PIRATE_VOYAGE",
                "BLOOKET_CYBER_HEIST",
                "BLOOKET_CANDY_QUEST",
                "BLOOKET_NEBULA_RUSH",
                "BLOOKET_SPACE_TYCOON",
                "BLOOKET_DRAGON_FORGE",
                "BLOOKET_NINJA_ARENA",
                "BLOOKET_TREASURE_DIVE",
                "BLOOKET_CUSTOM_BUILDER",
                "KAHOOT_SPEED_RUSH",
                "KAHOOT_TEAM_MODE",
                "KAHOOT_TREASURE_TROVE",
                "KAHOOT_TALLEST_TOWER",
                "KAHOOT_COLOR_KINGDOM",
                "KAHOOT_CHILL_ART",
                "KAHOOT_SUBMARINE_SQUAD",
                "KAHOOT_ROBOT_RUN",
                "QUIZIZZ_MASTERY",
                "QUIZWHIZZER_BOARD",
                "SPORCLE_BLITZ",
                "PIXEL_PAINTER",
                "SPACE_INVADERS",
                "CASTLE_SIEGE",
                "RELAY_RACE",
                "ESCAPE_ROOM",
                "COIN_RUN",
                "SPIN_WHEEL",
                "LAST_STANDING",
                "GIMKIT_TYCOON",
                "TOWER_CLIMB",
                "PLATFORMER_JUMP",
                "FISHING_FRENZY",
                "AMONG_US_IMPOSTOR",
                "MOUNTAIN_CLIMB",
                "TEMPLE_BOSS_RAID",
                "SURVIVAL_HEARTS",
                "EASY_EXPLORER",
                "SNAKE_ARENA",
                "QUIZ_BINGO",
                "JEOPARDY_BOARD",
                "MEMORY_FLIP",
                "METEOR_DODGE",
                "GUILD_RAID",
                "CAPTURE_THE_FLAG",
                "TUG_OF_WAR",
                "BOMB_DEFUSAL",
                "DUEL_1V1",
                "ZORBLITZ",
                "PIRATE_POOL",
                "PLUSHIE_PANIC",
                "SNAKE_ESCAPE",
                "STUDY_MASTERY",
                "GIFT_WORKSHOP",
                "CANDY_QUEST",
                "GIMKIT_DONT_LOOK_DOWN",
                "GIMKIT_FISHTOPIA",
                "GIMKIT_SNOWBRAWL",
                "GIMKIT_CAPTURE_FLAG",
                "GIMKIT_ONE_WAY_OUT",
                "GIMKIT_BLASTBALL",
                "GIMKIT_FARMCHAIN",
                "GIMKIT_TAG_DOMINATION",
                "QUIZLET_LIVE_RELAY",
                "BAAMBOOZLE_BOARD",
                "WORDWALL_WHACK_MOLE",
                "WORDWALL_MAZE_CHASE",
                "WORDWALL_BALLOON_POP",
                "KAHOOT_COLOR_KINGDOMS",
                "WAYGROUND_CLASSIC",
                "WAYGROUND_MASTERY_PEAK",
                "WAYGROUND_TEAM_BATTLE",
                "WAYGROUND_TEST_MODE",
                "WAYGROUND_PAPER_MODE",
                "KAHOOT_LOST_PYRAMID",
                "KAHOOT_TREASURE_ISLAND",
                "KAHOOT_QUIZ_BRAWL",
                "BLOOKET_MONSTER_BRAWL",
                "BLOOKET_CRAZY_KINGDOM"
            ]
        }

@app.get("/api/analytics/export_doc")
async def api_analytics_export_doc(code: Optional[str] = None, with_ai: bool = True):
    """Export room & student analytics + Gemini 3.8 Flash AI summary as a Google Docs compatible .doc file."""
    with manager._lock:
        room = manager.get_room(code)
        title = str(room.get("title") or "TempleQuiz Pro Report")
        rcode = str(room.get("code") or "-")
        mode = str(room.get("game_mode") or "CLASSIC")
        lb = list(room.get("leaderboard") or [])
        q_count = len(room.get("questions") or [])

    lb_sorted = sorted(lb, key=lambda x: (-int(x.get("score", 0)), float(x.get("time_used", 9999))))
    avg_score = round(sum(int(x.get("score", 0)) for x in lb_sorted) / len(lb_sorted), 1) if lb_sorted else 0
    top_name = lb_sorted[0].get("name", "-") if lb_sorted else "-"

    ai_summary_html = "<p>ยังไม่มีข้อมูลผู้เล่นเพียงพอสำหรับการวิเคราะห์ AI</p>"
    if with_ai and lb_sorted:
        top_lines = "\n".join(
            f"- {r.get('name','-')} (ID: {r.get('student_id','-')}): {r.get('score',0)} คะแนน, ถูก {r.get('correct_count',0)}/{q_count}"
            for r in lb_sorted[:25]
        )
        prompt = (
            f"สรุปผลการสอบห้อง '{title}' (โหมด {mode}, ผู้เข้าสอบ {len(lb_sorted)} คน, ค่าเฉลี่ย {avg_score} คะแนน):\n"
            f"{top_lines}\n\n"
            "ช่วยสรุปเป็นภาษาไทยสั้น กระชับ 3 หัวข้อ: 1) ภาพรวมของห้อง 2) จุดเด่น/นักเรียนที่ทำได้ดี 3) คำแนะนำสำหรับครูเพื่อพัฒนาต่อ"
        )
        ai_txt = await asyncio.to_thread(
            call_flagship_ai,
            prompt,
            "คุณคือครูแนะแนว AI วิเคราะห์ผลสอบภาษาไทยอย่างกระชับ ชัดเจน และนำไปใช้สอนต่อได้จริง",
            FLAGSHIP_FAST_MODEL,
            0.3,
            700,
            15,
        )
        if ai_txt:
            safe_ai = (
                ai_txt.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\n", "<br>")
            )
            ai_summary_html = f"<div style='background:#eef2ff;border-left:4px solid #4f46e5;padding:12px 16px;border-radius:6px;line-height:1.6;'>{safe_ai}</div>"

    def _e(v: Any) -> str:
        return str(v if v is not None else "-").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    rows_html = "".join(
        f"<tr><td style='text-align:center;'>{i}</td><td>{_e(r.get('name'))}</td>"
        f"<td style='text-align:center;'>{_e(r.get('student_id','-'))}</td>"
        f"<td style='text-align:right;font-weight:bold;'>{int(r.get('score',0)):,}</td>"
        f"<td style='text-align:center;'>{r.get('correct_count',0)}/{q_count}</td></tr>"
        for i, r in enumerate(lb_sorted, 1)
    ) or "<tr><td colspan='5' style='text-align:center;color:#64748b;'>ยังไม่มีคะแนนนักเรียนในห้องนี้</td></tr>"

    doc_html = f"""<html xmlns:o='urn:schemas-microsoft-com:office:office' xmlns:w='urn:schemas-microsoft-com:office:word' xmlns='http://www.w3.org/TR/REC-html40'>
<head><meta charset='utf-8'><title>TempleQuiz AI Analytics - {_e(title)}</title>
<style>
  body {{ font-family: 'Sarabun', 'TH Sarabun New', 'Prompt', sans-serif; color: #1e293b; padding: 24px; }}
  h1 {{ color: #312e81; margin-bottom: 4px; }}
  h2 {{ color: #4338ca; border-bottom: 2px solid #e0e7ff; padding-bottom: 4px; margin-top: 20px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 10px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 8px 10px; font-size: 14px; }}
  th {{ background: #4f46e5; color: #ffffff; }}
  tr:nth-child(even) {{ background: #f8fafc; }}
</style></head>
<body>
  <h1>📊 รายงานผลการสอบและ AI วิเคราะห์ — {_e(title)}</h1>
  <p><b>รหัสห้อง:</b> {_e(rcode)} &nbsp;|&nbsp; <b>โหมด:</b> {_e(mode)} &nbsp;|&nbsp; <b>ผู้เข้าสอบ:</b> {len(lb_sorted)} คน &nbsp;|&nbsp; <b>คะแนนเฉลี่ย:</b> {avg_score} &nbsp;|&nbsp; <b>อันดับ 1:</b> {_e(top_name)} &nbsp;|&nbsp; <b>AI Model:</b> {_e(FLAGSHIP_FAST_MODEL)}</p>
  <h2>🤖 บทวิเคราะห์จาก AI ({_e(FLAGSHIP_FAST_MODEL)})</h2>
  {ai_summary_html}
  <h2>🏆 ตารางคะแนนนักเรียน</h2>
  <table>
    <thead><tr><th>อันดับ</th><th>ชื่อนักเรียน</th><th>รหัสนักเรียน</th><th>คะแนน</th><th>ตอบถูก</th></tr></thead>
    <tbody>{rows_html}</tbody>
  </table>
</body></html>"""

    filename = f"TempleQuiz_AI_Analytics_{rcode}.doc"
    return Response(
        content=doc_html.encode("utf-8"),
        media_type="application/msword; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.post("/api/room/{code}/arcade/bonus_action")
async def api_room_bonus_action(code: str, payload: dict):
    mode = str(payload.get("mode") or "BLOOKET_PIRATE_VOYAGE").upper().strip()
    player_key = str(payload.get("player_key") or "anon")[:64]
    student_name = str(payload.get("student_name") or "ผู้เล่น")[:40]
    action = str(payload.get("action") or "collect").lower().strip()
    table = {
        "BLOOKET_PIRATE_VOYAGE": ("🏴‍☠️", "เหรียญโจรสลัด", [(350, "เจอหีบเหรียญทอง +350!"), (600, "ยิงปืนใหญ่จมเรือศัตรู +600!"), (900, "พบเกาะสมบัติลับ +900!"), (200, "แล่นเรือฝ่าพายุ +200!")]),
        "BLOOKET_CYBER_HEIST": ("💻", "Data Shards", [(400, "แฮก Firewall ชั้น 1 สำเร็จ +400!"), (750, "เจาะเซิร์ฟเวอร์หลักได้ +750!"), (1000, "โอเวอร์คล็อกควอนตัม +1,000!"), (250, "ดักจับแพ็กเก็ตลับ +250!")]),
        "BLOOKET_CANDY_QUEST": ("🍬", "ลูกกวาด", [(300, "เก็บลูกกวาดรุ้ง +300!"), (550, "Sugar Rush x2! +550!"), (850, "เจอโหลลูกกวาดทองคำ +850!"), (200, "เค้กโบนัส +200!")]),
        "BLOOKET_NEBULA_RUSH": ("🌌", "Stardust", [(450, "วาร์ปผ่านเนบิวลา +450!"), (800, "เก็บผลึกดาวหาง +800!"), (1200, "ซูเปอร์โนวาโบนัส +1,200!"), (300, "เก็บฝุ่นดาว +300!")]),
        "BLOOKET_SPACE_TYCOON": ("🚀", "Galactic Credits", [(500, "สร้างสถานีอวกาศ +500!"), (900, "ขุดเหมืองดาวเคราะห์น้อย +900!"), (1300, "Hyperdrive Bonus +1,300!")]),
        "BLOOKET_DRAGON_FORGE": ("🔥", "Dragon Scales", [(400, "ตีดาบมังกรสำเร็จ +400!"), (850, "ปลุกมังกรทอง +850!"), (1100, "เพลิงนิรันดร์ +1,100!")]),
        "BLOOKET_NINJA_ARENA": ("🥷", "Shuriken Pts", [(350, "ปาดาวกระจายเข้าเป้า +350!"), (700, "วิชานินจาเงา +700!"), (1050, "สปีดแสง +1,050!")]),
        "BLOOKET_TREASURE_DIVE": ("🤿", "Pearls", [(300, "เก็บไข่มุกยักษ์ +300!"), (650, "ค้นพบเรือจม +650!"), (950, "สมบัติแอตแลนติส +950!")]),
        "BLOOKET_CUSTOM_BUILDER": ("🛠️", "Custom Points", [(400, "โบนัสโหมดกำหนดเอง +400!"), (750, "คอมโบพิเศษ +750!"), (1000, "แจ็กพอตโหมดของคุณ +1,000!")]),
        "ZORBLITZ": ("👽", "Zorb Energy", [(350, "ชาร์จพลัง Zorb +350!"), (700, "ยิงลำแสงเอเลี่ยน +700!"), (1100, "ซูเปอร์ซอร์บบลิตซ์ +1,100!")]),
        "PIRATE_POOL": ("🎱", "Pool Doubloons", [(300, "แทงลงหลุมสมบัติ +300!"), (650, "คอมโบลูกทองคำ +650!"), (950, "แจ็กพอตโต๊ะโจรสลัด +950!")]),
        "PLUSHIE_PANIC": ("🧸", "Plushies", [(300, "คีบตุ๊กตาแรร์ได้ +300!"), (600, "ตุ๊กตาทองคำ +600!"), (900, "พายุตุ๊กตา +900!")]),
        "SNAKE_ESCAPE": ("🐍", "Escape Steps", [(350, "หลบงูยักษ์สำเร็จ +350!"), (700, "ทางลัดลับ +700!"), (1000, "หนีพ้นเขาวงกต +1,000!")]),
        "STUDY_MASTERY": ("📘", "Mastery XP", [(250, "จำแม่น +250 XP!"), (500, "Mastery Streak +500 XP!"), (800, "เซียนวิชานี้ +800 XP!")]),
        "GIFT_WORKSHOP": ("🎁", "Toys Wrapped", [(350, "ห่อของขวัญสำเร็จ +350!"), (700, "โบนัสซานต้า +700!"), (1050, "กล่องทองคำ +1,050!")]),
        "CANDY_QUEST": ("🍭", "Candy Bag", [(300, "เก็บลูกอม +300!"), (650, "แลกถุงลูกอมยักษ์ +650!"), (950, "Sugar Jackpot +950!")]),
        "GIMKIT_DONT_LOOK_DOWN": ("🧗", "Summit Height", [(400, "กระโดดขึ้นแพลตฟอร์ม +400m!"), (800, "ถึงจุดเช็กพอยต์ +800m!"), (1200, "พิชิตยอดเมฆ +1,200m!")]),
        "GIMKIT_FISHTOPIA": ("🎣", "Fish Cash", [(350, "ตกปลาเรืองแสง +350!"), (750, "ปลามังกรทอง +750!"), (1150, "ปลาในตำนาน +1,150!")]),
        "GIMKIT_SNOWBRAWL": ("⛄", "Snowballs", [(300, "ปาหิมะโดนเต็มๆ +300!"), (650, "สโนว์บอลยักษ์ +650!"), (1000, "พายุหิมะ +1,000!")]),
        "GIMKIT_CAPTURE_FLAG": ("🚩", "Team Flags", [(400, "ชิงธงฝั่งตรงข้าม +400!"), (800, "ส่งธงเข้าฐานสำเร็จ +800!"), (1100, "ป้องกันฐานสุดยอด +1,100!")]),
        "GIMKIT_ONE_WAY_OUT": ("🚪", "Escape Fuel", [(350, "ซ่อมประตูยาน +350!"), (750, "เติมเชื้อเพลิงหลบหนี +750!"), (1100, "ยานออกตัวสำเร็จ +1,100!")]),
        "GIMKIT_BLASTBALL": ("⚽", "Goals", [(400, "ยิงประตูสุดสวย +400!"), (800, "ซูเปอร์คิกเข้าสามเหลี่ยม +800!"), (1150, "แฮตทริก +1,150!")]),
        "GIMKIT_FARMCHAIN": ("🌾", "Farm Cash", [(300, "เก็บเกี่ยวพืชทอง +300!"), (650, "ขยายฟาร์มสำเร็จ +650!"), (950, "ผลผลิตพุ่ง x3 +950!")]),
        "GIMKIT_TAG_DOMINATION": ("🏷️", "Zone Control", [(350, "ยึดโซนกลางสำเร็จ +350!"), (700, "แท็กคู่แข่งได้ +700!"), (1050, "ครองสนามทั้งทีม +1,050!")]),
        "QUIZLET_LIVE_RELAY": ("🤝", "Relay Streak", [(350, "ส่งไม้ต่อทีมเป๊ะ +350!"), (700, "คอมโบทีม 5 ข้อติด +700!"), (1050, "ทีมไร้พ่าย +1,050!")]),
        "BAAMBOOZLE_BOARD": ("🎲", "Board Points", [(300, "เปิดแผ่นป้ายโบนัส +300!"), (700, "การ์ดสลับคะแนน +700!"), (1000, "การ์ดคูณสอง x2 +1,000!")]),
        "WORDWALL_WHACK_MOLE": ("🔨", "Moles Whacked", [(300, "ทุบตัวตุ่นคำตอบถูก +300!"), (650, "คอมโบทุบไว +650!"), (950, "ตุ่นทองคำ +950!")]),
        "WORDWALL_MAZE_CHASE": ("🧭", "Maze Zones", [(350, "วิ่งเข้าโซนคำตอบถูก +350!"), (700, "หลบมอนสเตอร์ได้ +700!"), (1000, "ผ่านด่านเขาวงกต +1,000!")]),
        "WORDWALL_BALLOON_POP": ("🎈", "Balloons Popped", [(300, "เจาะลูกโป่งคำตอบถูก +300!"), (600, "ลูกโป่งสายรุ้ง +600!"), (900, "ป๊อปคอมโบ +900!")]),
        "KAHOOT_COLOR_KINGDOMS": ("🏰", "Kingdom Tiles", [(350, "ยึดพื้นที่อาณาจักร +350!"), (750, "ขยายปราสาททีม +750!"), (1100, "ครองแผนที่สี +1,100!")]),
        "WAYGROUND_CLASSIC": ("⚡", "Wayground Pts", [(350, "เปิด Power-up x2 +350!"), (700, "คอมโบ Wayground +700!"), (1050, "Streaks สูงสุด +1,050!")]),
        "WAYGROUND_MASTERY_PEAK": ("⛰️", "Peak Altitude", [(400, "ปีนยอดเขา Mastery +400m!"), (800, "ผ่านด่านผู้พิทักษ์ +800m!"), (1200, "พิชิตยอด Mastery Peak +1,200m!")]),
        "WAYGROUND_TEAM_BATTLE": ("🛡️", "Team Power", [(350, "เสริมพลังทีม +350!"), (750, "โบนัสทั้งทีม +750!"), (1100, "ทีมครองแชมป์ +1,100!")]),
        "WAYGROUND_TEST_MODE": ("📝", "Exam Score", [(300, "ตอบแม่นยำ +300!"), (600, "คะแนนเต็มช่วง +600!"), (900, "เกรด A+ +900!")]),
        "WAYGROUND_PAPER_MODE": ("📄", "Quick Scan", [(300, "สแกนคำตอบไว +300!"), (600, "ตอบถูกทั้งห้อง +600!"), (900, "โบนัสสปีด +900!")]),
        "KAHOOT_LOST_PYRAMID": ("🔺", "Pyramid Relics", [(350, "ขุดเจอวัตถุโบราณ +350!"), (750, "เปิดห้องลับพีระมิด +750!"), (1100, "สมบัติฟาโรห์ +1,100!")]),
        "KAHOOT_TREASURE_ISLAND": ("🏝️", "Island Gems", [(350, "เก็บอัญมณีเกาะ +350!"), (700, "เปิดหีบโจรสลัด +700!"), (1050, "ขุมทรัพย์ทองคำ +1,050!")]),
        "KAHOOT_QUIZ_BRAWL": ("🥊", "Brawl KO", [(400, "โจมตีคริติคอล +400!"), (800, "คอมโบหมัดรัว +800!"), (1150, "แชมป์สังเวียน +1,150!")]),
        "BLOOKET_MONSTER_BRAWL": ("👾", "Monster XP", [(400, "ปราบบอสมอนสเตอร์ +400!"), (800, "อัปเกรดสกิลเลเวลอัพ +800!"), (1200, "ล้มฝูงมอนสเตอร์ +1,200!")]),
        "BLOOKET_CRAZY_KINGDOM": ("👑", "Kingdom Gold", [(350, "บริหารอาณาจักรเยี่ยม +350!"), (750, "เก็บภาษีทองคำ +750!"), (1100, "อาณาจักรรุ่งเรือง +1,100!")]),
    }
    icon, unit, rewards = table.get(mode, table["BLOOKET_PIRATE_VOYAGE"])
    pts, msg = random.choice(rewards)
    with manager._lock:
        room = manager.get_room(code)
        arc = room.setdefault("arcade_state", {}).setdefault("bonus_modes", {})
        st = arc.setdefault(player_key, {"score": 0, "streak": 0, "mode": mode})
        st["score"] = int(st.get("score", 0)) + pts
        st["streak"] = int(st.get("streak", 0)) + 1
        st["mode"] = mode
        manager.mark_dirty()
    return {
        "success": True,
        "mode": mode,
        "action": action,
        "icon": icon,
        "unit": unit,
        "points_gained": pts,
        "total_score": st["score"],
        "streak": st["streak"],
        "message": f"{icon} {student_name}: {msg}",
    }


# --- LIVE ROOM CHAT & HOMEWORK ASSIGNMENT ENDPOINTS ---

@app.get("/api/rooms/{code}/chat")
async def get_room_chat(code: str):
    room = manager.get_room(code)
    msgs = room.get("chat_messages", [])
    return {"success": True, "messages": msgs[-80:]}


@app.post("/api/rooms/{code}/chat")
async def post_room_chat(code: str, payload: dict, request: Request):
    client_ip = request.client.host if request.client else "unknown"
    check_rate_limit("room_chat", client_ip, 30, 60)
    raw_msg = str(payload.get("text") or "").strip()[:300]
    if not raw_msg:
        raise HTTPException(status_code=400, detail="ข้อความว่างเปล่า")
    try:
        _, clean_msg = await asyncio.wait_for(asyncio.to_thread(ai_check_and_censor, raw_msg, False), timeout=1.5)
    except Exception:
        clean_msg = censor_profanity(raw_msg) if "censor_profanity" in globals() else raw_msg
    sender_raw = str(payload.get("sender") or "Player").strip()[:32] or "Player"
    try:
        _, sender = await asyncio.wait_for(asyncio.to_thread(ai_check_and_censor, sender_raw, True), timeout=1.5)
    except Exception:
        sender = sanitize_nickname(sender_raw)
    avatar_emoji = str(payload.get("avatar_emoji") or "🦊")[:8]
    entry = {
        "id": uuid.uuid4().hex[:8],
        "sender": sender,
        "avatar_emoji": avatar_emoji,
        "text": html.escape(clean_msg),
        "time": time.strftime("%H:%M"),
    }
    with manager._lock:
        room = manager.get_room(code)
        lst = room.setdefault("chat_messages", [])
        lst.append(entry)
        if len(lst) > 100:
            room["chat_messages"] = lst[-80:]
        manager.mark_dirty()
    return {"success": True, "message": entry}


@app.post("/api/ai/moderate")
async def api_ai_moderate(payload: dict):
    text = str(payload.get("text") or "").strip()[:500]
    is_name = bool(payload.get("is_name", False))
    if not text:
        return {"success": True, "is_bad": False, "cleaned": ""}
    is_bad, cleaned = ai_check_and_censor(text, is_name=is_name)
    return {"success": True, "is_bad": is_bad, "cleaned": cleaned, "model": FLAGSHIP_FAST_MODEL}


@app.post("/api/rooms/{code}/homework_assign")
async def assign_room_homework(code: str, payload: dict, request: Request):
    with manager._lock:
        room = manager.get_room(code)
        require_host(request, room)
        room["homework_enabled"] = True
        room["homework_title"] = str(payload.get("title") or room.get("title") or "การบ้าน TempleQuiz").strip()[:100]
        room["homework_due"] = str(payload.get("due_date") or "").strip()[:40]
        room["homework_goal_pts"] = max(10, int(payload.get("goal_pts") or 100))
        room["status"] = "started"
        manager.mark_dirty()
    return {
        "success": True,
        "code": code,
        "homework_title": room["homework_title"],
        "homework_due": room["homework_due"],
        "homework_goal_pts": room["homework_goal_pts"],
    }


@app.post("/start")
async def start_quiz(request: Request, code: Optional[str] = None):
    room = manager.get_room(code)
    require_host(request, room)
    return _do_start_room(code)

@app.post("/reset")
async def reset_quiz(request: Request, code: Optional[str] = None):
    room = manager.get_room(code)
    require_host(request, room)
    return _do_reset_room(code)

@app.post("/submit")
async def submit_score(data: ScoreSubmission, request: Request, code: Optional[str] = None):
    auth_user = get_optional_user(request)
    result = manager.record_score(data, code=code, auth_user=auth_user)
    logger.info(f"Score submitted [{result['room_code']}]: {data.name} ({data.student_id}) Score={result['score']}")
    return result

@app.post("/update")
async def update_score(data: ScoreSubmission, request: Request, code: Optional[str] = None):
    return await submit_score(data, request=request, code=code)

@app.get("/leaderboard")
async def get_leaderboard(code: Optional[str] = None):
    return _do_get_leaderboard(code)

@app.get("/questions")
async def get_questions(request: Request, code: Optional[str] = None):
    with manager._lock:
        room = manager.get_room(code)
        include_keys = is_authorized_host(request, room)
        q_out = room["questions"] if include_keys else [sanitize_question_for_student(q) for q in room["questions"]]
        return {
            "code": room["code"],
            "questions": q_out,
            "total": len(q_out),
            "game_mode": room["game_mode"]
        }

@app.post("/set_questions")
async def set_questions(payload: dict, request: Request, code: Optional[str] = None):
    target_code = code or payload.get("code")
    room = manager.get_room(target_code)
    require_host(request, room)
    new_questions = payload.get("questions")
    if isinstance(new_questions, list) and new_questions:
        return _do_set_questions(new_questions, code=target_code)
    return {"success": False, "message": "Invalid questions payload"}

@app.get("/config")
async def get_config(request: Request, code: Optional[str] = None):
    with manager._lock:
        room = manager.get_room(code)
        include_keys = is_authorized_host(request, room)
        q_out = room["questions"] if include_keys else [sanitize_question_for_student(q) for q in room["questions"]]
        return {
            "code": room["code"],
            "title": room["title"],
            **room["config"],
            "game_mode": room["game_mode"],
            "boss_hp": room["boss_hp"],
            "boss_max_hp": room["boss_max_hp"],
            "questions": q_out
        }

@app.post("/config")
async def update_config(payload: dict, request: Request, code: Optional[str] = None):
    target_code = code or payload.get("code")
    room = manager.get_room(target_code)
    require_host(request, room)
    cfg = manager.apply_config(room, payload)
    logger.info(f"Custom configuration updated for room #{room['code']} (mode={room['game_mode']})")
    return {"success": True, "code": room["code"], "message": "Config successfully updated", "config": cfg}

@app.get("/api/blooks")
async def get_blooks(request: Request, code: Optional[str] = None):
    room = manager.get_room(code)
    banned = set(room["config"].get("banned_blooks", []))
    user = get_optional_user(request)
    unlocked_set = set(user["unlocked_blooks"]) if user else set(FREE_BLOOK_IDS)
    roster_with_status = [
        {**b, "banned": b["id"] in banned, "unlocked": b["id"] in unlocked_set}
        for b in BLOOK_CATALOG
    ]
    return {"blooks": roster_with_status, "banned_blooks": list(banned), "code": room["code"]}

@app.post("/api/blooks/ban")
async def toggle_ban_blook(payload: dict, request: Request, code: Optional[str] = None):
    target_code = code or payload.get("code")
    room = manager.get_room(target_code)
    require_host(request, room)
    blook_id = payload.get("blook_id")
    banned = payload.get("banned", True)
    if not blook_id:
        raise HTTPException(status_code=400, detail="Missing blook_id")
    with manager._lock:
        room = manager.get_room(target_code)
        current_banned = set(room["config"].get("banned_blooks", []))
        if banned:
            current_banned.add(blook_id)
        else:
            current_banned.discard(blook_id)
        room["config"]["banned_blooks"] = list(current_banned)
        manager.save_rooms()
        return {"success": True, "code": room["code"], "banned_blooks": room["config"]["banned_blooks"]}

@app.post("/mountain/climb")
async def mountain_climb(payload: dict, code: Optional[str] = None):
    return _do_mountain_climb(payload, code=code or payload.get("code"))

@app.post("/crypto/hack")
async def crypto_hack(payload: dict, code: Optional[str] = None):
    return _do_crypto_hack(payload, code=code or payload.get("code"))

@app.post("/tower_defense/action")
async def tower_defense_action(payload: dict, code: Optional[str] = None):
    return _do_tower_defense_action(payload, code=code or payload.get("code"))

@app.post("/cafe/serve")
async def cafe_serve(payload: dict, code: Optional[str] = None):
    return _do_cafe_serve(payload, code=code or payload.get("code"))

@app.post("/factory/upgrade")
async def factory_upgrade(payload: dict, code: Optional[str] = None):
    return _do_factory_upgrade(payload, code=code or payload.get("code"))

@app.post("/brawl/action")
async def brawl_action(payload: dict, code: Optional[str] = None):
    return _do_brawl_action(payload, code=code or payload.get("code"))

@app.post("/racing/boost")
async def racing_boost(payload: dict, code: Optional[str] = None):
    return _do_racing_boost(payload, code=code or payload.get("code"))

@app.post("/dinos/excavate")
async def dino_excavate(payload: dict, code: Optional[str] = None):
    return _do_dino_excavate(payload, code=code or payload.get("code"))

@app.post("/kingdom/decide")
async def kingdom_decide(payload: dict, code: Optional[str] = None):
    return _do_kingdom_decide(payload, code=code or payload.get("code"))

@app.post("/doom/battle")
async def doom_battle(payload: dict, code: Optional[str] = None):
    return _do_doom_battle(payload, code=code or payload.get("code"))

@app.post("/royale/duel")
async def royale_duel(payload: dict, code: Optional[str] = None):
    return _do_royale_duel(payload, code=code or payload.get("code"))

@app.get("/manifest.webmanifest")
async def get_pwa_manifest():
    return JSONResponse(
        content={
            "name": "TempleQuiz Pro — All Blooket Modes & AI Classroom",
            "short_name": "TempleQuiz",
            "start_url": "/",
            "display": "standalone",
            "background_color": "#0b1120",
            "theme_color": "#6366f1",
            "orientation": "portrait-primary",
            "icons": [
                {"src": "data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><rect width='100' height='100' rx='22' fill='%236366f1'/><text x='50' y='68' font-size='55' text-anchor='middle'>🏛️</text></svg>", "sizes": "192x192", "type": "image/svg+xml"}
            ]
        },
        media_type="application/manifest+json"
    )

@app.get("/sw.js")
async def get_pwa_sw():
    sw_code = "self.addEventListener('install', e => self.skipWaiting()); self.addEventListener('activate', e => e.waitUntil(self.clients.claim())); self.addEventListener('fetch', e => {});"
    return PlainTextResponse(sw_code, media_type="application/javascript")

@app.post("/api/censor_name")
async def check_censor_name(payload: dict):
    raw_name = payload.get("name", "")
    clean = sanitize_nickname(raw_name)
    has_censored = clean != str(raw_name).strip()
    return {
        "original_name": raw_name,
        "clean_name": clean,
        "is_censored": has_censored,
        "message": "ชื่อมีคำไม่สุภาพ ได้รับการเซนเซอร์/ปรับปรุงแล้ว" if has_censored else "ชื่อสุภาพถูกต้อง"
    }

@app.post("/api/questions/import_csv")
async def import_questions_csv(payload: dict, request: Request, code: Optional[str] = None):
    target_code = code or payload.get("code")
    room = manager.get_room(target_code)
    require_host(request, room)
    csv_text = payload.get("csv_text", "").strip()
    if not csv_text:
        raise HTTPException(status_code=400, detail="Empty CSV text")
    with manager._lock:
        room = manager.get_room(target_code)
        default_t = room["config"].get("default_time_per_question", 20)
    parsed = parse_csv_questions(csv_text, default_time=default_t)
    if parsed:
        res = _do_set_questions(parsed, code=target_code)
        return {"success": True, "count": res["total"], "questions": res["questions"], "code": res["code"]}
    return {"success": False, "message": "No valid questions parsed"}

@app.post("/boss/hit")
async def boss_hit(payload: dict, code: Optional[str] = None):
    return _do_boss_hit(payload, code=code or payload.get("code"))

@app.post("/blooket/steal")
async def blooket_steal(payload: dict, code: Optional[str] = None):
    return _do_blooket_steal(payload, code=code or payload.get("code"))


# --- GOOGLE LOGIN & SAVED QUIZ LIBRARY ENDPOINTS ---

@app.get("/api/auth/config")
async def get_auth_config():
    cfg = load_json_file(AUTH_CONFIG_FILE, {"google_client_id": os.environ.get("GOOGLE_CLIENT_ID", "")})
    cid = str(cfg.get("google_client_id") or "").strip()
    return {"success": True, "google_client_id": cid, "has_google_oauth": bool(cid)}


@app.post("/api/auth/config")
async def set_auth_config(payload: AuthConfigRequest, request: Request):
    require_host(request, None)
    cid = str(payload.google_client_id or "").strip()
    atomic_write_json(AUTH_CONFIG_FILE, {"google_client_id": cid})
    return {"success": True, "google_client_id": cid, "has_google_oauth": bool(cid)}


def _verify_google_id_token_sync(credential: str) -> Optional[dict]:
    try:
        url = f"https://oauth2.googleapis.com/tokeninfo?id_token={urllib.request.quote(credential)}"
        with urllib.request.urlopen(url, timeout=8) as resp:
            info = json.loads(resp.read().decode("utf-8"))
        if info.get("email"):
            return info
    except Exception as e:
        logger.warning(f"Google tokeninfo verification failed: {e}")
    return None


def _set_auth_cookie(response: Response, token: str, remember: bool = True):
    cookie_kwargs = dict(
        key="quizhub_session",
        value=token,
        path="/",
        samesite="lax",
        httponly=True,
    )
    if remember:
        cookie_kwargs["max_age"] = 2592000  # 30 days
    response.set_cookie(**cookie_kwargs)


def normalize_google_identifier(raw_ident: Optional[str]) -> tuple:
    """Normalizes a Google username (e.g. 'phun') or email ('phun@gmail.com') into (email, username)."""
    raw = str(raw_ident or "").strip().lower()
    if not raw:
        return "", ""
    if "@" in raw:
        uname = raw.split("@", 1)[0].strip()
        clean_em = raw
    else:
        uname = re.sub(r"[^a-z0-9._\-ก-๙]", "", raw)[:32]
        if not uname:
            return "", ""
        clean_em = f"{uname}@gmail.com"
    return clean_em, uname


@app.post("/api/auth/google")
async def google_login(payload: GoogleAuthRequest, request: Request, response: Response):
    client_ip = request.client.host if request.client else "unknown"
    check_rate_limit("auth_login", client_ip, 25, 60)

    if payload.credential:
        info = await asyncio.to_thread(_verify_google_id_token_sync, payload.credential)
        if not info or not info.get("email"):
            raise HTTPException(status_code=401, detail="Google ID token ไม่ถูกต้องหรือหมดอายุ")
        cfg = load_json_file(AUTH_CONFIG_FILE, {"google_client_id": ""})
        expected_cid = str(cfg.get("google_client_id") or "").strip()
        if expected_cid and info.get("aud") != expected_cid:
            raise HTTPException(status_code=401, detail="Google Client ID ไม่ตรงกับการตั้งค่าเซิร์ฟเวอร์")
        user = upsert_user_profile(
            email=info["email"],
            name=info.get("name") or info["email"].split("@")[0],
            picture=info.get("picture") or "",
            provider="google_oauth"
        )
    else:
        raw_id = (payload.email or payload.username or "").strip()
        clean_email, clean_uname = normalize_google_identifier(raw_id)
        if not clean_email or len(clean_uname) < 2:
            raise HTTPException(status_code=400, detail="กรุณากรอก Username หรืออีเมล Google อย่างน้อย 2 ตัวอักษร")
        pw = str(payload.password or "")
        if len(pw) < 4:
            raise HTTPException(
                status_code=400,
                detail="กรุณาตั้งหรือกรอกรหัสผ่านอย่างน้อย 4 ตัวอักษร เพื่อป้องกันการสวมรอยบัญชี"
            )
        user = upsert_user_profile(
            email=clean_email,
            name=(payload.name or "").strip() or clean_uname,
            picture=payload.picture or "",
            provider="quick_google",
            password=pw
        )
    user["username"] = user.get("email", "").split("@")[0]
    token = sign_auth_token(user)
    remember = True if payload.remember is None else bool(payload.remember)
    _set_auth_cookie(response, token, remember=remember)
    return {"success": True, "token": token, "user": user, "remember": remember}


@app.post("/api/auth/email")
async def email_password_login(payload: EmailPasswordAuthRequest, request: Request, response: Response):
    """Username/Email + Password sign-in and sign-up (with Show Name & Age) + persistent Remember-Me."""
    client_ip = request.client.host if request.client else "unknown"
    check_rate_limit("auth_login", client_ip, 25, 60)

    raw_ident = str(payload.username or payload.email or "").strip().lower()
    if len(raw_ident) < 2:
        raise HTTPException(status_code=400, detail="กรุณากรอก Username อย่างน้อย 2 ตัวอักษร")
    pw = str(payload.password or "")
    if len(pw) < 4:
        raise HTTPException(status_code=400, detail="กรุณากรอกรหัสผ่านอย่างน้อย 4 ตัวอักษร")

    mode = str(payload.mode or "login").strip().lower()
    if mode not in ("login", "register", "auto"):
        mode = "login"

    clean_uname = re.sub(r"[^a-z0-9._\-ก-๙]", "", raw_ident.split("@", 1)[0])[:32]
    if len(clean_uname) < 2:
        raise HTTPException(status_code=400, detail="Username ต้องมีตัวอักษรหรือตัวเลขอย่างน้อย 2 ตัว")

    if mode == "register":
        show_name = (payload.name or "").strip()
        if not show_name:
            raise HTTPException(status_code=400, detail="กรุณากรอก Show Name (ชื่อที่แสดง)")
        if payload.age is None or int(payload.age) < 1 or int(payload.age) > 120:
            raise HTTPException(status_code=400, detail="กรุณากรอกอายุให้ถูกต้อง (1 - 120 ปี)")

    # Resolve target email key cleanly (supports both username and full email)
    target_email = raw_ident if "@" in raw_ident else f"{clean_uname}@templequiz.local"
    with _auth_lock:
        users = load_json_file(USERS_FILE, {})
        if "@" not in raw_ident:
            if target_email not in users:
                # Match by stored username, display name, owner alias, or @gmail.com legacy account
                matched_key = None
                for k, v in users.items():
                    if str(v.get("username") or "").strip().lower() == clean_uname:
                        matched_key = k
                        break
                if not matched_key:
                    for k, v in users.items():
                        if str(v.get("name") or "").strip().lower() == clean_uname:
                            matched_key = k
                            break
                if not matched_key and clean_uname in ("phundamaker", "phundabuilder", "phanapatvxg") and "phanapatvxg@gmail.com" in users:
                    matched_key = "phanapatvxg@gmail.com"
                if matched_key:
                    target_email = matched_key
                elif f"{clean_uname}@gmail.com" in users:
                    target_email = f"{clean_uname}@gmail.com"
        elif mode == "register" and target_email not in users:
            for k, v in users.items():
                if str(v.get("username") or "").lower() == clean_uname:
                    raise HTTPException(status_code=409, detail="Username นี้ถูกใช้งานแล้ว")

    display_name = (payload.name or "").strip()
    user = upsert_user_profile(
        email=target_email,
        name=display_name,
        picture="",
        provider="email_password",
        password=pw,
        auth_mode=mode,
        username=clean_uname,
        age=payload.age,
    )
    user["username"] = user.get("username") or user.get("email", "").split("@")[0]
    token = sign_auth_token(user)
    remember = True if payload.remember is None else bool(payload.remember)
    _set_auth_cookie(response, token, remember=remember)
    return {"success": True, "token": token, "user": user, "remember": remember, "mode": mode}


@app.post("/api/auth/one_tap")
async def one_tap_auto_login(payload: OneTapAuthRequest, request: Request, response: Response):
    """Website-style 1-Click Auto-Login: resumes a saved token or binds a cryptographic device profile."""
    client_ip = request.client.host if request.client else "unknown"
    check_rate_limit("auth_login", client_ip, 30, 60)

    if payload.token:
        existing = verify_auth_token(payload.token.strip())
        if not existing:
            raise HTTPException(status_code=401, detail="เซสชันที่บันทึกไว้หมดอายุ กรุณาเข้าสู่ระบบใหม่")
        pub_user = public_user_view(existing)
        pub_user["username"] = pub_user.get("email", "").split("@")[0]
        new_tok = sign_auth_token(pub_user)
        _set_auth_cookie(response, new_tok)
        return {"success": True, "token": new_tok, "user": pub_user, "mode": "resumed_token"}

    dev_id = str(payload.device_id or "").strip()
    if len(dev_id) < 12:
        raise HTTPException(status_code=400, detail="รหัสอุปกรณ์ Auto-Login ไม่ถูกต้อง")
    role_tag = (payload.role or "teacher").strip().lower() or "teacher"
    raw_uname = str(payload.username or payload.name or "").strip()
    raw_name = str(payload.name or "").strip()
    _, clean_uname = normalize_google_identifier(raw_uname)
    digest = hmac.new(AUTH_SECRET.encode("utf-8"), f"onetap:{dev_id}:{role_tag}:{clean_uname}".encode("utf-8"), hashlib.sha256).hexdigest()
    if clean_uname and len(clean_uname) >= 2:
        auto_email = f"{clean_uname}.{digest[:6]}@onetap.quizhub.local"
        display_name = (raw_name or raw_uname.split("@")[0])[:40]
    else:
        auto_email = f"{role_tag}.{digest[:12]}@onetap.quizhub.local"
        display_name = raw_name[:40] if raw_name else (f"คุณครู ({digest[:4].upper()})" if role_tag == "teacher" else f"นักเรียน ({digest[:4].upper()})")
    auto_pw = digest[12:36]

    user = upsert_user_profile(
        email=auto_email,
        name=display_name,
        picture="",
        provider="quick_google",
        password=auto_pw,
        username=clean_uname or None,
        role=role_tag,
    )
    user["username"] = clean_uname or user.get("email", "").split("@")[0]
    user["role"] = user.get("role") or role_tag
    token = sign_auth_token(user)
    _set_auth_cookie(response, token)
    return {"success": True, "token": token, "user": user, "mode": "device_one_tap"}


@app.post("/api/auth/logout")
async def auth_logout(response: Response):
    response.delete_cookie("quizhub_session", path="/")
    return {"success": True}


@app.post("/api/auth/profile_pic")
async def save_auth_profile_pic(request: Request):
    user = get_optional_user(request)
    if not user or not user.get("email"):
        raise HTTPException(status_code=401, detail="กรุณาเข้าสู่ระบบก่อนบันทึกรูปโปรไฟล์")
    try:
        payload = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON")
    custom_pfp = str(payload.get("custom_pfp") or "")
    pfp_blook = str(payload.get("pfp_blook") or "").strip()[:48]
    if custom_pfp and (not custom_pfp.startswith("data:image/") or len(custom_pfp) > 250000):
        raise HTTPException(status_code=400, detail="รูปโปรไฟล์ต้องเป็น data:image/ และขนาดไม่เกิน 250KB")
    email = user["email"]
    with _auth_lock:
        users = load_json_file(USERS_FILE, {})
        if email in users:
            u = ensure_user_defaults(users[email])
            u["custom_pfp"] = custom_pfp
            u["pfp_blook"] = pfp_blook
            users[email] = u
            atomic_write_json(USERS_FILE, users)
    return {"success": True, "custom_pfp": custom_pfp, "pfp_blook": pfp_blook}


@app.get("/api/auth/me")
async def get_auth_me(request: Request, token: Optional[str] = None):
    user = get_optional_user(request, token_q=token)
    if not user:
        return {"authenticated": False, "user": None, "saved_quizzes_count": 0}
    daily_bonus_xp = 0
    today_str = time.strftime("%Y-%m-%d")
    email = user.get("email")
    if email:
        with _auth_lock:
            users = load_json_file(USERS_FILE, {})
            if email in users:
                u = ensure_user_defaults(users[email])
                if u["last_login_date"] != today_str:
                    u["last_login_date"] = today_str
                    u["login_streak"] = u.get("login_streak", 0) + 1
                    u["class_pass_xp"] += 50
                    u["points"] += 50
                    u["lifetime_points_earned"] += 50
                    daily_bonus_xp = 50
                    users[email] = u
                    atomic_write_json(USERS_FILE, users)
                user = u
    pub_user = public_user_view(user)
    fresh_token = sign_auth_token(pub_user)
    with _saved_lock:
        saved = load_json_file(SAVED_QUIZZES_FILE, [])
        mine = [q for q in saved if q.get("owner_email") == pub_user.get("email")]
    return {"authenticated": True, "user": pub_user, "token": fresh_token, "saved_quizzes_count": len(mine), "daily_login_xp": daily_bonus_xp}


# --- 3-TIER BLOOK SHOP, CUSTOM BLOOK CREATOR & POINTS WALLET ENDPOINTS ---

@app.get("/api/shop/catalog")
async def get_shop_catalog(request: Request):
    user = get_optional_user(request)
    if user:
        pub = public_user_view(user)
        wallet = {
            "authenticated": True,
            "email": pub["email"],
            "name": pub["name"],
            "points": pub["points"],
            "lifetime_points_earned": pub["lifetime_points_earned"],
            "quizzes_completed": pub["quizzes_completed"],
            "unlocked_blooks": pub["unlocked_blooks"],
            "unlocked_accessories": pub["unlocked_accessories"],
            "unlocked_auras": pub["unlocked_auras"],
            "custom_blook_unlocked": pub["custom_blook_unlocked"],
            "custom_blook": pub["custom_blook"],
            "equipped": pub["equipped"],
            "effective_avatar": pub["effective_avatar"],
        }
    else:
        wallet = {
            "authenticated": False,
            "points": 0,
            "lifetime_points_earned": 0,
            "quizzes_completed": 0,
            "unlocked_blooks": sorted(list(FREE_BLOOK_IDS)),
            "unlocked_accessories": ["none"],
            "unlocked_auras": ["none"],
            "custom_blook_unlocked": False,
            "custom_blook": {"name": "Custom Hero", "emoji": "🌟", "color": "#6366f1"},
            "equipped": {"blook_id": "plain_gray", "accessory_id": "none", "aura_id": "none"},
            "effective_avatar": {
                "blook_id": "plain_gray",
                "name": BLOOK_BY_ID["plain_gray"]["name"],
                "emoji": BLOOK_BY_ID["plain_gray"]["emoji"],
                "color": BLOOK_BY_ID["plain_gray"]["color"],
                "accessory_id": "none",
                "accessory_emoji": "",
                "aura_id": "none",
                "aura_css": "none"
            }
        }
    return {
        "success": True,
        "blooks": BLOOK_CATALOG,
        "accessories": ACCESSORY_CATALOG,
        "auras": AURA_CATALOG,
        "packs": SHOP_PACKS,
        "custom_blook_cost": CUSTOM_BLOOK_COST,
        "custom_emojis": CUSTOM_BLOOK_EMOJIS,
        "user_wallet": wallet
    }


SHOP_PACKS = [
    {"id": "people_pack", "name": "People Pack", "title_th": "ซองคนสุดคูล", "cost": 25, "color": "#f43f5e", "accent": "#fda4af", "emoji": "🎧", "blooks": ["skater_kid", "gamer_pro", "cool_dj", "street_artist", "chef_master", "rockstar_punk", "anime_samurai", "space_captain", "cyber_hacker", "pop_idol"]},
    {"id": "safari_pack", "name": "Safari Pack", "title_th": "ซองสัตว์ป่าซาฟารี", "cost": 20, "color": "#f59e0b", "accent": "#fde047", "emoji": "🦁", "blooks": ["bear", "cat", "happy_capybara", "koala_chill", "red_panda", "honey_badger", "acorn_squirrel", "cloud_sheep", "diamond_lion", "titan_mammoth"]},
    {"id": "aquatic_pack", "name": "Aquatic Pack", "title_th": "ซองโลกใต้สมุทร", "cost": 20, "color": "#0ea5e9", "accent": "#7dd3fc", "emoji": "🐬", "blooks": ["sky_dolphin", "pink_axolotl", "sea_otter", "bubble_crab", "coral_seahorse", "crystal_swan", "abyss_squid", "celestial_koi", "quantum_leviathan", "void_kraken"]},
    {"id": "bug_pack", "name": "Bug & Cute Pack", "title_th": "ซองแมลง & น่ารัก", "cost": 25, "color": "#22c55e", "accent": "#86efac", "emoji": "🐝", "blooks": ["honey_bee", "sunflower_bee", "monarch_butterfly", "chubby_bunny", "baby_duck", "cherry_hamster", "cartoon_mochi", "kawaii_cloud", "smiling_star", "sun_scarab"]},
    {"id": "dino_pack", "name": "Dino & Reptile Pack", "title_th": "ซองไดโนเสาร์ & มังกร", "cost": 25, "color": "#16a34a", "accent": "#bbf7d0", "emoji": "🦖", "blooks": ["lime_chameleon", "lava_salamander", "neon_cobra", "storm_wyvern", "chroma_prism_dragon"]},
    {"id": "blizzard_pack", "name": "Blizzard Pack", "title_th": "ซองหิมะน้ำแข็ง", "cost": 25, "color": "#38bdf8", "accent": "#e0f2fe", "emoji": "❄️", "blooks": ["glacier_bear", "aurora_deer", "crystal_swan", "cloud_sheep", "kawaii_cloud"]},
    {"id": "space_pack", "name": "Space & Cyber Pack", "title_th": "ซองอวกาศ & ไซเบอร์", "cost": 30, "color": "#6366f1", "accent": "#c7d2fe", "emoji": "🚀", "blooks": ["cyber_raccoon", "space_captain", "cyber_hacker", "starlight_pegasus", "supernova_core", "nebula_seraph", "chroma_astro_cat"]},
    {"id": "medieval_pack", "name": "Medieval & Royal Pack", "title_th": "ซองอัศวิน & ราชา", "cost": 30, "color": "#d97706", "accent": "#fef08a", "emoji": "👑", "blooks": ["samurai_shiba", "anime_samurai", "jade_tiger", "pirate_parrot", "royal_peacock", "obsidian_sphinx", "chroma_emerald_king", "chroma_temple_god"]},
    {"id": "wonderland_pack", "name": "Wonderland Pack", "title_th": "ซองแฟนตาซีมหัศจรรย์", "cost": 35, "color": "#a855f7", "accent": "#f5d0fe", "emoji": "✨", "blooks": ["magic_alpaca", "cartoon_ghosty", "moon_bat", "chibi_hero", "blood_wolf", "thunder_ram", "thunder_eagle", "inferno_bull", "chroma_phoenix"]},
]


class OpenPackRequest(BaseModel):
    pack_id: str


@app.post("/api/shop/open_pack")
async def shop_open_pack(payload: OpenPackRequest, request: Request):
    client_ip = request.client.host if request.client else "unknown"
    check_rate_limit("shop_open_pack", client_ip, 40, 60)
    auth_u = require_user(request)
    email = auth_u["email"]
    pack = next((p for p in SHOP_PACKS if p["id"] == payload.pack_id), None)
    if not pack:
        raise HTTPException(status_code=404, detail="ไม่พบซองสุ่มนี้ในร้านค้า")
    pool = [BLOOK_BY_ID[bid] for bid in pack["blooks"] if bid in BLOOK_BY_ID]
    if not pool:
        pool = list(BLOOK_CATALOG)
    rarity_weights = {"Starter": 40, "Common": 35, "Uncommon": 25, "Rare": 15, "Epic": 8, "Legendary": 4, "Mythic": 2, "Cosmic": 1.2, "Chroma": 0.6}
    weights = [rarity_weights.get(b.get("rarity", "Common"), 10) for b in pool]
    pulled = random.choices(pool, weights=weights, k=1)[0]

    with _auth_lock:
        users = load_json_file(USERS_FILE, {})
        if email not in users:
            raise HTTPException(status_code=404, detail="ไม่พบบัญชีผู้ใช้")
        u = ensure_user_defaults(users[email])
        is_adm = bool(u.get("is_admin"))
        cost = 0 if is_adm else int(pack["cost"])
        if u["points"] < cost:
            raise HTTPException(status_code=400, detail=f"แต้มไม่เพียงพอ (ต้องการ {cost:,} pts, คุณมี {u['points']:,} pts)")
        u["points"] -= cost
        is_new = pulled["id"] not in u["unlocked_blooks"]
        refund = 0
        if is_new:
            u["unlocked_blooks"].append(pulled["id"])
        else:
            refund = max(5, int(pack["cost"] * 0.4))
            u["points"] += refund
        users[email] = u
        atomic_write_json(USERS_FILE, users)
        return {
            "success": True,
            "pack": pack,
            "blook": pulled,
            "is_new": is_new,
            "refund": refund,
            "user": public_user_view(u),
            "message": f"🎉 ได้ตัวใหม่! {pulled['name']} ({pulled.get('rarity', 'Common')})" if is_new else f"✨ ได้ตัวซ้ำ {pulled['name']} — รับคืน +{refund} pts!"
        }


@app.post("/api/shop/unlock")
async def shop_unlock_item(payload: ShopUnlockRequest, request: Request):
    client_ip = request.client.host if request.client else "unknown"
    check_rate_limit("shop_unlock", client_ip, 30, 60)
    auth_u = require_user(request)
    email = auth_u["email"]
    itype = str(payload.item_type or "").strip().lower()
    iid = str(payload.item_id or "").strip()

    with _auth_lock:
        users = load_json_file(USERS_FILE, {})
        if email not in users:
            raise HTTPException(status_code=404, detail="ไม่พบบัญชีผู้ใช้")
        u = ensure_user_defaults(users[email])
        is_adm = bool(u.get("is_admin"))

        if itype == "custom_blook":
            if u["custom_blook_unlocked"]:
                raise HTTPException(status_code=400, detail="คุณปลดล็อก Custom Temlook แล้ว")
            cost = 0 if is_adm else CUSTOM_BLOOK_COST
            if u["points"] < cost:
                raise HTTPException(status_code=400, detail=f"แต้มไม่เพียงพอ (ต้องการ {cost:,} pts, คุณมี {u['points']:,} pts)")
            u["points"] -= cost
            u["custom_blook_unlocked"] = True
            u["equipped"]["blook_id"] = "custom_blook"
            msg = f"🎨 ปลดล็อก Custom Temlook Creator สำเร็จ! (-{cost:,} pts)"
        elif itype == "blook":
            item = BLOOK_BY_ID.get(iid)
            if not item:
                raise HTTPException(status_code=404, detail="ไม่พบ Temlook นี้ในร้านค้า")
            if iid in u["unlocked_blooks"]:
                raise HTTPException(status_code=400, detail=f"คุณเป็นเจ้าของ {item['name']} อยู่แล้ว")
            cost = 0 if is_adm else int(item.get("cost", 0))
            if u["points"] < cost:
                raise HTTPException(status_code=400, detail=f"แต้มไม่เพียงพอ (ต้องการ {cost:,} pts, คุณมี {u['points']:,} pts)")
            u["points"] -= cost
            u["unlocked_blooks"].append(iid)
            u["equipped"]["blook_id"] = iid
            msg = f"🎉 ปลดล็อก {item['emoji']} {item['name']} สำเร็จ! (-{cost:,} pts)"
        elif itype == "accessory":
            item = ACCESSORY_BY_ID.get(iid)
            if not item:
                raise HTTPException(status_code=404, detail="ไม่พบเครื่องประดับนี้ในร้านค้า")
            if iid in u["unlocked_accessories"]:
                raise HTTPException(status_code=400, detail=f"คุณเป็นเจ้าของ {item['name']} อยู่แล้ว")
            cost = 0 if is_adm else int(item.get("cost", 0))
            if u["points"] < cost:
                raise HTTPException(status_code=400, detail=f"แต้มไม่เพียงพอ (ต้องการ {cost:,} pts, คุณมี {u['points']:,} pts)")
            u["points"] -= cost
            u["unlocked_accessories"].append(iid)
            u["equipped"]["accessory_id"] = iid
            msg = f"🎩 ปลดล็อกเครื่องประดับ {item['emoji']} {item['name']} สำเร็จ! (-{cost:,} pts)"
        elif itype == "aura":
            item = AURA_BY_ID.get(iid)
            if not item:
                raise HTTPException(status_code=404, detail="ไม่พบออร่านี้ในร้านค้า")
            if iid in u["unlocked_auras"]:
                raise HTTPException(status_code=400, detail=f"คุณเป็นเจ้าของ {item['name']} อยู่แล้ว")
            cost = 0 if is_adm else int(item.get("cost", 0))
            if u["points"] < cost:
                raise HTTPException(status_code=400, detail=f"แต้มไม่เพียงพอ (ต้องการ {cost:,} pts, คุณมี {u['points']:,} pts)")
            u["points"] -= cost
            u["unlocked_auras"].append(iid)
            u["equipped"]["aura_id"] = iid
            msg = f"✨ ปลดล็อก {item['emoji']} {item['name']} สำเร็จ! (-{cost:,} pts)"
        else:
            raise HTTPException(status_code=400, detail="item_type ต้องเป็น blook, accessory, aura หรือ custom_blook")

        users[email] = u
        atomic_write_json(USERS_FILE, users)
        pub = public_user_view(u)

    return {
        "success": True,
        "unlocked": {"item_type": itype, "item_id": iid or "custom_blook"},
        "user": pub,
        "message": msg
    }


@app.post("/api/shop/custom_blook")
@app.post("/api/profile/custom_blook")
async def customize_custom_blook(payload: CustomBlookRequest, request: Request):
    client_ip = request.client.host if request.client else "unknown"
    check_rate_limit("custom_blook", client_ip, 30, 60)
    auth_u = require_user(request)
    email = auth_u["email"]

    emoji = str(payload.emoji or "").strip()
    if emoji not in CUSTOM_BLOOK_EMOJIS:
        raise HTTPException(status_code=400, detail="กรุณาเลือกอิโมจิจากรายการที่รองรับ")
    color = str(payload.color or "").strip().lower()
    if not re.match(r"^#[0-9a-f]{6}$", color):
        raise HTTPException(status_code=400, detail="รูปแบบสีต้องเป็น Hex เช่น #ff6600")
    clean_name = sanitize_nickname(str(payload.name or "").strip()[:24])
    if not clean_name:
        raise HTTPException(status_code=400, detail="กรุณาตั้งชื่อ Custom Temlook (1-24 ตัวอักษร)")

    with _auth_lock:
        users = load_json_file(USERS_FILE, {})
        if email not in users:
            raise HTTPException(status_code=404, detail="ไม่พบบัญชีผู้ใช้")
        u = ensure_user_defaults(users[email])
        if not u["custom_blook_unlocked"]:
            raise HTTPException(status_code=403, detail=f"กรุณาปลดล็อก Custom Temlook Creator ({CUSTOM_BLOOK_COST} pts) ในขั้นตอนที่ 1 ก่อน")
        u["custom_blook"] = {"name": clean_name, "emoji": emoji, "color": color}
        if payload.equip:
            u["equipped"]["blook_id"] = "custom_blook"
        users[email] = u
        atomic_write_json(USERS_FILE, users)
        pub = public_user_view(u)

    return {"success": True, "custom_blook": pub["custom_blook"], "user": pub}


@app.post("/api/profile/equip")
async def profile_equip_loadout(payload: EquipRequest, request: Request):
    client_ip = request.client.host if request.client else "unknown"
    check_rate_limit("profile_equip", client_ip, 40, 60)
    auth_u = require_user(request)
    email = auth_u["email"]

    with _auth_lock:
        users = load_json_file(USERS_FILE, {})
        if email not in users:
            raise HTTPException(status_code=404, detail="ไม่พบบัญชีผู้ใช้")
        u = ensure_user_defaults(users[email])

        if payload.blook_id is not None:
            bid = str(payload.blook_id).strip()
            if bid == "custom_blook":
                if not u["custom_blook_unlocked"]:
                    raise HTTPException(status_code=403, detail="คุณยังไม่ได้ปลดล็อก Custom Temlook")
            elif bid not in u["unlocked_blooks"] or bid not in BLOOK_BY_ID:
                raise HTTPException(status_code=403, detail="คุณยังไม่ได้ปลดล็อก Temlook นี้")
            u["equipped"]["blook_id"] = bid

        if payload.accessory_id is not None:
            aid = str(payload.accessory_id).strip()
            if aid not in u["unlocked_accessories"] or aid not in ACCESSORY_BY_ID:
                raise HTTPException(status_code=403, detail="คุณยังไม่ได้ปลดล็อกเครื่องประดับนี้")
            u["equipped"]["accessory_id"] = aid

        if payload.aura_id is not None:
            rid = str(payload.aura_id).strip()
            if rid not in u["unlocked_auras"] or rid not in AURA_BY_ID:
                raise HTTPException(status_code=403, detail="คุณยังไม่ได้ปลดล็อกออร่านี้")
            u["equipped"]["aura_id"] = rid

        users[email] = u
        atomic_write_json(USERS_FILE, users)
        pub = public_user_view(u)

    return {"success": True, "equipped": pub["equipped"], "user": pub}


@app.post("/api/admin/grant_points")
async def admin_grant_points(payload: AdminGrantPointsRequest, request: Request):
    passcode = str(request.headers.get("x-host-passcode", "")).strip()
    if not passcode or not hmac.compare_digest(passcode, HOST_PASSCODE):
        raise HTTPException(status_code=403, detail="เฉพาะผู้ดูแลระบบ (X-Host-Passcode) เท่านั้น")
    clean_email = payload.email.strip().lower()
    with _auth_lock:
        users = load_json_file(USERS_FILE, {})
        if clean_email not in users:
            raise HTTPException(status_code=404, detail="ไม่พบผู้ใช้อีเมลนี้ในระบบ")
        u = ensure_user_defaults(users[clean_email])
        u["points"] += int(payload.amount)
        u["lifetime_points_earned"] += int(payload.amount)
        users[clean_email] = u
        atomic_write_json(USERS_FILE, users)
        pub = public_user_view(u)
    return {"success": True, "granted": payload.amount, "user": pub}


@app.get("/api/quizzes")
async def list_saved_quizzes(owner_email: Optional[str] = None, public_only: bool = False, subject: Optional[str] = None):
    with _saved_lock:
        items = load_json_file(SAVED_QUIZZES_FILE, [])
    if public_only:
        items = [q for q in items if q.get("is_public")]
    elif owner_email:
        clean_em = owner_email.strip().lower()
        items = [q for q in items if not q.get("owner_email") or str(q.get("owner_email") or "").strip().lower() == clean_em]
    if subject and subject.strip():
        clean_subj = subject.strip()
        items = [q for q in items if str(q.get("subject") or "ทั่วไป").strip() == clean_subj]
    items.sort(key=lambda q: q.get("updated_at", ""), reverse=True)
    return {"success": True, "quizzes": items}


@app.get("/api/quizzes/draft")
async def get_custom_quiz_draft(request: Request):
    user = require_user(request)
    return {"success": True, "draft": user.get("custom_draft") or {"title": "ชุดข้อสอบกำหนดเอง", "mode": "CLASSIC", "questions": []}}


@app.post("/api/quizzes/draft")
async def save_custom_quiz_draft(payload: dict, request: Request):
    user = require_user(request)
    email = user["email"]
    raw_qs = payload.get("questions") if isinstance(payload.get("questions"), list) else []
    draft = {
        "title": str(payload.get("title") or "ชุดข้อสอบกำหนดเอง").strip()[:100] or "ชุดข้อสอบกำหนดเอง",
        "mode": str(payload.get("mode") or "CLASSIC").upper()[:40],
        "questions": raw_qs[:200],
        "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    with _auth_lock:
        users = load_json_file(USERS_FILE, {})
        u = ensure_user_defaults(users.get(email, user))
        u["custom_draft"] = draft
        users[email] = u
        atomic_write_json(USERS_FILE, users)
    return {"success": True, "draft": draft}


@app.post("/api/quizzes/save")
async def save_quiz_template(payload: SaveQuizRequest, request: Request):
    auth_user = require_teacher_login(request)
    owner_email = auth_user.get("email") or (payload.owner_email or "").strip().lower()
    owner_name = auth_user.get("name") or (payload.owner_name or "Teacher").strip()
    norm = normalize_questions(payload.questions)
    if not norm:
        raise HTTPException(status_code=400, detail="กรุณามีข้อสอบที่ถูกต้องอย่างน้อย 1 ข้อก่อนบันทึก")

    clean_title = (payload.title or "ชุดข้อสอบกำหนดเอง").strip()[:100]
    norm_title = clean_title.lower()
    qid = payload.id or f"qz_{uuid.uuid4().hex[:10]}"
    record = {
        "id": qid,
        "title": clean_title,
        "game_mode": str(payload.game_mode or "CLASSIC").upper(),
        "question_count": len(norm),
        "questions": norm,
        "owner_email": owner_email,
        "owner_name": owner_name[:50],
        "is_public": bool(payload.is_public),
        "subject": (payload.subject or "ทั่วไป").strip()[:40],
        "updated_at": time.strftime("%Y-%m-%d %H:%M:%S")
    }
    with _saved_lock:
        items = load_json_file(SAVED_QUIZZES_FILE, [])
        replaced_idx = -1
        for idx, it in enumerate(items):
            if it.get("id") == qid:
                if it.get("owner_email") and not is_authorized_host(request, None):
                    if not auth_user or auth_user["email"] != it.get("owner_email"):
                        raise HTTPException(status_code=403, detail="ไม่มีสิทธิ์แก้ไขชุดข้อสอบของผู้อื่น")
                replaced_idx = idx
                break
        if replaced_idx == -1:
            for idx, it in enumerate(items):
                same_owner = (str(it.get("owner_email") or "").strip().lower() == owner_email)
                same_title = (str(it.get("title") or "").strip().lower() == norm_title)
                if same_owner and same_title:
                    record["id"] = it.get("id") or qid
                    replaced_idx = idx
                    break
        if replaced_idx >= 0:
            prev = items[replaced_idx]
            record["is_public"] = bool(payload.is_public or prev.get("is_public"))
            items[replaced_idx] = record
        else:
            items.insert(0, record)
        # Collapse any legacy duplicate sets with the exact same (owner_email, normalized title)
        deduped = []
        seen_keys = set()
        for it in items:
            dk = (str(it.get("owner_email") or "").strip().lower(), str(it.get("title") or "").strip().lower())
            if dk in seen_keys:
                continue
            seen_keys.add(dk)
            deduped.append(it)
        atomic_write_json(SAVED_QUIZZES_FILE, deduped)
    return {"success": True, "quiz": record}


STARTER_COMMUNITY_QUIZZES = [
    {
        "id": "pub_science_basic",
        "title": "วิทยาศาสตร์น่ารู้ (Community Pack)",
        "subject": "วิทยาศาสตร์",
        "owner_name": "TempleQuiz Community",
        "is_public": True,
        "game_mode": "BLOOKET_GOLD_QUEST",
        "question_count": 3,
        "updated_at": "2026-12-01 00:00:00",
        "questions": [
            {"question": "ดาวเคราะห์ดวงใดอยู่ใกล้ดวงอาทิตย์ที่สุด?", "options": ["ดาวพุธ", "ดาวศุกร์", "โลก", "ดาวอังคาร"], "correct_index": 0, "time_limit": 20},
            {"question": "ก๊าซที่พืชใช้ในการสังเคราะห์ด้วยแสงคืออะไร?", "options": ["ออกซิเจน", "คาร์บอนไดออกไซด์", "ไนโตรเจน", "ฮีเลียม"], "correct_index": 1, "time_limit": 20},
            {"question": "น้ำเดือดที่อุณหภูมิกี่องศาเซลเซียส (ที่ความดันปกติ)?", "options": ["80°C", "90°C", "100°C", "120°C"], "correct_index": 2, "time_limit": 20},
        ],
    },
    {
        "id": "pub_english_vocab",
        "title": "English Vocabulary Fun (Community)",
        "subject": "ภาษาอังกฤษ",
        "owner_name": "Kru_Ploy",
        "is_public": True,
        "game_mode": "BLOOKET_SPACE_TYCOON",
        "question_count": 3,
        "updated_at": "2026-12-01 00:00:00",
        "questions": [
            {"question": "What is the synonym of 'Happy'?", "options": ["Sad", "Joyful", "Angry", "Tired"], "correct_index": 1, "time_limit": 20},
            {"question": "Choose the correct plural of 'Child':", "options": ["Childs", "Childes", "Children", "Childrens"], "correct_index": 2, "time_limit": 20},
            {"question": "Which word means 'ห้องสมุด'?", "options": ["Laboratory", "Library", "Museum", "Stadium"], "correct_index": 1, "time_limit": 20},
        ],
    },
]


@app.get("/api/library/public")
async def list_public_library(q: str = ""):
    with _saved_lock:
        items = load_json_file(SAVED_QUIZZES_FILE, [])
    pub_user = [x for x in items if x.get("is_public")]
    combined = pub_user + STARTER_COMMUNITY_QUIZZES
    query = q.strip().lower()
    if query:
        combined = [x for x in combined if query in (x.get("title") or "").lower() or query in (x.get("owner_name") or "").lower()]
    return {"success": True, "quizzes": combined}


@app.post("/api/library/clone/{quiz_id}")
async def clone_public_quiz(quiz_id: str, request: Request):
    auth_user = require_teacher_login(request)
    with _saved_lock:
        items = load_json_file(SAVED_QUIZZES_FILE, [])
        src = next((x for x in (items + STARTER_COMMUNITY_QUIZZES) if x.get("id") == quiz_id), None)
        if not src:
            raise HTTPException(status_code=404, detail="ไม่พบชุดข้อสอบในคลังชุมชน")
        cloned = {
            "id": f"qz_{uuid.uuid4().hex[:10]}",
            "title": f"{src.get('title', 'Quiz')} (Copy)",
            "game_mode": src.get("game_mode", "CLASSIC"),
            "question_count": len(src.get("questions", [])),
            "questions": copy.deepcopy(src.get("questions", [])),
            "owner_email": auth_user.get("email"),
            "owner_name": auth_user.get("name", "Teacher"),
            "is_public": False,
            "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        items.insert(0, cloned)
        atomic_write_json(SAVED_QUIZZES_FILE, items)
    return {"success": True, "quiz": cloned}


@app.delete("/api/quizzes/{quiz_id}")
async def delete_saved_quiz(quiz_id: str, request: Request):
    auth_user = get_optional_user(request)
    host_ok = is_authorized_host(request, None)
    with _saved_lock:
        items = load_json_file(SAVED_QUIZZES_FILE, [])
        target = next((q for q in items if q.get("id") == quiz_id), None)
        if not target:
            raise HTTPException(status_code=404, detail="ไม่พบชุดข้อสอบที่ต้องการลบ")
        owner_em = str(target.get("owner_email") or "").strip().lower()
        if not host_ok:
            if not owner_em or not auth_user or auth_user["email"] != owner_em:
                raise HTTPException(status_code=403, detail="เฉพาะเจ้าของชุดข้อสอบหรือผู้ดูแลระบบเท่านั้นที่สามารถลบได้")
        new_items = [q for q in items if q.get("id") != quiz_id]
        atomic_write_json(SAVED_QUIZZES_FILE, new_items)
    return {"success": True, "deleted": quiz_id}


# --- UPGRADED SERVER-AUTHORITATIVE GRADER, AI TUTOR, QUIZ BUILDER & SUMMARY ENDPOINTS ---

@app.post("/api/ai/grade_answer")
async def api_grade_answer(req: GradeAnswerRequest, request: Request):
    """Grades SINGLE_CHOICE, MULTIPLE_CHOICE, and SHORT_ANSWER with 0.0-1.0 partial credit.
    When room_code is provided, uses server-side question keys and records verified session progress."""
    eval_req = req
    auth_expl = ""
    target_q_idx = int(req.question_idx or 0)
    target_player_key = str(req.player_key or "").strip()

    if req.room_code and str(req.room_code).strip():
        with manager._lock:
            room = manager.get_room(req.room_code)
            qlist = room.get("questions", [])
            matched_idx = None
            req_q_text = str(req.question_text or "").strip()
            if req_q_text:
                for i, q in enumerate(qlist):
                    if str(q.get("question") or q.get("q") or "").strip() == req_q_text:
                        matched_idx = i
                        break
            if matched_idx is None and req.question_id is not None:
                for i, q in enumerate(qlist):
                    if q.get("id") == req.question_id:
                        matched_idx = i
                        break
            if matched_idx is None and 0 <= target_q_idx < len(qlist):
                matched_idx = target_q_idx
            if matched_idx is None:
                raise HTTPException(status_code=404, detail="ไม่พบข้อคำถามในห้องนี้")
            q_obj = qlist[matched_idx]
            target_q_idx = matched_idx
            auth_expl = str(q_obj.get("explanation") or "")
            eval_req = GradeAnswerRequest(
                room_code=room["code"],
                player_key=target_player_key,
                question_idx=matched_idx,
                question_id=q_obj.get("id"),
                question_type=q_obj.get("type", "SINGLE_CHOICE"),
                question_text=q_obj.get("question", ""),
                options=list(q_obj.get("options") or []),
                correct_index=q_obj.get("correct_index", 0),
                correct_indices=list(q_obj.get("correct_indices") or []),
                selected_indices=list(req.selected_indices or []),
                user_answer_text=req.user_answer_text or "",
                correct_answer=q_obj.get("correct_answer"),
                expected_parts=list(q_obj.get("expected_parts") or []),
                use_ai=req.use_ai
            )

    result = await asyncio.to_thread(grade_answer_logic, eval_req)

    if req.room_code and str(req.room_code).strip():
        if not target_player_key:
            auth_u = get_optional_user(request)
            if auth_u:
                target_player_key = auth_u["email"]
        if target_player_key:
            with manager._lock:
                room = manager.get_room(req.room_code)
                sp = room.setdefault("session_progress", {})
                pprog = sp.setdefault(target_player_key, {})
                qk = str(target_q_idx)
                prev = pprog.get(qk, {"credit": 0.0, "wrong_count": 0, "selected_indices": []})
                if float(result.get("credit", 0.0)) < 0.99:
                    prev["wrong_count"] = int(prev.get("wrong_count", 0)) + 1
                prev["credit"] = max(float(prev.get("credit", 0.0)), float(result.get("credit", 0.0)))
                prev["selected_indices"] = list(req.selected_indices or [])
                prev["type"] = eval_req.question_type or "SINGLE_CHOICE"
                pprog[qk] = prev
                manager.mark_dirty()
        credit_val = float(result.get("credit", 0.0))
        if credit_val < 0.99:
            missing_n = len(result.get("missing_parts") or [])
            result["missing_parts"] = []
            if result.get("is_partial"):
                result["feedback"] = f"🌓 ถูกบางส่วนได้ {credit_val} คะแนน (ยังขาดอีก {missing_n or 1} ส่วน ลองเติมให้ครบหรือรับคะแนนนี้เลย)"
        elif auth_expl:
            result["explanation"] = auth_expl

    return result


OFFLINE_SUBJECT_PACKS: List[Dict[str, Any]] = [
    {
        "id": "pack_temple_default",
        "title": "🏛️ วิหารโบราณ & ความรู้รอบตัว (ชุดมาตรฐาน 10 ข้อ • 0.5/1.0)",
        "category": "general",
        "game_mode": "CLASSIC",
        "description": "ชุดข้อสอบมาตรฐานพร้อมระบบคะแนนย่อย 0.5/1.0 ทั้งปรนัย หลายตัวเลือก และพิมพ์ตอบ (water, O2)",
        "questions": copy.deepcopy(DEFAULT_QUESTIONS),
    },
    {
        "id": "pack_science_chem",
        "title": "🧬 วิทยาศาสตร์ เคมี & ชีววิทยา (Partial Credit 0.5/1.0)",
        "category": "science",
        "game_mode": "BLOOKET_GOLD_QUEST",
        "description": "ชีววิทยา เคมี ฟิสิกส์พื้นฐาน พร้อมตรวจคำพ้องเคมี H2O/O2/CO2 อัตโนมัติแบบออฟไลน์",
        "questions": [
            {
                "id": 1,
                "type": "SINGLE_CHOICE",
                "question": "ออร์แกเนลล์ใดได้รับฉายาว่าเป็น 'โรงงานผลิตพลังงาน (ATP)' ของเซลล์?",
                "options": ["ไรโบโซม (Ribosome)", "ไมโทคอนเดรีย (Mitochondria)", "กอลจิบอดี (Golgi body)", "ไลโซโซม (Lysosome)"],
                "correct_index": 1,
                "correct_indices": [1],
                "expected_parts": [],
                "time_limit": 20,
                "explanation": "ไมโทคอนเดรียทำหน้าที่สลายสารอาหารระดับเซลล์เพื่อสร้างพลังงาน ATP",
            },
            {
                "id": 2,
                "type": "SINGLE_CHOICE",
                "question": "สารละลายที่มีค่า pH เท่ากับ 3 มีสมบัติเป็นอย่างไร?",
                "options": ["เป็นกรดแก่/กรด", "เป็นกลาง", "เป็นเบสอ่อน", "เป็นเบสแก่"],
                "correct_index": 0,
                "correct_indices": [0],
                "expected_parts": [],
                "time_limit": 20,
                "explanation": "ค่า pH ต่ำกว่า 7 มีสมบัติเป็นกรด ค่า pH = 7 เป็นกลาง และมากกว่า 7 เป็นเบส",
            },
            {
                "id": 3,
                "type": "MULTIPLE_CHOICE",
                "question": "ข้อใดเป็น 'ก๊าซเรือนกระจก (Greenhouse Gases)' ที่สำคัญในบรรยากาศโลก? (เลือก 2 ข้อ • ถูกบางส่วนได้ 0.5)",
                "options": ["คาร์บอนไดออกไซด์ (CO2)", "มีเทน (CH4)", "อาร์กอนบริสุทธิ์ (Ar)", "ฮีเลียม (He)"],
                "correct_index": 0,
                "correct_indices": [0, 1],
                "expected_parts": [],
                "time_limit": 25,
                "explanation": "คาร์บอนไดออกไซด์ (CO2) และมีเทน (CH4) ดูดซับความร้อนในชั้นบรรยากาศโลก",
            },
            {
                "id": 4,
                "type": "SHORT_ANSWER",
                "question": "การสังเคราะห์ด้วยแสงของพืชใช้น้ำและได้ก๊าซออกซิเจน จงระบุสารทั้ง 2 ชนิด (พิมพ์ 2 อย่าง เช่น water, O2 • ตอบถูก 1 อย่างได้ 0.5 คะแนน)",
                "options": [],
                "correct_index": 0,
                "correct_indices": [],
                "expected_parts": ["water|H2O|H20|น้ำ", "O2|02|oxygen|ออกซิเจน"],
                "time_limit": 30,
                "explanation": "พืชใช้น้ำ (Water / H2O) และปล่อยก๊าซออกซิเจน (O2)",
            },
            {
                "id": 5,
                "type": "SINGLE_CHOICE",
                "question": "ตามกฎข้อที่ 2 ของนิวตัน ข้อใดคือความสัมพันธ์ระหว่างแรง (F) มวล (m) และความเร่ง (a)?",
                "options": ["F = m + a", "F = m × a", "F = m / a", "F = a / m"],
                "correct_index": 1,
                "correct_indices": [1],
                "expected_parts": [],
                "time_limit": 20,
                "explanation": "กฎข้อที่ 2 ของนิวตันระบุว่า แรงลัพธ์ F = ma",
            },
        ],
    },
    {
        "id": "pack_math_logic",
        "title": "📐 คณิตศาสตร์ & ตรรกะพิชิตหอคอย (Math & Logic)",
        "category": "math",
        "game_mode": "TOWER_CLIMB",
        "description": "พีชคณิต เรขาคณิต จำนวนเฉพาะ และการคิดวิเคราะห์ พร้อมระบบให้คะแนน 0.5/1.0",
        "questions": [
            {
                "id": 1,
                "type": "SINGLE_CHOICE",
                "question": "ถ้า 3x + 7 = 22 แล้วค่าของ x เท่ากับเท่าใด?",
                "options": ["3", "5", "7", "15"],
                "correct_index": 1,
                "correct_indices": [1],
                "expected_parts": [],
                "time_limit": 20,
                "explanation": "3x = 22 - 7 = 15 ดังนั้น x = 15 / 3 = 5",
            },
            {
                "id": 2,
                "type": "MULTIPLE_CHOICE",
                "question": "จำนวนในข้อใดเป็น 'จำนวนเฉพาะ (Prime Number)'? (เลือก 2 ข้อ • ถูกบางส่วนได้ 0.5)",
                "options": ["13", "15", "17", "21"],
                "correct_index": 0,
                "correct_indices": [0, 2],
                "expected_parts": [],
                "time_limit": 25,
                "explanation": "13 และ 17 เป็นจำนวนเฉพาะ ส่วน 15 = 3×5 และ 21 = 3×7",
            },
            {
                "id": 3,
                "type": "SINGLE_CHOICE",
                "question": "รูปสามเหลี่ยมมุมฉากที่มีด้านประกอบมุมฉากยาว 3 และ 4 หน่วย จะมีด้านตรงข้ามมุมฉากยาวกี่หน่วย?",
                "options": ["5 หน่วย", "6 หน่วย", "7 หน่วย", "12 หน่วย"],
                "correct_index": 0,
                "correct_indices": [0],
                "expected_parts": [],
                "time_limit": 20,
                "explanation": "ตามทฤษฎีบทพีทาโกรัส c = √(3² + 4²) = √(9 + 16) = 5",
            },
            {
                "id": 4,
                "type": "SHORT_ANSWER",
                "question": "สมการ x² - 5x + 6 = 0 มีคำตอบ (รากของสมการ) 2 ค่าคือจำนวนใดบ้าง? (ตอบ 2 จำนวน เช่น 2, 3 • ตอบถูก 1 ค่าได้ 0.5)",
                "options": [],
                "correct_index": 0,
                "correct_indices": [],
                "expected_parts": ["2|สอง", "3|สาม"],
                "time_limit": 30,
                "explanation": "(x - 2)(x - 3) = 0 ดังนั้นคำตอบคือ 2 และ 3",
            },
            {
                "id": 5,
                "type": "SINGLE_CHOICE",
                "question": "ร้อยละ 25 ของ 360 มีค่าเท่ากับเท่าใด?",
                "options": ["75", "80", "90", "120"],
                "correct_index": 2,
                "correct_indices": [2],
                "expected_parts": [],
                "time_limit": 20,
                "explanation": "25% ของ 360 = (25/100) × 360 = 90",

            },
        ],
    },
    {
        "id": "pack_english_tech",
        "title": "💻 ภาษาอังกฤษ คอมพิวเตอร์ & AI ยุคใหม่",
        "category": "tech",
        "game_mode": "KAHOOT_SPEED_RUSH",
        "description": "คำศัพท์ภาษาอังกฤษ เทคโนโลยีเว็บ ปัญญาประดิษฐ์ และการเขียนโปรแกรมพื้นฐาน",
        "questions": [
            {
                "id": 1,
                "type": "SINGLE_CHOICE",
                "question": "เทคโนโลยีใดคือหัวใจหลักของโมเดลภาษาขนาดใหญ่ (Large Language Models: LLM) เช่น Gemini และ Claude?",
                "options": ["Transformer Architecture", "Floppy Disk Controller", "Vacuum Tube Relay", " CRT Cathode Ray"],
                "correct_index": 0,
                "correct_indices": [0],
                "expected_parts": [],
                "time_limit": 20,
                "explanation": "สถาปัตยกรรม Transformer (Self-Attention) เป็นพื้นฐานของโมเดล LLM ยุคใหม่",
            },
            {
                "id": 2,
                "type": "MULTIPLE_CHOICE",
                "question": "ข้อใดคือภาษาหรือเทคโนโลยีหลักที่ใช้สร้างโครงสร้างและตกแต่งหน้าเว็บไซต์ฝั่ง Frontend? (เลือก 2 ข้อ • ถูกบางส่วนได้ 0.5)",
                "options": ["HTML", "CSS", "BIOS Interrupt", "SATA Cable"],
                "correct_index": 0,
                "correct_indices": [0, 1],
                "expected_parts": [],
                "time_limit": 25,
                "explanation": "HTML ใช้กำหนดโครงสร้างเว็บ และ CSS ใช้ตกแต่งรูปแบบการแสดงผล",
            },
            {
                "id": 3,
                "type": "SINGLE_CHOICE",
                "question": "Choose the correct word: 'She _____ to school every morning.'",
                "options": ["go", "goes", "going", "gone"],
                "correct_index": 1,
                "correct_indices": [1],
                "expected_parts": [],
                "time_limit": 20,
                "explanation": "ประธานเอกพจน์บุรุษที่ 3 (She) ใน Present Simple Tense กริยาเติม -es เป็น goes",
            },
            {
                "id": 4,
                "type": "SHORT_ANSWER",
                "question": "ระบบเลขฐานสอง (Binary) ที่คอมพิวเตอร์ใช้ประมวลผลประกอบด้วยตัวเลข 2 ตัวใดบ้าง? (พิมพ์ 2 ตัว เช่น 0, 1 • ตอบถูก 1 ตัวได้ 0.5)",
                "options": [],
                "correct_index": 0,
                "correct_indices": [],
                "expected_parts": ["0|zero|ศูนย์", "1|one|หนึ่ง"],
                "time_limit": 25,
                "explanation": "ระบบเลขฐานสองประกอบด้วยบิต 0 และ 1",
            },
            {
                "id": 5,
                "type": "SINGLE_CHOICE",
                "question": "รหัสสถานะ HTTP ใดหมายถึง 'ดำเนินการสำเร็จ (OK)'?",
                "options": ["200 OK", "404 Not Found", "500 Internal Error", "403 Forbidden"],
                "correct_index": 0,
                "correct_indices": [0],
                "expected_parts": [],
                "time_limit": 20,
                "explanation": "HTTP 200 OK หมายถึงเซิร์ฟเวอร์ประมวลผลคำขอสำเร็จ",

            },
        ],
    },
]


def synthesize_fallback_questions(
    topic: str,
    count: int = 5,
    difficulty: str = "medium",
    question_types: str = "mixed",
    source_notes: str = "",
) -> List[dict]:
    """Deterministic smart question synthesizer from source notes, topic keywords, and subject templates.
    Guarantees valid SINGLE_CHOICE, MULTIPLE_CHOICE (0.5/1.0), and SHORT_ANSWER (0.5/1.0) questions even if LLM is offline."""
    clean_topic = (topic or "ความรู้รอบตัว").strip()
    t_low = f"{clean_topic} {source_notes or ''}".lower()
    q_mode = (question_types or "mixed").lower().strip()
    results: List[dict] = []

    # 1. Extract factual sentences from source_notes if provided
    notes_text = (source_notes or "").strip()
    if notes_text:
        raw_lines = [
            ln.strip(" -•*\t")
            for ln in re.split(r"[\r\n।.!?;]+", notes_text)
            if len(ln.strip()) >= 12
        ]
        for idx, line in enumerate(raw_lines):
            if len(results) >= count:
                break
            if ":" in line or "=" in line or "คือ" in line:
                parts = re.split(r"[:=]|คือ", line, maxsplit=1)
                if len(parts) == 2 and len(parts[0].strip()) >= 2 and len(parts[1].strip()) >= 2:
                    term = parts[0].strip()[:60]
                    defn = parts[1].strip()[:110]
                    if q_mode == "short":
                        tokens = [w.strip() for w in re.split(r"[,/และ&]+", defn) if len(w.strip()) >= 2][:2]
                        if len(tokens) < 2:
                            tokens = [term, defn[:35]]
                        results.append({
                            "type": "SHORT_ANSWER",
                            "question": f"จากเนื้อหา '{clean_topic}': {term} เกี่ยวข้องกับสิ่งใด? (ระบุ 2 ส่วนสำคัญ • ตอบถูกบางส่วนได้ 0.5 คะแนน)",
                            "options": [],
                            "expected_parts": tokens[:2],
                            "correct_index": 0,
                            "correct_indices": [],
                            "explanation": f"จากเนื้อหาอ้างอิง: {term} คือ {defn}",
                            "time_limit": 30,
                        })
                    elif q_mode == "multiple":
                        results.append({
                            "type": "MULTIPLE_CHOICE",
                            "question": f"จากเนื้อหาเรื่อง '{clean_topic}' ข้อใดกล่าวถูกต้องเกี่ยวกับ '{term}'? (เลือก 2 ข้อ • ถูกบางส่วนได้ 0.5 คะแนน)",
                            "options": [
                                defn,
                                f"เกี่ยวข้องโดยตรงกับ {term} ในหัวข้อ {clean_topic}",
                                f"ไม่เกี่ยวข้องกับ {clean_topic} เลย",
                                "เป็นข้อมูลที่ตรงกันข้ามกับเนื้อหาที่กำหนด",
                            ],
                            "correct_index": 0,
                            "correct_indices": [0, 1],
                            "expected_parts": [],
                            "explanation": f"เฉลยจากเนื้อหา: {term} — {defn}",
                            "time_limit": 25,
                        })
                    else:
                        results.append({
                            "type": "SINGLE_CHOICE",
                            "question": f"จากเนื้อหาเรื่อง '{clean_topic}' ข้อใดอธิบายเกี่ยวกับ '{term}' ได้ถูกต้องที่สุด?",
                            "options": [
                                defn,
                                f"เป็นส่วนที่ไม่เกี่ยวข้องกับ {term}",
                                f"เป็นแนวคิดตรงข้ามกับ {clean_topic}",
                                "ไม่มีข้อใดสอดคล้องกับเนื้อหา",
                            ],
                            "correct_index": 0,
                            "correct_indices": [0],
                            "expected_parts": [],
                            "explanation": f"จากเนื้อหา: {term} คือ {defn}",
                            "time_limit": 20,
                        })

    # 2. Match subject bank by keyword
    chosen_pool: List[dict] = []
    if any(k in t_low for k in ("วิทย์", "เคมี", "ชีว", "ฟิสิกส์", "science", "chem", "bio", "พืช", "สังเคราะห์", "อะตอม", "เซลล์", "water", "o2")):
        chosen_pool.extend(copy.deepcopy(OFFLINE_SUBJECT_PACKS[1]["questions"]))
    if any(k in t_low for k in ("คณิต", "เลข", "สมการ", "ตรรกะ", "math", "algebra", "geometry", "พีทาโกรัส")):
        chosen_pool.extend(copy.deepcopy(OFFLINE_SUBJECT_PACKS[2]["questions"]))
    if any(k in t_low for k in ("อังกฤษ", "คอม", "ai", "โปรแกรม", "เว็บ", "english", "tech", "code", "python", "html")):
        chosen_pool.extend(copy.deepcopy(OFFLINE_SUBJECT_PACKS[3]["questions"]))
    if any(k in t_low for k in ("ประวัติ", "โบราณ", "ไทย", "โลก", "สังคม", "ภูมิศาสตร์", "history", "วิหาร")):
        chosen_pool.extend(copy.deepcopy(OFFLINE_SUBJECT_PACKS[0]["questions"]))

    # Always append topic-contextualized questions so any custom topic gets tailored questions
    topic_templates = [
        {
            "type": "SINGLE_CHOICE",
            "question": f"[{clean_topic}] ข้อใดคือหลักการหรือแนวคิดสำคัญที่สุดในการศึกษาเรื่อง '{clean_topic}'?",
            "options": [
                f"การเข้าใจโครงสร้าง ความสัมพันธ์ และการประยุกต์ใช้ความรู้เรื่อง {clean_topic} อย่างเป็นระบบ",
                f"การท่องจำเฉพาะชื่อเรื่อง {clean_topic} โดยไม่ต้องวิเคราะห์เหตุผล",
                f"การตัดข้อมูลสำคัญของ {clean_topic} ออกทั้งหมด",
                f"ไม่มีความเกี่ยวข้องกับการเรียนรู้เรื่อง {clean_topic}",
            ],
            "correct_index": 0,
            "correct_indices": [0],
            "expected_parts": [],
            "explanation": f"การเรียนรู้เรื่อง {clean_topic} ต้องเข้าใจแนวคิดหลักและความสัมพันธ์เชิงเหตุผลเพื่อนำไปประยุกต์ใช้",
            "time_limit": 20,
        },
        {
            "type": "MULTIPLE_CHOICE",
            "question": f"[{clean_topic}] ข้อใดเป็นองค์ประกอบหรือทักษะที่ถูกต้องในการวิเคราะห์เรื่อง '{clean_topic}'? (เลือก 2 ข้อ • ตอบถูกบางส่วนได้ 0.5 คะแนน)",
            "options": [
                f"การตรวจสอบข้อมูลและหลักฐานที่เกี่ยวข้องกับ {clean_topic}",
                f"การสรุปความสัมพันธ์ของแนวคิดหลักในเรื่อง {clean_topic}",
                "การเดาคำตอบโดยไม่อ่านโจทย์",
                "การเพิกเฉยต่อข้อมูลพื้นฐานทั้งหมด",
            ],
            "correct_index": 0,
            "correct_indices": [0, 1],
            "expected_parts": [],
            "explanation": f"ทั้งการตรวจสอบข้อมูลและการสรุปความสัมพันธ์เป็นทักษะหลักในการทำความเข้าใจ {clean_topic}",
            "time_limit": 25,
        },
        {
            "type": "SHORT_ANSWER",
            "question": "การสังเคราะห์ด้วยแสงของพืชเกี่ยวข้องกับสารสำคัญ 2 ชนิดใด (พิมพ์คำตอบ 2 อย่าง เช่น water, O2 • ตอบถูก 1 อย่างได้ 0.5 คะแนน)",
            "options": [],
            "correct_index": 0,
            "correct_indices": [],
            "expected_parts": ["water|H2O|H20|น้ำ", "O2|02|oxygen|ออกซิเจน"],
            "explanation": "พืชใช้น้ำ (water / H2O) และคายก๊าซออกซิเจน (O2)",
            "time_limit": 30,

        },
    ]

    full_pool = chosen_pool + topic_templates + copy.deepcopy(DEFAULT_QUESTIONS)

    for cand in full_pool:
        if len(results) >= count:
            break
        q_copy = copy.deepcopy(cand)
        if q_mode == "single" and q_copy.get("type") != "SINGLE_CHOICE":
            if q_copy.get("options") and len(q_copy["options"]) >= 2:
                c_idx = (q_copy.get("correct_indices") or [q_copy.get("correct_index", 0)])[0]
                q_copy["type"] = "SINGLE_CHOICE"
                q_copy["correct_index"] = c_idx
                q_copy["correct_indices"] = [c_idx]
            else:
                continue
        elif q_mode == "multiple" and q_copy.get("type") != "MULTIPLE_CHOICE":
            opts = list(q_copy.get("options") or [])
            if len(opts) >= 3:
                c0 = int(q_copy.get("correct_index", 0)) % len(opts)
                c1 = (c0 + 1) % len(opts)
                q_copy["type"] = "MULTIPLE_CHOICE"
                q_copy["correct_indices"] = sorted([c0, c1])
                q_copy["correct_index"] = q_copy["correct_indices"][0]
                if "เลือก" not in q_copy["question"]:
                    q_copy["question"] = f"{q_copy['question']} (เลือกได้หลายข้อ • 0.5/1.0 คะแนน)"
            else:
                continue
        elif q_mode == "short" and q_copy.get("type") != "SHORT_ANSWER":
            continue

        if any(r.get("question") == q_copy.get("question") for r in results):
            continue
        results.append(q_copy)

    # Top up if still below count
    while len(results) < count:
        idx_num = len(results) + 1
        if q_mode == "short":
            results.append({
                "type": "SHORT_ANSWER",
                "question": f"ข้อที่ {idx_num} ({clean_topic}): สารสำคัญในการสังเคราะห์ด้วยแสงของพืช 2 ชนิดคืออะไร? (เช่น water, O2 • ตอบถูก 1 ส่วนได้ 0.5 คะแนน)",
                "options": [],
                "expected_parts": ["water|H2O|H20|น้ำ", "O2|02|oxygen|ออกซิเจน"],
                "correct_index": 0,
                "correct_indices": [],
                "explanation": "น้ำ (water/H2O) และออกซิเจน (O2)",
                "time_limit": 30,
            })
        elif q_mode == "multiple":
            results.append({
                "type": "MULTIPLE_CHOICE",
                "question": f"ข้อที่ {idx_num} ({clean_topic}): ข้อใดถูกต้องเกี่ยวกับการศึกษากระบวนการทางวิทยาศาสตร์และ {clean_topic}? (เลือก 2 ข้อ • 0.5/1.0 คะแนน)",
                "options": [
                    f"ตั้งสมมติฐานและรวบรวมข้อมูลเรื่อง {clean_topic} อย่างเป็นระบบ",
                    f"วิเคราะห์และสรุปผลจากหลักฐานที่ตรวจสอบได้ในเรื่อง {clean_topic}",
                    "สรุปผลโดยไม่ต้องทดลองหรือใช้ข้อมูล",
                    "ตัดตัวแปรสำคัญออกโดยไม่บันทึกผล",
                ],
                "correct_index": 0,
                "correct_indices": [0, 1],
                "expected_parts": [],
                "explanation": "กระบวนการทางวิทยาศาสตร์ต้องอาศัยทั้งการรวบรวมข้อมูลและการวิเคราะห์หลักฐาน",
                "time_limit": 25,
            })
        else:
            results.append({
                "type": "SINGLE_CHOICE",
                "question": f"ข้อที่ {idx_num} ({clean_topic}): ข้อใดสรุปใจความสำคัญของเรื่อง '{clean_topic}' ได้เหมาะสมที่สุด?",
                "options": [
                    f"การประยุกต์ใช้หลักการของ {clean_topic} ด้วยความเข้าใจเหตุและผล",
                    f"การจำเฉพาะคำศัพท์ของ {clean_topic} โดยไม่ดูบริบท",
                    f"การหลีกเลี่ยงการวิเคราะห์เรื่อง {clean_topic}",
                    "ไม่มีข้อใดเกี่ยวข้อง",
                ],
                "correct_index": 0,
                "correct_indices": [0],
                "expected_parts": [],
                "explanation": f"ความเข้าใจเชิงเหตุและผลเป็นหัวใจสำคัญของการเรียนรู้เรื่อง {clean_topic}",
                "time_limit": 20,
            })

    return normalize_questions(results[:count], default_time=20)


@app.get("/api/offline/packs")
async def api_get_offline_packs():
    """Returns built-in offline quiz packs so students/teachers can play & grade 100% offline."""
    return {
        "success": True,
        "count": len(OFFLINE_SUBJECT_PACKS),
        "packs": OFFLINE_SUBJECT_PACKS,
    }


@app.post("/api/wallet/offline_reward")
async def api_wallet_offline_reward(payload: dict, request: Request):
    """Solo/Offline practice is free to play and does NOT award wallet money/coins."""
    return {
        "success": True,
        "wallet_points_earned": 0,
        "message": "โหมดเล่นคนเดียวฟรี (ไม่เพิ่มเหรียญในร้านค้า)"
    }


@app.post("/api/ai/generate_questions")
async def api_ai_generate_questions(req: AIGenerateQuestionsRequest, request: Request):
    """Uses FlagshipRouter smart/fast model + deterministic hybrid fallback to generate quizzes (Teacher Mode login required)."""
    require_teacher_login(request)
    client_ip = request.client.host if request.client else "unknown"
    check_rate_limit("ai_generate", client_ip, 25, 60)
    topic = (req.topic or "").strip()
    notes_clean = (req.source_notes or "").strip()
    if not topic and not notes_clean:
        raise HTTPException(status_code=400, detail="กรุณาระบุหัวข้อหรือเนื้อหาสำหรับสร้างข้อสอบ")
    if not topic:
        topic = notes_clean[:50]

    type_hint = {
        "mixed": "ผสมระหว่าง SINGLE_CHOICE, MULTIPLE_CHOICE (ที่มี 2 คำตอบถูก เพื่อคิดคะแนนย่อย 0.5/1.0) และ SHORT_ANSWER (ที่มี expected_parts 2 ส่วน เช่น water, O2 เพื่อคิดคะแนนย่อย 0.5/1.0)",
        "single": "ใช้ SINGLE_CHOICE ทุกข้อ (มี 4 ตัวเลือก)",
        "multiple": "ใช้ MULTIPLE_CHOICE ทุกข้อ (มี 4 ตัวเลือก และมีคำตอบถูก 2 ข้อใน correct_indices เพื่อคิดคะแนนย่อย 0.5/1.0)",
        "short": "ใช้ SHORT_ANSWER ทุกข้อ โดยใส่ expected_parts 2 ส่วนชัดเจน (เช่น [\"ส่วนที่1|คำพ้อง\", \"ส่วนที่2|คำพ้อง\"]) เพื่อคิดคะแนนย่อย 0.5/1.0"
    }.get(str(req.question_types or "mixed").lower(), "ผสมหลายรูปแบบ")

    notes_block = f"\nเนื้อหาอ้างอิงเพิ่มเติม:\n{notes_clean[:2500]}\n" if notes_clean else ""
    prompt = (
        f"สร้างข้อสอบจำนวน {req.count} ข้อ เรื่อง: '{topic}'\n"
        f"ระดับความยาก: {req.difficulty} | ภาษา: {req.language or 'Thai'}\n"
        f"รูปแบบคำถามที่ต้องการ: {type_hint}{notes_block}\n"
        f"ส่งออกเป็น JSON Array เท่านั้น ห้ามมีข้อความอื่นนอก JSON Array โดยแต่ละข้อมีโครงสร้างดังนี้:\n"
        f"- สำหรับ SINGLE_CHOICE / MULTIPLE_CHOICE:\n"
        f"  {{\"type\":\"SINGLE_CHOICE\" หรือ \"MULTIPLE_CHOICE\", \"question\":\"...\", \"options\":[\"...\",\"...\",\"...\",\"...\"], \"correct_indices\":[0] หรือ [0,2], \"explanation\":\"...\", \"time_limit\":20}}\n"
        f"- สำหรับ SHORT_ANSWER:\n"
        f"  {{\"type\":\"SHORT_ANSWER\", \"question\":\"...(ระบุให้ชัดเจนว่าต้องตอบกี่อย่าง เช่น 2 อย่าง)\", \"expected_parts\":[\"คำตอบ1|คำพ้อง\",\"คำตอบ2|คำพ้อง\"], \"explanation\":\"...\", \"time_limit\":30}}"
    )
    used_model = FLAGSHIP_SMART_MODEL
    ai_raw = await asyncio.to_thread(
        call_flagship_ai,
        prompt,
        "คุณคือผู้เชี่ยวชาญการออกข้อสอบคุณภาพสูง สร้าง JSON Array ที่ถูกต้องตามสคีมาเท่านั้น",
        FLAGSHIP_SMART_MODEL,
        0.5,
        3000,
        18
    )
    if not ai_raw and FLAGSHIP_FAST_MODEL != FLAGSHIP_SMART_MODEL:
        used_model = FLAGSHIP_FAST_MODEL
        ai_raw = await asyncio.to_thread(
            call_flagship_ai,
            prompt,
            "คุณคือผู้เชี่ยวชาญการออกข้อสอบคุณภาพสูง สร้าง JSON Array ที่ถูกต้องตามสคีมาเท่านั้น",
            FLAGSHIP_FAST_MODEL,
            0.4,
            2600,
            14
        )

    extracted = extract_json_from_ai(ai_raw) if ai_raw else None
    if isinstance(extracted, dict) and isinstance(extracted.get("questions"), list):
        extracted = extracted["questions"]

    normalized: List[dict] = []
    if isinstance(extracted, list):
        normalized = normalize_questions(extracted, default_time=20)[: req.count]

    if len(normalized) < req.count:
        needed = req.count - len(normalized)
        fallback_qs = synthesize_fallback_questions(
            topic=topic,
            count=req.count,
            difficulty=req.difficulty or "medium",
            question_types=req.question_types or "mixed",
            source_notes=notes_clean,
        )
        for fq in fallback_qs:
            if len(normalized) >= req.count:
                break
            if not any(nq.get("question") == fq.get("question") for nq in normalized):
                normalized.append(fq)
        normalized = normalize_questions(normalized, default_time=20)[: req.count]
        if needed == req.count:
            used_model = f"{FLAGSHIP_SMART_MODEL} (Hybrid Smart Synthesizer)"
        else:
            used_model = f"{used_model} + Hybrid Synthesizer"

    applied_room_code = None
    if req.apply_to_room and req.room_code:
        with manager._lock:
            room = manager.get_room(req.room_code)
            require_host(request, room)
            if req.append_to_room:
                combined = list(room.get("questions", [])) + normalized
                room["questions"] = normalize_questions(combined, default_time=20)
            else:
                room["questions"] = normalized
            manager.save_rooms()
            applied_room_code = room["code"]

    return {
        "success": True,
        "model": used_model,
        "topic": topic,
        "count": len(normalized),
        "applied_to_room": applied_room_code,
        "questions": normalized
    }


@app.post("/api/ai/hint")
async def get_ai_hint(req: AIHintRequest):
    """Provides a clever pedagogical hint without spoiling the answer."""
    cached = find_expert_entry(req.question_text)
    if cached and cached.get("hint"):
        return {
            "success": True,
            "source": "Instant Knowledge Cache",
            "hint": cached["hint"]
        }

    prompt = (
        f"คำถาม: '{req.question_text}'\n"
        f"ตัวเลือก: {', '.join(req.options)}\n"
        f"ภารกิจ: ให้คำใบ้สั้นๆ 1-2 ประโยคเป็นแนวทางคิดแก่นักเรียน โดยห้ามบอกเฉลยหรือตัวอักษร ก/ข/ค/ง เด็ดขาด"
    )
    ai_res = await asyncio.to_thread(call_gemini, prompt)
    if ai_res:
        return {"success": True, "source": f"FlagshipRouter ({FLAGSHIP_FAST_MODEL})", "hint": ai_res}

    return {
        "success": True,
        "source": "Study Guide Fallback",
        "hint": "ลองพิจารณาคำสำคัญในคำถามและตัดตัวเลือกที่ไม่สอดคล้องออกไปทีละข้อ"
    }


@app.post("/api/ai/explain")
async def get_ai_explanation(req: AIExplainRequest):
    """Deep educational breakdown of why the correct answer is right."""
    cached = find_expert_entry(req.question_text)
    if cached:
        return {
            "success": True,
            "source": "Instant Knowledge Cache",
            "explanation": cached["explanation"],
            "key_facts": cached["key_facts"]
        }

    correct_text = req.options[req.correct_idx] if 0 <= req.correct_idx < len(req.options) else ""
    prompt = (
        f"คำถาม: '{req.question_text}'\n"
        f"คำตอบที่ถูกต้องคือ: '{correct_text}'\n"
        f"ภารกิจ: อธิบายเหตุผลสั้นๆ ชัดเจนว่าทำไมคำตอบนี้จึงถูกต้อง พร้อมเกร็ดความรู้ 1 ข้อ"
    )
    ai_res = await asyncio.to_thread(call_gemini, prompt)
    if ai_res:
        return {
            "success": True,
            "source": f"FlagshipRouter ({FLAGSHIP_FAST_MODEL})",
            "explanation": ai_res,
            "key_facts": "การสังเกตคำสำคัญในโจทย์ช่วยเพิ่มความแม่นยำได้มาก"
        }

    return {
        "success": True,
        "source": "Summary Fallback",
        "explanation": f"คำตอบที่ถูกต้องคือ {correct_text}",
        "key_facts": "ทบทวนข้อผิดพลาดเพื่อพัฒนาความเข้าใจในรอบถัดไป"
    }


@app.post("/api/ai/summary")
async def get_ai_summary(req: AISummaryRequest):
    """Generates an intelligent personal report including accuracy %, mistake count, and weak concepts."""
    earned = float(req.earned_points) if req.earned_points is not None else float(req.correct_count)
    accuracy = round(min(100.0, (earned / max(req.total_count, 1)) * 100.0), 1)
    wrong_cnt = int(req.wrong_attempts or 0)

    if accuracy >= 90:
        title = "ระดับยอดเยี่ยม (Master Scholar)"
        badge = "🏆 ยอดเยี่ยม"
        feedback = f"ทำได้ {accuracy}% ({earned}/{req.total_count}) ผิด {wrong_cnt} ครั้ง — แม่นยำและเข้าใจเนื้อหาดีมาก!"
    elif accuracy >= 70:
        title = "ระดับดีมาก (Proficient Explorer)"
        badge = "🥈 ดีมาก"
        feedback = f"ทำได้ {accuracy}% ({earned}/{req.total_count}) ผิด {wrong_cnt} ครั้ง — เข้าใจภาพรวมได้ดี ลองทบทวนจุดที่พลาดอีกนิด"
    elif accuracy >= 50:
        title = "ระดับผ่านเกณฑ์ (Growing Learner)"
        badge = "🥉 ผ่านเกณฑ์"
        feedback = f"ทำได้ {accuracy}% ({earned}/{req.total_count}) ผิด {wrong_cnt} ครั้ง — ควรทบทวนหัวข้อที่ตอบผิดซ้ำ"
    else:
        title = "ต้องทบทวนเพิ่มเติม (Needs Practice)"
        badge = "🌱 กำลังพัฒนา"
        feedback = f"ทำได้ {accuracy}% ({earned}/{req.total_count}) ผิด {wrong_cnt} ครั้ง — แนะนำให้ดูเฉลยรายข้อและลองทำซ้ำอีกรอบ"

    missed_list = req.missed_questions or []
    missed_text = "\n".join([
        f"- {m.get('question', '')} (ผิด {m.get('wrong_count', 0)} ครั้ง, ได้ {m.get('credit', 0)} คะแนน)"
        for m in missed_list[:5] if isinstance(m, dict)
    ]) or "ไม่มีข้อที่พลาด"

    prompt = (
        f"สรุปผลการสอบภาษาไทยอย่างสุภาพชัดเจนให้นักเรียนชื่อ '{req.name}':\n"
        f"- คะแนนเนื้อหา: {earned}/{req.total_count} ({accuracy}%) | เวลา: {req.time_spent} วิ\n"
        f"- จำนวนครั้งที่ตอบผิดรวม: {wrong_cnt} ครั้ง\n"
        f"- ข้อที่ตอบผิดหรือได้คะแนนไม่เต็ม:\n{missed_text}\n"
        f"ช่วยวิเคราะห์จุดที่ผิดซ้ำและแนะนำสิ่งที่ควรทบทวนใน 3 ประโยคกระชับ"
    )
    ai_summary = await asyncio.to_thread(call_gemini, prompt)

    return {
        "success": True,
        "explorer_title": title,
        "badge": badge,
        "accuracy_pct": accuracy,
        "wrong_attempts": wrong_cnt,
        "ai_analysis": ai_summary or feedback,
        "recommendation": (
            f"พบการตอบผิดทั้งหมด {wrong_cnt} ครั้ง — แนะนำให้ทบทวนข้อที่ได้คะแนน 0 หรือ 0.5 ในรายการด้านล่าง"
            if wrong_cnt > 0 else "ยอดเยี่ยมมาก! ไม่มีการตอบผิดซ้ำเลย"
        )
    }


# --- FUNCTION CALLING / AGENT CHAT ENDPOINT ---

@app.post("/api/ai/agent_chat")
async def agent_chat(req: AIChatRequest):
    """Interactive chat with AI equipped with tools or FlagshipRouter."""
    t0 = time.time()
    result = await asyncio.to_thread(call_gemini_with_tools, req.message)
    latency_ms = int((time.time() - t0) * 1000)
    return {
        "success": True,
        "response": result["response"],
        "tool_calls": result["tool_calls"],
        "latency_ms": latency_ms,
        "engine": f"FlagshipRouter ({FLAGSHIP_FAST_MODEL})"
    }


# --- DATA DOWNLOAD / EXPORT ENDPOINTS ---

@app.get("/api/export/csv")
async def export_csv(code: Optional[str] = None, include_rank: Optional[int] = None):
    """Exports room leaderboard as a clean CSV file."""
    return _do_export_csv(code, include_rank=include_rank)


@app.get("/api/export/detailed_csv")
async def export_detailed_csv(code: Optional[str] = None, include_rank: Optional[int] = None):
    """Exports detailed per-question matrix CSV."""
    return _do_export_detailed_csv(code, include_rank=include_rank)


@app.get("/api/export/json")
async def export_json(request: Request, code: Optional[str] = None, include_rank: Optional[int] = None):
    """Exports room leaderboard, analytics %, and sanitized questions (or full questions to Host)."""
    room = manager.get_room(code)
    return _do_export_json(code, include_keys=is_authorized_host(request, room), include_rank=include_rank)

# --- GOOGLE APPS SCRIPT / CLOUD SYNC ENDPOINTS ---

class AppsScriptConfigPayload(BaseModel):
    url: str

@app.get("/api/sync/apps_script")
async def get_apps_script_status():
    current_url = get_apps_script_url()
    return {
        "url": current_url,
        "configured": bool(current_url),
        "has_script": os.path.exists(APPS_SCRIPT_FILE)
    }

@app.post("/api/sync/apps_script")
async def update_apps_script_url(payload: AppsScriptConfigPayload, request: Request):
    require_host(request, None)
    new_url = sanitize_http_url(payload.url) or ""
    if payload.url.strip() and not new_url:
        raise HTTPException(status_code=400, detail="URL ต้องขึ้นต้นด้วย https:// หรือ http://")
    try:
        with open(APPS_SCRIPT_URL_FILE, "w", encoding="utf-8") as f:
            f.write(new_url)
        return {"success": True, "message": "Google Apps Script Web App URL updated", "url": new_url}
    except Exception as e:
        return {"success": False, "error": str(e)}

@app.get("/api/sync/apps_script/code")
async def get_apps_script_code():
    if os.path.exists(APPS_SCRIPT_FILE):
        with open(APPS_SCRIPT_FILE, "r", encoding="utf-8") as f:
            return PlainTextResponse(f.read())
    return PlainTextResponse("// QuizSync.gs not found")


# ============================================================================
# TEAM SCORES, SAVED ROUNDS ARCHIVE, CLASSES & HOMEWORK SYSTEM
# ============================================================================
def _load_json_list(path: str, lock: threading.Lock) -> list:
    with lock:
        if not os.path.exists(path):
            return []
        try:
            with open(path, "r", encoding="utf-8") as f:
                d = json.load(f)
            return d if isinstance(d, list) else []
        except Exception:
            return []


def _save_json_list(path: str, lock: threading.Lock, items: list):
    with lock:
        atomic_write_json(path, items)


def _compute_team_scores_for_room(players_list: list, sorted_list: list) -> list:
    team_map = {}
    p_team = {p.get("player_key", ""): p.get("team", "") for p in players_list if p.get("team")}
    for s in sorted_list:
        t = s.get("team") or p_team.get(s.get("player_key", ""), "")
        if not t:
            continue
        ent = team_map.setdefault(t, {"team": t, "total_score": 0, "players_count": 0, "avg_accuracy": 0.0, "_accs": []})
        ent["total_score"] += int(s.get("score", 0) or 0)
        ent["players_count"] += 1
        ent["_accs"].append(float(s.get("accuracy_pct", 0) or 0))
    for p in players_list:
        t = p.get("team")
        if t and t not in team_map:
            team_map[t] = {"team": t, "total_score": 0, "players_count": 1, "avg_accuracy": 0.0, "_accs": []}
    out = []
    for ent in team_map.values():
        accs = ent.pop("_accs", [])
        ent["avg_accuracy"] = round(sum(accs) / len(accs), 1) if accs else 0.0
        out.append(ent)
    out.sort(key=lambda x: x["total_score"], reverse=True)
    return out


def save_round_snapshot(code: Optional[str] = None) -> dict:
    lb_data = _do_get_leaderboard(code)
    with manager._lock:
        room = manager.get_room(code)
        an = compute_room_analytics(room)
        rid = f"rnd_{room['code']}_{int(time.time())}"
        rec = {
            "round_id": rid,
            "room_code": room["code"],
            "title": room.get("title", ""),
            "mode": room.get("game_mode", "CLASSIC"),
            "class_id": room.get("class_id", ""),
            "started_at": room.get("started_at"),
            "ended_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "player_count": len(lb_data.get("students", [])) or len(lb_data.get("players", [])),
            "avg_accuracy": an.get("class_avg_accuracy_pct", 0),
            "leaderboard": lb_data.get("leaderboard", []),
            "team_scores": lb_data.get("team_scores", []),
            "analytics": an,
        }
    rounds = _load_json_list(GAME_ROUNDS_FILE, _rounds_lock)
    rounds = [r for r in rounds if r.get("round_id") != rid]
    rounds.insert(0, rec)
    _save_json_list(GAME_ROUNDS_FILE, _rounds_lock, rounds[:200])
    return rec


@app.get("/api/rounds")
async def api_list_rounds(class_id: Optional[str] = None, room_code: Optional[str] = None):
    rounds = _load_json_list(GAME_ROUNDS_FILE, _rounds_lock)
    if class_id:
        rounds = [r for r in rounds if r.get("class_id") == class_id]
    if room_code:
        rounds = [r for r in rounds if r.get("room_code") == room_code]
    summaries = [{
        "round_id": r.get("round_id"),
        "room_code": r.get("room_code"),
        "title": r.get("title"),
        "mode": r.get("mode"),
        "class_id": r.get("class_id", ""),
        "ended_at": r.get("ended_at", ""),
        "player_count": r.get("player_count", 0),
        "avg_accuracy": r.get("avg_accuracy", 0),
        "top_player": (r.get("leaderboard") or [{}])[0].get("name", "-") if r.get("leaderboard") else "-",
    } for r in rounds]
    return {"success": True, "rounds": summaries, "total": len(summaries)}


@app.get("/api/rounds/{round_id}")
async def api_get_round(round_id: str):
    rounds = _load_json_list(GAME_ROUNDS_FILE, _rounds_lock)
    for r in rounds:
        if r.get("round_id") == round_id:
            return {"success": True, "round": r}
    raise HTTPException(status_code=404, detail="ไม่พบประวัติรอบเกมนี้")


@app.delete("/api/rounds/{round_id}")
async def api_delete_round(round_id: str, request: Request):
    require_host(request, None)
    rounds = _load_json_list(GAME_ROUNDS_FILE, _rounds_lock)
    new_rounds = [r for r in rounds if r.get("round_id") != round_id]
    if len(new_rounds) == len(rounds):
        raise HTTPException(status_code=404, detail="ไม่พบประวัติรอบเกมนี้")
    _save_json_list(GAME_ROUNDS_FILE, _rounds_lock, new_rounds)
    return {"success": True, "deleted": round_id}


@app.get("/api/classes")
async def api_list_classes(student_id: Optional[str] = None, email: Optional[str] = None):
    classes = _load_json_list(CLASSES_FILE, _classes_lock)
    if student_id or email:
        sid_l = (student_id or "").strip().lower()
        em_l = (email or "").strip().lower()
        classes = [
            c for c in classes
            if any((sid_l and (s.get("student_id", "").lower() == sid_l)) or (em_l and (s.get("email", "").lower() == em_l)) for s in c.get("students", []))
        ]
    return {"success": True, "classes": classes, "total": len(classes)}


@app.post("/api/classes")
async def api_create_class(payload: dict, request: Request):
    require_host(request, None)
    name = str(payload.get("name") or "").strip()[:80]
    if not name:
        raise HTTPException(status_code=400, detail="กรุณาระบุชื่อห้องเรียน")
    subject = str(payload.get("subject") or "ทั่วไป").strip()[:80]
    classes = _load_json_list(CLASSES_FILE, _classes_lock)
    existing_codes = {c.get("class_code") for c in classes}
    code = ""
    for _ in range(20):
        cand = "".join(random.choices("ABCDEFGHJKLMNPQRSTUVWXYZ23456789", k=6))
        if cand not in existing_codes:
            code = cand
            break
    cls = {
        "class_id": f"cls_{int(time.time())}_{random.randint(100,999)}",
        "name": name,
        "subject": subject,
        "class_code": code or f"C{random.randint(10000,99999)}",
        "students": [],
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    classes.insert(0, cls)
    _save_json_list(CLASSES_FILE, _classes_lock, classes)
    return {"success": True, "class": cls}


@app.post("/api/classes/join")
async def api_join_class(payload: dict):
    code = str(payload.get("class_code") or "").strip().upper()
    name = sanitize_nickname(str(payload.get("name") or "").strip())[:40]
    sid = str(payload.get("student_id") or "-").strip()[:24] or "-"
    email = str(payload.get("email") or "").strip().lower()
    blook = str(payload.get("blook") or "cat").strip()
    if not code or not name:
        raise HTTPException(status_code=400, detail="กรุณากรอกรหัสคลาสและชื่อนักเรียน")
    classes = _load_json_list(CLASSES_FILE, _classes_lock)
    target = next((c for c in classes if c.get("class_code") == code), None)
    if not target:
        raise HTTPException(status_code=404, detail="ไม่พบรหัสห้องเรียนนี้")
    students = target.setdefault("students", [])
    dup = any((email and s.get("email") == email) or (s.get("name", "").lower() == name.lower() and s.get("student_id") == sid) for s in students)
    if not dup:
        students.append({"name": name, "student_id": sid, "email": email, "blook": blook, "joined_at": time.strftime("%Y-%m-%d %H:%M:%S")})
        _save_json_list(CLASSES_FILE, _classes_lock, classes)
    return {"success": True, "class": target}


@app.get("/api/classes/{class_id}")
async def api_get_class(class_id: str):
    classes = _load_json_list(CLASSES_FILE, _classes_lock)
    cls = next((c for c in classes if c.get("class_id") == class_id), None)
    if not cls:
        raise HTTPException(status_code=404, detail="ไม่พบห้องเรียนนี้")
    hws = [h for h in _load_json_list(HOMEWORK_FILE, _homework_lock) if h.get("class_id") == class_id]
    rounds = [r for r in _load_json_list(GAME_ROUNDS_FILE, _rounds_lock) if r.get("class_id") == class_id]
    return {"success": True, "class": cls, "homework_count": len(hws), "rounds_count": len(rounds)}


@app.delete("/api/classes/{class_id}")
async def api_delete_class(class_id: str, request: Request):
    require_host(request, None)
    classes = _load_json_list(CLASSES_FILE, _classes_lock)
    new_classes = [c for c in classes if c.get("class_id") != class_id]
    if len(new_classes) == len(classes):
        raise HTTPException(status_code=404, detail="ไม่พบห้องเรียนนี้")
    _save_json_list(CLASSES_FILE, _classes_lock, new_classes)
    return {"success": True, "deleted": class_id}


@app.get("/api/homework")
async def api_list_homework(class_id: Optional[str] = None):
    hws = _load_json_list(HOMEWORK_FILE, _homework_lock)
    if class_id:
        hws = [h for h in hws if not h.get("class_id") or h.get("class_id") == class_id]
    out = [{
        "hw_id": h.get("hw_id"),
        "title": h.get("title"),
        "class_id": h.get("class_id", ""),
        "mode": h.get("mode", "CLASSIC"),
        "due_date": h.get("due_date", ""),
        "max_attempts": int(h.get("max_attempts", 0) or 0),
        "question_count": len(h.get("questions", [])),
        "submission_count": len(h.get("submissions", [])),
        "created_at": h.get("created_at", ""),
    } for h in hws]
    return {"success": True, "homework": out, "total": len(out)}


@app.post("/api/homework")
async def api_create_homework(payload: dict, request: Request):
    require_host(request, None)
    title = str(payload.get("title") or "").strip()[:100]
    if not title:
        raise HTTPException(status_code=400, detail="กรุณาระบุหัวข้อการบ้าน")
    raw_qs = payload.get("questions")
    if not raw_qs:
        with manager._lock:
            raw_qs = copy.deepcopy(manager.get_room(None).get("questions", DEFAULT_QUESTIONS))
    qs = normalize_questions(raw_qs, default_time=0)
    hw = {
        "hw_id": f"hw_{int(time.time())}_{random.randint(100,999)}",
        "title": title,
        "class_id": str(payload.get("class_id") or "").strip(),
        "mode": str(payload.get("mode") or "CLASSIC").strip().upper(),
        "due_date": str(payload.get("due_date") or "").strip(),
        "max_attempts": max(0, int(payload.get("max_attempts", 0) or 0)),
        "questions": qs,
        "submissions": [],
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    hws = _load_json_list(HOMEWORK_FILE, _homework_lock)
    hws.insert(0, hw)
    _save_json_list(HOMEWORK_FILE, _homework_lock, hws)
    return {"success": True, "homework": hw}


@app.get("/api/homework/{hw_id}")
async def api_get_homework(hw_id: str, request: Request):
    hws = _load_json_list(HOMEWORK_FILE, _homework_lock)
    hw = next((h for h in hws if h.get("hw_id") == hw_id), None)
    if not hw:
        raise HTTPException(status_code=404, detail="ไม่พบการบ้านนี้")
    is_host = False
    try:
        require_host(request, None)
        is_host = True
    except Exception:
        is_host = False
    if is_host:
        return {"success": True, "homework": hw}
    sanitized = {
        "hw_id": hw["hw_id"],
        "title": hw["title"],
        "class_id": hw.get("class_id", ""),
        "mode": hw.get("mode", "CLASSIC"),
        "due_date": hw.get("due_date", ""),
        "max_attempts": hw.get("max_attempts", 0),
        "questions": [sanitize_question_for_student(q) for q in hw.get("questions", [])],
    }
    return {"success": True, "homework": sanitized}


@app.post("/api/homework/{hw_id}/submit")
async def api_submit_homework(hw_id: str, payload: dict):
    hws = _load_json_list(HOMEWORK_FILE, _homework_lock)
    hw = next((h for h in hws if h.get("hw_id") == hw_id), None)
    if not hw:
        raise HTTPException(status_code=404, detail="ไม่พบการบ้านนี้")
    name = sanitize_nickname(str(payload.get("name") or "นักเรียน").strip())[:40]
    sid = str(payload.get("student_id") or "-").strip()[:24] or "-"
    email = str(payload.get("email") or "").strip().lower()
    blook = str(payload.get("blook") or "cat").strip()
    subs = hw.setdefault("submissions", [])
    prev = [s for s in subs if (email and s.get("email") == email) or (s.get("name", "").lower() == name.lower() and s.get("student_id") == sid)]
    max_att = int(hw.get("max_attempts", 0) or 0)
    if max_att > 0 and len(prev) >= max_att:
        raise HTTPException(status_code=403, detail=f"ส่งการบ้านครบจำนวนสูงสุด ({max_att} ครั้ง) แล้ว")

    qs = hw.get("questions", [])
    ans_list = payload.get("answers") or []
    ans_map = {int(a.get("question_index", i)): a for i, a in enumerate(ans_list) if isinstance(a, dict)}
    earned = 0.0
    for idx, q in enumerate(qs):
        a = ans_map.get(idx, {})
        q_type = q.get("type", "SINGLE_CHOICE")
        if q_type == "SINGLE_CHOICE":
            if a.get("selected_index") == q.get("correct_index"):
                earned += 1.0
        elif q_type == "MULTIPLE_CHOICE":
            sel = sorted(set(int(x) for x in (a.get("selected_indices") or [])))
            cor = sorted(set(int(x) for x in (q.get("correct_indices") or [q.get("correct_index", 0)])))
            if sel == cor:
                earned += 1.0
            elif sel and set(sel).issubset(set(cor)):
                earned += 0.5
        else:
            txt = str(a.get("text_answer") or "").strip().lower()
            parts = [str(p).strip().lower() for p in (q.get("expected_parts") or []) if str(p).strip()]
            if parts and txt:
                hits = sum(1 for p in parts if p in txt)
                earned += round(hits / len(parts), 2)
    earned = round(earned, 2)
    total = max(1, len(qs))
    acc = round((earned / total) * 100.0, 1)
    sub_rec = {
        "name": name,
        "student_id": sid,
        "email": email,
        "blook": blook,
        "attempt": len(prev) + 1,
        "earned_points": earned,
        "total_count": total,
        "accuracy_pct": acc,
        "submitted_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    subs.append(sub_rec)
    _save_json_list(HOMEWORK_FILE, _homework_lock, hws)
    return {"success": True, "submission": sub_rec, "wallet_points_earned": int(earned * 50)}


@app.delete("/api/homework/{hw_id}")
async def api_delete_homework(hw_id: str, request: Request):
    require_host(request, None)
    hws = _load_json_list(HOMEWORK_FILE, _homework_lock)
    new_hws = [h for h in hws if h.get("hw_id") != hw_id]
    if len(new_hws) == len(hws):
        raise HTTPException(status_code=404, detail="ไม่พบการบ้านนี้")
    _save_json_list(HOMEWORK_FILE, _homework_lock, new_hws)
    return {"success": True, "deleted": hw_id}


# ============================================================================
# SECURITY SHIELD STATUS & CUSTOM GAME MODE PROJECTS + AI MODE BUILDER
# ============================================================================

@app.get("/api/security/status")
async def api_security_status():
    now = time.time()
    with _security_lock:
        expired = [ip for ip, until in SECURITY_STATS["active_bans"].items() if until <= now]
        for ip in expired:
            SECURITY_STATS["active_bans"].pop(ip, None)
        return {
            "status": "PROTECTED",
            "requests_scanned": SECURITY_STATS["requests_scanned"],
            "ddos_blocked": SECURITY_STATS["ddos_blocked"],
            "malware_blocked": SECURITY_STATS["malware_blocked"],
            "active_bans_count": len(SECURITY_STATS["active_bans"]),
            "ddos_limit": "220 req/10s (35 req/15s for AI/Auth)",
            "malware_scanner": "active",
        }


def _load_custom_modes() -> List[dict]:
    items = _load_json_list(CUSTOM_MODES_FILE, _custom_modes_lock)
    items.sort(key=lambda m: str(m.get("updated_at") or ""), reverse=True)
    return items


def _save_custom_modes(items: List[dict]):
    items_sorted = sorted(items, key=lambda m: str(m.get("updated_at") or ""), reverse=True)
    _save_json_list(CUSTOM_MODES_FILE, _custom_modes_lock, items_sorted)


def _normalize_custom_mode_fields(data: dict, fallback_name: str = "โหมดเกมกำหนดเอง") -> dict:
    def _int_clamp(val: Any, default: int, lo: int, hi: int) -> int:
        try:
            return max(lo, min(hi, int(val)))
        except Exception:
            return default

    def _bool_val(val: Any, default: bool) -> bool:
        if isinstance(val, bool):
            return val
        if isinstance(val, str):
            s = val.strip().lower()
            if s in ("true", "1", "yes", "on", "ใช่", "เปิด"):
                return True
            if s in ("false", "0", "no", "off", "ไม่", "ปิด"):
                return False
        if isinstance(val, (int, float)):
            return bool(val)
        return default

    name = str(data.get("name") or fallback_name).strip()[:100] or fallback_name
    points_per_q = _int_clamp(data.get("points_per_q", 100), 100, 10, 10000)
    time_per_q = _int_clamp(data.get("time_per_q", 20), 20, 5, 300)
    wrong_penalty = _int_clamp(data.get("wrong_penalty", 0), 0, 0, 5000)
    streak_x2 = _bool_val(data.get("streak_x2", True), True)
    teams_4 = _bool_val(data.get("teams_4", False), False)
    powerups = _bool_val(data.get("powerups", True), True)
    rules_summary = str(data.get("rules_summary") or "").strip()[:800]
    if not rules_summary:
        parts = [
            f"ตอบถูกได้ {points_per_q} คะแนน",
            f"จำกัดเวลา {time_per_q} วินาที/ข้อ",
            f"ตอบผิดหัก {wrong_penalty} คะแนน" if wrong_penalty > 0 else "ตอบผิดไม่หักคะแนน",
            "โบนัสสตรีคคูณ 2" if streak_x2 else "ไม่มีตัวคูณสตรีค",
            "แบ่งทีม 4 สี" if teams_4 else "แข่งขันเดี่ยว",
            "เปิดใช้ไอเทมพิเศษ" if powerups else "ปิดไอเทมพิเศษ (วัดความรู้ล้วน)",
        ]
        rules_summary = " • ".join(parts)
    return {
        "name": name,
        "points_per_q": points_per_q,
        "time_per_q": time_per_q,
        "wrong_penalty": wrong_penalty,
        "streak_x2": streak_x2,
        "teams_4": teams_4,
        "powerups": powerups,
        "rules_summary": rules_summary,
    }


def _synthesize_custom_mode_from_prompt(prompt_text: str) -> dict:
    p = (prompt_text or "").strip()
    pl = p.lower()

    # Extract explicit time (seconds / minutes)
    time_per_q = 20
    m_sec = re.search(r"(\d+)\s*(?:วิ(?:นาที)?|sec(?:onds?)?|s\b)", pl)
    m_min = re.search(r"(\d+)\s*(?:นาที|min(?:utes?)?)", pl)
    if m_sec:
        time_per_q = max(5, min(300, int(m_sec.group(1))))
    elif m_min:
        time_per_q = max(10, min(300, int(m_min.group(1)) * 60))
    elif any(k in pl for k in ("เร็ว", "ไว", "สายฟ้า", "blitz", "speed", "turbo", "rush", "flash", "ด่วน")):
        time_per_q = 10
    elif any(k in pl for k in ("ช้า", "สบาย", "ชิล", "วิเคราะห์", "คำนวณ", "exam", "สอบ", "chill", "marathon")):
        time_per_q = 35

    # Extract explicit points
    points_per_q = 100
    m_pts = re.search(r"(\d+)\s*(?:คะแนน|แต้ม|pts?|points?)", pl)
    if m_pts:
        points_per_q = max(10, min(10000, int(m_pts.group(1))))
    elif any(k in pl for k in ("เดือด", "โหด", "บอส", "boss", "hardcore", "ทวีคูณ", "high stakes", "mega")):
        points_per_q = 200

    # Wrong penalty
    wrong_penalty = 0
    m_pen = re.search(r"(?:หัก(?:คะแนน|แต้ม)?|ลบ|penalty|minus|deduct)\s*(\d+)", pl)
    if m_pen:
        wrong_penalty = max(0, min(5000, int(m_pen.group(1))))
    elif any(k in pl for k in ("หักคะแนน", "ติดลบ", "เอาตัวรอด", "โหด", "survival", "hardcore", "penalty", "deduct", "punish")):
        wrong_penalty = 50
    if any(k in pl for k in ("ไม่หัก", "no penalty", "safe", "สบาย")):
        wrong_penalty = 0

    # Teams 4
    teams_4 = any(k in pl for k in ("ทีม", "กลุ่ม", "4 สี", "สี", "team", "squad", "guild", "clan", "battle"))

    # Streak x2
    streak_x2 = True
    if any(k in pl for k in ("ไม่คูณ", "ไม่มีสตรีค", "no streak", "no combo", "flat", "exam", "สอบจริง")):
        streak_x2 = False
    elif any(k in pl for k in ("สตรีค", "ต่อเนื่อง", "คอมโบ", "คูณ", "x2", "streak", "combo", "multiplier")):
        streak_x2 = True

    # Powerups
    powerups = True
    if any(k in pl for k in ("ไม่ใช้ไอเทม", "ปิดไอเทม", "ไม่มีไอเทม", "วัดความรู้", "no powerup", "no item", "pure", "classic", "exam", "สอบจริง")):
        powerups = False
    elif any(k in pl for k in ("ไอเทม", "พลัง", "แกล้ง", "สกิล", "powerup", "power-up", "item", "skill", "chaos", "party")):
        powerups = True

    # Build evocative mode name
    if teams_4 and wrong_penalty > 0:
        name = "ศึก 4 ทีมเดือดเอาตัวรอด (Team Survival)"
    elif teams_4 and powerups:
        name = "มหาสงคราม 4 ทีมป่วน (4-Team Power Battle)"
    elif teams_4:
        name = "แข่งขัน 4 ทีมสามัคคี (4-Color Team Clash)"
    elif time_per_q <= 12:
        name = "สายฟ้าแลบวัดความไว (Blitz Speed Quiz)"
    elif wrong_penalty > 0:
        name = "โหมดเอาตัวรอดหักแต้ม (Hardcore Survival)"
    elif not powerups and not streak_x2:
        name = "โหมดสอบวัดผลมาตรฐาน (Pure Exam Mode)"
    elif powerups:
        name = "ปาร์ตี้ไอเทมป่วน (Powerup Arena)"
    else:
        name = "โหมดควิซท้าทายพิเศษ (Custom Challenge)"

    if p and len(p) <= 45 and not p.startswith("{"):
        name = f"{p[:36]}".strip()

    rules_summary = (
        f"โหมดที่ออกแบบจากคำสั่ง '{p[:80] or 'มาตรฐาน'}': "
        f"ตอบถูก +{points_per_q} คะแนน, เวลา {time_per_q} วิ/ข้อ, "
        f"{f'ตอบผิดหัก {wrong_penalty} คะแนน' if wrong_penalty > 0 else 'ตอบผิดไม่หักคะแนน'}, "
        f"{'เปิดโบนัสสตรีค x2' if streak_x2 else 'ปิดโบนัสสตรีค'}, "
        f"{'แบ่งแข่ง 4 ทีม' if teams_4 else 'แข่งเดี่ยวเก็บแต้ม'}, "
        f"{'เปิดใช้ไอเทมพิเศษระหว่างเกม' if powerups else 'ปิดไอเทมพิเศษ'}"
    )
    return _normalize_custom_mode_fields({
        "name": name,
        "points_per_q": points_per_q,
        "time_per_q": time_per_q,
        "wrong_penalty": wrong_penalty,
        "streak_x2": streak_x2,
        "teams_4": teams_4,
        "powerups": powerups,
        "rules_summary": rules_summary,
    })


@app.get("/api/custom_modes")
async def api_list_custom_modes():
    projects = _load_custom_modes()
    return {"success": True, "projects": projects}


@app.post("/api/custom_modes")
async def api_save_custom_mode(payload: dict):
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Invalid payload")
    norm = _normalize_custom_mode_fields(payload)
    mode_id = str(payload.get("id") or "").strip()[:64]
    description = str(payload.get("description") or "").strip()[:500]
    owner = str(payload.get("owner") or "Teacher").strip()[:80] or "Teacher"
    now_str = time.strftime("%Y-%m-%d %H:%M:%S")

    items = _load_custom_modes()
    existing = next((m for m in items if m.get("id") == mode_id), None) if mode_id else None
    if not mode_id:
        mode_id = f"cm_{int(time.time())}_{random.randint(100, 999)}"

    project = {
        "id": mode_id,
        "name": norm["name"],
        "description": description or norm["rules_summary"],
        "rules_summary": norm["rules_summary"],
        "points_per_q": norm["points_per_q"],
        "time_per_q": norm["time_per_q"],
        "wrong_penalty": norm["wrong_penalty"],
        "streak_x2": norm["streak_x2"],
        "teams_4": norm["teams_4"],
        "powerups": norm["powerups"],
        "owner": owner,
        "updated_at": now_str,
    }
    if existing:
        items = [project if m.get("id") == mode_id else m for m in items]
    else:
        items.insert(0, project)
    _save_custom_modes(items)
    return {"success": True, "project": project}


@app.delete("/api/custom_modes/{mode_id}")
async def api_delete_custom_mode(mode_id: str):
    items = _load_custom_modes()
    new_items = [m for m in items if m.get("id") != mode_id]
    if len(new_items) == len(items):
        raise HTTPException(status_code=404, detail="ไม่พบโปรเจกต์โหมดเกมนี้")
    _save_custom_modes(new_items)
    return {"success": True, "deleted": mode_id}


def _call_flagship_custom_mode_sync(prompt_text: str) -> Optional[dict]:
    sys_msg = (
        "You are a game designer for TempleQuiz. Output ONLY a single valid JSON object with keys: "
        "name (string), points_per_q (int 10..10000), time_per_q (int 5..300), "
        "wrong_penalty (int 0..5000), streak_x2 (bool), teams_4 (bool), powerups (bool), rules_summary (string in Thai). "
        "No markdown or extra prose."
    )
    user_msg = f"ออกแบบกติกาโหมดเกมตอบคำถามจากคำอธิบายนี้:\n{prompt_text[:600]}"
    per_router_timeout = 5 if len(FLAGSHIP_ROUTER_URLS) > 1 else 10
    for router_url in FLAGSHIP_ROUTER_URLS:
        endpoint = f"{router_url.rstrip('/')}/chat/completions"
        try:
            req_body = {
                "model": "claude-fable-5-2",
                "messages": [
                    {"role": "system", "content": sys_msg},
                    {"role": "user", "content": user_msg},
                ],
                "stream": False,
                "temperature": 0.4,
                "max_tokens": 500,
                "chat_template_kwargs": {"enable_thinking": False},
            }
            req = urllib.request.Request(
                endpoint,
                data=json.dumps(req_body).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {FLAGSHIP_ROUTER_KEY}",
                    "User-Agent": "TempleQuiz/1.0",
                },
            )
            with urllib.request.urlopen(req, timeout=per_router_timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
            parsed_text = parse_router_response(raw)
            obj = extract_json_from_ai(parsed_text)
            if isinstance(obj, dict) and obj.get("name"):
                return _normalize_custom_mode_fields(obj)
        except Exception as e:
            logger.warning(f"Custom mode AI ({router_url}) fallback triggered: {e}")
    return None


@app.post("/api/ai/build_custom_mode")
async def api_ai_build_custom_mode(payload: dict):
    prompt_text = str((payload or {}).get("prompt") or "").strip()
    ai_mode = None
    source = "Smart Rule Synthesizer (Instant Fallback)"
    if prompt_text:
        ai_mode = await asyncio.to_thread(_call_flagship_custom_mode_sync, prompt_text)
        if ai_mode:
            source = "FlagshipRouter (gemini-4-neon)"
    if not ai_mode:
        ai_mode = _synthesize_custom_mode_from_prompt(prompt_text or "โหมดเกมตอบคำถามมาตรฐาน")

    return {
        "success": True,
        "source": source,
        "mode": ai_mode,
        **ai_mode,
    }


if __name__ == "__main__":
    import socket
    port = int(os.environ.get("PORT", "80"))
    bound_ok = False
    last_err = None
    for _ in range(5):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("0.0.0.0", port))
            bound_ok = True
            break
        except Exception as e:
            last_err = e
            time.sleep(0.4)
        finally:
            try:
                s.close()
            except Exception:
                pass
    if not bound_ok:
        logger.warning(f"Port {port} not available ({last_err}), falling back to 8000")
        port = 8000

    print("\n" + "="*65)
    print("      QuizHub Pro — Upgraded AI, Google Login & 150-User Suite")
    print(f" Database: {ROOMS_FILE}")
    print(f" AI Primary: {FLAGSHIP_ROUTER_URL} ({FLAGSHIP_FAST_MODEL} / {FLAGSHIP_SMART_MODEL})")
    print(f" URL: http://localhost:{port} (Port {port})")
    print("="*65 + "\n")
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=port,
        backlog=4096,
        limit_concurrency=400,
        timeout_keep_alive=30
    )
