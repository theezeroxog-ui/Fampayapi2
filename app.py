#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Hardened Standalone FamPay UPI Payment & Gmail IMAP Verification API (Python 3.8+)
Zero external dependencies (pure Python standard library).

Bot API contract is 100% preserved:
    1. Create Order : POST/GET /v1/create?amount=100
    2. Check Status : GET      /v1/check?order_id=ord_...
    3. Verify Now   : POST     /v1/verify
    4. Health Check : GET      /health
"""

import os
import re
import sys
import math
import json
import time
import hmac
import hashlib
import random
import imaplib
import email
from email.header import decode_header
from email.utils import parsedate_to_datetime
from datetime import datetime, timezone, timedelta
from urllib.parse import quote, urlparse, parse_qs
from urllib.request import Request, urlopen
from http.server import HTTPServer, BaseHTTPRequestHandler

# ============================================================================
# 1. CONFIGURATION (Set secrets in Vercel / host Environment Variables!)
# ============================================================================
_DEFAULT_DIR = os.path.dirname(os.path.abspath(__file__))
_STORAGE_DIR = _DEFAULT_DIR if os.access(_DEFAULT_DIR, os.W_OK) else "/tmp"

_IMAP_MONTHS = (
    "", "Jan", "Feb", "Mar", "Apr", "May", "Jun",
    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
)


def _clamp_int(val, default, low, high):
    try:
        parsed = int(val)
    except Exception:
        return default
    return max(low, min(high, parsed))


CONFIG = {
    "fampay_upi": os.environ.get("FAMPAY_UPI_ID", "").strip(),
    "gmail_email": os.environ.get("GMAIL_EMAIL", "").strip().lower(),
    "gmail_app_password": re.sub(r"\s+", "", os.environ.get("GMAIL_APP_PASSWORD", "")),
    "merchant_name": os.environ.get("MERCHANT_NAME", "Merchant").strip(),
    "api_brand": os.environ.get("API_BRAND", "").strip(),
    "api_key": os.environ.get("FAMPAY_API_KEY", "").strip(),
    "webhook_url": os.environ.get("WEBHOOK_URL", "").strip(),
    "webhook_secret": os.environ.get("WEBHOOK_SECRET", "").strip(),
    "expiry_minutes": _clamp_int(os.environ.get("EXPIRY_MINUTES", "15"), 15, 1, 1440),
    "clock_skew_seconds": _clamp_int(os.environ.get("CLOCK_SKEW_SECONDS", "5"), 5, 0, 30),
    "allowed_senders": [
        s.strip().lower()
        for s in os.environ.get("ALLOWED_SENDERS", "").split(",")
        if s.strip()
    ],
    "redis_url": (
        os.environ.get("UPSTASH_REDIS_REST_URL")
        or os.environ.get("KV_REST_API_URL")
        or ""
    ).strip().rstrip("/"),
    "redis_token": (
        os.environ.get("UPSTASH_REDIS_REST_TOKEN")
        or os.environ.get("KV_REST_API_TOKEN")
        or ""
    ).strip(),
    "gmail_claim_label": os.environ.get("GMAIL_CLAIM_LABEL", "FamPayClaimed").strip() or "FamPayClaimed",
    "port": _clamp_int(os.environ.get("PORT", "8080"), 8080, 1, 65535),
    "storage_file": os.path.join(_STORAGE_DIR, ".fampay_orders.json"),
}

FAMPAY_SENDER_OR_SUBJECT_HINTS = (
    "fampay", "famapp", "fam pay", "fam app", "yesfam", "yes bank",
    "idfc", "hdfc", "icici", "sbi", "axis", "kotak", "upi",
    "credit alert", "money received", "payment received", "paid to you",
)

CREDIT_INDICATORS = (
    "received", "credited", "paid to you", "money received",
    "payment received", "credit alert", "sent you",
)

DEBIT_OR_REJECT_PATTERNS = (
    r"\bdebited\b",
    r"\byou\s+paid\b",
    r"\byou\s+sent\b",
    r"\bmoney\s+sent\b",
    r"\bpayment\s+sent\b",
    r"\btransferred\s+to\b",
    r"\bpaid\s+to\s+(?!you\b)",
    r"\bpayment\s+failed\b",
    r"\btransaction\s+failed\b",
    r"\bdeclined\b",
    r"\bunsuccessful\b",
    r"\breversed\b",
    r"\brefund\s+initiated\b",
)

MAX_BODY_BYTES = 65536
CLAIM_TTL_SECONDS = 30 * 24 * 3600
ORDER_TTL_SECONDS = 7 * 24 * 3600


# ============================================================================
# 2. REDIS / VERCEL KV REST CLIENT (Optional, Zero-Dependency Atomic Locks)
# ============================================================================
def redis_enabled():
    return bool(CONFIG["redis_url"] and CONFIG["redis_token"])


def redis_cmd(*args):
    """Execute a single Redis command via Upstash/Vercel KV REST API."""
    if not redis_enabled():
        return None
    try:
        payload = json.dumps(list(args)).encode("utf-8")
        req = Request(
            CONFIG["redis_url"],
            data=payload,
            headers={
                "Authorization": f"Bearer {CONFIG['redis_token']}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with urlopen(req, timeout=3) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if "error" in data:
                return None
            return data.get("result")
    except Exception:
        return None


def kv_get_json(key):
    raw = redis_cmd("GET", key)
    if not raw or not isinstance(raw, str):
        return None
    try:
        return json.loads(raw)
    except Exception:
        return None


def kv_set_json(key, value, ttl_seconds=ORDER_TTL_SECONDS):
    raw = json.dumps(value, ensure_ascii=False)
    if ttl_seconds:
        return redis_cmd("SET", key, raw, "EX", int(ttl_seconds)) == "OK"
    return redis_cmd("SET", key, raw) == "OK"


def kv_set_nx(key, value, ttl_seconds=CLAIM_TTL_SECONDS):
    """Atomic claim lock: returns True if claimed, False if already taken, None if Redis unavailable."""
    res = redis_cmd("SET", key, str(value), "NX", "EX", int(ttl_seconds))
    if res is None:
        return None
    return res == "OK"


def kv_exists(key):
    res = redis_cmd("EXISTS", key)
    if res is None:
        return None
    return int(res) > 0


def kv_pending_add(paise_val, order_id):
    if redis_enabled():
        redis_cmd("SADD", f"fp:pending:{paise_val}", order_id)
        redis_cmd("EXPIRE", f"fp:pending:{paise_val}", 86400)


def kv_pending_remove(paise_val, order_id):
    if redis_enabled():
        redis_cmd("SREM", f"fp:pending:{paise_val}", order_id)


def kv_pending_list(paise_val):
    res = redis_cmd("SMEMBERS", f"fp:pending:{paise_val}")
    return res if isinstance(res, list) else None


# ============================================================================
# 3. LOCAL STATE, HMAC ORDER SIGNING & UPI LINK BUILDER
# ============================================================================
def _load_state():
    empty = {"orders": {}, "claimed_utrs": {}, "claimed_msgs": {}}
    if not os.path.isfile(CONFIG["storage_file"]):
        return empty
    try:
        with open(CONFIG["storage_file"], "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return empty
        # Backward compatibility with legacy flat {order_id: order} format
        if "orders" not in data:
            orders = {k: v for k, v in data.items() if isinstance(v, dict) and str(k).startswith("ord_")}
            claimed_utrs = {}
            for o in orders.values():
                if o.get("status") == "paid" and o.get("utr"):
                    claimed_utrs[str(o["utr"]).upper()] = o.get("id")
            return {"orders": orders, "claimed_utrs": claimed_utrs, "claimed_msgs": {}}
        return {
            "orders": data.get("orders") if isinstance(data.get("orders"), dict) else {},
            "claimed_utrs": data.get("claimed_utrs") if isinstance(data.get("claimed_utrs"), dict) else {},
            "claimed_msgs": data.get("claimed_msgs") if isinstance(data.get("claimed_msgs"), dict) else {},
        }
    except Exception:
        return empty


def _save_state(state):
    now_ts = int(time.time())
    orders = state.get("orders", {})
    # Prune stale orders older than 7 days to keep JSON compact
    pruned_orders = {
        oid: o for oid, o in orders.items()
        if isinstance(o, dict) and (now_ts - int(o.get("created_ts") or now_ts)) <= ORDER_TTL_SECONDS
    }
    state["orders"] = pruned_orders
    try:
        with open(CONFIG["storage_file"], "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2, ensure_ascii=False)
    except Exception:
        pass


def _signing_key():
    material = f"{CONFIG['api_key']}:{CONFIG['webhook_secret']}:{CONFIG['fampay_upi']}"
    return hashlib.sha256(material.encode("utf-8")).digest()


def sign_reference(created_ts, paise_val, nonce=None):
    """Build a 12-digit numeric reference: 4-digit nonce + 8-digit HMAC tag."""
    if nonce is None:
        nonce = f"{random.SystemRandom().randint(0, 9999):04d}"
    msg = f"{int(created_ts)}:{int(paise_val)}:{nonce}".encode("utf-8")
    digest = hmac.new(_signing_key(), msg, hashlib.sha256).hexdigest()
    tag = int(digest[:12], 16) % 100_000_000
    return f"{nonce}{tag:08d}"


def verify_signed_reference(created_ts, paise_val, reference):
    ref = str(reference or "")
    if not re.fullmatch(r"\d{12}", ref):
        return False
    expected = sign_reference(created_ts, paise_val, nonce=ref[:4])
    return hmac.compare_digest(ref, expected)


def reconstruct_serverless_order(order_id):
    """Reconstruct order only if its 12-digit reference carries a valid HMAC signature."""
    m = re.match(r"^ord_(\d{10})_(\d+)_(\d{12})$", str(order_id or "").strip())
    if not m:
        return None
    created_ts = int(m.group(1))
    paise = int(m.group(2))
    reference = m.group(3)
    if paise < 100 or not verify_signed_reference(created_ts, paise, reference):
        return None
    amount = round(paise / 100.0, 2)
    exp_ts = created_ts + (CONFIG["expiry_minutes"] * 60)
    return {
        "id": order_id,
        "amount": amount,
        "payable_amount": amount,
        "provider": "fampay",
        "upi_id": CONFIG["fampay_upi"],
        "reference": reference,
        "utr": None,
        "status": "pending",
        "created_ts": created_ts,
        "expires_ts": exp_ts,
        "created_at": datetime.fromtimestamp(created_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": datetime.fromtimestamp(exp_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "paid_at": None,
    }


def load_order_with_state(order_id, state):
    order = kv_get_json(f"fp:order:{order_id}") if redis_enabled() else None
    if not order:
        order = state["orders"].get(order_id)
    if not order:
        order = reconstruct_serverless_order(order_id)
    return order


def persist_order(order, state):
    state["orders"][order["id"]] = order
    _save_state(state)
    if redis_enabled():
        kv_set_json(f"fp:order:{order['id']}", order, ttl_seconds=ORDER_TTL_SECONDS)
        paise_val = amount_in_paise(order.get("payable_amount") or order.get("amount"))
        if paise_val is not None:
            if order.get("status") == "pending":
                kv_pending_add(paise_val, order["id"])
            else:
                kv_pending_remove(paise_val, order["id"])


def build_upi_link(upi_id, amount, merchant_name, order_id, reference):
    note = order_id or reference or "Payment"
    tr = reference or order_id or ""
    return (
        f"upi://pay?pa={quote(upi_id)}"
        f"&pn={quote(merchant_name or 'Merchant')}"
        f"&am={amount:.2f}"
        f"&cu=INR"
        f"&tn={quote(note)}"
        f"&tr={quote(tr)}"
    )


# ============================================================================
# 4. FAMPAY EMAIL PARSING & ANTI-REPLAY MATCHING ENGINE
# ============================================================================
TRUSTED_AUTH_DOMAINS = (
    "famapp.in", "fampay.in", "yesbank.in", "yesbank.co.in",
    "idfcfirstbank.com", "hdfcbank.net", "hdfcbank.com",
    "icicibank.com", "sbi.co.in", "axisbank.com", "kotak.com",
)


def _is_trusted_credit_header(sender, subject, auth_results):
    """Verify authentic bank/FamApp header & reject forwarded/self-sent/spoofed emails."""
    sender_l = (sender or "").lower()
    subj_l = (subject or "").strip().lower()
    auth_l = (auth_results or "").lower()

    if not sender_l:
        return False
    if CONFIG["gmail_email"] and CONFIG["gmail_email"] in sender_l:
        return False
    if re.match(r"^(?:re|fwd?|fw)\s*:", subj_l):
        return False
    if "dkim=fail" in auth_l or "dmarc=fail" in auth_l:
        return False
    if CONFIG["allowed_senders"]:
        if not any(allowed in sender_l for allowed in CONFIG["allowed_senders"]):
            return False

    sender_trusted = any(f"@{dom}" in sender_l or f".{dom}" in sender_l for dom in TRUSTED_AUTH_DOMAINS)
    if not sender_trusted:
        return False
    if auth_l:
        dkim_ok = ("dkim=pass" in auth_l) or ("dmarc=pass" in auth_l)
        domain_ok = any(dom in auth_l for dom in TRUSTED_AUTH_DOMAINS)
        if not (dkim_ok and domain_ok):
            return False

    for pat in DEBIT_OR_REJECT_PATTERNS:
        if re.search(pat, subj_l, re.IGNORECASE):
            return False
    return True


def looks_like_fampay_credit(sender, subject, body_preview, auth_results=""):
    """Accept only incoming FamPay/bank credit alerts; reject outgoing debits, failures, and spam."""
    if not _is_trusted_credit_header(sender, subject, auth_results):
        return False
    subj_l = (subject or "").lower()
    body_l = (body_preview or "")[:1200].lower()
    body_main = body_l.split("disclaimer:")[0]
    combined = f"{subj_l} {body_main}"
    for pat in DEBIT_OR_REJECT_PATTERNS:
        if re.search(pat, combined, re.IGNORECASE):
            return False
    return any(ind in combined for ind in CREDIT_INDICATORS)


def extract_fampay_txn_id(text):
    if not text:
        return None
    m = re.search(r"\b(FMP[A-Z0-9]{8,24})\b", text, re.IGNORECASE)
    return m.group(1).upper() if m else None


def extract_utr(text):
    if not text:
        return None
    explicit = re.search(
        r"\b(?:UTR|RRN|UPI\s*Ref(?:erence)?(?:\s*No)?|Ref(?:erence)?\s*(?:No|Id|Number|#)?|Txn\s*(?:Id|Ref|Number)?)\s*[:\s#]*([0-9]{12})\b",
        text,
        re.IGNORECASE,
    )
    if explicit:
        return explicit.group(1)
    fmp = extract_fampay_txn_id(text)
    if fmp:
        return fmp
    bare = re.search(r"(?:^|[^A-Za-z0-9])([0-9]{12})(?:[^A-Za-z0-9]|$)", text)
    return bare.group(1) if bare else None


def extract_purpose(text):
    if not text:
        return None
    direct = re.search(r"\b((?:test_)?ord_[0-9a-zA-Z_]{6,48})\b", text, re.IGNORECASE)
    if direct:
        return direct.group(1)
    m = re.search(r"(?:Purpose|Note|Remark|Remarks|Description|Message)[:\s]+([A-Za-z0-9_\-]{6,40})", text, re.IGNORECASE)
    return m.group(1) if m else None


def extract_amount(text):
    if not text:
        return None
    patterns = [
        r"(?:successfully\s+received|you\s+received|received|credited(?:\s+(?:with|by|for))?|paid\s+to\s+you)\s*(?:Rs\.?|INR|₹)\s*([\d,]+(?:\.\d{1,2})?)",
        r"(?:Rs\.?|INR|₹)\s*([\d,]+(?:\.\d{1,2})?)\s*(?:received|credited|paid\s+to\s+you)",
        r"(?:Rs\.?|INR|₹)\s*([\d,]+(?:\.\d{1,2})?)",
        r"amount\s*[:\-]?\s*(?:Rs\.?|INR|₹)?\s*([\d,]+(?:\.\d{1,2})?)",
    ]
    for pat in patterns:
        m = re.search(pat, text, re.IGNORECASE)
        if m and m.group(1):
            try:
                val = float(m.group(1).replace(",", ""))
                if math.isfinite(val) and val > 0:
                    return val
            except ValueError:
                pass
    return None


def decode_mime_header_str(value):
    if not value:
        return ""
    parts = decode_header(value)
    decoded = []
    for content, enc in parts:
        if isinstance(content, bytes):
            decoded.append(content.decode(enc or "utf-8", errors="replace"))
        else:
            decoded.append(str(content))
    return "".join(decoded)


def extract_message_body(msg):
    collected = []
    if msg.is_multipart():
        for part in msg.walk():
            ctype = (part.get_content_type() or "").lower()
            if ctype in ("text/plain", "text/html"):
                payload = part.get_payload(decode=True)
                if payload:
                    charset = part.get_content_charset() or "utf-8"
                    collected.append(payload.decode(charset, errors="replace"))
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            charset = msg.get_content_charset() or "utf-8"
            collected.append(payload.decode(charset, errors="replace"))

    raw_text = "\n".join(collected)
    raw_text = re.sub(r"<style[^>]*>[\s\S]*?</style>", " ", raw_text, flags=re.IGNORECASE)
    raw_text = re.sub(r"<script[^>]*>[\s\S]*?</script>", " ", raw_text, flags=re.IGNORECASE)
    raw_text = re.sub(r"<[^>]+>", " ", raw_text)
    raw_text = raw_text.replace("&#8377;", "₹").replace("&₹;", "₹")
    return re.sub(r"\s+", " ", raw_text).strip()


def normalize_ref(val):
    return re.sub(r"[^a-z0-9]", "", str(val or "").lower())


def amount_in_paise(val):
    try:
        fval = float(val)
        if not math.isfinite(fval):
            return None
        return int(round(fval * 100))
    except Exception:
        return None


def _parse_imap_internaldate(header_bytes, msg):
    """Extract authoritative server-side UTC timestamp from IMAP INTERNALDATE (fallback: Date header)."""
    if header_bytes:
        m = re.search(rb'INTERNALDATE\s+"([^"]+)"', header_bytes, re.IGNORECASE)
        if m:
            raw_dt = m.group(1).decode("ascii", errors="ignore").strip()
            try:
                dt = datetime.strptime(raw_dt, "%d-%b-%Y %H:%M:%S %z")
                return int(dt.timestamp())
            except Exception:
                pass
        try:
            t = imaplib.Internaldate2tuple(header_bytes)
            if t:
                return int(time.mktime(t))
        except Exception:
            pass

    date_hdr = msg.get("Date", "")
    if date_hdr:
        try:
            dt = parsedate_to_datetime(date_hdr)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return int(dt.timestamp())
        except Exception:
            pass
    return 0


def _has_claim_label(header_bytes):
    if not header_bytes:
        return False
    label = CONFIG["gmail_claim_label"].lower().encode("ascii", errors="ignore")
    m = re.search(rb"X-GM-LABELS\s+\(([^)]*)\)", header_bytes, re.IGNORECASE)
    if not m:
        return False
    return label in m.group(1).lower()


def _extract_gm_msgid(header_bytes):
    if not header_bytes:
        return None
    m = re.search(rb"X-GM-MSGID\s+(\d+)", header_bytes, re.IGNORECASE)
    return m.group(1).decode("ascii") if m else None


def _build_msg_claim_key(gm_msgid, msg, rec_ts, sender, subj, raw_text):
    if gm_msgid:
        return f"gm_{gm_msgid}"
    mid_hdr = (msg.get("Message-ID") or "").strip()
    if mid_hdr:
        return "mid_" + hashlib.sha256(mid_hdr.encode("utf-8")).hexdigest()[:32]
    fp = f"{rec_ts}|{sender}|{subj}|{raw_text[:300]}"
    return "fp_" + hashlib.sha256(fp.encode("utf-8")).hexdigest()[:32]


def is_eligible_mail(mail, order):
    email_paise = amount_in_paise(mail.get("amount"))
    order_paise = amount_in_paise(order.get("payable_amount") or order.get("amount"))
    if email_paise is None or order_paise is None or email_paise != order_paise:
        return False

    rec_ts = int(mail.get("received_ts") or 0)
    cre_ts = int(order.get("created_ts") or 0)
    exp_ts = int(order.get("expires_ts") or (cre_ts + 900))
    if rec_ts <= 0 or cre_ts <= 0:
        return False

    skew = CONFIG["clock_skew_seconds"]
    return (cre_ts - skew) <= rec_ts <= (exp_ts + 60)


def matches_explicit_reference(mail, order):
    if not is_eligible_mail(mail, order):
        return False
    order_id = normalize_ref(order.get("id"))
    pay_ref = normalize_ref(order.get("reference") or order.get("utr"))
    m_oid = normalize_ref(mail.get("orderId"))
    m_raw = normalize_ref(mail.get("raw"))
    m_sub = normalize_ref(mail.get("subject"))

    if order_id and (m_oid == order_id or order_id in m_raw or order_id in m_sub):
        return True
    if pay_ref and len(pay_ref) >= 6 and (pay_ref in m_raw or pay_ref in m_sub):
        return True
    return False


def _mark_gmail_claimed(imap, uid):
    if not imap or not uid:
        return False
    label = CONFIG["gmail_claim_label"]
    try:
        typ, _ = imap.uid("store", uid, "+X-GM-LABELS", f"({label})")
        if typ == "OK":
            return True
        imap.create(label)
        typ, _ = imap.uid("store", uid, "+X-GM-LABELS", f"({label})")
        return typ == "OK"
    except Exception:
        return False


def fetch_fampay_emails(keep_open=False):
    user = CONFIG["gmail_email"]
    pw = CONFIG["gmail_app_password"]
    debug = {"connected": False, "totalScanned": 0, "famMatched": 0, "skippedClaimed": 0, "error": None}
    results = []
    if not user or not pw:
        debug["error"] = "Missing GMAIL_EMAIL or GMAIL_APP_PASSWORD environment variable"
        return {"emails": results, "debug": debug, "imap": None}

    imap = None
    try:
        imap = imaplib.IMAP4_SSL("imap.gmail.com", 993, timeout=22)
        imap.login(user, pw)
        debug["connected"] = True
        typ, sel = imap.select("INBOX", readonly=False)
        total = int(sel[0]) if (typ == "OK" and sel and sel[0]) else 0
        if total <= 0:
            if not keep_open:
                try: imap.shutdown()
                except Exception: pass
                imap = None
            return {"emails": results, "debug": debug, "imap": imap}

        start = max(1, total - 11)
        debug["totalScanned"] = (total - start) + 1
        typ, hdr_data = imap.fetch(
            f"{start}:{total}",
            "(UID INTERNALDATE X-GM-LABELS X-GM-MSGID BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE MESSAGE-ID AUTHENTICATION-RESULTS)])",
        )
        if typ != "OK" or not hdr_data:
            typ, hdr_data = imap.fetch(
                f"{start}:{total}",
                "(UID INTERNALDATE BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE MESSAGE-ID AUTHENTICATION-RESULTS)])",
            )

        candidates = []
        if typ == "OK" and hdr_data:
            for item in hdr_data:
                if not (isinstance(item, tuple) and len(item) >= 2):
                    continue
                meta_b = item[0] or b""
                hdr_b = item[1] or b""
                if _has_claim_label(meta_b):
                    debug["skippedClaimed"] += 1
                    continue
                hmsg = email.message_from_bytes(hdr_b)
                subj = decode_mime_header_str(hmsg.get("Subject", ""))
                sender = decode_mime_header_str(hmsg.get("From", ""))
                auth_res = decode_mime_header_str(hmsg.get("Authentication-Results", ""))
                if not _is_trusted_credit_header(sender, subj, auth_res):
                    continue
                uid_m = re.search(rb"UID\s+(\d+)", meta_b, re.IGNORECASE)
                seq_m = re.match(r"^\s*(\d+)\s+\(", meta_b.decode("latin-1", errors="ignore"))
                uid_s = uid_m.group(1).decode("ascii") if uid_m else None
                seq_s = seq_m.group(1) if seq_m else None
                rec_ts = _parse_imap_internaldate(meta_b, hmsg)
                if uid_s or seq_s:
                    candidates.append((uid_s, seq_s, meta_b, sender, subj, auth_res, rec_ts))

        min_ts = int(time.time()) - ((CONFIG["expiry_minutes"] + 10) * 60)
        recent = [c for c in reversed(candidates) if (c[6] <= 0 or c[6] >= min_ts) and c[0]][:8]
        if recent:
            uid_csv = ",".join(c[0] for c in recent)
            typ_b, bdata = imap.uid("fetch", uid_csv, "(UID BODY.PEEK[])")
            body_by_uid = {}
            if typ_b == "OK" and bdata:
                for it in bdata:
                    if isinstance(it, tuple) and len(it) >= 2 and it[1]:
                        um = re.search(rb"UID\s+(\d+)", it[0] or b"", re.IGNORECASE)
                        if um:
                            body_by_uid[um.group(1).decode("ascii")] = it[1]
            for uid_s, seq_s, meta_b, sender, subj, auth_res, rec_ts in recent:
                raw_bytes = body_by_uid.get(uid_s)
                if not raw_bytes:
                    continue
                msg = email.message_from_bytes(raw_bytes)
                if rec_ts <= 0:
                    rec_ts = _parse_imap_internaldate(meta_b, msg)
                if rec_ts <= 0:
                    continue
                body_text = extract_message_body(msg)
                if not looks_like_fampay_credit(sender, subj, body_text, auth_res):
                    continue
                debug["famMatched"] += 1
                amt = extract_amount(subj) or extract_amount(body_text)
                full_text = f"{subj}\n{body_text}"
                utr = extract_utr(full_text)
                fmp = extract_fampay_txn_id(full_text)
                oid = extract_purpose(full_text)
                gm_msgid = _extract_gm_msgid(meta_b)
                msg_key = _build_msg_claim_key(gm_msgid, msg, rec_ts, sender.lower(), subj, body_text)
                if amt is not None and (utr or fmp):
                    results.append({
                        "uid": uid_s,
                        "msgKey": msg_key,
                        "utr": (utr or fmp or "").upper() or None,
                        "fampayTxnId": fmp,
                        "orderId": oid,
                        "amount": amt,
                        "subject": subj,
                        "from": sender.lower(),
                        "received_ts": rec_ts,
                        "receivedAt": datetime.fromtimestamp(rec_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "raw": body_text[:600],
                    })
    except Exception as exc:
        debug["error"] = str(exc)
    if not keep_open and imap is not None:
        try: imap.shutdown()
        except Exception: pass
        imap = None
    return {"emails": results, "debug": debug, "imap": imap}


def _claim_email_atomically(mail, order_id, state, imap=None):
    """Ensure an email/UTR can NEVER be used by more than one order."""
    msg_key = mail.get("msgKey")
    utr = (mail.get("utr") or mail.get("fampayTxnId") or "").strip().upper()

    if msg_key and msg_key in state["claimed_msgs"]:
        return False
    if utr and utr in state["claimed_utrs"]:
        return False

    if redis_enabled():
        if msg_key:
            locked_msg = kv_set_nx(f"fp:claim:msg:{msg_key}", order_id, CLAIM_TTL_SECONDS)
            if locked_msg is False:
                return False
        if utr:
            locked_utr = kv_set_nx(f"fp:claim:utr:{utr}", order_id, CLAIM_TTL_SECONDS)
            if locked_utr is False:
                if msg_key:
                    redis_cmd("DEL", f"fp:claim:msg:{msg_key}")
                return False

    uid = mail.get("uid")
    if uid:
        uid_str = uid.decode() if isinstance(uid, bytes) else str(uid)
        if imap is not None:
            _mark_gmail_claimed(imap, uid_str)
        elif CONFIG["gmail_email"] and CONFIG["gmail_app_password"]:
            tmp_imap = None
            try:
                tmp_imap = imaplib.IMAP4_SSL("imap.gmail.com", 993, timeout=20)
                tmp_imap.login(CONFIG["gmail_email"], CONFIG["gmail_app_password"])
                tmp_imap.select("INBOX", readonly=False)
                _mark_gmail_claimed(tmp_imap, uid_str)
            except Exception:
                pass
            finally:
                if tmp_imap is not None:
                    try: tmp_imap.shutdown()
                    except Exception: pass

    if msg_key:
        state["claimed_msgs"][msg_key] = order_id
    if utr:
        state["claimed_utrs"][utr] = order_id
    return True


def _is_already_claimed(mail, state):
    msg_key = mail.get("msgKey")
    utr = (mail.get("utr") or mail.get("fampayTxnId") or "").strip().upper()
    if msg_key and msg_key in state["claimed_msgs"]:
        return True
    if utr and utr in state["claimed_utrs"]:
        return True
    if redis_enabled():
        if msg_key and kv_exists(f"fp:claim:msg:{msg_key}") is True:
            return True
        if utr and kv_exists(f"fp:claim:utr:{utr}") is True:
            return True
    return False


def _count_pending_same(order, state):
    target_paise = amount_in_paise(order.get("payable_amount") or order.get("amount"))
    now_ts = int(time.time())
    pending_ids = set()

    for o in state["orders"].values():
        if (
            o.get("status") == "pending"
            and int(o.get("expires_ts") or 0) >= now_ts
            and amount_in_paise(o.get("payable_amount") or o.get("amount")) == target_paise
        ):
            pending_ids.add(o.get("id"))

    if redis_enabled() and target_paise is not None:
        r_ids = kv_pending_list(target_paise)
        if r_ids is not None:
            for oid in r_ids:
                ro = kv_get_json(f"fp:order:{oid}")
                if ro and ro.get("status") == "pending" and int(ro.get("expires_ts") or 0) >= now_ts:
                    pending_ids.add(oid)
                elif ro and (ro.get("status") != "pending" or int(ro.get("expires_ts") or 0) < now_ts):
                    kv_pending_remove(target_paise, oid)

    if order.get("status") == "pending" and int(order.get("expires_ts") or 0) >= now_ts:
        pending_ids.add(order.get("id"))

    return pending_ids


def _send_webhook(order):
    url = CONFIG["webhook_url"]
    if not url or not (url.startswith("https://") or url.startswith("http://")):
        return
    try:
        payload = json.dumps({
            "event": "payment.Success",
            "status": "paid",
            "order_id": order["id"],
            "amount": order["amount"],
            "utr": order["utr"],
            "paid_at": order["paid_at"],
        }).encode("utf-8")
        secret = CONFIG["webhook_secret"] or CONFIG["api_key"]
        sig = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
        req = Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json", "X-PayZapy-Signature": sig},
            method="POST",
        )
        urlopen(req, timeout=4)
    except Exception:
        pass


def verify_order_against_mailbox(order, state):
    scan = fetch_fampay_emails(keep_open=True)
    emails = scan["emails"]
    debug = scan["debug"]
    imap = scan.get("imap")
    try:
        pending_ids = _count_pending_same(order, state)
        single_pending = (len(pending_ids) == 1 and order.get("id") in pending_ids)

        for explicit_only in (True, False):
            if not explicit_only and not single_pending:
                continue
            for mail in emails:
                if _is_already_claimed(mail, state):
                    continue
                matched = matches_explicit_reference(mail, order) if explicit_only else is_eligible_mail(mail, order)
                if not matched:
                    continue
                if not _claim_email_atomically(mail, order["id"], state, imap=imap):
                    continue
                order["status"] = "paid"
                order["utr"] = mail.get("utr") or mail.get("fampayTxnId") or order.get("reference")
                order["paid_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                persist_order(order, state)
                _send_webhook(order)
                return {"paid": True, "debug": debug}
        return {"paid": False, "debug": debug}
    finally:
        if imap is not None:
            try: imap.shutdown()
            except Exception: pass


# ============================================================================
# 5. HTTP SERVER & VERCEL SERVERLESS HANDLER (`handler` class)
# ============================================================================
class handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def _send_json(self, payload, status=200):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-API-Key, Authorization")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-API-Key, Authorization")
        self.end_headers()

    def do_GET(self):
        self._handle_request("GET")

    def do_POST(self):
        self._handle_request("POST")

    def _handle_request(self, method):
        parsed = urlparse(self.path)
        query = {k.strip().lower(): v[0].strip() for k, v in parse_qs(parsed.query).items() if v}
        if "=" in parsed.path:
            tail = parsed.path.split("/")[-1]
            for k, v in parse_qs(tail).items():
                ck = k.strip().lower()
                if ck and ck not in query and v:
                    query[ck] = v[0].strip()

        try:
            raw_len = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            raw_len = 0
        raw_len = max(0, min(raw_len, MAX_BODY_BYTES))

        body = {}
        if raw_len > 0:
            try:
                parsed_body = json.loads(self.rfile.read(raw_len).decode("utf-8"))
                if isinstance(parsed_body, dict):
                    body = parsed_body
            except Exception:
                body = {}

        action = str(query.get("action") or body.get("action") or "").strip().lower()
        if not action:
            if "/check" in parsed.path:
                action = "check"
            elif "/verify" in parsed.path:
                action = "verify"
            elif "/health" in parsed.path:
                action = "health"
            elif query.get("order_id") or body.get("order_id"):
                action = "check"
            else:
                action = "create"

        if action == "health":
            return self._send_json({
                "status": "ok",
                "provider": "fampay",
                "mode": "standalone_python",
                "persistence": "upstash_redis+gmail_label" if redis_enabled() else "gmail_label+local",
                "fampay_upi": CONFIG["fampay_upi"],
                "gmail": CONFIG["gmail_email"],
                "api_by": CONFIG["api_brand"],
                "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            })

        state = _load_state()

        if action == "cancel":
            order_id = str(query.get("order_id") or body.get("order_id") or query.get("id") or "").strip()
            if not order_id:
                return self._send_json({"status": "error", "message": "order_id parameter is required"}, 400)
            order = load_order_with_state(order_id, state)
            if order and order.get("status") == "pending":
                order["status"] = "cancelled"
                persist_order(order, state)
            return self._send_json({"status": "cancelled", "order_id": order_id})

        if action in ("check", "verify"):
            order_id = str(query.get("order_id") or body.get("order_id") or query.get("id") or "").strip()
            if not order_id:
                return self._send_json({"status": "error", "message": "order_id parameter is required"}, 400)

            order = load_order_with_state(order_id, state)
            if not order:
                return self._send_json({"status": "error", "message": "Order not found"}, 404)

            if order.get("status") == "pending" and int(time.time()) > int(order.get("expires_ts", 0)):
                order["status"] = "expired"
                persist_order(order, state)

            verify_debug = None
            if order.get("status") == "pending":
                res = verify_order_against_mailbox(order, state)
                verify_debug = res.get("debug")

            return self._send_json({
                "status": order["status"],
                "order_id": order["id"],
                "amount": float(order["amount"]),
                "payable_amount": float(order["payable_amount"]),
                "provider": "fampay",
                "utr": order.get("utr"),
                "time": order.get("created_at"),
                "paid_at": order.get("paid_at"),
                "debug": verify_debug,
                "api_by": CONFIG["api_brand"],
            })

        # Create Order (fail closed if FAMPAY_API_KEY or FAMPAY_UPI_ID is not configured)
        if not CONFIG["api_key"]:
            return self._send_json({"status": "error", "code": "SERVER_MISCONFIGURED", "message": "FAMPAY_API_KEY is not configured on server."}, 500)
        if not CONFIG["fampay_upi"]:
            return self._send_json({"status": "error", "code": "SERVER_MISCONFIGURED", "message": "FAMPAY_UPI_ID is not configured on server."}, 500)

        req_key = str(
            self.headers.get("X-API-Key")
            or query.get("api_key")
            or query.get("apikey")
            or query.get("key")
            or body.get("api_key")
            or body.get("apikey")
            or body.get("key")
            or ""
        ).strip()
        auth_hdr = self.headers.get("Authorization", "")
        if not req_key and auth_hdr.lower().startswith("bearer "):
            req_key = auth_hdr[7:].strip()

        if not req_key or not hmac.compare_digest(req_key, CONFIG["api_key"]):
            return self._send_json({"status": "error", "code": "INVALID_API_KEY", "message": "Valid X-API-Key or api_key/apikey parameter is required."}, 401)

        try:
            raw_amt = body.get("amount") if body.get("amount") is not None else query.get("amount")
            amount = round(float(raw_amt or 0), 2)
        except Exception:
            amount = 0.0

        if not math.isfinite(amount) or amount < 1.0 or amount > 1000000.0:
            return self._send_json({"status": "error", "message": "Invalid amount. Allowed range is ₹1.00 to ₹10,00,000.00"}, 400)

        now_ts = int(time.time())
        exp_ts = now_ts + (CONFIG["expiry_minutes"] * 60)
        paise_val = int(round(amount * 100))
        reference = sign_reference(now_ts, paise_val)
        order_id = f"ord_{now_ts}_{paise_val}_{reference}"
        upi_link = build_upi_link(CONFIG["fampay_upi"], amount, CONFIG["merchant_name"], order_id, reference)
        qr_url = f"https://quickchart.io/qr?text={quote(upi_link)}&size=300"

        proto = self.headers.get("X-Forwarded-Proto", "http")
        host = self.headers.get("Host", f"localhost:{CONFIG['port']}")
        base_path = parsed.path if parsed.path and parsed.path != "/" else ""
        if base_path.endswith("/create"):
            check_path = base_path[:-7] + "/check"
            check_url = f"{proto}://{host}{check_path}?order_id={quote(order_id)}"
        elif base_path:
            check_url = f"{proto}://{host}{base_path}?action=check&order_id={quote(order_id)}"
        else:
            check_url = f"{proto}://{host}/?action=check&order_id={quote(order_id)}"

        new_order = {
            "id": order_id,
            "amount": amount,
            "payable_amount": amount,
            "provider": "fampay",
            "upi_id": CONFIG["fampay_upi"],
            "upi_link": upi_link,
            "qr_url": qr_url,
            "reference": reference,
            "utr": None,
            "status": "pending",
            "created_ts": now_ts,
            "expires_ts": exp_ts,
            "created_at": datetime.fromtimestamp(now_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expires_at": datetime.fromtimestamp(exp_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "paid_at": None,
        }

        persist_order(new_order, state)

        return self._send_json({
            "status": "success",
            "order_id": order_id,
            "amount": amount,
            "payable_amount": amount,
            "provider": "fampay",
            "upi_id": CONFIG["fampay_upi"],
            "upi_link": upi_link,
            "qr_url": qr_url,
            "check_status_url": check_url,
            "expires_at": new_order["expires_at"],
            "api_by": CONFIG["api_brand"],
        }, 201)


FamPayAPIHandler = handler

if __name__ == "__main__":
    server = HTTPServer(("0.0.0.0", CONFIG["port"]), handler)
    print(f"[FamPay Hardened API] Listening on http://0.0.0.0:{CONFIG['port']}")
    server.serve_forever()
