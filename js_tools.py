#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
=============================================================
  JS_Tools - JavaScript Security Reconnaissance Tool
  Author : Li Feng
  Version: 1.0.0
  Python : 3.8+  (Windows / macOS / Linux)
  Usage  : Authorized penetration testing only
=============================================================
"""

import os
import re
import sys
import json
import time
import base64
import hashlib
import logging
import argparse
import requests
import jsbeautifier
import urllib3
from typing import Optional, List, Tuple, Dict
from urllib.parse import urljoin, urlparse, urlunparse
from bs4 import BeautifulSoup
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# =====================================================================
#  Global Config
# =====================================================================
MAX_WORKERS     = 3       # Keep low to avoid WAF/rate-limit
REQUEST_DELAY   = 1.2     # Seconds between requests
REQUEST_TIMEOUT = 15
MAX_RETRIES     = 2

DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/122.0.0.0 Safari/537.36"
    ),
    "Accept": "*/*",
    "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
    "Accept-Encoding": "gzip, deflate",
    "Connection": "keep-alive",
}


# =====================================================================
#  Logger
# =====================================================================
def setup_logger(output_dir: str) -> logging.Logger:
    os.makedirs(output_dir, exist_ok=True)
    log_path = os.path.join(output_dir, "js_tools.log")
    logger = logging.getLogger("JS_Tools")
    logger.setLevel(logging.DEBUG)
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s",
                            datefmt="%Y-%m-%d %H:%M:%S")
    fh = logging.FileHandler(log_path, encoding="utf-8")
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(fmt)
    ch = logging.StreamHandler(sys.stdout)
    ch.setLevel(logging.INFO)
    ch.setFormatter(fmt)
    if not logger.handlers:
        logger.addHandler(fh)
        logger.addHandler(ch)
    return logger


# =====================================================================
#  Sensitive Info Patterns
#  Reference: js-key-hunter / RegHex / DumpsterDriver /
#             metasecjs / API_Sword / LinkFinder
# =====================================================================
SENSITIVE_PATTERNS: Dict[str, str] = {
    # Cloud & Infrastructure
    "AWS_Access_Key_ID":
        r'(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}',
    "AWS_Secret_Access_Key":
        r'(?i)aws.{0,20}secret.{0,20}[=:]\s*["\']?([A-Za-z0-9/+=]{40})',
    "AWS_S3_Bucket":
        r'https?://[a-z0-9.\-]+\.s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com[^\s\'"]*',
    "AliCloud_AccessKey_ID":
        r'LTAI[A-Za-z0-9]{20}',
    "AliCloud_OSS_URL":
        r'https?://[a-z0-9\-]+\.oss(?:-[a-z0-9\-]+)?\.aliyuncs\.com[^\s\'"]*',
    "AliCloud_AppKey":
        r'(?i)aliyun.{0,10}(?:appid|accesskey|akid)[^\w]([A-Za-z0-9]{16,32})',
    "Tencent_SecretId":
        r'(?i)(?:secretid|secret_id)[^\w]([A-Za-z0-9]{32,40})',
    "Tencent_COS_URL":
        r'https?://[a-z0-9\-]+-\d+\.cos\.[a-z0-9\-]+\.myqcloud\.com[^\s\'"]*',
    "Google_API_Key":
        r'AIza[0-9A-Za-z\-_]{35}',
    "Google_OAuth_Client":
        r'[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com',
    "Firebase_URL":
        r'https://[a-z0-9\-]+\.firebaseio\.com',
    # Version Control & CI
    "GitHub_Token":
        r'(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}',
    "GitHub_Personal_Token":
        r'github_pat_[A-Za-z0-9_]{82}',
    "GitLab_Token":
        r'glpat-[A-Za-z0-9\-_]{20}',
    "Gitlab_Runner":
        r'(?i)gitlab.{0,20}runner.{0,10}token[^\w]([A-Za-z0-9\-_]{20,})',
    # Messaging & Communication
    "Slack_Bot_Token":
        r'xox[baprs]-[0-9]{12}-[0-9]{12}-[0-9a-zA-Z]{24}',
    "Slack_Webhook_URL":
        r'https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+',
    "Discord_Webhook":
        r'https://discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_\-]+',
    "Telegram_Bot_Token":
        r'[0-9]{8,10}:[A-Za-z0-9_\-]{35}',
    "WeChat_AppID":
        r'wx[a-z0-9]{16}',
    "WeChat_AppSecret":
        r'(?i)(?:appsecret|appSecret|wechat.{0,10}secret)[^\w]([A-Za-z0-9]{32})',
    "DingTalk_Webhook":
        r'https://oapi\.dingtalk\.com/robot/send\?access_token=[A-Za-z0-9]+',
    # Auth & Tokens
    "JWT_Token":
        r'eyJ[A-Za-z0-9\-_=]{10,}\.[A-Za-z0-9\-_=]{10,}\.?[A-Za-z0-9\-_.+/=]*',
    "Bearer_Token":
        r'(?i)bearer\s+[A-Za-z0-9\-_.~+/=]{20,}',
    "Basic_Auth_Header":
        r'(?i)basic\s+[A-Za-z0-9+/=]{10,}',
    "RSA_Private_Key":
        r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----',
    "Certificate":
        r'-----BEGIN CERTIFICATE-----',
    # Generic API Keys
    "API_Key_Assignment":
        r'(?i)(?:api[_\-]?key|api[_\-]?secret|access[_\-]?token|auth[_\-]?token'
        r'|secret[_\-]?key|client[_\-]?secret|app[_\-]?key|private[_\-]?key'
        r'|app[_\-]?secret|authorization[_\-]?key)\s*[=:]\s*["\']([A-Za-z0-9\-_.=+/]{16,})["\']',
    "Password_Hardcoded":
        r'(?i)(?:password|passwd|pwd)\s*[=:]\s*["\']([^"\']{6,64})["\']',
    # Database
    "Database_Connection_String":
        r'(?i)(?:mysql|postgresql|postgres|mongodb|redis|sqlite|mssql|oracle|jdbc)'
        r'://[^\s\'"<>]{5,200}',
    "MongoDB_URL":
        r'mongodb(?:\+srv)?://[^\s\'"<>]{5,200}',
    # Payment
    "Stripe_Live_Key":
        r'sk_live_[A-Za-z0-9]{24,}',
    "Stripe_Test_Key":
        r'sk_test_[A-Za-z0-9]{24,}',
    "Stripe_Public_Key":
        r'pk_(?:live|test)_[A-Za-z0-9]{24,}',
    "PayPal_Client_ID":
        r'(?i)paypal.{0,20}(?:client|app)[_\-]?id[^\w]([A-Za-z0-9\-_]{20,80})',
    # Internal Network
    "Internal_IP_Address":
        r'\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}'
        r'|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}'
        r'|192\.168\.\d{1,3}\.\d{1,3})\b',
    "Public_IP_Address":
        r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}'
        r'(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b',
    # Contact & PII
    "Email_Address":
        r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}',
    "Chinese_Phone":
        r'(?<!\d)(?:1[3-9]\d{9})(?!\d)',
    # URLs with credentials
    "URL_With_Credentials":
        r'https?://[^:@\s]{1,100}:[^@\s]{1,100}@[^\s\'"<>]{3,200}',
    # Risky code comments
    "Secret_Code_Comment":
        r'(?i)(?://|/\*|#)\s*(?:todo|fixme|hack|password|passwd|secret|token'
        r'|key|credential|apikey|access_key)\b[^\n]{0,120}',
    # Third-party services
    "SendGrid_API_Key":
        r'SG\.[a-zA-Z0-9\-_]{22,}\.[a-zA-Z0-9\-_]{43,}',
    "Twilio_Account_SID":
        r'AC[a-z0-9]{32}',
    "Twilio_Auth_Token":
        r'SK[a-z0-9]{32}',
    "Mailgun_API_Key":
        r'key-[0-9a-zA-Z]{32}',
    "Mapbox_Token":
        r'pk\.eyJ1Ijoi[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+',
    "NPM_Token":
        r'npm_[A-Za-z0-9]{36}',
    "Heroku_API_Key":
        r'(?i)heroku.{0,30}[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}',
}


# =====================================================================
#  Endpoint & Parameter Patterns
#  Reference: relative-url-extractor / JSFinder / ParamX / LinkFinder
# =====================================================================
ENDPOINT_PATTERNS: List[str] = [
    # Quoted absolute paths starting with /
    r'''["'`]( /[a-zA-Z0-9_\-/][a-zA-Z0-9_\-./]{1,200}
                (?:\?[a-zA-Z0-9_\-=&%.+]{0,100})? )["'`]''',
    # fetch / axios / XMLHttpRequest
    r'(?:fetch|axios\.(?:get|post|put|delete|patch|request)|'
    r'\$\.(?:get|post|ajax)|jQuery\.(?:get|post|ajax))\s*\(\s*["\']'
    r'([^"\'<>\s]{3,200})["\']',
    # url / path / endpoint / src / action / href assignments
    r'(?:url|path|endpoint|api|baseUrl|baseURL|apiUrl|apiURL|'
    r'actionUrl|requestUrl|httpUrl|serverUrl|domainUrl)\s*[:=]\s*["\']'
    r'([^"\'<>\s]{5,200})["\']',
    # this.$http / this.axios / Vue resource
    r'this\.\$(?:http|axios|request)\s*\.\s*'
    r'(?:get|post|put|delete|patch)\s*\(\s*["\']([^"\'<>\s]{3,200})["\']',
    # window.location.href style assignments with paths
    r'(?:location\.href|location\.replace|location\.assign)\s*=\s*["\']'
    r'(/[a-zA-Z0-9_\-./]{1,200})["\']',
    # route definitions (React Router, Vue Router)
    r'(?:path|route|to)\s*:\s*["\']'
    r'(/[a-zA-Z0-9_\-:./]{1,200})["\']',
    # API string concatenations like "/api/v1/" + var
    r'["\'](/(?:api|v\d+|rest|graphql|service|rpc|gw|gateway|'
    r'backend|server|web|app|mobile|h5|m|wap|auth|user|admin|'
    r'manage|dashboard|console|portal|open|oauth|callback|'
    r'upload|download|file|image|img|static|assets|public|'
    r'search|query|list|get|post|info|detail|data|result|'
    r'login|logout|register|profile|account|order|pay|cart|'
    r'product|goods|shop|store|news|article|blog|comment|'
    r'message|notify|config|setting|system|log|report|'
    r'check|verify|valid|send|submit|save|delete|update|'
    r'create|add|edit|remove)[a-zA-Z0-9_\-./]{0,150})["\']',
]

REQUEST_METHOD_RE = re.compile(
    r'\b(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b',
    re.IGNORECASE
)

PARAM_PATTERNS: List[str] = [
    # Object literal params: { key: val, ... }
    r'(?:params|data|body|payload|query|form)\s*[:=]\s*\{([^{}]{1,600})\}',
    # FormData / URLSearchParams .append / .set
    r'\.(?:append|set)\s*\(\s*["\']([^"\']+)["\']',
    # Query string ?key=val&key2=val2
    r'[?&]([a-zA-Z_][a-zA-Z0-9_]{0,40})=',
    # Destructuring or direct param access
    r'(?:req|request)\.(?:query|body|params)\s*\.\s*([a-zA-Z_][a-zA-Z0-9_]{0,40})',
]


# =====================================================================
#  Obfuscation Detection
# =====================================================================
def is_obfuscated(content: str) -> bool:
    if len(content) < 300:
        return False
    lines = content.splitlines()
    avg_line_len = sum(len(l) for l in lines) / max(len(lines), 1)
    if avg_line_len > 500:
        return True
    hex_esc = len(re.findall(r'\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}', content))
    if hex_esc > 60:
        return True
    signs = [
        r'\beval\s*\(',
        r'_0x[0-9a-fA-F]{3,}',
        r'String\.fromCharCode\s*\(',
        r'\b(?:atob|btoa)\s*\(',
        r'(?:parseInt|parseFloat)\s*\(\s*["\'][0-9a-zA-Z+/]{20,}',
    ]
    return sum(1 for p in signs if re.search(p, content)) >= 2


def beautify_js(content: str, logger: logging.Logger) -> str:
    try:
        opts = jsbeautifier.default_options()
        opts.indent_size = 2
        opts.max_preserve_newlines = 2
        opts.unescape_strings = True
        opts.e4x = True
        return jsbeautifier.beautify(content, opts)
    except Exception as exc:
        logger.warning("  [beautify] failed: %s", exc)
        return content


# =====================================================================
#  Source Map Extractor
#  Reference: reverse-sourcemap / mapperplus
# =====================================================================
def restore_sourcemap(
    map_json: str,
    out_dir: str,
    logger: logging.Logger
) -> List[str]:
    saved: List[str] = []
    try:
        data = json.loads(map_json)
    except Exception as exc:
        logger.warning("  [sourcemap] JSON parse error: %s", exc)
        return saved

    sources: List[str] = data.get("sources", [])
    contents: List[Optional[str]] = data.get("sourcesContent", [])
    if not contents:
        logger.warning("  [sourcemap] no sourcesContent field, skipping")
        return saved

    os.makedirs(out_dir, exist_ok=True)
    for idx, (src, code) in enumerate(zip(sources, contents)):
        if not code:
            continue
        base = os.path.basename(src) if src else ("source_%04d.js" % idx)
        safe = re.sub(r'[\\/:*?"<>|]', "_", base)
        if not safe.endswith(".js"):
            safe += ".js"
        dest = os.path.join(out_dir, safe)
        if os.path.exists(dest):
            dest = os.path.join(out_dir, "%04d_%s" % (idx, safe))
        with open(dest, "w", encoding="utf-8", errors="replace") as fh:
            fh.write(code)
        saved.append(dest)
    logger.info("  [sourcemap] restored %d files -> %s", len(saved), out_dir)
    return saved


# =====================================================================
#  Webpack Bundle Extractor
#  Reference: Packer-Fuzzer / Packer-InfoFinder / Webpack_extract /
#             Wappalyzer (detection heuristics)
# =====================================================================
def is_webpack_bundle(content: str) -> bool:
    signatures = [
        r'__webpack_require__',
        r'__webpack_modules__',
        r'webpackJsonp',
        r'webpackChunk',
        r'\(self\[["\'`]webpackChunk',
        r'window\["webpackJsonp"\]',
        r'\d+\s*:\s*function\s*\(\s*\w\s*,\s*\w\s*,\s*\w\s*\)',
    ]
    return sum(1 for p in signatures if re.search(p, content)) >= 1


def extract_webpack(
    content: str,
    out_dir: str,
    base_name: str,
    logger: logging.Logger
) -> List[str]:
    if not is_webpack_bundle(content):
        return []

    logger.info("  [webpack] bundle detected: %s", base_name)
    os.makedirs(out_dir, exist_ok=True)
    saved: List[str] = []

    # Strategy 1: split on webpack comment separators /***/ /***/
    chunks = re.split(r'/\*{3,}/\s*/\*{3,}/', content)
    if len(chunks) > 2:
        for i, chunk in enumerate(chunks):
            chunk = chunk.strip()
            if len(chunk) < 50:
                continue
            dest = os.path.join(out_dir, "module_%04d.js" % i)
            with open(dest, "w", encoding="utf-8", errors="replace") as fh:
                fh.write(chunk)
            saved.append(dest)
        logger.info("  [webpack] strategy-1: extracted %d modules", len(saved))
        return saved

    # Strategy 2: match numbered module functions
    pattern = re.compile(
        r'(\d{1,6})\s*:\s*(?:function\s*\([^)]*\)|'
        r'\([^)]*\)\s*=>)\s*\{([\s\S]{30,}?)\}(?=\s*,?\s*\d{1,6}\s*:|[\s\S]{0,20}\})',
        re.MULTILINE
    )
    matches = pattern.findall(content)
    if matches:
        for mod_id, body in matches:
            dest = os.path.join(out_dir, "module_%s.js" % mod_id)
            with open(dest, "w", encoding="utf-8", errors="replace") as fh:
                fh.write(body.strip())
            saved.append(dest)
        logger.info("  [webpack] strategy-2: extracted %d modules", len(saved))
        return saved

    # Strategy 3: beautify entire bundle and save as one file
    logger.info("  [webpack] strategy-3: beautifying whole bundle")
    beautified = beautify_js(content, logger)
    dest = os.path.join(out_dir, "bundle_%s" % base_name)
    with open(dest, "w", encoding="utf-8", errors="replace") as fh:
        fh.write(beautified)
    saved.append(dest)
    return saved


# =====================================================================
#  HTTP Client
# =====================================================================
class HttpClient:
    def __init__(
        self,
        logger: logging.Logger,
        proxies: Optional[dict] = None
    ) -> None:
        self.session = requests.Session()
        self.session.headers.update(DEFAULT_HEADERS)
        self.session.verify = False
        self.logger = logger
        if proxies:
            self.session.proxies = proxies
        self._waf_strikes = 0

    def get(self, url: str, **kwargs) -> Optional[requests.Response]:
        for attempt in range(MAX_RETRIES + 1):
            try:
                time.sleep(REQUEST_DELAY)
                resp = self.session.get(url, timeout=REQUEST_TIMEOUT, **kwargs)
                if resp.status_code in (403, 429, 503, 418):
                    self._waf_strikes += 1
                    self.logger.warning(
                        "  [WAF?] HTTP %d on %s (strike %d)",
                        resp.status_code, url, self._waf_strikes
                    )
                    if self._waf_strikes >= 3:
                        self.logger.warning("  [WAF] backing off 15s...")
                        time.sleep(15)
                        self._waf_strikes = 0
                    return resp
                resp.raise_for_status()
                self._waf_strikes = 0
                return resp
            except requests.exceptions.HTTPError as exc:
                self.logger.warning("  [HTTP] %s: %s", url, exc)
                break
            except requests.exceptions.RequestException as exc:
                self.logger.warning(
                    "  [REQ] attempt %d/%d %s: %s",
                    attempt + 1, MAX_RETRIES + 1, url, exc
                )
                if attempt < MAX_RETRIES:
                    time.sleep(3)
        return None


# =====================================================================
#  JS Collector
# =====================================================================
class JSCollector:
    def __init__(
        self,
        target: str,
        out_dir: str,
        http: HttpClient,
        logger: logging.Logger
    ) -> None:
        raw = target if "://" in target else "https://" + target
        parsed = urlparse(raw)
        self.scheme   = parsed.scheme or "https"
        self.netloc   = parsed.netloc
        self.base_url = "%s://%s" % (self.scheme, self.netloc)
        self.start    = raw
        self.js_dir   = os.path.join(out_dir, "js_files")
        self.map_dir  = os.path.join(out_dir, "sourcemap_files")
        self.wp_dir   = os.path.join(out_dir, "webpack_modules")
        self.http     = http
        self.logger   = logger
        self.js_urls: set = set()
        # List of (source_url, local_path)
        self.collected: List[Tuple[str, str]] = []
        os.makedirs(self.js_dir,  exist_ok=True)
        os.makedirs(self.map_dir, exist_ok=True)

    def _filename(self, url: str) -> str:
        path = urlparse(url).path.rstrip("/") or "index"
        name = os.path.basename(path).split("?")[0]
        name = re.sub(r'[\\/:*?"<>|]', "_", name) or "script"
        if not name.endswith(".js"):
            name += ".js"
        target = os.path.join(self.js_dir, name)
        if os.path.exists(target):
            name = hashlib.md5(url.encode()).hexdigest()[:8] + "_" + name
        return name

    def _is_same_origin(self, url: str) -> bool:
        return self.netloc in url

    def _discover(self) -> None:
        self.logger.info("[*] Discovering JS files on: %s", self.start)
        resp = self.http.get(self.start)
        if not resp:
            # Fallback to HTTP
            fallback = self.start.replace("https://", "http://")
            if fallback != self.start:
                self.logger.info("  Retrying with HTTP...")
                resp = self.http.get(fallback)
        if not resp:
            self.logger.error("  Cannot reach: %s", self.start)
            return

        soup = BeautifulSoup(resp.text, "html.parser")

        # <script src>
        for tag in soup.find_all("script", src=True):
            src = tag.get("src", "")
            if src:
                full = urljoin(self.base_url, src)
                if ".js" in full:
                    self.js_urls.add(full)

        # inline script content patterns
        for tag in soup.find_all("script"):
            text = tag.string or ""
            for m in re.findall(
                r'["\']([^"\'<>\s]+\.js(?:[?#][^"\'<>\s]*)?)["\']', text
            ):
                full = urljoin(self.base_url, m)
                if self._is_same_origin(full):
                    self.js_urls.add(full)

        # full page text scan
        for m in re.findall(
            r'["\']([^"\'<>\s]+\.js(?:[?#][^"\'<>\s]*)?)["\']',
            resp.text
        ):
            full = urljoin(self.base_url, m)
            if self._is_same_origin(full):
                self.js_urls.add(full)

        # Also check common manifest/chunk files
        for path in [
            "/asset-manifest.json",
            "/static/js/",
            "/webpack-stats.json",
        ]:
            sub_url = self.base_url + path
            sub = self.http.get(sub_url)
            if sub and sub.status_code == 200:
                for m in re.findall(
                    r'["\']([^"\'<>\s]+\.js(?:[?#][^"\'<>\s]*)?)["\']',
                    sub.text
                ):
                    full = urljoin(self.base_url, m)
                    if self._is_same_origin(full):
                        self.js_urls.add(full)

        self.logger.info("  Discovered %d JS URL(s)", len(self.js_urls))

    def _download_one(self, js_url: str) -> None:
        self.logger.info("  [DL] %s", js_url)
        resp = self.http.get(js_url)
        if not resp:
            return

        content = resp.text
        fname   = self._filename(js_url)
        local   = os.path.join(self.js_dir, fname)

        # Webpack check first
        if is_webpack_bundle(content):
            extras = extract_webpack(content, self.wp_dir, fname, self.logger)
            for ep in extras:
                self.collected.append(
                    ("%s[wp:%s]" % (js_url, os.path.basename(ep)), ep)
                )

        # Obfuscation check
        if is_obfuscated(content):
            self.logger.info("  [obfus] detected in %s, beautifying...", fname)
            content = beautify_js(content, self.logger)

        # Save JS file
        with open(local, "w", encoding="utf-8", errors="replace") as fh:
            fh.write(content)
        self.collected.append((js_url, local))

        # Source map
        sm_ref = None
        m = re.search(r'//[#@]\s*sourceMappingURL=([^\s\n]+)', content)
        if m:
            sm_ref = m.group(1).strip()
        if sm_ref:
            if sm_ref.startswith("data:application/json"):
                # Inline base64 source map
                try:
                    b64 = sm_ref.split(",", 1)[1]
                    map_json = base64.b64decode(b64).decode("utf-8", errors="replace")
                    restored = restore_sourcemap(map_json, self.map_dir, self.logger)
                    for rp in restored:
                        self.collected.append(
                            ("%s[map]" % js_url, rp)
                        )
                except Exception as exc:
                    self.logger.warning("  [map] inline decode error: %s", exc)
            else:
                map_url = urljoin(js_url, sm_ref)
                self._fetch_map(map_url)
        else:
            # Try guessing .map
            self._fetch_map(js_url + ".map")

    def _fetch_map(self, map_url: str) -> None:
        resp = self.http.get(map_url)
        if not resp:
            return
        try:
            json.loads(resp.text)  # validate JSON
        except Exception:
            return
        self.logger.info("  [map] found: %s", map_url)
        restored = restore_sourcemap(resp.text, self.map_dir, self.logger)
        for rp in restored:
            self.collected.append(("%s[restored]" % map_url, rp))

    def run(self) -> List[Tuple[str, str]]:
        self._discover()
        if not self.js_urls:
            self.logger.warning("  No JS URLs found.")
            return []
        self.logger.info(
            "[*] Downloading %d JS file(s) with %d thread(s)...",
            len(self.js_urls), MAX_WORKERS
        )
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
            futs = {pool.submit(self._download_one, u): u for u in self.js_urls}
            for fut in as_completed(futs):
                try:
                    fut.result()
                except Exception as exc:
                    self.logger.error("  [DL-ERR] %s: %s", futs[fut], exc)
        self.logger.info(
            "[+] Collection done. %d file(s) saved.", len(self.collected)
        )
        return self.collected


# =====================================================================
#  Sensitive Info Extractor
#  Reference: js-key-hunter / RegHex / DumpsterDriver /
#             metasecjs / API_Sword
# =====================================================================
class SensitiveExtractor:
    def __init__(
        self,
        files: List[Tuple[str, str]],
        out_dir: str,
        logger: logging.Logger
    ) -> None:
        self.files   = files
        self.out_dir = os.path.join(out_dir, "sensitive_info")
        self.logger  = logger
        os.makedirs(self.out_dir, exist_ok=True)

    def _scan(self, url: str, path: str) -> Dict[str, List[str]]:
        result: Dict[str, List[str]] = {}
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read()
        except Exception as exc:
            self.logger.warning("  [sens] read error %s: %s", path, exc)
            return result
        for name, pattern in SENSITIVE_PATTERNS.items():
            try:
                raw = re.findall(pattern, content, re.IGNORECASE | re.MULTILINE)
                hits: List[str] = []
                seen: set = set()
                for item in raw:
                    val = item if isinstance(item, str) else (item[0] if item else "")
                    val = val.strip()
                    if val and val not in seen:
                        seen.add(val)
                        hits.append(val)
                if hits:
                    result[name] = hits
            except re.error:
                pass
        return result

    def run(self) -> Dict[str, Dict[str, List[str]]]:
        self.logger.info("[*] Extracting sensitive info from %d file(s)...", len(self.files))
        all_results: Dict[str, Dict[str, List[str]]] = {}

        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
            futs = {pool.submit(self._scan, u, p): (u, p) for u, p in self.files}
            for fut in as_completed(futs):
                url, path = futs[fut]
                try:
                    res = fut.result()
                    if res:
                        all_results[url] = res
                        self.logger.info(
                            "  [SENS] %s -> %d type(s)",
                            os.path.basename(path), len(res)
                        )
                except Exception as exc:
                    self.logger.error("  [SENS-ERR] %s", exc)

        # Write per-file reports
        for url, patterns in all_results.items():
            safe = re.sub(r'[\\/:*?"<>|]', "_", os.path.basename(url))[:60]
            if not safe.endswith(".txt"):
                safe += "_sensitive.txt"
            with open(os.path.join(self.out_dir, safe), "w", encoding="utf-8") as fh:
                fh.write("# Source: %s\n\n" % url)
                for pname, hits in patterns.items():
                    fh.write("[%s]\n" % pname)
                    for h in hits:
                        fh.write("  %s\n" % h)
                    fh.write("\n")

        # Write combined report
        total_hits = 0
        combined = os.path.join(self.out_dir, "all_sensitive.txt")
        with open(combined, "w", encoding="utf-8") as fh:
            fh.write("# JS_Tools - Sensitive Info Report\n")
            fh.write("# Author: Li Feng\n")
            fh.write("# Generated: %s\n" % datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
            fh.write("# Total files with hits: %d\n" % len(all_results))
            fh.write("# %s\n\n" % ("=" * 60))
            for url, patterns in all_results.items():
                fh.write("\n%s\n" % ("=" * 60))
                fh.write("[Source File] %s\n" % url)
                fh.write("%s\n" % ("=" * 60))
                for pname, hits in patterns.items():
                    fh.write("\n  [%s]\n" % pname)
                    for h in hits:
                        fh.write("    %s\n" % h)
                        total_hits += 1

        self.logger.info(
            "[+] Sensitive extraction done: %d hit(s) across %d file(s)",
            total_hits, len(all_results)
        )
        self.logger.info("    Combined report: %s", combined)
        return all_results


# =====================================================================
#  Endpoint Extractor
#  Reference: relative-url-extractor / JSFinder / ParamX / LinkFinder
# =====================================================================
class EndpointExtractor:
    def __init__(
        self,
        files: List[Tuple[str, str]],
        out_dir: str,
        logger: logging.Logger
    ) -> None:
        self.files     = files
        self.out_dir   = out_dir
        self.ep_detail = os.path.join(out_dir, "endpoints_detail.txt")
        self.ep_clean  = os.path.join(out_dir, "endpoints_clean.txt")
        self.logger    = logger

    def _scan(self, url: str, path: str) -> Tuple[set, str, str]:
        endpoints: set = set()
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read()
        except Exception as exc:
            self.logger.warning("  [ep] read error %s: %s", path, exc)
            return endpoints, "", ""

        for raw_pat in ENDPOINT_PATTERNS:
            # Remove inline comments / whitespace from pattern string
            pat = re.sub(r'\s+', '', raw_pat)
            try:
                for m in re.findall(pat, content, re.IGNORECASE):
                    ep = m.strip().strip("'\"` ")
                    if len(ep) > 2 and ep.startswith("/") and not ep.startswith("//"):
                        # Filter out common non-endpoint paths
                        if not re.match(r'^/\*|^//', ep):
                            endpoints.add(ep)
            except re.error:
                pass

        # Also extract from LinkFinder-style href/src attributes after parse
        try:
            soup = BeautifulSoup(
                "<script>%s</script>" % content[:500000], "html.parser"
            )
        except Exception:
            soup = None

        # HTTP method detection
        methods = REQUEST_METHOD_RE.findall(content)
        method_str = ", ".join(sorted(set(methods))) if methods else ""

        # Parameter detection
        params: set = set()
        for pat in PARAM_PATTERNS:
            try:
                for hit in re.findall(pat, content, re.IGNORECASE):
                    # Extract keys from object literal
                    keys = re.findall(
                        r'["\']?([a-zA-Z_][a-zA-Z0-9_]{1,40})["\']?\s*:', hit
                    )
                    params.update(keys)
                    # append/set call param name
                    if not keys:
                        cleaned = hit.strip()
                        if re.match(r'^[a-zA-Z_][a-zA-Z0-9_]{1,40}$', cleaned):
                            params.add(cleaned)
            except re.error:
                pass
        param_str = ", ".join(sorted(params)[:30]) if params else ""

        return endpoints, method_str, param_str

    def run(self) -> None:
        self.logger.info("[*] Extracting endpoints from %d file(s)...", len(self.files))

        # url -> (endpoints_set, method_str, param_str)
        all_data: Dict[str, Tuple[set, str, str]] = {}

        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
            futs = {pool.submit(self._scan, u, p): (u, p) for u, p in self.files}
            for fut in as_completed(futs):
                url, path = futs[fut]
                try:
                    eps, methods, params = fut.result()
                    if eps:
                        all_data[url] = (eps, methods, params)
                        self.logger.info(
                            "  [EP] %s -> %d endpoint(s)",
                            os.path.basename(path), len(eps)
                        )
                except Exception as exc:
                    self.logger.error("  [EP-ERR] %s", exc)

        # Collect all unique clean paths
        all_clean_paths: set = set()
        total_eps = 0

        # Write detailed report
        with open(self.ep_detail, "w", encoding="utf-8") as fh:
            fh.write("# JS_Tools - Endpoint Detail Report\n")
            fh.write("# Author: Li Feng\n")
            fh.write("# Generated: %s\n" % datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
            fh.write("# Each endpoint is annotated with its source JS file\n")
            fh.write("# %s\n\n" % ("=" * 60))

            for url, (eps, methods, params) in all_data.items():
                js_name = os.path.basename(url).split("[")[0]  # strip [wp:] suffix
                fh.write("\n%s\n" % ("=" * 60))
                fh.write("# Source: %s\n" % js_name)
                if methods:
                    fh.write("# Methods found: %s\n" % methods)
                if params:
                    fh.write("# Params found: %s\n" % params)
                fh.write("%s\n" % ("=" * 60))
                for ep in sorted(eps):
                    fh.write("%s   # from: %s\n" % (ep, js_name))
                    all_clean_paths.add(ep)
                    total_eps += 1

        # Write clean paths file (one path per line, no comments)
        with open(self.ep_clean, "w", encoding="utf-8") as fh:
            fh.write("# JS_Tools - Clean Endpoint List\n")
            fh.write("# Author: Li Feng\n")
            fh.write("# Generated: %s\n" % datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
            fh.write("# Format: one path per line, e.g. /assets/login\n")
            fh.write("# Total: %d unique paths\n\n" % len(all_clean_paths))
            for ep in sorted(all_clean_paths):
                fh.write("%s\n" % ep)

        self.logger.info(
            "[+] Endpoint extraction done: %d endpoint(s) from %d file(s)",
            total_eps, len(all_data)
        )
        self.logger.info("    Detail report : %s", self.ep_detail)
        self.logger.info("    Clean paths   : %s", self.ep_clean)


# =====================================================================
#  Local Folder Collector
#  Scans a local directory for JS files instead of crawling a website.
#  Handles obfuscation, webpack bundles, and source maps exactly like
#  the network mode — no code duplication.
# =====================================================================
class LocalCollector:
    """
    Drop-in replacement for JSCollector when the input is a local path.
    Walks the directory recursively, processes every .js file found,
    and returns the same List[Tuple[source_label, local_path]] format
    so SensitiveExtractor and EndpointExtractor work unchanged.
    """

    JS_EXTENSIONS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue")

    def __init__(
        self,
        folder: str,
        out_dir: str,
        logger: logging.Logger
    ) -> None:
        self.folder   = os.path.abspath(folder)
        self.out_dir  = out_dir
        self.js_dir   = os.path.join(out_dir, "js_files")
        self.map_dir  = os.path.join(out_dir, "sourcemap_files")
        self.wp_dir   = os.path.join(out_dir, "webpack_modules")
        self.logger   = logger
        self.collected: List[Tuple[str, str]] = []
        os.makedirs(self.js_dir,  exist_ok=True)
        os.makedirs(self.map_dir, exist_ok=True)

    def _collect_paths(self) -> List[str]:
        """Walk the folder and return all JS-like file paths."""
        paths: List[str] = []
        for root, _dirs, files in os.walk(self.folder):
            for fname in files:
                if any(fname.lower().endswith(ext) for ext in self.JS_EXTENSIONS):
                    paths.append(os.path.join(root, fname))
        return paths

    def _process_one(self, src_path: str) -> None:
        """Read, optionally de-obfuscate/extract, then register the file."""
        self.logger.info("  [LOCAL] %s", src_path)

        try:
            with open(src_path, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read()
        except Exception as exc:
            self.logger.warning("  [READ-ERR] %s: %s", src_path, exc)
            return

        # Build a stable output filename (relative path → flat name)
        rel      = os.path.relpath(src_path, self.folder)
        flat     = re.sub(r'[\\/:*?"<>|]', "_", rel)
        if not any(flat.endswith(ext) for ext in self.JS_EXTENSIONS):
            flat += ".js"

        dest = os.path.join(self.js_dir, flat)
        os.makedirs(os.path.dirname(dest), exist_ok=True)

        # Webpack extraction
        if is_webpack_bundle(content):
            extras = extract_webpack(content, self.wp_dir, flat, self.logger)
            for ep in extras:
                self.collected.append(
                    ("%s[wp:%s]" % (src_path, os.path.basename(ep)), ep)
                )

        # Obfuscation check
        if is_obfuscated(content):
            self.logger.info("  [OBFUS] detected, beautifying: %s", flat)
            content = beautify_js(content, self.logger)

        # Save (possibly de-obfuscated) copy to js_files/
        with open(dest, "w", encoding="utf-8", errors="replace") as fh:
            fh.write(content)
        self.collected.append((src_path, dest))

        # Inline / sibling source map
        sm_m = re.search(r'//[#@]\s*sourceMappingURL=([^\s\n]+)', content)
        if sm_m:
            sm_ref = sm_m.group(1).strip()
            if sm_ref.startswith("data:application/json"):
                try:
                    b64        = sm_ref.split(",", 1)[1]
                    map_json   = base64.b64decode(b64).decode("utf-8", errors="replace")
                    restored   = restore_sourcemap(map_json, self.map_dir, self.logger)
                    for rp in restored:
                        self.collected.append(("%s[map]" % src_path, rp))
                except Exception as exc:
                    self.logger.warning("  [MAP-ERR] %s: %s", src_path, exc)
            else:
                # Try sibling .map file on disk
                sibling_map = os.path.join(
                    os.path.dirname(src_path),
                    os.path.basename(sm_ref)
                )
                if os.path.isfile(sibling_map):
                    self._load_map_file(sibling_map, src_path)
        else:
            # Try <filename>.js.map or <filename>.map beside the source
            for candidate in (src_path + ".map", src_path.rsplit(".", 1)[0] + ".map"):
                if os.path.isfile(candidate):
                    self._load_map_file(candidate, src_path)
                    break

    def _load_map_file(self, map_path: str, parent: str) -> None:
        self.logger.info("  [MAP] found sibling: %s", map_path)
        try:
            with open(map_path, "r", encoding="utf-8", errors="replace") as fh:
                map_json = fh.read()
            json.loads(map_json)          # validate JSON
        except Exception:
            return
        restored = restore_sourcemap(map_json, self.map_dir, self.logger)
        for rp in restored:
            self.collected.append(("%s[map]" % parent, rp))

    def run(self) -> List[Tuple[str, str]]:
        paths = self._collect_paths()
        if not paths:
            self.logger.error(
                "  No JS files found in: %s", self.folder
            )
            return []

        self.logger.info(
            "[*] Local mode: found %d file(s) in %s",
            len(paths), self.folder
        )
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
            futs = {pool.submit(self._process_one, p): p for p in paths}
            for fut in as_completed(futs):
                try:
                    fut.result()
                except Exception as exc:
                    self.logger.error("  [PROC-ERR] %s: %s", futs[fut], exc)

        self.logger.info(
            "[+] Local collection done. %d item(s) registered.",
            len(self.collected)
        )
        return self.collected


# =====================================================================
#  Main Entry
# =====================================================================
def main() -> None:
    # global declarations MUST come first before any reference
    global MAX_WORKERS, REQUEST_DELAY

    parser = argparse.ArgumentParser(
        description="JS_Tools v1.1 by Li Feng - Authorized testing only"
    )
    parser.add_argument(
        "target",
        help=(
            "Network mode : domain or URL,  e.g. example.com\n"
            "Local mode   : folder path,    e.g. C:\\js_files  or  ./js_files"
        )
    )
    parser.add_argument(
        "-o", "--output", default="",
        help="Output directory (default: ./output/<target>_<timestamp>)"
    )
    parser.add_argument(
        "-p", "--proxy", default="",
        help="HTTP proxy (network mode only), e.g. http://127.0.0.1:8080"
    )
    parser.add_argument(
        "--threads", type=int, default=MAX_WORKERS,
        help="Thread count, max 5 (default: %d)" % MAX_WORKERS
    )
    parser.add_argument(
        "--delay", type=float, default=REQUEST_DELAY,
        help="Delay between requests, seconds (network mode, default: %.1f)" % REQUEST_DELAY
    )
    parser.add_argument(
        "--local", action="store_true",
        help="Force local folder mode (auto-detected when target is an existing path)"
    )
    args = parser.parse_args()

    MAX_WORKERS   = min(args.threads, 5)
    REQUEST_DELAY = args.delay

    # Auto-detect local mode: flag set OR target is an existing directory
    is_local = args.local or os.path.isdir(args.target)

    slug    = re.sub(r'[\\/:*?"<>|]', "_", os.path.basename(
                  os.path.abspath(args.target)) if is_local else args.target)[:40]
    ts      = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir = args.output or os.path.join("output", "%s_%s" % (slug, ts))
    os.makedirs(out_dir, exist_ok=True)

    logger = setup_logger(out_dir)

    logger.info("=" * 60)
    logger.info("  JS_Tools v1.1 by Li Feng")
    logger.info("  Mode    : %s", "LOCAL FOLDER" if is_local else "NETWORK")
    logger.info("  Target  : %s", os.path.abspath(args.target) if is_local else args.target)
    logger.info("  Output  : %s", os.path.abspath(out_dir))
    logger.info("  Threads : %d%s", MAX_WORKERS,
                "  |  Delay: %.1fs" % REQUEST_DELAY if not is_local else "")
    logger.info("=" * 60)

    # ── Step 1: Collect JS files ──────────────────────────────────────
    logger.info("\n[STEP 1/3] Collecting JS files")

    if is_local:
        # ── Local folder mode ─────────────────────────────────────────
        if not os.path.isdir(args.target):
            logger.error("  Path does not exist or is not a folder: %s", args.target)
            sys.exit(1)
        collected = LocalCollector(args.target, out_dir, logger).run()
    else:
        # ── Network mode ──────────────────────────────────────────────
        proxies: dict = {}
        if args.proxy:
            proxies = {"http": args.proxy, "https": args.proxy}
            logger.info("  Proxy: %s", args.proxy)
        http      = HttpClient(logger, proxies=proxies)
        collected = JSCollector(args.target, out_dir, http, logger).run()

    if not collected:
        logger.error("  No JS files found.")
        sys.exit(1)

    # ── Step 2: Sensitive info extraction ─────────────────────────────
    logger.info("\n[STEP 2/3] Extracting sensitive info")
    SensitiveExtractor(collected, out_dir, logger).run()

    # ── Step 3: Endpoint extraction ───────────────────────────────────
    logger.info("\n[STEP 3/3] Extracting endpoints")
    EndpointExtractor(collected, out_dir, logger).run()

    # ── Summary ───────────────────────────────────────────────────────
    abs_out = os.path.abspath(out_dir)
    logger.info("\n%s", "=" * 60)
    logger.info("  JS_Tools v1.1 scan complete!")
    logger.info("  Output: %s", abs_out)
    logger.info("  %-24s JS files (raw / de-obfuscated)", "js_files/")
    logger.info("  %-24s Source map restored files", "sourcemap_files/")
    logger.info("  %-24s Webpack extracted modules", "webpack_modules/")
    logger.info("  %-24s Sensitive info (per-file + combined)", "sensitive_info/")
    logger.info("  %-24s Endpoints with source annotation", "endpoints_detail.txt")
    logger.info("  %-24s Clean path list (one per line)", "endpoints_clean.txt")
    logger.info("  %-24s Full run log", "js_tools.log")
    logger.info("%s", "=" * 60)


if __name__ == "__main__":
    main()
