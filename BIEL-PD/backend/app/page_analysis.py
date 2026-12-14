
from __future__ import annotations

import ipaddress
import os
import re
import socket
import time
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

import requests
from requests.adapters import HTTPAdapter

from .brands import BRANDS, URL_SHORTENERS, display_name

MAX_BYTES = 1_500_000
MAX_REDIRECTS = 6
TOTAL_BUDGET_SECONDS = 14
ALLOWED_PORTS = {80, 443, 8080, 8443}
USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/124.0 Safari/537.36")


class FetchBlocked(Exception):
    """The URL was refused for safety reasons (not a failure of the website)."""


# ------------------------------------------------------------------------------------------------
# fetching
# ------------------------------------------------------------------------------------------------
@dataclass
class FetchResult:
    ok: bool = False
    final_url: str = ""
    status: int | None = None
    chain: list[str] = field(default_factory=list)
    html: str = ""
    content_type: str = ""
    is_download: bool = False
    tls_error: bool = False
    error: str | None = None
    blocked: bool = False


def _allow_private() -> bool:
    return os.environ.get("BIEL_ALLOW_PRIVATE_FETCH") == "1"      # tests only


def _resolve_public(host: str, port: int) -> str:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise LookupError("This domain name does not resolve (it may be unregistered or already taken down).") from exc
    chosen = None
    for info in infos:
        addr = info[4][0].split("%")[0]
        ip = ipaddress.ip_address(addr)
        if not _allow_private() and not ip.is_global:
            raise FetchBlocked("That address points to a private or internal network, so it will not be opened.")
        chosen = chosen or addr
    if not chosen:
        raise LookupError("No address was found for this domain.")
    return chosen


class _PinnedAdapter(HTTPAdapter):
    """Connect to a pre-validated IP while still doing SNI and certificate checks for the real host name."""

    def __init__(self, hostname: str):
        self._hostname = hostname
        super().__init__(max_retries=0)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        pool_kwargs["server_hostname"] = self._hostname
        pool_kwargs["assert_hostname"] = self._hostname
        super().init_poolmanager(connections, maxsize, block=block, **pool_kwargs)


def _one_request(url: str, deadline: float, verify) -> requests.Response:
    parts = urlsplit(url)
    host = parts.hostname or ""
    port = parts.port or (443 if parts.scheme == "https" else 80)
    if port not in ALLOWED_PORTS and not _allow_private():
        raise FetchBlocked(f"Port {port} is not inspected.")
    ip = _resolve_public(host, port)
    ip_text = f"[{ip}]" if ":" in ip else ip
    netloc = ip_text if port == (443 if parts.scheme == "https" else 80) else f"{ip_text}:{port}"
    pinned = parts._replace(netloc=netloc).geturl()
    host_header = host if port == (443 if parts.scheme == "https" else 80) else f"{host}:{port}"

    session = requests.Session()
    session.trust_env = False                    # ignore proxy env vars and .netrc: no cookies, no credentials
    session.mount(f"{parts.scheme}://", _PinnedAdapter(host))
    remaining = max(1.0, deadline - time.monotonic())
    return session.get(
        pinned, headers={"Host": host_header, "User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
                         "Accept-Language": "en-US,en;q=0.9"},
        allow_redirects=False, stream=True, timeout=(min(5, remaining), min(8, remaining)), verify=verify)


def fetch_page(url: str) -> FetchResult:
    result = FetchResult()
    deadline = time.monotonic() + TOTAL_BUDGET_SECONDS
    current = url
    verify: object = os.environ.get("BIEL_CA_BUNDLE") or True      # CA override: tests only
    try:
        for _ in range(MAX_REDIRECTS + 1):
            result.chain.append(current)
            try:
                resp = _one_request(current, deadline, verify)
            except requests.exceptions.SSLError:
                # many phishing hosts have broken certificates; still inspect, but remember it
                result.tls_error = True
                verify = False
                import urllib3
                urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
                resp = _one_request(current, deadline, verify)
            result.status = resp.status_code
            location = resp.headers.get("Location")
            if resp.status_code in (301, 302, 303, 307, 308) and location:
                resp.close()
                current = urljoin(current, location)
                if urlsplit(current).scheme not in ("http", "https"):
                    result.error = "The page redirected to a non-web address."
                    result.final_url = current
                    return result
                continue
            result.final_url = current
            result.content_type = (resp.headers.get("Content-Type") or "").lower()
            disp = (resp.headers.get("Content-Disposition") or "").lower()
            result.is_download = "attachment" in disp or any(
                t in result.content_type for t in ("application/octet-stream", "application/x-msdownload", "application/zip",
                                                    "application/vnd.android.package-archive", "application/x-dosexec"))
            if "html" in result.content_type or "xml" in result.content_type or not result.content_type:
                raw = b""
                for chunk in resp.iter_content(65536):
                    raw += chunk
                    if len(raw) >= MAX_BYTES or time.monotonic() > deadline:
                        break
                enc = resp.encoding if resp.encoding and "charset" in result.content_type else None
                if not enc:
                    m = re.search(rb"charset=[\"']?([\w-]+)", raw[:4096], re.I)
                    enc = m.group(1).decode("ascii", "ignore") if m else "utf-8"
                try:
                    result.html = raw.decode(enc, errors="replace")
                except LookupError:
                    result.html = raw.decode("utf-8", errors="replace")
            resp.close()
            result.ok = True
            return result
        result.error = "The page redirected too many times."
    except FetchBlocked as exc:
        result.blocked = True
        result.error = str(exc)
    except LookupError as exc:
        result.error = str(exc)
    except requests.exceptions.Timeout:
        result.error = "The website did not respond in time."
    except requests.exceptions.ConnectionError:
        result.error = "Could not connect to the website (it may be offline or already taken down)."
    except requests.exceptions.RequestException as exc:
        result.error = f"The page could not be loaded ({type(exc).__name__})."
    return result


# ------------------------------------------------------------------------------------------------
# HTML analysis
# ------------------------------------------------------------------------------------------------
_SENSITIVE_FIELD = re.compile(
    r"card.?num|cc.?num|cc-number|cardnumber|cvv|cvc|security.?code|expir|ssn|social.?security|\bpin\b|passcode|otp|"
    r"one.?time|seed.?phrase|mnemonic|private.?key|recovery.?phrase|routing|iban|account.?number", re.I)
_URGENCY = [
    r"account (?:has been|is|will be|was) (?:suspended|locked|limited|disabled|closed|restricted)",
    r"verify your (?:account|identity|information|details|payment)",
    r"confirm your (?:account|identity|information|details|password|payment)",
    r"unusual (?:activity|sign.?in|login)", r"suspicious (?:activity|sign.?in|login)",
    r"(?:within|in the next) \d+ (?:hours?|days?)", r"failure to (?:verify|confirm|update|respond)",
    r"your (?:account|access|password) (?:will|may) (?:expire|be (?:suspended|deactivated|terminated))",
    r"security (?:alert|notice|check)", r"update your (?:billing|payment|account) (?:information|details)",
    r"action required", r"immediately",
]
_JS_REDIRECT = re.compile(r"(?:window|document|top|self|parent)\.location(?:\.href)?\s*=\s*['\"]|location\.(?:replace|assign)\(\s*['\"]", re.I)
_JS_OBFUSCATION = [re.compile(p, re.I) for p in (r"\beval\s*\(", r"\batob\s*\(", r"\bunescape\s*\(", r"fromCharCode", r"(?:\\x[0-9a-f]{2}){10,}")]
_VOID_LINKS = {"", "#", "javascript:void(0)", "javascript:void(0);", "javascript:;", "javascript:", "javascript:void(0);"}


class _Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title = ""
        self.headings: list[str] = []
        self.text_parts: list[str] = []
        self.meta: dict[str, str] = {}
        self.meta_refresh: str | None = None
        self.forms: list[dict] = []
        self.iframes: list[dict] = []
        self.scripts_inline: list[str] = []
        self.script_srcs: list[str] = []
        self.resources: list[tuple[str, str]] = []     # (kind, url)
        self.anchors: list[str] = []
        self.rel_icons: list[str] = []
        self.root_attrs: dict[str, str] = {}
        self.base: str | None = None
        self._stack: list[str] = []
        self._buf: list[str] = []
        self._in_title = False
        self._in_heading = False
        self._in_script = False
        self._skip_text = 0
        self._cur_form: dict | None = None
        self.body_text_len = 0

    # -- tags --
    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag in ("html", "body"):
            self.root_attrs.update({k: v for k, v in a.items() if k.startswith("on")})
        if tag == "title":
            self._in_title = True
        elif tag in ("h1", "h2"):
            self._in_heading = True
            self._buf = []
        elif tag == "meta":
            name = (a.get("name") or a.get("property") or "").lower()
            if name:
                self.meta[name] = a.get("content", "")
            if a.get("http-equiv", "").lower() == "refresh":
                self.meta_refresh = a.get("content", "")
        elif tag == "base" and a.get("href"):
            self.base = a["href"]
        elif tag == "form":
            self._cur_form = {"action": a.get("action", ""), "method": a.get("method", "get").lower(), "inputs": []}
            self.forms.append(self._cur_form)
        elif tag in ("input", "textarea", "select", "button"):
            info = {"type": a.get("type", "text" if tag == "input" else tag).lower(), "name": a.get("name", ""),
                    "id": a.get("id", ""), "placeholder": a.get("placeholder", ""), "autocomplete": a.get("autocomplete", ""),
                    "formaction": a.get("formaction", "")}
            if self._cur_form is not None:
                self._cur_form["inputs"].append(info)
            else:
                self.forms.append({"action": "", "method": "none", "inputs": [info], "loose": True})
        elif tag == "iframe":
            self.iframes.append(a)
        elif tag == "script":
            self._in_script = True
            self._skip_text += 1
            if a.get("src"):
                self.script_srcs.append(a["src"])
                self.resources.append(("script", a["src"]))
        elif tag == "style":
            self._skip_text += 1
        elif tag == "noscript":
            pass
        elif tag == "a" and "href" in a:
            self.anchors.append(a["href"].strip())
        elif tag == "img" and a.get("src"):
            self.resources.append(("img", a["src"]))
        elif tag == "link":
            rel = a.get("rel", "").lower()
            if "icon" in rel and a.get("href"):
                self.rel_icons.append(a["href"])
                self.resources.append(("icon", a["href"]))
            elif "stylesheet" in rel and a.get("href"):
                self.resources.append(("css", a["href"]))

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        elif tag in ("h1", "h2") and self._in_heading:
            self.headings.append(" ".join("".join(self._buf).split()))
            self._in_heading = False
        elif tag == "form":
            self._cur_form = None
        elif tag in ("script", "style"):
            self._skip_text = max(0, self._skip_text - 1)
            self._in_script = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        if self._in_script:
            if len(self.scripts_inline) < 60 and data.strip():
                self.scripts_inline.append(data[:40000])
            return
        if self._skip_text:
            return
        if self._in_heading:
            self._buf.append(data)
        self.body_text_len += len(data)
        if self.body_text_len < 60000:
            self.text_parts.append(data)


def _registrable(url_or_host: str) -> str:
    from .url_analysis import registrable_of
    host = urlsplit(url_or_host).hostname if "//" in url_or_host else url_or_host
    return registrable_of((host or "").lower().rstrip("."))


def _brand_scores(page: _Page, text: str) -> dict[str, dict]:
    title = page.title.lower()
    heads = " ".join(page.headings).lower()
    site = (page.meta.get("og:site_name", "") + " " + page.meta.get("application-name", "")).lower()
    out: dict[str, dict] = {}
    for brand, data in BRANDS.items():
        for tok in data["tokens"]:
            if len(tok) < 4 and tok not in {"dhl", "sbi"}:
                continue
            pat = re.compile(rf"(?<![a-z0-9]){re.escape(tok)}(?![a-z0-9])")
            in_title = bool(pat.search(title)) or bool(pat.search(site))
            in_head = bool(pat.search(heads))
            count = len(pat.findall(text))
            if in_title or in_head or count >= 6:
                cur = out.setdefault(brand, {"title": False, "heading": False, "count": 0})
                cur["title"] |= in_title
                cur["heading"] |= in_head
                cur["count"] += count
    return out


def analyze_html(html: str, final_url: str, final_host_registrable: str, official_final: set[str], trusted: bool, f) -> dict:
    """Add page-level findings to ``f`` and return page observations."""
    page = _Page()
    try:
        page.feed(html)
        page.close()
    except Exception:       # malformed markup must never break a scan
        pass
    text = " ".join(" ".join(page.text_parts).split())[:50000]
    lower_text = text.lower()
    factor = 0.25 if trusted else 1.0
    base_url = urljoin(final_url, page.base) if page.base else final_url

    # ----- forms ----------------------------------------------------------------------------------
    has_password = False
    sensitive_fields: set[str] = set()
    external_actions: list[str] = []
    insecure_actions: list[str] = []
    mail_actions: list[str] = []
    form_summaries = []
    for form in page.forms:
        types = {i["type"] for i in form["inputs"]}
        has_pw = "password" in types
        has_password |= has_pw
        for i in form["inputs"]:
            blob = " ".join([i["name"], i["id"], i["placeholder"], i["autocomplete"]])
            if i["type"] not in ("hidden", "submit", "button", "checkbox", "radio") and _SENSITIVE_FIELD.search(blob):
                sensitive_fields.add(_SENSITIVE_FIELD.search(blob).group(0).lower())
        action = (form["action"] or "").strip()
        collects = has_pw or any(i["type"] in ("email", "tel") or re.search(r"user|email|login|phone|card", i["name"], re.I) for i in form["inputs"])
        if action.lower().startswith("mailto:"):
            mail_actions.append(action)
        elif action and not action.startswith(("#", "javascript:")):
            absolute = urljoin(base_url, action)
            if urlsplit(absolute).scheme in ("http", "https"):
                if collects and _registrable(absolute) != final_host_registrable:
                    external_actions.append(urlsplit(absolute).hostname or absolute)
                if collects and absolute.lower().startswith("http://") and (has_pw or sensitive_fields):
                    insecure_actions.append(absolute)
        form_summaries.append({"fields": sorted(types - {"hidden"}), "action_host": urlsplit(urljoin(base_url, action)).hostname if action else None,
                               "has_password": has_pw})

    if has_password:
        f.add("PASSWORD_FIELD", "Page asks for a password", 0.05 * factor + (0.0 if trusted else 0.07),
              "Not suspicious by itself, but this page is a place where credentials can be stolen.", category="page")
    if external_actions:
        f.add("FORM_SENDS_ELSEWHERE", "Form sends what you type to a different website",
              (0.75 if has_password else 0.55) * factor,
              f"The form on {final_host_registrable} submits to {external_actions[0]}. Real sites submit their login forms to themselves.",
              category="page")
    if mail_actions:
        f.add("FORM_MAILTO", "Form e-mails your input to someone", 0.7 * factor,
              "Genuine sign-in forms never e-mail your details; this is a phishing-kit trick.", category="page")
    if insecure_actions or (has_password and urlsplit(final_url).scheme == "http"):
        f.add("INSECURE_LOGIN", "Password or card details are sent without encryption", 0.3 * factor,
              "The form submits over plain HTTP, so anyone on the network could read it.", category="page")
    if sensitive_fields:
        f.add("SENSITIVE_FIELDS", "Page asks for payment, identity or recovery details", (0.5 if has_password else 0.35) * factor,
              "Fields requested: " + ", ".join(sorted(sensitive_fields)[:5]) + ".", category="page")

    # ----- brand impersonation in content ---------------------------------------------------------
    brands_seen = _brand_scores(page, lower_text)
    impersonated = None
    for brand, s in sorted(brands_seen.items(), key=lambda kv: -(kv[1]["title"] * 5 + kv[1]["heading"] * 3 + kv[1]["count"])):
        if brand in official_final:
            continue
        impersonated = (brand, s)
        break
    if impersonated and not trusted:
        brand, s = impersonated
        strong = s["title"] or s["heading"]
        if strong and (has_password or sensitive_fields):
            f.add("PAGE_IMPERSONATES_BRAND", f"Page presents itself as {display_name(brand)} and asks for sign-in details", 0.88,
                  f"The title or headline mentions {display_name(brand)} and there is a login form, but the site is {final_host_registrable}.",
                  category="page", brand=brand)
        elif strong:
            f.add("PAGE_MENTIONS_BRAND", f"Page title or headline names {display_name(brand)} on an unrelated site", 0.3,
                  f"The site is {final_host_registrable}, which is not {display_name(brand)}'s.", category="page", brand=brand)
        elif s["count"] >= 6 and has_password:
            f.add("PAGE_MENTIONS_BRAND", f"Page repeatedly refers to {display_name(brand)} and asks for a password", 0.45,
                  f"The site is {final_host_registrable}, which is not {display_name(brand)}'s.", category="page", brand=brand)
        if has_password and (strong or s["count"] >= 6):
            brand_hosts = {d for d in BRANDS[brand]["domains"]}
            hot = [u for k, u in page.resources if k in ("img", "icon", "css") and _registrable(urljoin(base_url, u)) in brand_hosts]
            if hot:
                f.add("BRAND_ASSETS_HOTLINKED", f"Loads {display_name(brand)} images or styles from the real site", 0.3,
                      "Phishing pages copy a brand's logo and styling directly from the real site to look authentic.", category="page", brand=brand)

    # ----- urgency language ------------------------------------------------------------------------
    hits = [p for p in _URGENCY if re.search(p, lower_text)]
    if len(hits) >= 2 and not trusted:
        f.add("URGENT_LANGUAGE", "Pressure tactics in the page text", 0.4 if (has_password or sensitive_fields) else 0.22,
              "Phrases like 'verify within 24 hours' or 'account suspended' push you to act without thinking.", category="page")

    # ----- hiding / redirecting --------------------------------------------------------------------------
    hidden_iframes = 0
    wrapper_iframe = False
    for fr in page.iframes:
        style = (fr.get("style", "") + " " + fr.get("hidden", "")).lower().replace(" ", "")
        w, h = (fr.get("width", "") or "").strip(), (fr.get("height", "") or "").strip()
        if "display:none" in style or "visibility:hidden" in style or w in ("0", "1") or h in ("0", "1") or "hidden" in fr:
            hidden_iframes += 1
        elif (w in ("100%", "100vw") and h in ("100%", "100vh")) and len(text) < 400:
            wrapper_iframe = True
    if hidden_iframes:
        f.add("HIDDEN_IFRAME", "Contains an invisible embedded page", 0.4 * factor,
              "Invisible frames are used to load other content or track you without your knowledge.", category="page")
    if wrapper_iframe:
        f.add("FULLPAGE_IFRAME", "Page is just a full-screen frame around another site", 0.45 * factor,
              "The visible content is loaded from somewhere else, so the address bar does not show where it really comes from.", category="page")

    js_all = "\n".join(page.scripts_inline)
    thin = len(text) < 600
    redirect_target = None
    if page.meta_refresh:
        m = re.search(r"url\s*=\s*['\"]?([^'\";]+)", page.meta_refresh, re.I)
        if m:
            redirect_target = urljoin(base_url, m.group(1).strip())
    if redirect_target is None and thin and _JS_REDIRECT.search(js_all):
        m = re.search(r"(?:location(?:\.href)?\s*=|location\.(?:replace|assign)\()\s*['\"]([^'\"]+)['\"]", js_all, re.I)
        if m:
            redirect_target = urljoin(base_url, m.group(1))
    if redirect_target and urlsplit(redirect_target).scheme in ("http", "https") and _registrable(redirect_target) != final_host_registrable:
        f.add("PAGE_REDIRECTS_AWAY", "Page immediately forwards you to another site", 0.3 * factor,
              f"Next stop: {urlsplit(redirect_target).hostname}. Throw-away landing pages often exist only to relay visitors.", category="page")

    obf = sum(1 for p in _JS_OBFUSCATION if p.search(js_all))
    if obf >= 3 or (re.search(r"eval\s*\(\s*(?:atob|unescape)", js_all, re.I)) or re.search(r"document\.write\(\s*unescape", js_all, re.I):
        f.add("OBFUSCATED_SCRIPT", "Page code is deliberately scrambled", 0.4 * factor,
              "Scrambled scripts (eval/atob/unescape) are used to hide what a page really does.", category="page")
    root_blob = " ".join(page.root_attrs.values()).lower() + " " + js_all.lower()
    if re.search(r"oncontextmenu\s*=?\s*[\"']?\s*return\s+false|event\.button\s*==\s*2|contextmenu['\"]\s*,\s*function.{0,60}preventdefault|keycode\s*==\s*123|ctrlkey.{0,40}keycode\s*==\s*85", root_blob):
        f.add("INSPECTION_BLOCKED", "Page blocks right-click or developer tools", 0.3 * factor,
              "Legitimate sites rarely stop you from inspecting the page; phishing kits do to hide their code.", category="page")

    # ----- dead / empty template -------------------------------------------------------------------------------
    if has_password and len(page.anchors) >= 5:
        void = sum(1 for a in page.anchors if a.lower() in _VOID_LINKS)
        if void / len(page.anchors) >= 0.6:
            f.add("DEAD_LINKS", "Most links on the login page go nowhere", 0.22 * factor,
                  "Copied login pages keep the links but cannot make them work.", category="page")
    if has_password and thin and not trusted and len(page.anchors) <= 4:
        f.add("THIN_LOGIN_PAGE", "A bare login form with almost no other content", 0.12, "Real services surround login forms with navigation, help and legal links.", category="page")

    return {
        "title": " ".join(page.title.split())[:160],
        "has_password_field": has_password,
        "form_count": len([x for x in page.forms if not x.get("loose")]),
        "forms": form_summaries[:5],
        "external_form_hosts": sorted(set(external_actions))[:5],
        "has_hidden_iframe": bool(hidden_iframes),
        "impersonated_brand": impersonated[0] if (impersonated and not trusted) else None,
        "visible_text_length": len(text),
        "link_count": len(page.anchors),
    }


# ------------------------------------------------------------------------------------------------
# orchestration used by url_analysis.analyze_url
# ------------------------------------------------------------------------------------------------
def inspect(url: str, submitted_registrable: str, official: set[str], recognised: bool, f, analyze_fn) -> dict:
    info: dict = {"inspected": True, "reachable": False, "final_url": None, "status_code": None, "title": None,
                  "redirect_chain": [], "error": None, "blocked": False, "tls_valid": None}
    res = fetch_page(url)
    info["redirect_chain"] = res.chain
    info["final_url"] = res.final_url or None
    info["status_code"] = res.status
    info["blocked"] = res.blocked
    if not res.ok:
        info["error"] = res.error or "The page could not be loaded."
        return info

    info["reachable"] = True
    info["tls_valid"] = (not res.tls_error) if urlsplit(res.final_url).scheme == "https" else None
    final_host = (urlsplit(res.final_url).hostname or "").lower().rstrip(".")
    final_reg = _registrable(final_host) if final_host else submitted_registrable

    from .url_analysis import (is_recognised_domain, official_brands_for, is_user_content_host)
    final_official = official_brands_for(final_reg, final_host)
    final_trusted = is_recognised_domain(final_reg, final_host)

    if res.tls_error:
        f.add("BAD_CERTIFICATE", "The site's security certificate is invalid", 0.3 * (0.25 if final_trusted else 1.0),
              "The certificate does not match the site or is untrusted. Browsers would show a warning.", category="page")

    if final_reg != submitted_registrable:
        was_shortener = submitted_registrable in URL_SHORTENERS
        f.add("CROSS_DOMAIN_REDIRECT", f"Link forwards to a different site ({final_reg})",
              0.1 if (was_shortener or final_trusted) else 0.2,
              f"You asked about {submitted_registrable} but the page you would land on is {final_reg}.", category="page")
        try:        # judge where you actually end up with the same URL rules
            landing = analyze_fn(res.final_url, inspect_page=False, _depth=1)
            for item in landing["indicators"]:
                if item["weight"] >= 0.25:
                    copy = dict(item)
                    copy["code"] = "LANDING_" + copy["code"]
                    copy["label"] = "Destination: " + copy["label"]
                    copy["category"] = "page"
                    f.add(copy.pop("code"), copy.pop("label"), copy.pop("weight"), copy.pop("detail"), **{
                        k: v for k, v in copy.items() if k not in ("severity",)})
        except ValueError:
            pass
        if is_user_content_host(final_host):
            pass

    if res.is_download:
        f.add("FORCED_DOWNLOAD", "Opening the link downloads a file", 0.55 * (0.4 if final_trusted else 1.0),
              "Phishing messages often deliver malware as a download instead of a web page.", category="page")

    if res.html:
        page_obs = analyze_html(res.html, res.final_url, final_reg, final_official, final_trusted, f)
        info.update(page_obs)
    info["title"] = info.get("title") or None
    return info
