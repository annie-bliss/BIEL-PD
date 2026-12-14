"""BIEL-PD URL risk engine.

Scores a URL for phishing risk from many independent, explainable signals and
(optionally) from what the page itself does when it is opened safely.

Design notes
------------
* Every signal carries a weight in (0, 1). Weights are combined with a
  noisy-OR, ``risk = 1 - prod(1 - w)``, so several weak signals add up but no
  single weak signal can make a link look malicious on its own.
* A strong signal (a known brand's name inside someone else's domain, a
  look-alike spelling, a ``user@host`` trick ...) is enough on its own.
* Known official domains of the brands in ``brands.py`` are recognised, and
  weak "keyword" style signals are not applied to them.
* Nothing here proves that a site is safe. The best a clean result can say is
  "no warning signs found".
"""
from __future__ import annotations

import itertools
import math
import re
import socket
import unicodedata
from ipaddress import ip_address
from urllib.parse import parse_qsl, unquote, urlsplit

import tldextract

from .brands import (
    ARCHIVE_EXTENSIONS, BRANDS, CONFUSABLES, EXECUTABLE_EXTENSIONS, FIRST_PARTY_SHORTENERS,
    REDIRECT_PARAMS, STRONG_KEYWORDS, TLDS_HIGH_ABUSE, TLDS_VERY_HIGH_ABUSE, URL_SHORTENERS,
    USER_CONTENT_HOSTS, WEAK_KEYWORDS, WELL_KNOWN_DOMAINS, display_name,
)

ENGINE_VERSION = "2.0"

# Offline public-suffix snapshot bundled with tldextract: no network needed.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

SHORT_TOKENS_OK = {"dhl", "ups", "irs", "sbi"}      # < 4 letters but unmistakable when they are a whole word
COMMON_WORD_BRANDS = {"zoom", "chase", "booking", "visa", "ledger", "blockchain", "slack", "uber", "ups", "irs",
                      "sbi", "kotak", "stripe", "norton", "steam", "apple"}
COMMON_WORDS = {"email", "mail", "gmale", "emails", "apply", "applet", "chases", "stripes", "online", "outlook"}

_LEET = {"0": "o", "1": "li", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "$": "s", "@": "a"}
_KEY_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm"]
_ADJ: dict[str, set[str]] = {}
for _r, _row in enumerate(_KEY_ROWS):
    for _c, _ch in enumerate(_row):
        near = set()
        for dr in (-1, 0, 1):
            rr = _r + dr
            if 0 <= rr < len(_KEY_ROWS):
                for dc in (-1, 0, 1):
                    cc = _c + dc
                    if 0 <= cc < len(_KEY_ROWS[rr]) and (dr, dc) != (0, 0):
                        near.add(_KEY_ROWS[rr][cc])
        _ADJ[_ch] = near

# ---- precomputed brand lookups ----------------------------------------------------------------
_TOKEN_TO_BRAND: dict[str, str] = {}
for _brand, _data in BRANDS.items():
    for _tok in _data["tokens"]:
        _TOKEN_TO_BRAND.setdefault(_tok, _brand)
_ALL_BRAND_DOMAINS: set[str] = {d for b in BRANDS.values() for d in b["domains"]}
_KNOWN_LABELS: set[str] = {d.split(".")[0] for d in (_ALL_BRAND_DOMAINS | WELL_KNOWN_DOMAINS)}
# official domains with a distinctive (>=5 letter) first label, for "paypal.com.evil.xyz" style detection
_DISTINCT_OFFICIAL = sorted({d for d in _ALL_BRAND_DOMAINS if len(d.split(".")[0]) >= 5}, key=len, reverse=True)
_DISTINCT_RE = re.compile(r"(?:^|[.\-_])(" + "|".join(re.escape(d) for d in _DISTINCT_OFFICIAL) + r")(?=$|[.\-_])")


# ================================================================================================
# helpers
# ================================================================================================
def registrable_of(host: str) -> str:
    ext = _EXTRACT(host)
    if ext.suffix and ext.domain:
        return f"{ext.domain}.{ext.suffix}"
    return host


def split_host(host: str) -> tuple[list[str], str, str]:
    """Return (subdomain labels, registrable label, suffix)."""
    ext = _EXTRACT(host)
    subs = [s for s in ext.subdomain.split(".") if s] if ext.subdomain else []
    return subs, ext.domain, ext.suffix


def _host_matches(host: str, suffixes: tuple[str, ...] | set[str]) -> bool:
    return any(host == s or host.endswith("." + s) for s in suffixes)


def is_user_content_host(host: str) -> bool:
    return _host_matches(host, USER_CONTENT_HOSTS)


def official_brands_for(registrable: str, host: str) -> set[str]:
    return {b for b, d in BRANDS.items() if registrable in d["domains"]}


def is_recognised_domain(registrable: str, host: str) -> bool:
    if is_user_content_host(host):
        return False
    return registrable in _ALL_BRAND_DOMAINS or registrable in WELL_KNOWN_DOMAINS or host in WELL_KNOWN_DOMAINS


def fold_label(text: str) -> str:
    """Lower-case, strip diacritics and map look-alike letters to Latin."""
    text = unicodedata.normalize("NFKC", text).lower()
    text = "".join(c for c in unicodedata.normalize("NFKD", text) if not unicodedata.combining(c))
    return "".join(CONFUSABLES.get(c, c) for c in text)


def _scripts(label: str) -> set[str]:
    out = set()
    for ch in label:
        if ch.isalpha():
            try:
                out.add(unicodedata.name(ch).split()[0])
            except ValueError:
                out.add("UNKNOWN")
    return out


def _variants(label: str) -> set[str]:
    """Spellings a victim would read as ``label`` once digits/odd glyphs are read as letters."""
    base = fold_label(label)
    seeds = {base}
    for src, dst in (("rn", "m"), ("vv", "w"), ("cl", "d"), ("ii", "u")):
        seeds |= {s.replace(src, dst) for s in list(seeds)}
    out: set[str] = set()
    for seed in seeds:
        choices = [_LEET.get(ch, ch) for ch in seed]
        # cap the combinatorics: at most a handful of ambiguous characters (1 -> l/i)
        if sum(len(c) > 1 for c in choices) > 4:
            choices = [c[0] for c in choices]
        for combo in itertools.product(*choices):
            out.add("".join(combo))
            if len(out) > 64:
                return out
    return out


def _typo_kind(lab: str, tok: str) -> str | None:
    """Classify a single, typo-squat-style edit between ``lab`` and brand token ``tok``."""
    if lab == tok or len(lab) < 5:
        return None
    ll, lt = len(lab), len(tok)
    if ll == lt:
        diff = [i for i in range(ll) if lab[i] != tok[i]]
        if len(diff) == 2 and diff[1] == diff[0] + 1 and lab[diff[0]] == tok[diff[1]] and lab[diff[1]] == tok[diff[0]]:
            return "swapped letters"
        if len(diff) == 1:
            i = diff[0]
            if lt >= 7 or lab[i] in _ADJ.get(tok[i], set()):
                return "one letter changed"
        if lt >= 10 and len(diff) <= 2:
            return "letters changed"
        return None
    if ll == lt - 1:
        for i in range(lt):
            if tok[:i] + tok[i + 1:] == lab:
                return "letter missing"
    if ll == lt + 1:
        for i in range(ll):
            if lab[:i] + lab[i + 1:] == tok:
                if lab == tok + "s":
                    return None
                return "extra letter"
    return None


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = {c: text.count(c) for c in set(text)}
    return -sum((n / len(text)) * math.log2(n / len(text)) for n in counts.values())


def _is_ip_host(host: str) -> tuple[bool, bool]:
    """Return (is_ip, is_obfuscated). Browsers also accept decimal/hex/octal IPv4 forms."""
    plain = host.strip("[]")
    try:
        ip_address(plain)
        return True, False
    except ValueError:
        pass
    if re.fullmatch(r"(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}", plain, flags=re.I):
        try:
            socket.inet_aton(plain)
            return True, True
        except OSError:
            pass
    return False, False


def _severity(weight: float) -> str:
    return "high" if weight >= 0.7 else "medium" if weight >= 0.35 else "low"


class _Findings:
    def __init__(self) -> None:
        self.items: list[dict] = []
        self._seen: set[tuple] = set()

    def add(self, code: str, label: str, weight: float, detail: str, category: str = "url", **extra) -> None:
        key = (code, extra.get("brand"))
        if key in self._seen:
            return
        self._seen.add(key)
        item = {"code": code, "label": label, "severity": _severity(weight), "weight": round(weight, 2),
                "detail": detail, "category": category}
        item.update(extra)
        self.items.append(item)


def combine(weights: list[float]) -> int:
    remaining = 1.0
    for w in weights:
        remaining *= 1.0 - min(max(w, 0.0), 0.97)
    return int(round((1.0 - remaining) * 100))


# ================================================================================================
# input normalisation
# ================================================================================================
_SCHEME_RE = re.compile(r"^([a-z][a-z0-9+.\-]*):(?!\d)", re.I)


def normalise_input(raw: str) -> tuple[str, dict]:
    """Clean user input into an absolute URL string. Returns (url, notes)."""
    value = (raw or "").strip().strip("<>\"'`").strip()
    notes: dict = {}
    if not value:
        raise ValueError("Enter a URL to analyze.")
    # undo "defanging" used when sharing malicious links safely
    defanged = re.sub(r"^hxxp", "http", value, flags=re.I)
    defanged = re.sub(r"\[(?:\.|dot)\]|\((?:\.|dot)\)|\{\.\}", ".", defanged, flags=re.I).replace("[:]", ":").replace("[://]", "://")
    if defanged != value:
        notes["defanged"] = True
        value = defanged
    if any(ch.isspace() for ch in value):
        raise ValueError("The URL cannot contain spaces or line breaks.")
    if len(value) > 2048:
        raise ValueError("That URL is too long to analyze (limit 2048 characters).")
    if value.startswith("//"):
        value = "https:" + value
        notes["assumed_scheme"] = True
    elif not _SCHEME_RE.match(value):
        value = "https://" + value
        notes["assumed_scheme"] = True
    return value, notes


# ================================================================================================
# main entry points
# ================================================================================================
def analyze_url(raw_url: str, inspect_page: bool = False, _depth: int = 0) -> dict:
    value, notes = normalise_input(raw_url)

    scheme_match = _SCHEME_RE.match(value)
    scheme = scheme_match.group(1).lower() if scheme_match else "https"
    if scheme in {"javascript", "data", "vbscript", "blob", "file"}:
        return _non_web_result(raw_url.strip(), value, scheme)
    if scheme not in {"http", "https"}:
        raise ValueError("Only http:// and https:// web addresses can be checked.")

    f = _Findings()
    has_backslash = "\\" in value.split("?", 1)[0].split("#", 1)[0]
    parse_value = value.replace("\\", "/") if has_backslash else value
    try:
        parsed = urlsplit(parse_value)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("The URL format is invalid.") from exc
    if not hostname:
        raise ValueError("Enter a valid web address with a host name, such as https://example.com")

    hostname = hostname.rstrip(".")
    try:
        ascii_host = hostname.encode("idna").decode("ascii").lower()
    except UnicodeError:
        if all(ord(c) < 128 for c in hostname):
            ascii_host = hostname.lower()
        else:
            raise ValueError("The host name could not be parsed safely.") from None
    unicode_host = hostname.lower()
    if ascii_host and any(l.startswith("xn--") for l in ascii_host.split(".")):
        try:
            unicode_host = ascii_host.encode("ascii").decode("idna")
        except UnicodeError:
            unicode_host = ascii_host
    host_is_idn = any(ord(c) > 127 for c in hostname) or any(l.startswith("xn--") for l in ascii_host.split("."))

    is_ip, ip_obfuscated = _is_ip_host(ascii_host)
    host = ascii_host
    if is_ip:
        subs, reg_label, suffix, registrable = [], host, "", host
    else:
        # label analysis runs on the Unicode form so look-alike letters are visible; the
        # registrable domain shown to the user is the DNS (ASCII) form.
        subs, reg_label, suffix = split_host(unicode_host)
        registrable = registrable_of(host)
    tld = split_host(host)[2].split(".")[-1] if not is_ip and split_host(host)[2] else ""

    path = parsed.path or ""
    query = parsed.query or ""
    fragment = parsed.fragment or ""
    userinfo = parse_value.split("://", 1)[1].split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    has_userinfo = "@" in userinfo
    decoded_path = unquote(path).lower()
    decoded_tail = unquote(path + ("?" + query if query else "") + ("#" + fragment if fragment else "")).lower()

    official = set() if is_ip else official_brands_for(registrable, host)
    user_content = (not is_ip) and is_user_content_host(host)
    recognised = (not is_ip) and is_recognised_domain(registrable, host)
    brand_findings: list[dict] = []

    # ---- structural tricks (apply to every host, even recognised ones) ---------------------------
    if has_userinfo:
        user_part = userinfo.rsplit("@", 1)[0]
        looks_like_host = bool(re.search(r"[a-z0-9-]+\.[a-z]{2,}|https?", user_part, re.I))
        f.add("AT_SYMBOL", "Contains a username before @ that disguises the real destination",
              0.85 if looks_like_host else 0.5,
              f"Everything before the @ is ignored by the browser. This link really goes to {ascii_host}, "
              f"not to '{user_part[:40]}'.")
    if has_backslash:
        f.add("BACKSLASH", "Uses backslashes, which browsers quietly treat as slashes", 0.4,
              "Backslashes in a web address are a known trick to make the host look different from where it goes.")
    if "%" in hostname:
        f.add("ENCODED_HOST", "Host name contains encoded characters", 0.5,
              "Legitimate sites do not percent-encode their host name; this is used to evade filters.")
    if re.search(r"%[0-9a-fA-F]{2}", value) and "ENCODED_HOST" not in {i["code"] for i in f.items}:
        if len(re.findall(r"%[0-9a-fA-F]{2}", value)) >= 6:
            f.add("ENCODED_CHARS", "Contains many percent-encoded characters", 0.1,
                  "Heavy encoding can hide the real words in a link from filters and from you.")

    # ---- host type --------------------------------------------------------------------------------
    if is_ip:
        f.add("IP_HOST", "Uses a raw IP address instead of a domain name", 0.8 if ip_obfuscated else 0.6,
              "Real services use domain names. Phishing sites and malware often use bare IP addresses."
              + (" This one is written in a disguised (decimal/hex/octal) form." if ip_obfuscated else ""))
        if ip_obfuscated:
            f.add("OBFUSCATED_IP", "IP address is deliberately disguised", 0.5,
                  "Browsers accept numbers like 3232235777 or 0xC0A80001 as IP addresses; attackers use this to hide them.")

    if port and port not in (80, 443):
        f.add("ODD_PORT", f"Unusual port number (:{port})", 0.3 if is_ip else 0.2,
              "Ordinary websites use the default web ports. Custom ports are common on temporary attacker servers.")
    if scheme == "http":
        f.add("NO_HTTPS", "Connection is not encrypted (HTTP)", 0.12,
              "Anything typed on this page can be read in transit. Note that HTTPS alone does not make a site trustworthy.")

    # ---- domain-based checks ------------------------------------------------------------------------
    if not is_ip:
        _domain_checks(f, host, ascii_host, unicode_host, subs, reg_label, suffix, tld, registrable, official,
                       user_content, recognised, decoded_tail, brand_findings, path, query)

    # ---- URL shape ---------------------------------------------------------------------------------
    full_len = len(value)
    if full_len > 200:
        f.add("LONG_URL", "Very long URL", 0.18, f"{full_len} characters. Long, noisy URLs are used to bury the real destination.")
    elif full_len > 100:
        f.add("LONG_URL", "Unusually long URL", 0.1, f"{full_len} characters.")

    if not recognised or has_userinfo:
        _path_checks(f, parsed, query, decoded_path, decoded_tail, registrable, official, recognised, brand_findings,
                     is_ip, host, _depth)
    else:
        _redirect_param_check(f, query, registrable, _depth)

    # ---- score ----------------------------------------------------------------------------------------
    observations = {
        "scheme": scheme, "hostname": ascii_host, "hostname_display": unicode_host,
        "hostname_is_idn": host_is_idn, "registrable_domain": registrable, "subdomain": ".".join(subs),
        "tld": tld, "port": port, "path": path[:200], "url_length": full_len, "uses_https": scheme == "https",
        "host_is_ip_address": is_ip, "subdomain_label_count": len(subs), "has_query_string": bool(query),
        "has_fragment": bool(fragment), "percent_encoded_character_present": bool(re.search(r"%[0-9a-fA-F]{2}", value)),
        "recognised_domain": recognised, "user_content_host": user_content,
        "official_for": sorted(official),
        "assumed_scheme": bool(notes.get("assumed_scheme")), "defanged_input": bool(notes.get("defanged")),
    }

    page_info = None
    if inspect_page and _depth == 0:
        from . import page_analysis  # local import: keeps the URL engine usable without network code
        page_info = page_analysis.inspect(value, registrable, official, recognised, f, analyze_url)

    return _build_result(raw_url.strip(), value, f, observations, page_info, recognised and not has_userinfo,
                         registrable, brand_findings)


# ------------------------------------------------------------------------------------------------
def _domain_checks(f, host, ascii_host, unicode_host, subs, reg_label, suffix, tld, registrable, official,
                   user_content, recognised, decoded_tail, brand_findings, path, query):
    all_labels = subs + ([reg_label] if reg_label else [])

    # shorteners ------------------------------------------------------------------------------------
    if host in URL_SHORTENERS or registrable in URL_SHORTENERS:
        first_party = host in FIRST_PARTY_SHORTENERS or registrable in FIRST_PARTY_SHORTENERS
        if not (first_party and recognised):
            f.add("URL_SHORTENER", "Link shortener hides the real destination", 0.15 if first_party else 0.35,
                  "You cannot tell where a shortened link leads until it is opened. Turn on page inspection to follow it safely.")

    for short in URL_SHORTENERS:
        if registrable != short and re.search(rf"(?:^|\.){re.escape(short)}\.", host):
            f.add("FAKE_SHORTENER_IN_HOST", f"Contains '{short}' but is not {short}", 0.6,
                  f"The real domain here is {registrable}; the shortener name is just a decoy.")
            break

    if recognised and not user_content:
        return  # official / well-known site: skip the heuristics designed for unknown domains

    # IDN / look-alike characters ------------------------------------------------------------------
    for lab in unicode_host.split("."):
        scr = _scripts(lab)
        latin_mix = ("LATIN" in scr and scr & {"CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE", "COPTIC"})
        if latin_mix:
            f.add("MIXED_SCRIPT", "Mixes alphabets inside one word (homograph attack)", 0.8,
                  f"'{lab}' combines Latin letters with look-alike letters from another alphabet, a classic spoofing method.")
            break

    # brand impersonation ----------------------------------------------------------------------------
    _brand_checks(f, subs, reg_label, suffix, tld, registrable, official, user_content, ascii_host, brand_findings)

    # TLD ------------------------------------------------------------------------------------------------
    if tld in TLDS_VERY_HIGH_ABUSE:
        f.add("SUSPICIOUS_TLD", f"Top-level domain .{tld} is heavily abused", 0.3,
              f"Free or very cheap .{tld} domains account for a disproportionate share of phishing sites.")
    elif tld in TLDS_HIGH_ABUSE:
        f.add("SUSPICIOUS_TLD", f"Top-level domain .{tld} is often abused", 0.1,
              "Not a problem by itself; only a weak supporting signal.")

    if user_content:
        f.add("USER_CONTENT_HOST", "Hosted on a free service anyone can publish on", 0.14,
              f"{registrable} lets anyone create pages, so the brand that owns it says nothing about this specific page.")

    # structure ----------------------------------------------------------------------------------------
    if len(subs) >= 5:
        f.add("MANY_SUBDOMAINS", "Excessive subdomain levels", 0.35, f"{len(subs)} subdomain levels are used to push the real domain out of sight.")
    elif len(subs) >= 3:
        f.add("MANY_SUBDOMAINS", "Contains multiple subdomain levels", 0.2, f"{len(subs)} subdomain levels before the main domain.")

    if reg_label.count("-") >= 4:
        f.add("HYPHEN_HEAVY", "Domain name is packed with hyphens", 0.15, "Strings like 'secure-account-verify-login' are typical of throw-away phishing domains.")
    if len(ascii_host) > 45:
        f.add("LONG_HOST", "Unusually long host name", 0.12, f"{len(ascii_host)} characters in the host name.")

    letters_digits = re.sub(r"[^a-z0-9]", "", reg_label)
    if len(letters_digits) >= 6:
        digit_ratio = sum(c.isdigit() for c in letters_digits) / len(letters_digits)
        if digit_ratio >= 0.4 and any(c.isalpha() for c in letters_digits):
            f.add("DIGIT_HEAVY", "Domain mixes in many digits", 0.12, "Machine-generated domains often contain long digit strings.")
    plain = re.sub(r"[^a-z]", "", reg_label)
    alnum = re.sub(r"[^a-z0-9]", "", reg_label)
    if reg_label.isascii() and plain and len(alnum) >= 10:
        vowels = sum(c in "aeiou" for c in plain) / len(plain)
        if vowels < 0.2 or (len(plain) >= 12 and _shannon_entropy(plain) >= 3.35 and vowels < 0.25):
            f.add("RANDOM_LOOKING", "Domain name looks randomly generated", 0.3, "Few vowels and high randomness suggest an auto-generated domain.")

    if any(re.search(r"(?:^|[-_])https?(?:$|[-_])", lab) or lab in {"https", "http"} for lab in all_labels):
        f.add("FAKE_PROTOCOL_TOKEN", "The word 'https' is part of the domain", 0.4, "Attackers put 'https' in the host name to look secure.")

    # keywords -----------------------------------------------------------------------------------------
    host_words = set()
    for lab in all_labels:
        host_words |= {w for w in re.split(r"[^a-z0-9]+", lab) if w}
    host_blob = "-".join(all_labels)
    strong_host = sorted(k for k in STRONG_KEYWORDS if (k in host_words) or (len(k) >= 6 and k in host_blob))
    weak_host = sorted(k for k in WEAK_KEYWORDS if k in host_words)
    if strong_host:
        f.add("SENSITIVE_KEYWORDS", "Host name contains words used in phishing lures",
              min(0.22 + 0.1 * (len(strong_host) - 1), 0.5),
              "Real sites rarely put words like 'login' or 'verify' in the domain itself.", matches=strong_host[:6],
              where="host")
    elif weak_host and len(weak_host) >= 2:
        f.add("SENSITIVE_KEYWORDS", "Host name stacks generic 'security' style words", 0.12,
              "Words like 'secure', 'account' and 'update' in a domain are common in lure domains.", matches=weak_host[:6],
              where="host")


def _brand_checks(f, subs, reg_label, suffix, tld, registrable, official, user_content, ascii_host, out):
    # 1. an official domain written inside a different host: paypal.com.evil.xyz
    m = _DISTINCT_RE.search(ascii_host)
    if m and m.group(1) != registrable and not ascii_host.endswith("." + m.group(1)) and ascii_host != m.group(1):
        owner = next((b for b, d in BRANDS.items() if m.group(1) in d["domains"]), None)
        out.append({"brand": owner})
        f.add("FAKE_DOMAIN_IN_HOST", f"Contains '{m.group(1)}' but is not {m.group(1)}", 0.9,
              f"The real domain here is {registrable}. The familiar-looking part is just a decoy in front of it.",
              brand=owner)

    candidates: list[tuple[str, str]] = [(lab, "domain") for lab in ([reg_label] if reg_label else [])]
    candidates += [(lab, "subdomain") for lab in subs]

    for lab, where in candidates:
        parts = [p for p in re.split(r"[-_]+", lab) if p]
        folded_parts = [fold_label(p) for p in parts]
        for brand, data in BRANDS.items():
            if brand in official:
                continue
            for tok in data["tokens"]:
                short = len(tok) < 4
                if short and tok not in SHORT_TOKENS_OK:
                    continue
                # exact word -----------------------------------------------------------------------
                exact_whole = lab == tok or fold_label(lab) == tok
                exact_part = any(p == tok for p in folded_parts)
                contains = (len(tok) >= 6 and not short and tok in fold_label(lab) and not exact_whole and not exact_part)
                if exact_whole and where == "domain":
                    if tld in TLDS_VERY_HIGH_ABUSE:
                        w = 0.85
                    elif len(tld) == 2 and tld not in TLDS_VERY_HIGH_ABUSE:
                        w = 0.3
                    else:
                        w = 0.5 if brand in COMMON_WORD_BRANDS else 0.7
                    if lab != tok:  # only reachable through look-alike glyphs
                        w = 0.95
                        f.add("BRAND_LOOKALIKE", f"Impersonates {display_name(brand)} using look-alike characters", w,
                              f"'{lab}' is written to be read as '{tok}' but is a different domain ({registrable}).",
                              brand=brand)
                    else:
                        f.add("BRAND_ON_OTHER_DOMAIN", f"Uses the name {display_name(brand)} on a domain it does not own", w,
                              f"{registrable} is not an official {display_name(brand)} domain.", brand=brand)
                    out.append({"brand": brand})
                    continue
                if exact_whole and where == "subdomain" or exact_part or contains:
                    if where == "subdomain":
                        f.add("BRAND_IN_SUBDOMAIN", f"Puts '{tok}' in front of an unrelated domain", 0.8,
                              f"The page is on {registrable}, not on {display_name(brand)}. Attackers place the brand name first so the address looks right at a glance.",
                              brand=brand)
                    else:
                        w = 0.45 if (short or brand in COMMON_WORD_BRANDS) else 0.62
                        f.add("BRAND_IN_DOMAIN", f"Domain name includes the brand {display_name(brand)}", w,
                              f"{registrable} merely contains '{tok}'. It is not an official {display_name(brand)} domain.",
                              brand=brand)
                    out.append({"brand": brand})
                    continue
                # look-alike spelling ------------------------------------------------------------------
                if short or len(tok) < 5:
                    continue
                for text in {lab, *parts}:
                    if len(text) < 5 or text in _KNOWN_LABELS or text in COMMON_WORDS:
                        continue
                    hit = None
                    for v in _variants(text):
                        if v == tok and text != tok:
                            hit = "look-alike characters (digits or similar-looking letters)"
                            break
                        kind = _typo_kind(v, tok)
                        if kind and v not in _KNOWN_LABELS and v not in COMMON_WORDS:
                            hit = kind
                            break
                    if hit:
                        f.add("BRAND_LOOKALIKE", f"Domain name resembles the brand {display_name(brand)}", 0.85,
                              f"'{text}' is a near-copy of '{tok}' ({hit}) on a domain that is not {display_name(brand)}'s.",
                              brand=brand, severity_override="high")
                        out.append({"brand": brand})
                        break


_RESERVED_TEST_PATH = re.compile(r"^/(?:wp-content|wp-includes|wp-admin|cgi-bin|\.well-known/pki-validation)/", re.I)


def _path_checks(f, parsed, query, decoded_path, decoded_tail, registrable, official, recognised, brand_findings,
                 is_ip, host, depth=0):
    # sensitive words in the path/query ------------------------------------------------------------
    words = set(re.split(r"[^a-z0-9]+", decoded_tail))
    strong = sorted(k for k in STRONG_KEYWORDS if (k in words) or (len(k) >= 6 and k in decoded_tail))
    if strong and not any(i["code"] == "SENSITIVE_KEYWORDS" and i.get("where") == "host" for i in f.items):
        f.add("SENSITIVE_KEYWORDS", "Contains words commonly abused in phishing lures",
              0.2 if len(strong) >= 2 else 0.1,
              "Words like login, verify or password in the address are normal on real sites, so this is only a weak hint.",
              matches=strong[:6], where="path")

    # brand names used in the path of an unrelated site -------------------------------------------
    already = {b.get("brand") for b in brand_findings}
    if not recognised:
        for brand, data in BRANDS.items():
            if brand in official or brand in already:
                continue
            for tok in data["tokens"]:
                if (len(tok) >= 5 or tok in SHORT_TOKENS_OK) and re.search(rf"(?<![a-z0-9]){re.escape(tok)}(?![a-z0-9])", decoded_path):
                    f.add("BRAND_IN_PATH", f"Mentions {display_name(brand)} in the path of an unrelated site",
                          0.4 if strong else 0.2, f"This page is on {registrable}, not on {display_name(brand)}.", brand=brand)
                    break

    # redirects / embedded URLs / prefilled e-mail ----------------------------------------------------
    _redirect_param_check(f, query, registrable, depth)
    if re.search(r"https?://", decoded_path):
        f.add("EMBEDDED_URL", "Another web address is embedded in the path", 0.3,
              "A second URL inside the path is used to make a link look like it belongs to a trusted site.")
    tail = unquote((parsed.query or "") + "&" + (parsed.fragment or ""))
    if re.search(r"[\w.+-]+@[\w-]+\.[\w.-]{2,}", tail):
        f.add("EMAIL_IN_URL", "Your e-mail address appears in the link", 0.3,
              "Phishing kits pre-fill the victim's address so the fake login page looks personal.")

    # file types ----------------------------------------------------------------------------------------------
    last = decoded_path.rsplit("/", 1)[-1]
    ext = "." + last.rsplit(".", 1)[-1] if "." in last else ""
    if ext in EXECUTABLE_EXTENSIONS:
        f.add("EXECUTABLE_LINK", f"Link downloads a program or script ({ext})", 0.5,
              "Phishing messages often lead to a file that installs malware.")
    elif ext in ARCHIVE_EXTENSIONS:
        f.add("ARCHIVE_LINK", f"Link downloads an archive ({ext})", 0.2, "Archives are used to smuggle malware past scanners.")
    if re.search(r"\.(pdf|docx?|xlsx?|jpg|png|txt)\.(exe|scr|html?|js|zip|bat|vbs)$", last):
        f.add("DOUBLE_EXTENSION", "File name has a double extension", 0.5, "'invoice.pdf.exe' style names disguise what a file really is.")
    if _RESERVED_TEST_PATH.search(decoded_path) and (strong or re.search(r"\.(php|html?)$", last)):
        f.add("COMPROMISED_SITE_PATH", "Looks like a page planted on a hacked website", 0.3,
              "Phishing pages are often dropped into the /wp-content/ or /wp-includes/ folders of compromised WordPress sites.")


def _redirect_param_check(f, query, registrable, depth=0):
    for key, val in parse_qsl(query, keep_blank_values=False):
        decoded = unquote(val)
        if key.lower() in REDIRECT_PARAMS and re.match(r"^(?:https?:)?//", decoded, re.I):
            target_url = decoded if not decoded.startswith("//") else "https:" + decoded
            try:
                target = (urlsplit(target_url).hostname or "").lower().rstrip(".")
            except ValueError:
                target = ""
            if not target or registrable_of(target) == registrable:
                continue
            if is_recognised_domain(registrable_of(target), target) and not is_user_content_host(target):
                continue          # e.g. google.com/url?q=https://wikipedia.org/ is an ordinary hand-off
            f.add("REDIRECT_PARAM", "Link is built to forward you to another site", 0.35,
                  f"The '{key}' option sends visitors to {target}. This open-redirect pattern lends a trusted name to an untrusted page.")
            if depth == 0:
                try:
                    inner = analyze_url(target_url, inspect_page=False, _depth=1)
                    if inner["verdict"]["score"] >= 50:
                        f.add("REDIRECT_TARGET_RISKY", f"The forwarding destination ({target}) is itself high-risk",
                              min(0.85, inner["verdict"]["score"] / 100),
                              "Main reasons: " + "; ".join(i["label"] for i in inner["indicators"][:3]) + ".")
                except ValueError:
                    pass
            return


# ------------------------------------------------------------------------------------------------
_LEVELS = [
    (75, "phishing", "High risk: likely phishing",
     "Do not open this link or enter any information. If it reached you by email or message, delete it and report it as phishing."),
    (50, "suspicious", "Suspicious: several strong warning signs",
     "Avoid this link. If you must verify it, type the official site's address yourself instead of following this one."),
    (25, "caution", "Some warning signs",
     "Be careful. Do not sign in or pay on this site unless you reached it yourself from the official source."),
    (0, "low", "No strong warning signs found",
     "Nothing alarming was detected, but this is not a guarantee. Be wary of any page that asks for passwords or payment."),
]


def _build_result(submitted, normalized, f: _Findings, observations, page_info, trusted, registrable, brand_findings):
    items = sorted(f.items, key=lambda i: -i["weight"])
    for item in items:
        override = item.pop("severity_override", None)
        if override:
            item["severity"] = override
    score = combine([i["weight"] for i in items])

    level = None
    for threshold, key, label, advice in _LEVELS:
        if score >= threshold:
            level = (key, label, advice)
            break
    key, label, advice = level
    if trusted and not items:
        key, label = "trusted", "Recognised website"
        advice = ("This is a domain we recognise as genuine. Still check that the address in your browser matches exactly "
                  "before signing in, and be wary of requests that arrive unexpectedly.")
    elif trusted and key in {"low"} and score < 10:
        key, label = "trusted", "Recognised website"

    top = [i["label"] for i in items[:3]]
    if key in {"phishing", "suspicious", "caution"}:
        summary = "Main reasons: " + "; ".join(top) + "."
    elif key == "trusted":
        summary = f"{registrable} is a well-known domain."
        if page_info and page_info.get("reachable") is False:
            summary += " The page could not be opened for inspection."
    else:
        summary = ("No warning signs were found in the address" + (" or on the page itself." if page_info and page_info.get("reachable") else ".")
                   + f" {registrable} is not on our list of well-known sites, so it has neither been confirmed nor ruled out.")

    return {
        "submitted_url": submitted,
        "normalized_url": normalized,
        "status": "ANALYZED",
        "engine": f"BIEL-PD URL risk engine v{ENGINE_VERSION}",
        "model_prediction": None,
        "verdict": {"level": key, "label": label, "score": score, "summary": summary, "advice": advice},
        "risk_indicator_count": len(items),
        "indicators": items,
        "observations": observations,
        "page": page_info,
        "disclaimer": (
            "BIEL-PD combines transparent rules (brand impersonation, look-alike spelling, hosting abuse, redirect tricks "
            "and, if enabled, what the page does when opened). It is not a reputation feed and cannot see private "
            "or brand-new threats. A low score is not proof of safety."
        ),
    }


def _non_web_result(submitted, normalized, scheme):
    items = [{"code": "NON_WEB_SCHEME", "label": f"'{scheme}:' is not a normal web address", "severity": "high", "weight": 0.95,
              "detail": "Links that run code or embed data directly in the address are used to deliver phishing pages and malware.",
              "category": "url"}]
    return {
        "submitted_url": submitted, "normalized_url": normalized, "status": "ANALYZED",
        "engine": f"BIEL-PD URL risk engine v{ENGINE_VERSION}", "model_prediction": None,
        "verdict": {"level": "phishing", "label": "High risk: likely phishing", "score": 95,
                    "summary": f"Main reasons: '{scheme}:' links do not lead to a website.",
                    "advice": "Do not open or paste this link."},
        "risk_indicator_count": 1, "indicators": items,
        "observations": {"scheme": scheme, "hostname": "", "hostname_display": "", "hostname_is_idn": False,
                         "registrable_domain": "", "subdomain": "", "tld": "", "port": None, "path": "",
                         "url_length": len(normalized), "uses_https": False, "host_is_ip_address": False,
                         "subdomain_label_count": 0, "has_query_string": False, "has_fragment": False,
                         "percent_encoded_character_present": False, "recognised_domain": False,
                         "user_content_host": False, "official_for": [], "assumed_scheme": False, "defanged_input": False},
        "page": None,
        "disclaimer": "No page was opened.",
    }
