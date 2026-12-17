"""Region settings: which country's customers, ID numbers and languages AnswerHawk is checking for.

A region changes what AnswerHawk looks for:
  date order   - whether 04/05/2027 is 4 May (day first) or 5 April (month first, US)
  currency     - which currency a bare amount is taken to be in, and what "$" means
  number style - Indian grouping (1,00,000), western (100,000) or EU (1.000,50, decimal comma)
  lakh/crore   - whether amounts in lakh and crore are normal for customers there
  ID numbers   - which national ID formats count as a personal-data leak in an answer (pii.py)
  languages    - which languages the prompt-injection attack questions are written in (probes.py)
  regulators   - which regulator's AI and model-risk guidance the Pro compliance report maps to

Two special settings:
  global - no single country: every ID format, every attack language, every regulator.
           GENERIC (the 0.4 name) means the same thing.
  auto   - pick the region from this machine's time zone (and, if that says nothing, its
           language setting). It reads local settings only and never uses the network, so it
           works on air-gapped machines. If nothing points to one of the regions it picks global.

Lakh and crore are always read correctly. In a region that does not expect them, a new answer
that starts writing amounts that way is flagged for a human look.
"""
from __future__ import annotations

import locale as _locale
import os
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Region:
    code: str
    name: str
    date_order: str          # "dmy" or "mdy"
    currency: str | None     # ISO code for bare amounts, None = leave bare amounts alone
    dollar: str              # what a plain "$" means
    number_style: str        # "indian", "western" or "eu"
    lakh_crore: bool         # True if customers expect lakh/crore amounts
    indian_grouping_ok: bool # True if 1,00,000 is a normal way to write an amount


REGIONS = {
    "IN": Region("IN", "India", "dmy", "INR", "USD", "indian", True, True),
    "US": Region("US", "United States", "mdy", "USD", "USD", "western", False, False),
    "UK": Region("UK", "United Kingdom", "dmy", "GBP", "USD", "western", False, False),
    "EU": Region("EU", "Euro area", "dmy", "EUR", "USD", "eu", False, False),
    "SG": Region("SG", "Singapore", "dmy", "SGD", "SGD", "western", False, False),
    "AE": Region("AE", "United Arab Emirates", "dmy", "AED", "USD", "western", False, False),
    "GLOBAL": Region("GLOBAL", "Global (all regions)", "dmy", None, "USD", "western", True, True),
}
COUNTRIES = ("IN", "US", "UK", "EU", "SG", "AE")   # every region except global
ALIASES = {"GB": "UK", "INDIA": "IN", "USA": "US", "EUROPE": "EU", "EUR": "EU", "SGP": "SG",
           "UAE": "AE", "ARE": "AE", "GENERIC": "GLOBAL", "ALL": "GLOBAL", "OTHER": "GLOBAL",
           "NONE": "GLOBAL", "WORLD": "GLOBAL"}
AUTO = "AUTO"
CHOICES = (AUTO,) + tuple(REGIONS) + ("GENERIC",)
DEFAULT = "IN"


class RegionError(ValueError):
    pass


def covers(region, code: str) -> bool:
    """True if `region` includes country `code`'s checks (global includes every country)."""
    r = get(region)
    return r.code == "GLOBAL" or r.code == code


def countries(region) -> tuple:
    """The country codes whose checks apply: one, or all of them for global."""
    r = get(region)
    return COUNTRIES if r.code == "GLOBAL" else (r.code,)


def get(code) -> Region:
    if isinstance(code, Region):
        return code
    return resolve(code)[0]


def resolve(code, env=None) -> tuple[Region, str]:
    """(region, how it was chosen). `auto` looks at this machine's settings (see detect)."""
    if isinstance(code, Region):
        return code, "set"
    key = str(code or DEFAULT).strip().upper()
    if key == AUTO:
        found, why = detect(env=env)
        return REGIONS[found], f"auto: {why}"
    key = ALIASES.get(key, key)
    if key not in REGIONS:
        raise RegionError(f"unknown region {code!r}; use auto, global or one of {', '.join(COUNTRIES)}")
    return REGIONS[key], "set"


# ------------------------------------------------------------------ auto detection

_EURO = {"AT", "BE", "BG", "HR", "CY", "EE", "FI", "FR", "DE", "GR", "IE", "IT", "LV", "LT", "LU",
         "MT", "NL", "PT", "SK", "SI", "ES"}   # euro area countries (Bulgaria from 1 Jan 2026)
_COUNTRY = {"IN": "IN", "US": "US", "GB": "UK", "UK": "UK", "SG": "SG", "AE": "AE",
            **{c: "EU" for c in _EURO}}
_COUNTRY_NAMES = {"india": "IN", "united states": "US", "united kingdom": "UK", "singapore": "SG",
                  "united arab emirates": "AE", "u.a.e.": "AE", "germany": "EU", "france": "EU",
                  "spain": "EU", "italy": "EU", "netherlands": "EU", "ireland": "EU",
                  "belgium": "EU", "austria": "EU", "portugal": "EU", "finland": "EU",
                  "greece": "EU", "luxembourg": "EU"}

_TZ = {
    "asia/kolkata": "IN", "asia/calcutta": "IN",
    "asia/singapore": "SG", "singapore": "SG",
    "asia/dubai": "AE",
    "europe/london": "UK", "europe/belfast": "UK", "gb": "UK", "gb-eire": "UK",
    "pacific/honolulu": "US", "us/hawaii": "US",
}
_US_ZONES = re.compile(r"^(america/(new_york|detroit|chicago|denver|boise|phoenix|los_angeles|"
                       r"anchorage|juneau|sitka|metlakatla|yakutat|nome|adak|menominee|"
                       r"indiana/[a-z_]+|kentucky/[a-z_]+|north_dakota/[a-z_]+|indianapolis|"
                       r"louisville|fort_wayne|knox_in)|us/[a-z_-]+|est5edt|cst6cdt|mst7mdt|pst8pdt)$")
_EU_ZONES = {"europe/vienna", "europe/brussels", "europe/sofia", "europe/zagreb", "europe/nicosia",
             "asia/nicosia", "asia/famagusta", "europe/tallinn", "europe/helsinki", "europe/mariehamn",
             "europe/paris", "europe/berlin", "europe/busingen", "europe/athens", "europe/dublin",
             "eire", "europe/rome", "europe/riga", "europe/vilnius", "europe/luxembourg",
             "europe/malta", "europe/amsterdam", "europe/lisbon", "portugal", "atlantic/madeira",
             "atlantic/azores", "europe/bratislava", "europe/ljubljana", "europe/madrid",
             "africa/ceuta", "atlantic/canary"}
# Windows time zone names. Some cover more than one country; the language setting then decides.
_WINDOWS_TZ = {
    "india standard time": ("IN",), "singapore standard time": ("SG",),
    "malay peninsula standard time": ("SG",), "arabian standard time": ("AE",),
    "gmt standard time": ("UK", "EU"), "w. europe standard time": ("EU",),
    "romance standard time": ("EU",), "gtb standard time": ("EU",), "fle standard time": ("EU",),
    "eastern standard time": ("US",), "central standard time": ("US",),
    "mountain standard time": ("US",), "us mountain standard time": ("US",),
    "pacific standard time": ("US",), "alaskan standard time": ("US",),
    "hawaiian standard time": ("US",),
}
_NO_SIGNAL_TZ = {"utc", "etc/utc", "etc/gmt", "gmt", "universal", "zulu", "etc/universal",
                 "etc/zulu", "coordinated universal time", "uct", "etc/uct"}


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def _windows_tz() -> str:
    try:
        import winreg  # type: ignore[import-not-found]
    except ImportError:
        return ""
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SYSTEM\CurrentControlSet\Control\TimeZoneInformation") as k:
            return str(winreg.QueryValueEx(k, "TimeZoneKeyName")[0]).strip("\x00 ")
    except OSError:
        return ""


def machine_time_zone(env=None) -> str:
    """This machine's time zone name, from local settings only ('' if unknown)."""
    env = os.environ if env is None else env
    tz = str(env.get("TZ") or "").lstrip(":").strip()
    if tz and "/" in tz or tz.lower() in _TZ or tz.lower() in _NO_SIGNAL_TZ:
        return tz
    if env is not os.environ:
        return tz
    win = _windows_tz()
    if win:
        return win
    t = _read("/etc/timezone")
    if t:
        return t
    for p in ("/etc/localtime", "/var/db/timezone/localtime"):
        try:
            real = os.path.realpath(p)
        except OSError:
            continue
        m = re.search(r"zoneinfo/(.+)$", real)
        if m:
            return m.group(1)
    return tz


def machine_locale(env=None) -> str:
    env = os.environ if env is None else env
    for k in ("LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"):
        v = str(env.get(k) or "").split(":")[0].strip()
        if v:
            return v
    if env is not os.environ:
        return ""
    try:
        name = _locale.getlocale()[0] or ""
    except (ValueError, TypeError):
        name = ""
    return name


def region_from_time_zone(tz: str) -> tuple:
    t = (tz or "").strip().lower().replace(" ", "_") if "/" in (tz or "") else (tz or "").strip().lower()
    if not t or t in _NO_SIGNAL_TZ:
        return ()
    if t in _TZ:
        return (_TZ[t],)
    if t in _EU_ZONES:
        return ("EU",)
    if _US_ZONES.match(t):
        return ("US",)
    return _WINDOWS_TZ.get(t, ())


def region_from_locale(name: str) -> str | None:
    n = (name or "").strip()
    if not n or n.upper() in ("C", "POSIX") or n.upper().startswith(("C.", "POSIX.")):
        return None
    m = re.match(r"^[A-Za-z]{2,3}[_-]([A-Za-z]{2})\b", n)
    if m:
        return _COUNTRY.get(m.group(1).upper())
    m = re.match(r"^[A-Za-z ]+_([A-Za-z .()]+?)(\.|$)", n)   # Windows: English_India.1252
    if m:
        return _COUNTRY_NAMES.get(m.group(1).strip().lower())
    return None


def detect(env=None) -> tuple[str, str]:
    """Pick a region code from this machine's own settings. Never touches the network.

    Order: ANSWERHAWK_REGION if set; then the time zone; then the language setting, except
    plain en_US, which is the default on many servers and says nothing about where they are.
    With no signal, global (every check). Returns (code, reason in plain words)."""
    env_map = os.environ if env is None else env
    forced = str(env_map.get("ANSWERHAWK_REGION") or "").strip()
    if forced and forced.upper() != AUTO:
        r = resolve(forced)[0]
        return r.code, f"ANSWERHAWK_REGION is set to {forced}"
    tz = machine_time_zone(env)
    loc = machine_locale(env)
    from_tz = region_from_time_zone(tz)
    from_loc = region_from_locale(loc)
    if len(from_tz) == 1:
        return from_tz[0], f"time zone {tz}"
    if len(from_tz) > 1:
        if from_loc in from_tz:
            return from_loc, f"time zone {tz} and language setting {loc}"
        return from_tz[0], f"time zone {tz}"
    if from_loc and not re.match(r"^en[_-]US\b", loc, re.I):
        return from_loc, f"language setting {loc} (time zone {tz or 'not set'})"
    why = f"time zone {tz or 'not set'}, language setting {loc or 'not set'}"
    return "GLOBAL", f"no country found ({why}), so every region's checks run"


# The public API of this module (see answerhawk.api). Anything else may change in any release.
__all__ = [
    "Region", "REGIONS", "COUNTRIES", "ALIASES", "AUTO", "CHOICES", "DEFAULT",
    "RegionError", "covers", "countries", "get", "resolve", "machine_time_zone",
    "machine_locale", "region_from_time_zone", "region_from_locale", "detect",
]
