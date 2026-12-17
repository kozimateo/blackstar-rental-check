"""Rental Check: is this short-term rental listing real?

1. Read the listing page the user pastes (SSRF-safe fetch, no scripts run): title, photos, address, price, and any
   registration number on the page.
2. Registration number: EU short-term-rental registration (Regulation (EU) 2024/1028, from 20 May 2026) and the
   national/city formats that existed before it (GR ΑΜΑ, ES regional, FR 13-character, IT CIN, PT AL, NL Amsterdam).
3. Geocode the address (OpenStreetMap Nominatim).
4. Price against Inside Airbnb data for the area (median by neighbourhood and room type), when loaded for that city.
5. Photos: perceptual hashes against our own index of photos from listings already checked (the same photos on a
   different listing = classic scam), plus links to reverse-image search.
6. Link Check on payment or contact links that lead off the platform.
We keep only photo hashes and a hash of the listing URL, never the page or anyone's details."""
import hashlib
import html
import io
import json
import re
from urllib.parse import quote, urljoin, urlparse

from core import netsafe

PLATFORMS = {"airbnb", "booking", "vrbo", "expedia", "tripadvisor", "spitogatos", "idealista", "homeaway", "holidu", "agoda"}
# a platform counts only on its own registrable domain (airbnb.com, airbnb.gr, booking.com...): look-alikes such as
# airbnb-rooms-secure.example contain the brand name and are exactly what scammers use
PLATFORM_DOMAIN = re.compile(r"(?:^|\.)(" + "|".join(PLATFORMS) + r")\.(?:com|gr|es|fr|it|pt|nl|de|co\.uk|com\.cy|ie|at|be|ch|net)$")
REG = [
    ("GR", "ΑΜΑ (Greek property register number)", re.compile(r"(?:Α\.?Μ\.?Α\.?|AMA|ΑΜΑ)\s*[:#]?\s*(\d{11})\b")),
    ("GR", "ΜΗΤΕ (Greek tourism licence)", re.compile(r"\b(\d{4}[ΚKΚ]\d{2,3}[ΑAΚK]?\d{7,8})\b")),
    ("ES", "Spanish regional licence", re.compile(r"\b((?:HUT[BGLT]|VT|VFT|ETV|VV|ESFCTU)[-/]?[A-Z0-9/-]{3,40})\b")),
    ("FR", "French registration number", re.compile(r"\b(\d{5}\d{6}[A-Z0-9]{2})\b")),
    ("IT", "Italian CIN", re.compile(r"\b(IT\d{6}[A-Z]\d[A-Z0-9]{8,10})\b")),
    ("PT", "Portuguese AL number", re.compile(r"\b(\d{3,7}/AL)\b")),
    ("NL", "Amsterdam registration number", re.compile(r"\b(0363\s?[A-Z0-9]{4}\s?[A-Z0-9]{4}\s?[A-Z0-9]{4}\s?[A-Z0-9]{4})\b")),
]
LABELS = re.compile(r"(registration|licen[cs]e|licencia|n[°º]\s*d.enregistrement|numero\s+di\s+registr|registo|ΑΜΑ|Α\.Μ\.Α|ΜΗΤΕ)", re.I)
PAY_WORDS = re.compile(r"(western union|moneygram|bank transfer|wire transfer|iban|crypto|bitcoin|usdt|whatsapp|telegram|"
                       r"pay (?:outside|directly)|deposit (?:by|via) )", re.I)


def page_facts(body, base_url):
    t = body.decode("utf-8", "replace")
    meta = {m.group(1).lower(): html.unescape(m.group(2)) for m in
            re.finditer(r'<meta[^>]+(?:property|name)="([^"]+)"[^>]+content="([^"]*)"', t, re.I)}
    ld = []
    for m in re.finditer(r'<script[^>]+application/ld\+json[^>]*>(.*?)</script>', t, re.I | re.S):
        try:
            v = json.loads(m.group(1))
            ld += v if isinstance(v, list) else [v]
        except ValueError:
            continue
    text = re.sub(r"\s+", " ", html.unescape(re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>|<[^>]+>", " ", t)))
    imgs = [meta[k] for k in ("og:image", "og:image:secure_url", "twitter:image") if meta.get(k)]
    asset = re.compile(r"(platform-assets|/icons?/|icon|logo|sprite|avatar|/user/|profile|\.svg|im_w=(?:[1-2]\d\d|[1-9]\d)\b)", re.I)
    imgs += re.findall(r'<img[^>]+src="(https://[^"]+\.(?:jpe?g|png|webp)[^"]*)"', t, re.I)[:12]
    addr, price, cur = None, None, None
    for o in ld:
        a = o.get("address") if isinstance(o, dict) else None
        if isinstance(a, dict):
            addr = ", ".join(str(a.get(k)) for k in ("streetAddress", "addressLocality", "postalCode", "addressCountry") if a.get(k))
        elif isinstance(a, str):
            addr = a
        off = o.get("offers") if isinstance(o, dict) else None
        if isinstance(off, dict) and off.get("price"):
            price, cur = _num(off.get("price")), off.get("priceCurrency")
        for im in (o.get("image") or []) if isinstance(o, dict) and isinstance(o.get("image"), list) else []:
            imgs.append(im if isinstance(im, str) else im.get("url", ""))
    if price is None:
        m = re.search(r"(?:€|EUR)\s?(\d{2,5})(?:\s*(?:/|per)\s*(?:night|νύχτα|nuit|noche))", text, re.I)
        price, cur = (_num(m.group(1)), "EUR") if m else (None, None)
    links = [urljoin(base_url, h) for h in re.findall(r'<a[^>]+href="([^"#]+)"', t, re.I)]
    return {"title": meta.get("og:title") or (re.search(r"<title>(.*?)</title>", t, re.I | re.S) or [None, None])[1],
            "images": list(dict.fromkeys(i for i in imgs if i.startswith("https://") and not asset.search(i)))[:12], "address": addr,
            "price": price, "currency": cur, "text": text[:200_000], "links": links[:400]}


def _num(x):
    try:
        return float(str(x).replace(",", "."))
    except ValueError:
        return None


LABELLED = [  # registration shown under a label (platform data blocks or page text); value checked by country rules below
    re.compile(r'"htmlText":"([^"]{3,60})"[^{}]{0,400}?"title":"(?:Registration Details|Licen[cs]e number|Αριθμός Μητρώου)"'),
    re.compile(r"(?:Licen[cs]e number|Registration (?:number|details)|Αριθμός Μητρώου Ακινήτου|Α\.?Μ\.?Α\.?)\s*[:#]?\s*([A-Za-z0-9ΑΚΜΗΤΕ/\-]{5,40})", re.I),
]
GR_AMA = re.compile(r"^\d{6,11}$")


def labelled_registration(raw):
    for m in re.finditer(r'"title":"(?:Registration Details|Licen[cs]e number|Αριθμός Μητρώου[^"]*)"', raw):
        before = raw[max(0, m.start() - 700): m.start()]
        vals = re.findall(r'"htmlText":"([^"]{3,60})"', before)
        if vals:
            return vals[-1].strip()
    for rx in LABELLED[1:]:
        m = rx.search(raw)
        if m:
            return m.group(1).strip()
    return None


def registrations(text):
    found = []
    for cc, label, rx in REG:
        for m in rx.finditer(text):
            found.append({"country": cc, "kind": label, "number": m.group(1).replace(" ", "")})
    return found


def registration_verdict(country, found, text, labelled=None):
    """country: where the listing is. Returns (status, detail)."""
    if labelled and country == "GR" and GR_AMA.match(labelled):
        found = found + [{"country": "GR", "kind": "ΑΜΑ (Greek property register number)", "number": labelled.zfill(11)}]
    elif labelled and not any(f["number"] == labelled for f in found):
        more = registrations(labelled)
        found = found + more
    mine = [f for f in found if f["country"] == country] if country else found
    if mine:
        return "ok", f"{mine[0]['kind']}: {mine[0]['number']} (format valid)"
    if LABELS.search(text or ""):
        return "invalid", "The page shows a registration/licence field, but the number doesn't match the official format"
    if country in ("GR", "ES", "FR", "IT", "PT", "NL") or country is None:
        return "missing", "No registration number on the listing. EU rules (Reg. 2024/1028) require one from 20 May 2026 where the country runs a registration scheme"
    return "unknown", "No registration rule known for this country"


def phash(img_bytes):
    """64-bit perceptual hash (DCT of a 32x32 greyscale image)."""
    import numpy as np
    from PIL import Image
    im = Image.open(io.BytesIO(img_bytes)).convert("L").resize((32, 32), Image.LANCZOS)
    a = np.asarray(im, dtype="float64")
    n = 32
    k = np.arange(n)
    dct = np.cos(np.pi * (2 * k[None, :] + 1) * k[:, None] / (2 * n))
    d = dct @ a @ dct.T
    low = d[:8, :8].flatten()
    med = np.median(low[1:])
    bits = "".join("1" if v > med else "0" for v in low)
    return f"{int(bits, 2):016x}"


def hamming(a, b):
    return bin(int(a, 16) ^ int(b, 16)).count("1")


def reverse_search_links(img_url):
    u = quote(img_url, safe="")
    return {"Google Lens": f"https://lens.google.com/uploadbyurl?url={u}", "TinEye": f"https://tineye.com/search?url={u}",
            "Bing": f"https://www.bing.com/images/search?view=detailv2&iss=sbi&q=imgurl:{u}"}


def platform_of(url):
    host = (urlparse(url).hostname or "").lower()
    m = PLATFORM_DOMAIN.search(host)
    return (m.group(1) if m else None), host


def check(session, url, transport=None, linkcheck_ctx=None, country_hint=None, geocode=True):
    from core.models import PhotoHash
    url = url.strip()
    netsafe.check_url(url)
    plat, host = platform_of(url)
    reasons = []
    tokens = set(re.split(r"[.\-_]", host))
    brand = next((b for b in PLATFORMS if b in tokens or b.replace("i", "l") in tokens or b.replace("o", "0") in tokens), None) \
        or ("airbnb" if any(re.fullmatch(r"a[il1]rbn?b\w{0,8}|abnb\w{0,8}", t) for t in tokens) else None)
    if not plat and brand:
        reasons.append({"level": "bad", "code": "RC00", "text": f"The address ({host}) imitates {brand.title()} but is not {brand.title()}'s own website. This is how fake listings and payment pages work."})
    try:
        res = netsafe.fetch(url, max_bytes=3_000_000, timeout=12, transport=transport,
                            accept="text/html,application/xhtml+xml;q=0.9,*/*;q=0.5")
    except Exception:  # noqa: BLE001
        res = None
    if res is None or res.status is None or res.status >= 400:
        try:
            from engines.linkcheck.checks import check as lcheck
            lc = lcheck(url, linkcheck_ctx)
            lv = lc.get("verdict") if isinstance(lc, dict) else None
            if lv in ("dangerous", "suspicious"):
                reasons.append({"level": "bad" if lv == "dangerous" else "warn", "code": "RC07", "text": f"Link Check rates this address {lv}."})
        except Exception:  # noqa: BLE001
            pass
        bad = sum(1 for r in reasons if r["level"] == "bad")
        reasons.append({"level": "info", "text": f"We couldn't read the page itself (HTTP {getattr(res, 'status', None)}); platforms often block automated reading."})
        return {"verdict": "likely_scam" if bad else "unknown", "platform": plat or host, "reasons": reasons}
    f = page_facts(res.body, res.url)
    if res.status == 202 or (len(res.body) < 15_000 and not f["title"]):
        reasons.append({"level": "info", "text": "The platform showed a robot check instead of the listing, so we could only check the address."})
        return {"verdict": "likely_scam" if any(r["level"] == "bad" for r in reasons) else "unknown", "platform": plat or host, "reasons": reasons}
    country = country_hint
    geo = None
    if geocode and f["address"]:
        geo = nominatim(f["address"], transport=transport)
        if geo:
            country = country or geo.get("country_code", "").upper() or None
    if not plat and not brand:
        reasons.append({"level": "warn", "code": "RC00", "text": f"The listing isn't on a known booking platform ({host}). Check the host independently before paying."})
    regs = registrations(f["text"])
    st, detail = registration_verdict(country, regs, f["text"], labelled_registration(res.body.decode("utf-8", "replace")))
    if st in ("missing", "invalid"):
        reasons.append({"level": "warn" if st == "missing" else "bad", "code": "RC01" if st == "missing" else "RC02", "text": detail})
    if PAY_WORDS.search(f["text"]):
        reasons.append({"level": "bad", "code": "RC05", "text": "The listing asks to pay or talk outside the platform (bank transfer, WhatsApp, crypto...). Real hosts are paid through the platform."})
    off = [lk for lk in f["links"] if (urlparse(lk).hostname or "") and platform_of(lk)[0] is None and plat and
           (urlparse(lk).hostname or "") != host and re.search(r"(pay|secure|checkout|deposit|booking-|wa\.me|t\.me)", lk, re.I)]
    for lk in off[:3]:
        try:
            from engines.linkcheck.checks import check as lcheck
            lc = lcheck(lk, linkcheck_ctx)
            v = lc["verdict"] if isinstance(lc, dict) else getattr(lc, "verdict", None)
        except Exception:  # noqa: BLE001
            v = None
        reasons.append({"level": "bad", "code": "RC05", "text": f"Payment/contact link leads off the platform: {urlparse(lk).hostname} (Link Check: {v or 'not checked'})"})
    key = hashlib.sha256(url.split("?")[0].encode()).hexdigest()
    reused, hashes = [], []
    for im in f["images"][:6]:
        try:
            r = netsafe.fetch(im, max_bytes=4_000_000, timeout=10, transport=transport, accept="image/*")
            if r.status != 200:
                continue
            h = phash(r.body)
        except Exception:  # noqa: BLE001
            continue
        hashes.append(h)
        for other in session.query(PhotoHash).filter(PhotoHash.listing_key != key):
            if hamming(h, other.phash) <= 6:
                reused.append(other.site or "another listing")
                break
    for h in hashes:
        if not session.query(PhotoHash).filter_by(phash=h, listing_key=key).first():
            session.add(PhotoHash(phash=h, listing_key=key, site=plat or host, city=(geo or {}).get("city")))
    session.flush()
    if reused:
        reasons.append({"level": "bad", "code": "RC04", "text": f"{len(reused)} photo(s) also appear on a different listing we've checked ({', '.join(sorted(set(reused)))}). Stolen photos are the most common rental scam."})
    if f["price"] and geo and geo.get("city"):
        cmp = price_check(f["price"], geo)
        if cmp and cmp["ratio"] < 0.45:
            reasons.append({"level": "warn", "code": "RC03", "text": f"Price €{f['price']:.0f}/night is {int(cmp['ratio'] * 100)}% of the area median (€{cmp['median']:.0f}, Inside Airbnb). Too good to be true is a scam sign."})
    if f["address"] and geocode and not geo:
        reasons.append({"level": "warn", "code": "RC06", "text": "The address on the listing couldn't be found on the map."})
    bad = sum(1 for r in reasons if r["level"] == "bad")
    warn = sum(1 for r in reasons if r["level"] == "warn")
    impersonation = any(r.get("code") == "RC00" and r["level"] == "bad" for r in reasons)
    verdict = "likely_scam" if impersonation or bad >= 2 or (bad and warn >= 2) else "suspicious" if bad or warn >= 2 else "no_red_flags"
    return {"verdict": verdict, "platform": plat or host, "title": f["title"], "address": f["address"], "price": f["price"],
            "registration": {"status": st, "detail": detail, "found": regs[:3]}, "geocode": geo, "reasons": reasons,
            "photos_checked": len(hashes), "reverse_search": reverse_search_links(f["images"][0]) if f["images"] else None,
            "note": "We keep only photo fingerprints and a hash of the link, to spot photos reused across listings."}


def nominatim(q, transport=None):
    from core import config
    from ingest.http import client, get
    try:
        with client(transport, timeout=15, headers={"User-Agent": f"suite-rental-check/1.0 (+https://{config.DOMAIN})"}) as c:
            r = get(c, "https://nominatim.openstreetmap.org/search", params={"q": q, "format": "jsonv2", "limit": 1, "addressdetails": 1})
        j = r.json()
    except Exception:  # noqa: BLE001
        return None
    if not j:
        return None
    a = j[0].get("address", {})
    return {"lat": float(j[0]["lat"]), "lon": float(j[0]["lon"]), "city": a.get("city") or a.get("town") or a.get("village"),
            "country_code": a.get("country_code"), "display": j[0].get("display_name")}


def price_check(price, geo):
    """Median nightly price near the point, from a loaded Inside Airbnb city file (data/insideairbnb/<city>.json)."""
    from pathlib import Path

    from core import config
    p = Path(config.DATA_DIR) / "insideairbnb" / f"{(geo.get('city') or '').lower()}.json"
    if not p.exists():
        return None
    pts = json.loads(p.read_text())  # [[lat, lon, price], ...]
    near = sorted(x[2] for x in pts if abs(x[0] - geo["lat"]) < 0.01 and abs(x[1] - geo["lon"]) < 0.013 and x[2])
    if len(near) < 15:
        return None
    med = near[len(near) // 2]
    return {"median": med, "n": len(near), "ratio": price / med}
