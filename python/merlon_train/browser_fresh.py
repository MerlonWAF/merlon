# SPDX-License-Identifier: Apache-2.0
"""A fresh browser false-positive test, fixed before m14's training (ADR 0034).

``merlon_train.browser_eval`` was read row by row after m13 (ADR 0033), so it can no longer
judge a later candidate without bias. This set takes over as the judged browser test. It was
written, and the digest of its rows pinned in ``tests/test_browser_fresh.py``, before the next
candidate's training started. Nothing in it is used for training. Its vocabulary is separate
from ``merlon_train.synthetic`` and from the demo's traffic generator:

* eight sites with their own URL and form conventions: two shops, a travel booking app, a
  software-as-a-service app, a blog, a documentation site, a forum and a bank-style portal;
* page loads, search, background API calls, sign-in (page and post), sign-up, password reset,
  messages (contact, comments, reviews), checkout and account settings;
* search terms and messages with the punctuation, accents and scripts people type;
* browser releases newer than any in training, mobile browsers and an in-app browser.

    MERLON_STATE_MAX_TOKENS=1024 python -m merlon_train.browser_fresh models/<v>

Prints the share of rows flagged at the gate threshold and at the policy's challenge (0.80) and
log (0.60) thresholds, overall, by request kind and by browser family.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import string
from pathlib import Path
from urllib.parse import quote, quote_plus, urlencode

N = 10_000
SEED = 20261215

SHOP = "www.northwind-outdoor.example"  # Shopify-style shop
HOMEWARES = "shop.blue-gum.example"  # WooCommerce-style shop
TRAVEL = "book.harbourline.example"  # single-page app over a JSON API
SAAS = "app.quokka-cloud.example"  # Rails-style app
BLOG = "blog.tidewater.example"  # WordPress-style blog
DOCS = "docs.lyrebird.example"  # documentation site with a JSON API
FORUM = "forum.wattle.example"  # Discourse-style forum
BANK = "portal.riverbank-credit.example"  # ASP.NET-style portal
SITES = [SHOP, HOMEWARES, TRAVEL, SAAS, BLOG, DOCS, FORUM, BANK]

# Request kinds and their weights. Every kind has more than 550 rows at N = 10,000.
KINDS = {
    "page": 16,
    "search": 14,
    "api": 12,
    "sign_in_page": 6,
    "sign_in": 14,
    "sign_up": 8,
    "password_reset": 8,
    "message": 8,
    "checkout": 8,
    "account": 6,
}
CHECKOUT_SITES = [SHOP, HOMEWARES, TRAVEL, SAAS, BANK]
ACCOUNT_SITES = [SHOP, HOMEWARES, TRAVEL, SAAS, DOCS, FORUM, BANK]

FAMILIES = [
    "chrome-windows",
    "edge-windows",
    "opera-windows",
    "firefox-windows",
    "chrome-mac",
    "safari-mac",
    "firefox-mac",
    "chrome-linux",
    "firefox-linux",
    "chromeos",
    "android-chrome",
    "samsung-internet",
    "android-firefox",
    "iphone-safari",
    "iphone-chrome",
    "iphone-instagram",
]

LANGUAGES = [
    "en-AU,en-GB;q=0.9,en;q=0.8",
    "en-NZ,en;q=0.9",
    "en-IE,en;q=0.9,ga;q=0.8",
    "en-CA,en;q=0.9,fr-CA;q=0.8",
    "pt-BR,pt;q=0.9,en-US;q=0.8,en;q=0.7",
    "ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7",
    "hi-IN,hi;q=0.9,en-IN;q=0.8,en;q=0.7",
    "vi-VN,vi;q=0.9,fr-FR;q=0.8,fr;q=0.7,en-US;q=0.6,en;q=0.5",
    "ar-AE,ar;q=0.9,en;q=0.8",
    "zh-TW,zh;q=0.9,en-US;q=0.8,en;q=0.7",
    "nl-NL,nl;q=0.9,en;q=0.8",
    "sv-SE,sv;q=0.9,en-US;q=0.8,en;q=0.7",
    "pl-PL,pl;q=0.9,en-US;q=0.8,en;q=0.7",
    "it-IT,it;q=0.9,en-US;q=0.8,en;q=0.7",
    "es-MX,es-419;q=0.9,es;q=0.8,en;q=0.7",
    "en-SG,en;q=0.9,zh-CN;q=0.8,zh;q=0.7",
]

SEARCH_TERMS = [
    "waterproof hiking boots women's",
    "usb-c to hdmi adapter",
    '27" 4k monitor',
    "tent 2 person < 2kg",
    "gift ideas for dad (under $50)",
    "bluetooth speaker – waterproof",
    "café table & chairs",
    "sydney → tokyo",
    "return policy",
    "order #48213",
    "black friday 2026",
    "size 10.5 running shoes",
    "100% merino socks",
    "kids' raincoat",
    "AT&T compatible phones",
    "salt & pepper grinder",
    '1/4" drill bit',
    "50-70mm lens",
    "laptop 16gb/512gb",
    "phone case 6.1in",
    "espresso machine vs pod machine",
    "is it dishwasher safe?",
    "can't log in",
    "why was i charged twice?",
    "error e-104",
    "change delivery address",
    "über gadgets",
    "naïve art prints",
    "jalapeño sauce",
    "東京 ホテル",
    "кофемолка",
    "커피 머신",
    "c++ for beginners",
    "c# async await",
    "node.js streams",
    ".net 9 upgrade",
    "what's new in v3.2?",
    "price: low to high",
    "rating 4+ stars",
    "sale -50%",
    '55"-65" tv',
    "buy 1 get 1 free",
    "2 x 4 timber",
    "wifi mesh 'tri-band'",
    "@home candles",
    "gluten-free bread",
    "t-shirt xl",
    "ø 30cm frying pan",
    "½ price",
    "tickets for 'the tempest'",
    '"slow cooker" recipes',
    "jacket -leather",
    "union jack cushion",
    "medical alert bracelet",
    "drop-leaf table",
    "select comfort pillow",
    "webhook retry policy",
    "rate limit headers",
    "how to export to csv",
    "sso with okta",
    "refund?",
    "q&a",
    "r&d tax offset",
    "fx rates aud/usd",
    "bsb lookup",
    "term deposit 12 months",
    "international transfer fees",
    "nz$ to au$",
    "how do i change the email on my account",
    "what time do you close on boxing day",
    "#outdoors",
    "mother's day",
    "piña colada mix",
    "straße map",
    "1+1 deal",
    "best headlamp 2026",
    "dog bed 90x60",
    "v2 → v3 migration",
    "sourdough starter not rising",
    "pagination cursor example",
]

MESSAGES = [
    "Hi there,\nMy order #{n} arrived damaged – the box was crushed. Could you send a "
    "replacement? Thanks, {first}",
    "Love it!! Fits true to size (I'm 5'10\", 75kg) & keeps me dry on the trail. 5/5",
    "Please leave the parcel behind the side gate; the dog won't bite :)",
    "Is the 2-person tent OK for -5°C nights?",
    "Can I change my delivery date to {d}/12? I'm away until then.",
    "Great post — one question: does step 3 work on Windows 11 too?",
    "The link on the setup page is broken (404).",
    "Apartment 4B, buzz #12 at the front door.",
    "Gift – please don't include the invoice.",
    "N/A",
    "Thanks heaps! 😀",
    "I was charged twice for booking {ref}, can you refund one of them?",
    'Our team\'s SSO login fails with "invalid_grant" since this morning.',
    "Could you add dark mode? My eyes would thank you :-)",
    "Bonjour, est-ce que vous livrez en Nouvelle-Calédonie ?",
    "¿Tienen esta chaqueta en talla M?",
    "Ich hätte gern eine Rechnung mit USt.-IdNr.",
    "請問可以寄到台灣嗎？",
    "Re: ticket #{n} – still seeing the same error after the update.",
    'Steps to reproduce:\n1. Open the report\n2. Click "Export"\n3. Nothing happens',
    "10/10 would recommend. Bought 2 for the kids & 1 for me.",
    "What's the difference between the 'Pro' and 'Plus' plans?",
    "Hello, I'd like to close my account at the end of the month.",
    "Ring twice, then knock. Leave with the neighbour at no. 14 if we're out.",
    "Is there a student discount? (I'm at uni until 2028)",
    "Agree with the comment above. Also, the 2nd example is missing a comma.",
    "The new version is so much faster, nice work!",
    "Please call me back on my mobile after 3pm.",
    "My card expired; how do I update the payment method?",
    "Can't wait for the sale :D",
    "Hi {first}, thanks for the quick reply — that fixed it.",
    "Same here: the export stops at 50% and then nothing.",
]

NAMES = [
    ("Siobhan", "O'Connor"),
    ("José", "García"),
    ("Zoë", "Smith-Jones"),
    ("Văn An", "Nguyễn"),
    ("Mary-Kate", "D'Souza"),
    ("Wei", "Li"),
    ("Fatima", "Al-Sayed"),
    ("Björn", "Ångström"),
    ("Aroha", "Te Rangi"),
    ("Chloé", "Dubois"),
    ("Kwame", "Mensah"),
    ("Priya", "Natarajan"),
    ("Tom", "O'Malley"),
    ("Ana María", "López"),
    ("Hiroshi", "Tanaka"),
    ("Olivia", "Brown"),
]
HANDLES = [
    "siobhan.oc",
    "jgarcia",
    "zoe_sj",
    "an.nguyen",
    "mk.dsouza",
    "li.wei88",
    "fatima.alsayed",
    "bjorn.a",
    "aroha.terangi",
    "chloe.d",
    "kmensah",
    "priya.n",
    "tomo",
    "anamaria.lopez",
    "h.tanaka",
    "liv.brown",
]
MAIL_DOMAINS = ["mailbox.example", "inbox.example", "post.example", "example.net"]
ADDRESSES = [
    "Unit 4/12 Smith St",
    "Flat 3, 22 Baker's Lane",
    "Level 12, 345 George Street",
    "PO Box 1123",
    "12-14 Rue de l'Église",
    "7 O'Connell Ave",
    "Apt. 5B, 101 Main St.",
    "1/23 Wattle Cres",
    "Lot 9 Old Coach Rd",
    "88 Queen's Parade",
]
CITIES = [
    "Sydney",
    "Melbourne",
    "Wellington",
    "Auckland",
    "Brisbane",
    "Hobart",
    "Darwin",
    "Québec",
    "München",
    "São Paulo",
]
COUPONS = ["SAVE20", "XMAS-2026", "WELCOME10", "free_ship", "VIP15", "BF2026"]
SHOP_SLUGS = [
    "merino-crew-jumper-navy",
    "ultralight-tent-2p",
    "trail-runner-v3-womens",
    "insulated-bottle-750ml",
    "packable-down-vest",
    "headlamp-400-lumen",
    "camp-stove-compact",
    "rain-shell-mens-xl",
]
SHOP_COLLECTIONS = ["new-arrivals", "sale", "tents-shelters", "footwear", "jackets", "gifts"]
HOME_SLUGS = [
    "linen-throw-sage",
    "stoneware-bowl-set-4",
    "bamboo-cutting-board",
    "scented-candle-fig",
    "cast-iron-skillet-26cm",
    "wool-rug-180x120",
]
HOME_CATEGORIES = ["kitchen", "bedroom", "living-room", "outdoor", "gifts-under-50"]
COLOURS = ["sage", "charcoal", "oat", "terracotta", "navy"]
BLOG_SLUGS = [
    "getting-started-with-sourdough",
    "ten-tips-for-winter-camping",
    "why-we-moved-to-solar",
    "a-week-in-tasmania",
    "the-best-podcasts-of-2026",
    "how-to-repair-a-zip",
]
BLOG_TAGS = ["travel", "diy", "recipes", "family", "reviews"]
DOC_VERSIONS = ["v2", "v3"]
DOC_SECTIONS = ["guides", "reference", "tutorials", "concepts"]
DOC_SLUGS = [
    "authentication",
    "webhooks",
    "rate-limits",
    "pagination",
    "error-codes",
    "sdk-python",
    "sdk-node",
    "migrating-from-v2",
    "quickstart",
]
DOC_RESOURCES = ["orders.list", "orders.create", "customers.get", "events.stream"]
TOPICS = [
    "how-do-i-reset-my-router",
    "best-budget-headphones-2026",
    "weekly-photo-thread-december",
    "help-my-sourdough-wont-rise",
    "garden-pests-in-summer",
    "is-this-a-scam-email",
]
FORUM_CATEGORIES = ["general", "help", "show-and-tell", "marketplace"]
FORUM_USERS = ["sam_lee", "kiwi_dave", "aroha.t", "nina-k", "bushwalker42"]
WORKSPACES = ["acme-design", "growth-team", "ops", "mobile-app"]
ISSUE_FILTERS = [
    "assignee:me status:open",
    "label:bug -label:wontfix",
    "is:open sort:updated-desc",
    "milestone:2027-q1",
    "",
]
AIRPORTS = ["SYD", "MEL", "BNE", "AKL", "WLG", "NRT", "SIN", "LAX", "HNL", "PER"]
CABINS = ["economy", "premium_economy", "business"]
TIMEZONES = ["Australia/Sydney", "Pacific/Auckland", "Asia/Tokyo", "Europe/Dublin"]
EXTERNAL_REFERERS = [
    "https://www.google.com/",
    "https://www.bing.com/",
    "https://duckduckgo.com/",
    "https://www.ecosia.org/",
    "https://l.instagram.com/",
    "https://lm.facebook.com/",
    "android-app://com.google.android.gm/",
    "https://news.ycombinator.com/",
    "https://www.reddit.com/",
]

_ALNUM = string.ascii_letters + string.digits


def _b64(rng: random.Random, n: int) -> str:
    return "".join(rng.choice(_ALNUM + "-_") for _ in range(n))


def _alnum(rng: random.Random, n: int) -> str:
    return "".join(rng.choice(_ALNUM) for _ in range(n))


def _hex(rng: random.Random, n: int) -> str:
    return "".join(rng.choice("0123456789abcdef") for _ in range(n))


def _jwt(rng: random.Random) -> str:
    return (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        + _b64(rng, rng.randint(60, 140))
        + "."
        + (_b64(rng, 43))
    )


def _ref(rng: random.Random) -> str:
    return "".join(rng.choice(string.ascii_uppercase + "23456789") for _ in range(6))


def _date(rng: random.Random, year: int = 2026) -> str:
    return f"{year}-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}"


def _ua(rng: random.Random, family: str) -> str:
    """A user agent for ``family``, with versions newer than any in training."""
    c = rng.randint(152, 156)
    f = rng.randint(148, 158)
    chrome = f"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{c}.0.0.0"
    win = "Windows NT 10.0; Win64; x64"
    mac = "Macintosh; Intel Mac OS X 10_15_7"
    ios = rng.choice(["18_6", "18_7", "26_1", "26_2"])
    safari = f"{rng.choice([26, 27])}.{rng.randint(0, 3)}"
    if family == "chrome-windows":
        return f"Mozilla/5.0 ({win}) {chrome} Safari/537.36"
    if family == "edge-windows":
        return f"Mozilla/5.0 ({win}) {chrome} Safari/537.36 Edg/{c}.0.{rng.randint(3000, 3500)}.0"
    if family == "opera-windows":
        return f"Mozilla/5.0 ({win}) {chrome} Safari/537.36 OPR/{c - 28}.0.0.0"
    if family == "firefox-windows":
        return f"Mozilla/5.0 ({win}; rv:{f}.0) Gecko/20100101 Firefox/{f}.0"
    if family == "chrome-mac":
        return f"Mozilla/5.0 ({mac}) {chrome} Safari/537.36"
    if family == "safari-mac":
        return (
            f"Mozilla/5.0 ({mac}) AppleWebKit/605.1.15 (KHTML, like Gecko) "
            f"Version/{safari} Safari/605.1.15"
        )
    if family == "firefox-mac":
        return (
            f"Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:{f}.0) Gecko/20100101 Firefox/{f}.0"
        )
    if family == "chrome-linux":
        return f"Mozilla/5.0 (X11; Linux x86_64) {chrome} Safari/537.36"
    if family == "firefox-linux":
        os_ = rng.choice(
            ["X11; Linux x86_64", "X11; Ubuntu; Linux x86_64", "X11; Fedora; Linux x86_64"]
        )
        return f"Mozilla/5.0 ({os_}; rv:{f}.0) Gecko/20100101 Firefox/{f}.0"
    if family == "chromeos":
        build = f"{rng.randint(16400, 16700)}.{rng.randint(10, 90)}.0"
        return f"Mozilla/5.0 (X11; CrOS x86_64 {build}) {chrome} Safari/537.36"
    if family == "android-chrome":
        return f"Mozilla/5.0 (Linux; Android 10; K) {chrome} Mobile Safari/537.36"
    if family == "samsung-internet":
        return (
            "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) "
            f"SamsungBrowser/{rng.randint(28, 30)}.0 Chrome/{c - 12}.0.0.0 Mobile Safari/537.36"
        )
    if family == "android-firefox":
        android = f"Android {rng.randint(14, 16)}; Mobile; rv:{f}.0"
        return f"Mozilla/5.0 ({android}) Gecko/{f}.0 Firefox/{f}.0"
    if family == "iphone-safari":
        return (
            f"Mozilla/5.0 (iPhone; CPU iPhone OS {ios} like Mac OS X) AppleWebKit/605.1.15 "
            f"(KHTML, like Gecko) Version/{safari} Mobile/15E148 Safari/604.1"
        )
    if family == "iphone-chrome":
        return (
            f"Mozilla/5.0 (iPhone; CPU iPhone OS {ios} like Mac OS X) AppleWebKit/605.1.15 "
            f"(KHTML, like Gecko) CriOS/{c}.0.{rng.randint(7300, 7600)}.{rng.randint(10, 200)} "
            "Mobile/15E148 Safari/604.1"
        )
    if family == "iphone-instagram":
        lang = rng.choice(["en_AU", "en_GB", "en_US", "pt_BR"])
        return (
            f"Mozilla/5.0 (iPhone; CPU iPhone OS {ios} like Mac OS X) AppleWebKit/605.1.15 "
            f"(KHTML, like Gecko) Mobile/15E148 Instagram {rng.randint(400, 420)}.0.0."
            f"{rng.randint(10, 40)}.{rng.randint(10, 120)} (iPhone{rng.randint(14, 17)},"
            f"{rng.randint(1, 3)}; iOS {ios}; {lang}; {lang[:2]}; scale=3.00; 1179x2556; "
            f"{rng.randint(700000000, 799999999)})"
        )
    raise ValueError(family)


def _engine(family: str) -> str:
    if "firefox" in family:
        return "gecko"
    if family.startswith("iphone") or family == "safari-mac":
        return "webkit"
    return "blink"


_PAGE_ACCEPT = {
    "blink": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,"
    "image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
    "gecko": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "webkit": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
}
_ENCODING = {
    "blink": "gzip, deflate, br, zstd",
    "gecko": "gzip, deflate, br, zstd",
    "webkit": "gzip, deflate, br",
}


class _Visitor:
    def __init__(self, rng: random.Random):
        self.family = rng.choice(FAMILIES)
        self.ua = _ua(rng, self.family)
        self.engine = _engine(self.family)
        self.lang = rng.choice(LANGUAGES)
        i = rng.randrange(len(NAMES))
        self.first, self.last = NAMES[i]
        self.email = (
            f"{HANDLES[i]}{rng.choice(['', str(rng.randint(1, 99))])}@{rng.choice(MAIL_DOMAINS)}"
        )
        self.handle = HANDLES[i]


def _password(rng: random.Random) -> str:
    r = rng.random()
    if r < 0.45:  # a password manager's
        return "".join(rng.choice(_ALNUM + "!@#$%^&*-_=+?") for _ in range(rng.randint(16, 32)))
    if r < 0.7:  # a passphrase
        words = ["maple", "river", "cobalt", "lantern", "quartz", "meadow", "falcon", "harbour"]
        return "-".join(rng.sample(words, rng.randint(3, 4))) + str(rng.randint(1, 99))
    stems = ["Tidewater", "Sunshine", "Kangaroo", "Football", "Coffee", "Wombat"]
    return rng.choice(stems) + rng.choice(["#", "!", "@", ""]) + str(rng.randint(1990, 2026))


def _form(pairs: list[tuple[str, str]]) -> str:
    return urlencode(pairs)


def _json(obj: object) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def _multipart(rng: random.Random, engine: str, pairs: list[tuple[str, str]]) -> tuple[str, str]:
    if engine == "gecko":
        boundary = "----geckoformboundary" + _hex(rng, 32)
    else:
        boundary = "----WebKitFormBoundary" + _alnum(rng, 16)
    parts = [
        f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'
        for k, v in pairs
    ]
    return "".join(parts) + f"--{boundary}--\r\n", f"multipart/form-data; boundary={boundary}"


def _message(rng: random.Random, v: _Visitor) -> str:
    return rng.choice(MESSAGES).format(
        n=rng.randint(10000, 99999), first=v.first, d=rng.randint(1, 31), ref=_ref(rng)
    )


def _page_path(rng: random.Random, site: str) -> str:
    """A page on ``site`` (also used as the referer of the next request)."""
    n, p = rng.randint(1, 9999), rng.randint(2, 9)
    if site == SHOP:
        coll, slug = rng.choice(SHOP_COLLECTIONS), rng.choice(SHOP_SLUGS)
        return rng.choice(
            [
                "/",
                f"/collections/{coll}",
                f"/collections/{coll}?page={p}",
                f"/collections/{coll}?sort_by=price-ascending"
                f"&filter.v.price.lte={rng.choice([50, 100, 250])}",
                f"/products/{slug}",
                f"/products/{slug}?variant={rng.randint(40000000000000, 49999999999999)}",
                f"/products/{slug}?utm_source=instagram&utm_medium=social&utm_campaign=dec26"
                f"&fbclid={_b64(rng, 60)}",
                "/cart",
                "/pages/shipping-and-returns",
            ]
        )
    if site == HOMEWARES:
        cat, slug = rng.choice(HOME_CATEGORIES), rng.choice(HOME_SLUGS)
        return rng.choice(
            [
                "/",
                f"/product-category/{cat}/",
                f"/product-category/{cat}/page/{p}/?orderby=price-desc",
                f"/product/{slug}/",
                f"/product/{slug}/?attribute_pa_colour={rng.choice(COLOURS)}",
                "/cart/",
                "/my-account/orders/",
                f"/?gclid={_b64(rng, 40)}",
            ]
        )
    if site == TRAVEL:
        return rng.choice(
            [
                "/",
                "/flights",
                f"/deals/{rng.choice(['bali-winter-escape', 'japan-ski-2027', 'nz-roadtrip'])}",
                "/manage-booking",
                f"/manage-booking/{_ref(rng)}?lastName={quote(rng.choice(NAMES)[1])}",
                "/help/baggage",
            ]
        )
    if site == SAAS:
        ws = rng.choice(WORKSPACES)
        return rng.choice(
            [
                "/dashboard",
                f"/{ws}/projects/{n}",
                f"/{ws}/projects/{n}/issues?q={quote_plus(rng.choice(ISSUE_FILTERS))}",
                f"/{ws}/projects/{n}/issues/{rng.randint(1, 900)}",
                f"/{ws}/settings/members",
                "/notifications",
                f"/{ws}/reports/weekly?from=2026-11-30&to=2026-12-06"
                f"&tz={quote(rng.choice(TIMEZONES), safe='')}",
            ]
        )
    if site == BLOG:
        slug, mm = rng.choice(BLOG_SLUGS), f"{rng.randint(1, 12):02d}"
        return rng.choice(
            [
                "/",
                f"/2026/{mm}/{slug}/",
                f"/2026/{mm}/{slug}/?replytocom={n}",
                f"/category/{rng.choice(BLOG_TAGS)}/",
                f"/tag/{rng.choice(BLOG_TAGS)}/page/{p}/",
                "/about/",
            ]
        )
    if site == DOCS:
        ver, sec, slug = rng.choice(DOC_VERSIONS), rng.choice(DOC_SECTIONS), rng.choice(DOC_SLUGS)
        return rng.choice(
            [
                "/docs",
                f"/docs/{ver}/{sec}/{slug}",
                f"/docs/{ver}/{sec}/{slug}?lang={rng.choice(['python', 'node', 'curl', 'go'])}",
                f"/docs/{ver}/api/{rng.choice(DOC_RESOURCES)}",
                "/changelog",
            ]
        )
    if site == FORUM:
        topic = rng.choice(TOPICS)
        return rng.choice(
            [
                "/latest",
                f"/t/{topic}/{n}",
                f"/t/{topic}/{n}/{rng.randint(2, 40)}",
                f"/c/{rng.choice(FORUM_CATEGORIES)}/{rng.randint(1, 12)}",
                f"/u/{rng.choice(FORUM_USERS)}/summary",
                "/top?period=weekly",
            ]
        )
    return rng.choice(
        [
            "/Accounts",
            f"/Accounts/Details/{n}",
            f"/Statements?year=2026&month={rng.randint(1, 12)}",
            "/Payments/New",
            f"/Payments/History?page={p}&sort=date_desc",
            "/Help/Faq",
        ]
    )


def _search(rng: random.Random, site: str) -> str:
    q = rng.choice(SEARCH_TERMS)
    if site == SHOP:
        return "/search?" + urlencode([("q", q), ("options[prefix]", "last"), ("type", "product")])
    if site == HOMEWARES:
        return "/?" + urlencode([("s", q), ("post_type", "product")])
    if site == TRAVEL:
        if rng.random() < 0.5:
            return "/help/search?" + urlencode([("query", q)])
        a, b = rng.sample(AIRPORTS, 2)
        return "/flights/results?" + urlencode(
            [
                ("from", a),
                ("to", b),
                ("depart", _date(rng, 2027)),
                ("return", _date(rng, 2027)),
                ("adults", rng.randint(1, 4)),
                ("children", rng.randint(0, 3)),
                ("cabin", rng.choice(CABINS)),
            ]
        )
    if site == SAAS:
        return "/search?" + urlencode([("q", q), ("scope", rng.choice(["issues", "docs", "all"]))])
    if site == BLOG:
        return "/?" + urlencode([("s", q)])
    if site == DOCS:
        return "/search?" + urlencode([("q", q), ("version", rng.choice(DOC_VERSIONS))])
    if site == FORUM:
        extra = rng.choice(["", " order:latest", " in:title", " status:solved"])
        return "/search?" + urlencode([("q", q + extra), ("expanded", "true")])
    return "/Help/Search?" + urlencode([("term", q)])


def _api(rng: random.Random, site: str, v: _Visitor) -> tuple[str, str, str, str]:
    """(method, target, body, content type) of a background call from a page."""
    n, p = rng.randint(1, 9999), rng.randint(1, 9)
    partial = rng.choice(SEARCH_TERMS)[: rng.randint(2, 6)]
    if site == SHOP:
        return rng.choice(
            [
                (
                    "GET",
                    "/search/suggest.json?"
                    + urlencode(
                        [("q", partial), ("resources[type]", "product"), ("resources[limit]", 4)]
                    ),
                    "",
                    "",
                ),
                ("GET", f"/products/{rng.choice(SHOP_SLUGS)}.js", "", ""),
                ("GET", "/cart.js", "", ""),
                (
                    "GET",
                    f"/recommendations/products.json?product_id={n}&limit=4&intent=related",
                    "",
                    "",
                ),
                (
                    "POST",
                    "/cart/add.js",
                    _json(
                        {
                            "items": [
                                {
                                    "id": rng.randint(40000000000000, 49999999999999),
                                    "quantity": rng.randint(1, 3),
                                }
                            ]
                        }
                    ),
                    "application/json",
                ),
            ]
        )
    if site == HOMEWARES:
        return rng.choice(
            [
                (
                    "GET",
                    f"/wp-json/wc/store/v1/products?per_page=12&page={p}&orderby=price"
                    f"&order=asc&category={rng.randint(10, 40)}",
                    "",
                    "",
                ),
                ("GET", "/wp-json/wc/store/v1/cart", "", ""),
                (
                    "POST",
                    "/?wc-ajax=get_refreshed_fragments",
                    _form([("time", str(rng.randint(1765000000000, 1767000000000)))]),
                    "application/x-www-form-urlencoded; charset=UTF-8",
                ),
            ]
        )
    if site == TRAVEL:
        a, b = rng.sample(AIRPORTS, 2)
        return rng.choice(
            [
                (
                    "GET",
                    "/api/v2/airports?"
                    + urlencode([("term", partial), ("locale", v.lang.split(",")[0])]),
                    "",
                    "",
                ),
                (
                    "GET",
                    f"/api/v2/fares/calendar?from={a}&to={b}&month=2027-0{rng.randint(1, 9)}",
                    "",
                    "",
                ),
                ("GET", f"/api/v2/bookings/{_ref(rng)}?lastName={quote(v.last)}", "", ""),
                (
                    "POST",
                    "/api/v2/events",
                    _json(
                        {
                            "name": "search_submitted",
                            "props": {"from": a, "to": b, "pax": rng.randint(1, 4)},
                            "ts": rng.randint(1765000000000, 1767000000000),
                        }
                    ),
                    "text/plain;charset=UTF-8",
                ),
            ]
        )
    if site == SAAS:
        query = (
            "query ProjectIssues($projectId: ID!, $first: Int, $after: String) { project(id: "
            "$projectId) { issues(first: $first, after: $after, filter: {state: OPEN}) { nodes "
            "{ id title updatedAt assignee { name } } pageInfo { endCursor hasNextPage } } } }"
        )
        gql = {
            "operationName": "ProjectIssues",
            "variables": {"projectId": str(n), "first": 50, "after": None},
            "query": query,
        }
        persisted = {
            "operationName": "Viewer",
            "variables": {},
            "extensions": {"persistedQuery": {"version": 1, "sha256Hash": _hex(rng, 64)}},
        }
        return rng.choice(
            [
                (
                    "GET",
                    f"/api/v1/projects/{n}/issues?state=open&sort=-updated_at&per_page=50&page={p}",
                    "",
                    "",
                ),
                ("GET", "/api/v1/notifications?unread=true", "", ""),
                ("POST", "/graphql", _json(gql), "application/json"),
                ("POST", "/graphql", _json(persisted), "application/json"),
            ]
        )
    if site == BLOG:
        return rng.choice(
            [
                ("GET", f"/wp-json/wp/v2/posts?per_page=10&page={p}&_embed=1", "", ""),
                ("GET", f"/wp-json/wp/v2/comments?post={n}&order=asc", "", ""),
                (
                    "POST",
                    "/wp-admin/admin-ajax.php",
                    _form(
                        [("action", "load_more_posts"), ("page", str(p)), ("nonce", _hex(rng, 10))]
                    ),
                    "application/x-www-form-urlencoded; charset=UTF-8",
                ),
            ]
        )
    if site == DOCS:
        return rng.choice(
            [
                (
                    "GET",
                    "/api/search?"
                    + urlencode(
                        [("q", partial), ("version", rng.choice(DOC_VERSIONS)), ("limit", 8)]
                    ),
                    "",
                    "",
                ),
                ("GET", "/api/versions", "", ""),
                (
                    "POST",
                    "/api/telemetry",
                    _json(
                        {
                            "event": "page_view",
                            "path": f"/docs/v3/guides/{rng.choice(DOC_SLUGS)}",
                            "ms": rng.randint(200, 9000),
                        }
                    ),
                    "text/plain;charset=UTF-8",
                ),
            ]
        )
    if site == FORUM:
        return rng.choice(
            [
                ("GET", f"/latest.json?no_definitions=true&page={p}", "", ""),
                (
                    "GET",
                    f"/t/{n}/posts.json?" + urlencode([("post_ids[]", p), ("post_ids[]", p + 1)]),
                    "",
                    "",
                ),
                ("GET", f"/u/{rng.choice(FORUM_USERS)}.json", "", ""),
                (
                    "POST",
                    "/topics/timings",
                    _form(
                        [
                            (f"timings[{p}]", str(rng.randint(1000, 9000))),
                            (f"timings[{p + 1}]", str(rng.randint(1000, 9000))),
                            ("topic_time", str(rng.randint(2000, 20000))),
                            ("topic_id", str(n)),
                        ]
                    ),
                    "application/x-www-form-urlencoded; charset=UTF-8",
                ),
            ]
        )
    return rng.choice(
        [
            (
                "GET",
                f"/api/accounts/{n}/transactions?from=2026-11-01&to=2026-11-30&page={p}&pageSize=25",
                "",
                "",
            ),
            ("GET", f"/api/accounts/{n}/balance", "", ""),
            ("POST", "/api/session/keepalive", "{}", "application/json"),
        ]
    )


def _sign_in_page(rng: random.Random, site: str) -> tuple[str, str]:
    """(target, route) of a sign-in page load."""
    n = rng.randint(1, 9999)
    if site == SHOP:
        return rng.choice(
            ["/account/login", f"/account/login?checkout_url=%2Fcheckouts%2Fcn%2F{_alnum(rng, 26)}"]
        ), "/account/login"
    if site == HOMEWARES:
        return "/my-account/", "/my-account/"
    if site == TRAVEL:
        return f"/sign-in?redirect=%2Fmanage-booking%2F{_ref(rng)}", "/sign-in"
    if site == SAAS:
        back = quote(f"https://{SAAS}/{rng.choice(WORKSPACES)}/projects/{n}", safe="")
        return rng.choice(["/users/sign_in", f"/users/sign_in?return_to={back}"]), "/users/sign_in"
    if site == BLOG:
        back = quote(f"https://{BLOG}/wp-admin/", safe="")
        return f"/wp-login.php?redirect_to={back}&reauth=1", "/wp-login.php"
    if site == DOCS:
        return (
            f"/auth/login?next=%2Fdocs%2F{rng.choice(DOC_VERSIONS)}%2Fguides%2F{rng.choice(DOC_SLUGS)}",
            "/auth/login",
        )
    if site == FORUM:
        return "/login", "/login"
    return f"/Account/Login?ReturnUrl=%2FAccounts%2FDetails%2F{n}", "/Account/Login"


def _sign_in(rng: random.Random, site: str, v: _Visitor) -> tuple[str, str, str, str, str]:
    """(target, route, body, content type, referer path) of a sign-in post."""
    pw = _password(rng)
    form = "application/x-www-form-urlencoded"
    if site == SHOP:
        body = _form(
            [
                ("form_type", "customer_login"),
                ("utf8", "✓"),
                ("customer[email]", v.email),
                ("customer[password]", pw),
                ("return_url", "/account"),
            ]
        )
        return "/account/login", "/account/login", body, form, "/account/login"
    if site == HOMEWARES:
        body = _form(
            [
                ("username", rng.choice([v.email, v.handle])),
                ("password", pw),
                ("rememberme", "forever"),
                ("woocommerce-login-nonce", _hex(rng, 10)),
                ("_wp_http_referer", "/my-account/"),
                ("login", "Log in"),
            ]
        )
        return "/my-account/", "/my-account/", body, form, "/my-account/"
    if site == TRAVEL:
        body = _json({"email": v.email, "password": pw, "rememberDevice": rng.random() < 0.5})
        return "/api/v2/auth/sign-in", "/api/v2/auth/sign-in", body, "application/json", "/sign-in"
    if site == SAAS:
        body = _form(
            [
                ("authenticity_token", _b64(rng, 86)),
                ("user[email]", v.email),
                ("user[password]", pw),
                ("user[remember_me]", rng.choice(["0", "1"])),
                ("commit", "Log in"),
            ]
        )
        return "/users/sign_in", "/users/sign_in", body, form, "/users/sign_in"
    if site == BLOG:
        body = _form(
            [
                ("log", rng.choice([v.email, v.handle])),
                ("pwd", pw),
                ("rememberme", "forever"),
                ("wp-submit", "Log In"),
                ("redirect_to", f"https://{BLOG}/wp-admin/"),
                ("testcookie", "1"),
            ]
        )
        return "/wp-login.php", "/wp-login.php", body, form, "/wp-login.php"
    if site == DOCS:
        fields: dict[str, object] = {"username": v.handle, "password": pw}
        if rng.random() < 0.3:
            fields["otp"] = f"{rng.randint(0, 999999):06d}"
        return "/auth/login", "/auth/login", _json(fields), "application/json", "/auth/login"
    if site == FORUM:
        body = _form(
            [
                ("login", v.handle),
                ("password", pw),
                ("second_factor_method", "1"),
                ("timezone", rng.choice(TIMEZONES)),
            ]
        )
        return "/session", "/session", body, form + "; charset=UTF-8", "/login"
    body = _form(
        [
            ("Input.Email", v.email),
            ("Input.Password", pw),
            ("Input.RememberMe", rng.choice(["true", "false"])),
            ("__RequestVerificationToken", "CfDJ8" + _b64(rng, 150)),
        ]
    )
    return "/Account/Login", "/Account/Login", body, form, "/Account/Login"


def _sign_up(rng: random.Random, site: str, v: _Visitor) -> tuple[str, str, str, str, str]:
    pw = _password(rng)
    form = "application/x-www-form-urlencoded"
    if site == SHOP:
        body = _form(
            [
                ("form_type", "create_customer"),
                ("utf8", "✓"),
                ("customer[first_name]", v.first),
                ("customer[last_name]", v.last),
                ("customer[email]", v.email),
                ("customer[password]", pw),
            ]
        )
        return "/account", "/account", body, form, "/account/register"
    if site == HOMEWARES:
        body = _form(
            [
                ("email", v.email),
                ("password", pw),
                ("woocommerce-register-nonce", _hex(rng, 10)),
                ("_wp_http_referer", "/my-account/"),
                ("register", "Register"),
            ]
        )
        return "/my-account/", "/my-account/", body, form, "/my-account/"
    if site == TRAVEL:
        body = _json(
            {
                "title": rng.choice(["Ms", "Mr", "Mx", "Dr"]),
                "firstName": v.first,
                "lastName": v.last,
                "email": v.email,
                "password": pw,
                "dateOfBirth": _date(rng, rng.randint(1950, 2006)),
                "marketingOptIn": rng.random() < 0.3,
            }
        )
        return (
            "/api/v2/auth/register",
            "/api/v2/auth/register",
            body,
            "application/json",
            "/register",
        )
    if site == SAAS:
        body = _form(
            [
                ("authenticity_token", _b64(rng, 86)),
                ("user[name]", f"{v.first} {v.last}"),
                ("user[email]", v.email),
                ("user[password]", pw),
                ("user[password_confirmation]", pw),
                ("user[terms_of_service]", "1"),
            ]
        )
        return "/users", "/users", body, form, "/users/sign_up"
    if site == BLOG:
        body = _form(
            [
                ("user_login", v.handle),
                ("user_email", v.email),
                ("redirect_to", ""),
                ("wp-submit", "Register"),
            ]
        )
        return (
            "/wp-login.php?action=register",
            "/wp-login.php",
            body,
            form,
            "/wp-login.php?action=register",
        )
    if site == DOCS:
        body = _json(
            {
                "name": f"{v.first} {v.last}",
                "email": v.email,
                "password": pw,
                "company": rng.choice(["Acme Pty Ltd", "Smith & Sons", "Ngā Hau e Whā Ltd", ""]),
                "role": rng.choice(["developer", "manager", "other"]),
            }
        )
        return "/auth/signup", "/auth/signup", body, "application/json", "/auth/signup"
    if site == FORUM:
        body = _json(
            {
                "name": v.first,
                "email": v.email,
                "password": pw,
                "username": v.handle,
                "password_confirmation": _hex(rng, 32),
                "challenge": _hex(rng, 32),
                "timezone": rng.choice(TIMEZONES),
            }
        )
        return "/u", "/u", body, "application/json", "/signup"
    body = _form(
        [
            ("Input.FirstName", v.first),
            ("Input.LastName", v.last),
            ("Input.Email", v.email),
            ("Input.Password", pw),
            ("Input.ConfirmPassword", pw),
            ("Input.DateOfBirth", _date(rng, rng.randint(1950, 2006))),
            ("__RequestVerificationToken", "CfDJ8" + _b64(rng, 150)),
        ]
    )
    return "/Account/Register", "/Account/Register", body, form, "/Account/Register"


def _reset(rng: random.Random, site: str, v: _Visitor) -> tuple[str, str, str, str, str, str]:
    """(method, target, route, body, content type, referer path): a reset request, the link in
    the email, or the new password."""
    step = rng.choice(["request", "link", "confirm"])
    pw = _password(rng)
    form = "application/x-www-form-urlencoded"
    n = rng.randint(1000000, 9999999)
    if site == SHOP:
        if step == "request":
            return (
                "POST",
                "/account/recover",
                "/account/recover",
                _form(
                    [("form_type", "recover_customer_password"), ("utf8", "✓"), ("email", v.email)]
                ),
                form,
                "/account/login",
            )
        token = f"{_hex(rng, 32)}-{rng.randint(1000000000, 9999999999)}"
        if step == "link":
            return "GET", f"/account/reset/{n}/{token}", "/account/reset/{id}/{token}", "", "", ""
        return (
            "POST",
            f"/account/reset/{n}/{token}",
            "/account/reset/{id}/{token}",
            _form(
                [
                    ("form_type", "reset_customer_password"),
                    ("utf8", "✓"),
                    ("customer[password]", pw),
                    ("customer[password_confirmation]", pw),
                ]
            ),
            form,
            f"/account/reset/{n}/{token}",
        )
    if site == HOMEWARES:
        if step == "request":
            return (
                "POST",
                "/my-account/lost-password/",
                "/my-account/lost-password/",
                _form(
                    [
                        ("user_login", v.email),
                        ("wc_reset_password", "true"),
                        ("woocommerce-lost-password-nonce", _hex(rng, 10)),
                        ("_wp_http_referer", "/my-account/lost-password/"),
                    ]
                ),
                form,
                "/my-account/lost-password/",
            )
        if step == "link":
            return (
                "GET",
                f"/my-account/lost-password/?key={_alnum(rng, 20)}&id={n}",
                "/my-account/lost-password/",
                "",
                "",
                "",
            )
        return (
            "POST",
            "/my-account/lost-password/",
            "/my-account/lost-password/",
            _form(
                [
                    ("password_1", pw),
                    ("password_2", pw),
                    ("reset_key", _alnum(rng, 20)),
                    ("reset_login", v.handle),
                    ("wc_reset_password", "true"),
                    ("woocommerce-reset-password-nonce", _hex(rng, 10)),
                ]
            ),
            form,
            "/my-account/lost-password/?show-reset-form=true",
        )
    if site == TRAVEL:
        token = _jwt(rng)
        if step == "request":
            return (
                "POST",
                "/api/v2/auth/password-reset",
                "/api/v2/auth/password-reset",
                _json({"email": v.email}),
                "application/json",
                "/forgot-password",
            )
        if step == "link":
            return "GET", f"/reset-password?token={token}", "/reset-password", "", "", ""
        return (
            "POST",
            "/api/v2/auth/password-reset/confirm",
            "/api/v2/auth/password-reset/confirm",
            _json({"token": token, "password": pw}),
            "application/json",
            f"/reset-password?token={token}",
        )
    if site == SAAS:
        token = _b64(rng, 20)
        if step == "request":
            return (
                "POST",
                "/users/password",
                "/users/password",
                _form(
                    [
                        ("authenticity_token", _b64(rng, 86)),
                        ("user[email]", v.email),
                        ("commit", "Send me reset password instructions"),
                    ]
                ),
                form,
                "/users/password/new",
            )
        if step == "link":
            return (
                "GET",
                f"/users/password/edit?reset_password_token={token}",
                "/users/password/edit",
                "",
                "",
                "",
            )
        return (
            "POST",
            "/users/password",
            "/users/password",
            _form(
                [
                    ("_method", "put"),
                    ("authenticity_token", _b64(rng, 86)),
                    ("user[reset_password_token]", token),
                    ("user[password]", pw),
                    ("user[password_confirmation]", pw),
                ]
            ),
            form,
            f"/users/password/edit?reset_password_token={token}",
        )
    if site == BLOG:
        key = _alnum(rng, 20)
        if step == "request":
            return (
                "POST",
                "/wp-login.php?action=lostpassword",
                "/wp-login.php",
                _form(
                    [
                        ("user_login", v.email),
                        ("redirect_to", ""),
                        ("wp-submit", "Get New Password"),
                    ]
                ),
                form,
                "/wp-login.php?action=lostpassword",
            )
        if step == "link":
            return (
                "GET",
                f"/wp-login.php?action=rp&key={key}&login={quote(v.handle)}",
                "/wp-login.php",
                "",
                "",
                "",
            )
        return (
            "POST",
            "/wp-login.php?action=resetpass",
            "/wp-login.php",
            _form([("pass1", pw), ("pass2", pw), ("rp_key", key), ("wp-submit", "Save Password")]),
            form,
            "/wp-login.php?action=rp",
        )
    if site == DOCS:
        token = _b64(rng, 43)
        if step == "request":
            return (
                "POST",
                "/auth/forgot",
                "/auth/forgot",
                _json({"email": v.email}),
                "application/json",
                "/auth/forgot",
            )
        if step == "link":
            return "GET", f"/auth/reset/{token}", "/auth/reset/{token}", "", "", ""
        return (
            "POST",
            f"/auth/reset/{token}",
            "/auth/reset/{token}",
            _json({"password": pw, "confirm": pw}),
            "application/json",
            f"/auth/reset/{token}",
        )
    if site == FORUM:
        token = _hex(rng, 32)
        if step == "request":
            return (
                "POST",
                "/session/forgot_password",
                "/session/forgot_password",
                _form([("login", v.email)]),
                form + "; charset=UTF-8",
                "/login",
            )
        if step == "link":
            return "GET", f"/u/password-reset/{token}", "/u/password-reset/{token}", "", "", ""
        return (
            "PUT",
            f"/u/password-reset/{token}.json",
            "/u/password-reset/{token}",
            _form(
                [
                    ("password", pw),
                    ("second_factor_method", "1"),
                    ("timezone", rng.choice(TIMEZONES)),
                ]
            ),
            form + "; charset=UTF-8",
            f"/u/password-reset/{token}",
        )
    code = _b64(rng, 92)
    if step == "request":
        return (
            "POST",
            "/Account/ForgotPassword",
            "/Account/ForgotPassword",
            _form(
                [("Input.Email", v.email), ("__RequestVerificationToken", "CfDJ8" + _b64(rng, 150))]
            ),
            form,
            "/Account/ForgotPassword",
        )
    if step == "link":
        return "GET", f"/Account/ResetPassword?code={code}", "/Account/ResetPassword", "", "", ""
    return (
        "POST",
        f"/Account/ResetPassword?code={code}",
        "/Account/ResetPassword",
        _form(
            [
                ("Input.Email", v.email),
                ("Input.Password", pw),
                ("Input.ConfirmPassword", pw),
                ("Input.Code", code),
                ("__RequestVerificationToken", "CfDJ8" + _b64(rng, 150)),
            ]
        ),
        form,
        f"/Account/ResetPassword?code={code}",
    )


def _message_post(rng: random.Random, site: str, v: _Visitor) -> tuple[str, str, str, str, str]:
    """(method, target, body, content type, referer path) of a contact form, comment or review."""
    msg = _message(rng, v)
    form = "application/x-www-form-urlencoded"
    n = rng.randint(1, 9999)
    if site == SHOP:
        if rng.random() < 0.5:
            body = _form(
                [
                    ("form_type", "contact"),
                    ("utf8", "✓"),
                    ("contact[name]", f"{v.first} {v.last}"),
                    ("contact[email]", v.email),
                    ("contact[body]", msg),
                ]
            )
            return "POST", "/contact", body, form, "/pages/contact"
        body = _json(
            {
                "product_id": n,
                "rating": rng.randint(3, 5),
                "title": rng.choice(["Great!", "Does the job", "Love it", "Good value"]),
                "body": msg,
                "author": v.first,
            }
        )
        return (
            "POST",
            "/apps/reviews/api/reviews",
            body,
            "application/json",
            f"/products/{rng.choice(SHOP_SLUGS)}",
        )
    if site == HOMEWARES:
        body, ctype = _multipart(
            rng,
            v.engine,
            [
                ("_wpcf7", str(rng.randint(10, 99))),
                ("_wpcf7_version", "6.0.1"),
                ("_wpcf7_locale", "en_AU"),
                ("_wpcf7_unit_tag", f"wpcf7-f{rng.randint(10, 99)}-p{n}-o1"),
                ("your-name", f"{v.first} {v.last}"),
                ("your-email", v.email),
                ("your-subject", rng.choice(["Order question", "Returns", "Wholesale"])),
                ("your-message", msg),
            ],
        )
        return (
            "POST",
            f"/wp-json/contact-form-7/v1/contact-forms/{rng.randint(10, 99)}/feedback",
            body,
            ctype,
            "/contact/",
        )
    if site == TRAVEL:
        body = _json(
            {
                "bookingRef": _ref(rng),
                "topic": rng.choice(["refund", "baggage", "seats", "other"]),
                "message": msg,
            }
        )
        return "POST", "/api/v2/support/messages", body, "application/json", "/help/contact"
    if site == SAAS:
        if rng.random() < 0.5:
            body = _json({"body": msg})
            return (
                "POST",
                f"/api/v1/projects/{n}/issues/{rng.randint(1, 900)}/comments",
                body,
                "application/json",
                f"/{rng.choice(WORKSPACES)}/projects/{n}/issues/{rng.randint(1, 900)}",
            )
        body = _form(
            [
                ("authenticity_token", _b64(rng, 86)),
                (
                    "ticket[subject]",
                    rng.choice(["Export broken", "Billing question", "Feature request"]),
                ),
                ("ticket[body]", msg),
                ("ticket[priority]", rng.choice(["low", "normal", "high"])),
            ]
        )
        return "POST", "/support/tickets", body, form, "/support/tickets/new"
    if site == BLOG:
        body = _form(
            [
                ("comment", msg),
                ("author", v.first),
                ("email", v.email),
                ("url", rng.choice(["", f"https://{v.handle.replace('.', '')}.example/"])),
                ("wp-comment-cookies-consent", "yes"),
                ("submit", "Post Comment"),
                ("comment_post_ID", str(n)),
                ("comment_parent", rng.choice(["0", str(rng.randint(1, 500))])),
            ]
        )
        return (
            "POST",
            "/wp-comments-post.php",
            body,
            form,
            f"/2026/{rng.randint(1, 12):02d}/{rng.choice(BLOG_SLUGS)}/",
        )
    if site == DOCS:
        page = f"/docs/{rng.choice(DOC_VERSIONS)}/guides/{rng.choice(DOC_SLUGS)}"
        body = _json({"page": page, "helpful": rng.random() < 0.5, "comment": msg})
        return "POST", "/api/feedback", body, "application/json", page
    if site == FORUM:
        body = _form(
            [
                ("raw", msg),
                ("topic_id", str(n)),
                ("category", str(rng.randint(1, 12))),
                ("reply_to_post_number", str(rng.randint(1, 30))),
                ("archetype", "regular"),
                ("nested_post", "true"),
            ]
        )
        return "POST", "/posts", body, form + "; charset=UTF-8", f"/t/{rng.choice(TOPICS)}/{n}"
    body = _form(
        [
            ("Input.Subject", rng.choice(["Card query", "Statement", "Other"])),
            ("Input.Message", msg),
            ("__RequestVerificationToken", "CfDJ8" + _b64(rng, 150)),
        ]
    )
    return "POST", "/Help/Contact", body, form, "/Help/Contact"


def _checkout(rng: random.Random, site: str, v: _Visitor) -> tuple[str, str, str, str, str, str]:
    """(method, target, route, body, content type, referer path) of a purchase or payment."""
    addr, city = rng.choice(ADDRESSES), rng.choice(CITIES)
    postcode = f"{rng.randint(800, 7999):04d}"
    phone = rng.choice(["+61 412 345 678", "(02) 9876 5432", "0412-345-678", "+64 21 123 4567"])
    if site == SHOP:
        body = _json(
            {
                "email": v.email,
                "shipping_address": {
                    "first_name": v.first,
                    "last_name": v.last,
                    "address1": addr,
                    "address2": "",
                    "city": city,
                    "zip": postcode,
                    "country": "AU",
                    "phone": phone,
                },
                "shipping_rate": rng.choice(["standard-free", "express-12.95"]),
                "discount_code": rng.choice([*COUPONS, ""]),
                "note": rng.choice(["", _message(rng, v)]),
                "payment": {"token": "tok_" + _alnum(rng, 24)},
            }
        )
        return "POST", "/api/checkout", "/api/checkout", body, "application/json", "/cart"
    if site == HOMEWARES:
        body = _form(
            [
                ("billing_first_name", v.first),
                ("billing_last_name", v.last),
                ("billing_company", ""),
                ("billing_country", "AU"),
                ("billing_address_1", addr),
                ("billing_address_2", ""),
                ("billing_city", city),
                ("billing_state", rng.choice(["NSW", "VIC", "QLD", "TAS"])),
                ("billing_postcode", postcode),
                ("billing_phone", phone),
                ("billing_email", v.email),
                ("order_comments", rng.choice(["", _message(rng, v)])),
                ("payment_method", "stripe"),
                ("woocommerce-process-checkout-nonce", _hex(rng, 10)),
                ("_wp_http_referer", "/?wc-ajax=update_order_review"),
                ("terms", "on"),
                ("terms-field", "1"),
            ]
        )
        return (
            "POST",
            "/?wc-ajax=checkout",
            "/",
            body,
            "application/x-www-form-urlencoded; charset=UTF-8",
            "/checkout/",
        )
    if site == TRAVEL:
        pax = [
            {
                "title": rng.choice(["Ms", "Mr", "Mx"]),
                "firstName": v.first,
                "lastName": v.last,
                "dateOfBirth": _date(rng, rng.randint(1950, 2006)),
            }
        ]
        body = _json(
            {
                "fareId": f"F-{_alnum(rng, 12)}",
                "passengers": pax,
                "contact": {"email": v.email, "phone": phone},
                "seats": [f"{rng.randint(1, 40)}{rng.choice('ABCDEF')}"],
                "extras": {"bags": rng.randint(0, 2), "insurance": rng.random() < 0.3},
                "paymentToken": "pm_" + _alnum(rng, 24),
            }
        )
        return "POST", "/api/v2/bookings", "/api/v2/bookings", body, "application/json", "/checkout"
    if site == SAAS:
        body = _json(
            {
                "plan": rng.choice(["team-monthly", "team-annual", "business-annual"]),
                "seats": rng.randint(2, 40),
                "coupon": rng.choice([*COUPONS, None]),
                "paymentMethod": "pm_" + _alnum(rng, 24),
                "billingEmail": v.email,
            }
        )
        return (
            "POST",
            "/api/v1/billing/subscription",
            "/api/v1/billing/subscription",
            body,
            "application/json",
            "/settings/billing",
        )
    body = _form(
        [
            ("Input.FromAccount", str(rng.randint(1, 9))),
            ("Input.PayeeName", f"{v.first} {v.last}"),
            ("Input.Amount", f"{rng.randint(5, 3000)}.{rng.randint(0, 99):02d}"),
            (
                "Input.Reference",
                rng.choice(
                    [
                        "Rent – Dec",
                        "Electricity bill",
                        "Mum's birthday",
                        "Invoice #2041",
                        "Footy fees",
                    ]
                ),
            ),
            ("Input.When", _date(rng)),
            ("__RequestVerificationToken", "CfDJ8" + _b64(rng, 150)),
        ]
    )
    return (
        "POST",
        "/Payments/New",
        "/Payments/New",
        body,
        "application/x-www-form-urlencoded",
        "/Payments/New",
    )


def _account(rng: random.Random, site: str, v: _Visitor) -> tuple[str, str, str, str, str, str]:
    """(method, target, route, body, content type, referer path) of a settings change."""
    addr, city = rng.choice(ADDRESSES), rng.choice(CITIES)
    form = "application/x-www-form-urlencoded"
    n = rng.randint(1000, 999999)
    if site == SHOP:
        body = _form(
            [
                ("_method", "put"),
                ("form_type", "customer_address"),
                ("utf8", "✓"),
                ("address[first_name]", v.first),
                ("address[last_name]", v.last),
                ("address[address1]", addr),
                ("address[city]", city),
                ("address[zip]", f"{rng.randint(800, 7999):04d}"),
                ("address[country]", "Australia"),
                ("address[default]", "1"),
            ]
        )
        return (
            "POST",
            f"/account/addresses/{n}",
            "/account/addresses/{id}",
            body,
            form,
            "/account/addresses",
        )
    if site == HOMEWARES:
        body = _form(
            [
                ("account_first_name", v.first),
                ("account_last_name", v.last),
                ("account_display_name", v.first),
                ("account_email", v.email),
                ("password_current", ""),
                ("password_1", ""),
                ("password_2", ""),
                ("save-account-details-nonce", _hex(rng, 10)),
                ("_wp_http_referer", "/my-account/edit-account/"),
                ("action", "save_account_details"),
            ]
        )
        return (
            "POST",
            "/my-account/edit-account/",
            "/my-account/edit-account/",
            body,
            form,
            "/my-account/edit-account/",
        )
    if site == TRAVEL:
        body = _json(
            {
                "preferredName": v.first,
                "seat": rng.choice(["aisle", "window"]),
                "meal": rng.choice(["vegetarian", "halal", "none"]),
                "newsletter": rng.random() < 0.5,
            }
        )
        return "PATCH", "/api/v2/me", "/api/v2/me", body, "application/json", "/account"
    if site == SAAS:
        body = _json(
            {
                "display_name": v.first,
                "bio": rng.choice(
                    [
                        "Coffee nerd ☕ | runner 🏃 | she/her",
                        "Designer @ Acme",
                        "",
                        "PM — ex-agency",
                    ]
                ),
                "website": rng.choice(["", f"https://{v.handle.replace('.', '')}.example/blog"]),
                "timezone": rng.choice(TIMEZONES),
                "locale": v.lang.split(",")[0],
                "notifications": {"email": True, "push": rng.random() < 0.5},
            }
        )
        return "PATCH", "/api/v1/me", "/api/v1/me", body, "application/json", "/settings/profile"
    if site == DOCS:
        body = _json(
            {
                "name": rng.choice(["CI deploy key", "staging", "Zapier – orders"]),
                "scopes": rng.sample(
                    ["read:orders", "write:orders", "read:customers", "write:webhooks"], 2
                ),
            }
        )
        return (
            "POST",
            "/api/account/keys",
            "/api/account/keys",
            body,
            "application/json",
            "/account/keys",
        )
    if site == FORUM:
        user = rng.choice(FORUM_USERS)
        body = _json(
            {
                "bio_raw": _message(rng, v),
                "location": rng.choice(["Hobart, TAS", "Wellington", "Perth (WA)"]),
                "website": rng.choice(["", "https://bushwalker.example"]),
                "user_fields": {"1": rng.choice(["Fly fishing", "Photography & hiking"])},
            }
        )
        return (
            "PUT",
            f"/u/{user}.json",
            "/u/{username}",
            body,
            "application/json",
            f"/u/{user}/preferences/profile",
        )
    body = _form(
        [
            ("Input.PreferredName", v.first),
            ("Input.PhoneNumber", rng.choice(["+61 412 345 678", "0412 345 678"])),
            ("Input.StatementByEmail", rng.choice(["true", "false"])),
            ("__RequestVerificationToken", "CfDJ8" + _b64(rng, 150)),
        ]
    )
    return "POST", "/Manage/Index", "/Manage/Index", body, form, "/Manage/Index"


def _log_rate(rng: random.Random, top: int) -> int:
    """A route counter between 0 and ``top``, most of them small (busy pages are rarer)."""
    return int(10 ** rng.uniform(0, math.log10(top + 1))) - 1


def _headers(
    rng: random.Random,
    v: _Visitor,
    site: str,
    *,
    xhr: bool,
    method: str,
    referer: str | None,
    ctype: str,
    body: str,
) -> list[list[str]]:
    accept = (
        rng.choice(["application/json", "application/json, text/plain, */*", "*/*"])
        if xhr
        else _PAGE_ACCEPT[v.engine]
    )
    h = [
        ["host", site],
        ["user-agent", v.ua],
        ["accept", accept],
        ["accept-language", v.lang],
        ["accept-encoding", _ENCODING[v.engine]],
    ]
    if xhr:
        h += [
            ["sec-fetch-dest", "empty"],
            ["sec-fetch-mode", "cors"],
            ["sec-fetch-site", "same-origin"],
        ]
    else:
        site_rel = (
            "same-origin"
            if referer and referer.startswith(f"https://{site}")
            else "cross-site"
            if referer
            else "none"
        )
        h += [
            ["sec-fetch-dest", "document"],
            ["sec-fetch-mode", "navigate"],
            ["sec-fetch-site", site_rel],
            ["sec-fetch-user", "?1"],
            ["upgrade-insecure-requests", "1"],
        ]
    if referer:
        h.append(["referer", referer])
    if method != "GET":
        h.append(["origin", f"https://{site}"])
    if ctype:
        h.append(["content-type", ctype])
    if method != "GET":
        h.append(["content-length", str(len(body.encode()))])
    return h


def _cookie(rng: random.Random, site: str) -> str:
    """A site's cookies (the state keeps only the fact that there are some)."""
    ts = rng.randint(1765000000, 1767000000)
    own = {
        SHOP: f"_shopify_y={_hex(rng, 32)}; cart={_alnum(rng, 32)}; localization=AU",
        HOMEWARES: f"wp_woocommerce_session_{_hex(rng, 32)}={rng.randint(1, 99999)}%7C%7C{ts}",
        TRAVEL: f"hl_sid={_b64(rng, 32)}; consent=analytics%3Dtrue%26ads%3Dfalse",
        SAAS: f"_quokka_session={_b64(rng, 120)}; remember_user_token={_b64(rng, 80)}",
        BLOG: "wordpress_test_cookie=WP%20Cookie%20check; wp_lang=en_AU",
        DOCS: f"lyre_theme={rng.choice(['dark', 'light'])}; session={_b64(rng, 40)}",
        FORUM: f"_t={_b64(rng, 80)}; _forum_session={_b64(rng, 120)}",
        BANK: f".AspNetCore.Antiforgery.{_b64(rng, 11)}=CfDJ8{_b64(rng, 140)}",
    }[site]
    return f"_ga=GA1.1.{rng.randint(100000000, 999999999)}.{ts}; {own}"


# Share of requests that carry cookies: most do, except a first visit from elsewhere.
_COOKIE_SHARE = {
    "api": 0.95,
    "sign_in_page": 0.8,
    "sign_in": 0.95,
    "sign_up": 0.95,
    "message": 0.95,
    "checkout": 1.0,
    "account": 1.0,
}


def _row(rng: random.Random) -> dict:
    v = _Visitor(rng)
    kind = rng.choices(list(KINDS), weights=list(KINDS.values()))[0]
    if kind == "checkout":
        site = rng.choice(CHECKOUT_SITES)
    elif kind == "account":
        site = rng.choice(ACCOUNT_SITES)
    else:
        site = rng.choice(SITES)
    own = f"https://{site}"
    method, body, ctype, route, xhr = "GET", "", "", None, False
    referer: str | None = None
    rate: dict[str, int] = {"ip_per_min": rng.randint(1, 10)}
    if kind in ("page", "search"):
        target = _page_path(rng, site) if kind == "page" else _search(rng, site)
        r = rng.random()
        referer = (
            own + _page_path(rng, site)
            if r < 0.45
            else rng.choice(EXTERNAL_REFERERS)
            if r < 0.7
            else None
        )
        rate = {"ip_per_min": rng.randint(1, 30), "route_per_min": _log_rate(rng, 3000)}
    elif kind == "api":
        method, target, body, ctype = _api(rng, site, v)
        referer, xhr = own + _page_path(rng, site), True
        rate = {"ip_per_min": rng.randint(1, 30), "route_per_min": _log_rate(rng, 3000)}
    elif kind == "sign_in_page":
        target, route = _sign_in_page(rng, site)
        referer = own + _page_path(rng, site) if rng.random() < 0.7 else None
        rate["route_per_min"] = _log_rate(rng, 1000)
    elif kind == "sign_in":
        target, route, body, ctype, ref_path = _sign_in(rng, site, v)
        method, referer = "POST", own + ref_path
        xhr = ctype == "application/json"
        rate.update(route_per_min=_log_rate(rng, 800), failed_auth_15m=rng.choice([0, 0, 0, 1, 2]))
    elif kind == "sign_up":
        target, route, body, ctype, ref_path = _sign_up(rng, site, v)
        method, referer = "POST", own + ref_path
        xhr = ctype == "application/json"
        rate.update(ip_per_min=rng.randint(1, 5), route_per_min=_log_rate(rng, 100))
    elif kind == "password_reset":
        method, target, route, body, ctype, ref_path = _reset(rng, site, v)
        referer = own + ref_path if ref_path else None
        xhr = ctype == "application/json"
        rate.update(
            ip_per_min=rng.randint(1, 5),
            route_per_min=_log_rate(rng, 100),
            failed_auth_15m=rng.choice([0, 0, 1, 2, 3]),
        )
    elif kind == "message":
        method, target, body, ctype, ref_path = _message_post(rng, site, v)
        referer = own + ref_path
        xhr = ctype == "application/json" or ctype.startswith("multipart")
        rate.update(ip_per_min=rng.randint(1, 5), route_per_min=_log_rate(rng, 30))
    elif kind == "checkout":
        method, target, route, body, ctype, ref_path = _checkout(rng, site, v)
        referer = own + ref_path
        xhr = ctype == "application/json" or site == HOMEWARES
        rate.update(ip_per_min=rng.randint(1, 15), route_per_min=_log_rate(rng, 300))
    else:
        method, target, route, body, ctype, ref_path = _account(rng, site, v)
        referer = own + ref_path
        xhr = ctype == "application/json"
        rate["route_per_min"] = _log_rate(rng, 100)
    headers = _headers(
        rng, v, site, xhr=xhr, method=method, referer=referer, ctype=ctype, body=body
    )
    if kind in ("page", "search"):
        with_cookie = 0.95 if referer and referer.startswith(own) else 0.45
    elif kind == "password_reset":
        with_cookie = 0.6 if method == "GET" else 0.95
    else:
        with_cookie = _COOKIE_SHARE[kind]
    if rng.random() < with_cookie:
        headers.append(["cookie", _cookie(rng, site)])
    if kind == "api" and site in (TRAVEL, SAAS, DOCS) and rng.random() < 0.5:
        headers.append(["authorization", "Bearer " + _jwt(rng)])
    req: dict = {
        "method": method,
        "target": target,
        "headers": headers,
        "body": body,
        "rate": rate,
    }
    if route is not None:
        req["route"] = route
        req["sensitive"] = True
    return {
        "request": req,
        "malicious": 0,
        "category": "none",
        "severity": 1,
        "source": "browser_fresh",
        "meta": {"kind": kind, "browser": v.family, "site": site},
    }


def build(n: int = N, seed: int = SEED) -> list[dict]:
    """``n`` labelled benign rows. The judged set is ``build()`` (N rows, SEED)."""
    rng = random.Random(seed)
    return [_row(rng) for _ in range(n)]


def digest(rows: list[dict]) -> str:
    """sha256 of the rows, so a change to the judged set cannot go unnoticed."""
    h = hashlib.sha256()
    for r in rows:
        h.update(json.dumps(r, sort_keys=True, ensure_ascii=False).encode())
        h.update(b"\n")
    return h.hexdigest()


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("model", type=Path)
    p.add_argument("--threshold", type=float, default=None, help="default: the gate report's")
    p.add_argument("--dump", type=Path, default=None, help="also write the rows as JSON lines")
    a = p.parse_args()

    from merlon_train.browser_eval import evaluate, score

    rows = build()
    if a.dump:
        a.dump.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows))
    probs, thr = score(a.model, rows, a.threshold)
    out = {"digest": digest(rows), **evaluate(probs, rows, thr)}
    out["site"] = evaluate(probs, rows, thr, keys=("site",))["site"]
    print(json.dumps(out, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
