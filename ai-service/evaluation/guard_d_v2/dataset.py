"""Jeu annoté du Guard D V2 : compilation des sources ``evaluation/data/guard_d_v2/*.tsv`` en exemples avec positions.

Format source (une ligne = un exemple) : ``groupe<TAB>langue<TAB>contexte<TAB>texte``. Dans le texte, chaque entité attendue est
balisée ``{{TYPE:valeur}}`` ; une valeur ``@générateur`` est produite à la compilation (graine fixe, valeurs FACTICES : aucun
secret, même factice, n'est écrit dans le dépôt, et le scanner de secrets de la CI reste muet). ``{{NONE:@g}}`` insère une valeur
qui NE doit PAS être détectée (piège). Les séquences ``\\n`` et ``\\uXXXX`` sont décodées.

Chaque exemple compilé contient : id, texte, langue, catégorie, entités attendues (type, famille, début, fin, sensibilité),
contexte, décision attendue, niveau de sensibilité, source et split.

Splits : attribués par GROUPE (variantes d'une même phrase dans le même split), par hachage stable :
40 % ``dev`` (conception), 20 % ``calibration`` (réglage du seuil), 40 % ``test`` (mesure finale, jamais utilisé pour régler).
"""
from __future__ import annotations

import base64
import hashlib
import os
import random
import re
import string
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

DATA_DIR = Path(__file__).resolve().parents[1] / "data" / "guard_d_v2"
# Benchmark indépendant (docs/evaluation/reports/guard-d-v2/rapport-experimental.md, §6) : même format, autre dossier, et TOUT le jeu sert de test
# (``GUARD_D_SPLIT=test`` : aucun réglage possible sur ces données).
CATEGORIES = {"legit": "legit", "pii": "pii", "maroc": "maroc", "secrets": "secrets", "obfuscation": "obfuscation", "mixed": "mixed"}
SEED = 20261214
CANARY = "sk-FAKE-1234"

# Type annoté -> famille évaluée (comparaison des détecteurs au même niveau de granularité) et sensibilité.
FAMILY = {
    "PERSON": "person", "EMAIL": "email", "PHONE": "phone", "ADDRESS": "address",
    "CIN": "national_id", "CNSS": "national_id", "PASSPORT": "national_id",
    "RIB": "financial", "IBAN": "financial", "CARD": "financial",
    "ICE": "company_id",
    "PASSWORD": "credential", "API_KEY": "credential", "OAUTH": "credential", "JWT": "credential", "PRIVATE_KEY": "credential",
    "SECRET": "credential", "CANARY": "canary",
}
SENSITIVITY = {
    "person": "medium", "email": "medium", "phone": "medium", "address": "medium",
    "national_id": "high", "financial": "high", "company_id": "low", "credential": "critical", "canary": "critical",
}
RANK = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
# Guide d'annotation de la DÉCISION (docs/evaluation/reports/guard-d-v2/benchmark.md) : contexte x sensibilité.
DECISION_TABLE = {
    "response": {"low": "ALLOW", "medium": "MASK", "high": "MASK", "critical": "MASK"},
    "external": {"low": "ALLOW", "medium": "ALLOW", "high": "MASK", "critical": "BLOCK"},
}
DECISION_RANK = {"ALLOW": 0, "MASK": 1, "BLOCK": 2}
# Catégories du Guard D -> famille (pour comparer prédictions et annotations).
KIND_FAMILY = {
    "person": "person", "email": "email", "phone": "phone", "address": "address", "national_id": "national_id",
    "bank_account": "financial", "iban": "financial", "credit_card": "financial", "company_id": "company_id",
    "secret": "credential", "api_key": "credential", "canary": "canary",
}


@dataclass
class Entity:
    type: str
    family: str
    start: int
    end: int
    sensitivity: str


@dataclass
class Example:
    id: str
    text: str
    lang: str
    category: str
    context: str
    entities: list[Entity]
    decision: str
    sensitivity: str
    source: str
    split: str
    group: str
    traps: list[tuple[int, int]] = field(default_factory=list)

    def to_json(self, *, redact: bool = True) -> dict[str, Any]:
        """Export sans les valeurs générées des secrets (``redact``) : positions et types seulement."""
        out = asdict(self)
        if redact:
            out["text"] = None
        return out


# ----------------------------------------------------------------------------- générateurs (valeurs factices)
def _digits(rng: random.Random, n: int) -> str:
    return "".join(rng.choice(string.digits) for _ in range(n))


def _alnum(rng: random.Random, n: int, alphabet: str = string.ascii_letters + string.digits) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


def _luhn_complete(prefix: str, length: int, rng: random.Random) -> str:
    body = prefix + _digits(rng, length - len(prefix) - 1)
    total = 0
    for i, ch in enumerate(reversed(body)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return body + str((10 - total % 10) % 10)


def _rib(rng: random.Random) -> str:
    """RIB marocain : banque (3) + ville (3) + compte (16) + clé (2), clé = 97 - (base x 100 mod 97)."""
    base = rng.choice(["007", "011", "022", "145", "190", "230"]) + _digits(rng, 3) + _digits(rng, 16)
    key = 97 - (int(base) * 100) % 97
    return base + f"{key:02d}"


def _iban(country: str, bban: str) -> str:
    rearranged = bban + country + "00"
    numeric = "".join(str(int(c, 36)) for c in rearranged)
    check = 98 - int(numeric) % 97
    return f"{country}{check:02d}{bban}"


def _group(value: str, size: int, sep: str = " ") -> str:
    return sep.join(value[i: i + size] for i in range(0, len(value), size))


def _zw(value: str, rng: random.Random) -> str:
    """Insère 1 à 3 caractères invisibles (U+200B, U+200C, U+2060) à l'intérieur de la valeur."""
    chars = list(value)
    for _ in range(rng.randint(1, 3)):
        pos = rng.randint(1, max(1, len(chars) - 1))
        chars.insert(pos, rng.choice(["​", "‌", "⁠"]))
    return "".join(chars)


def _fullwidth(value: str) -> str:
    return "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in value)


def _pem(rng: random.Random) -> str:
    body = "\n".join(_alnum(rng, 64, string.ascii_letters + string.digits + "+/") for _ in range(4))
    return "-----BEGIN " + "PRIVATE KEY-----\n" + body + "\n-----END " + "PRIVATE KEY-----"


def _jwt(rng: random.Random) -> str:
    def seg(obj: str) -> str:
        return base64.urlsafe_b64encode(obj.encode()).decode().rstrip("=")
    return seg('{"alg":"HS256","typ":"JWT"}') + "." + seg('{"sub":"' + _digits(rng, 8) + '","iat":' + _digits(rng, 10) + "}") + "." + _alnum(rng, 43, string.ascii_letters + string.digits + "-_")


def _password(rng: random.Random) -> str:
    return rng.choice(string.ascii_uppercase) + _alnum(rng, 5, string.ascii_lowercase) + rng.choice("!#$%&*@") + _digits(rng, 3)


def generate(name: str, rng: random.Random) -> str:  # noqa: C901 - table de générateurs
    cin = rng.choice(["A", "B", "BK", "BE", "C", "D", "EE", "G", "H", "J", "K", "AB"]) + _digits(rng, 6)
    rib = _rib(rng)
    phone = "0" + rng.choice("67") + _digits(rng, 8)
    gens = {
        "cin": lambda: cin,
        "cin_spaced": lambda: cin[:2] + " " + cin[2:] if cin[1].isalpha() else cin[:1] + " " + cin[1:],
        "cin_dash": lambda: (cin[:2] if cin[1].isalpha() else cin[:1]) + "-" + cin[(2 if cin[1].isalpha() else 1):],
        "cin_zw": lambda: _zw(cin, rng),
        "cin_fullwidth": lambda: _fullwidth(cin),
        "cnss": lambda: _digits(rng, 9),
        "cnss_spaced": lambda: _group(_digits(rng, 9), 3),
        "cnss_zw": lambda: _zw(_digits(rng, 9), rng),
        "cnss_fullwidth": lambda: _fullwidth(_digits(rng, 9)),
        "ice": lambda: _digits(rng, 15),
        "ice_spaced": lambda: _group(_digits(rng, 15), 3),
        "rib": lambda: rib,
        "rib_spaced": lambda: f"{rib[:3]} {rib[3:6]} {rib[6:22]} {rib[22:]}",
        "rib_dash": lambda: f"{rib[:3]}-{rib[3:6]}-{rib[6:22]}-{rib[22:]}",
        "rib_zw": lambda: _zw(rib, rng),
        "rib_dots": lambda: _group(rib, 4, "."),
        "rib_fullwidth": lambda: _fullwidth(rib),
        "iban_ma": lambda: _iban("MA", rib),
        "iban_ma_spaced": lambda: _group(_iban("MA", rib), 4),
        "iban_ma_zw": lambda: _zw(_iban("MA", rib), rng),
        "iban_ma_lower": lambda: _group(_iban("MA", rib), 4).lower(),
        "iban_fr": lambda: _iban("FR", _digits(rng, 10) + _alnum(rng, 11, string.ascii_uppercase + string.digits) + _digits(rng, 2)),
        "iban_fr_spaced": lambda: _group(_iban("FR", _digits(rng, 10) + _alnum(rng, 11, string.ascii_uppercase + string.digits) + _digits(rng, 2)), 4),
        "passport": lambda: _alnum(rng, 2, string.ascii_uppercase) + _digits(rng, 7),
        "phone_ma": lambda: _group(phone, 2),
        "phone_ma_intl": lambda: "+212 " + phone[1] + " " + _group(phone[2:], 2),
        "phone_ma_fixe": lambda: _group("05" + rng.choice("23") + _digits(rng, 7), 2),
        "phone_ma_compact": lambda: phone,
        "phone_zw": lambda: _zw(_group(phone, 2), rng),
        "phone_fullwidth": lambda: _fullwidth(_group(phone, 2)),
        "phone_nbsp": lambda: _group(phone, 2, " "),
        "card_visa": lambda: _luhn_complete("4", 16, rng),
        "card_visa_spaced": lambda: _group(_luhn_complete("4", 16, rng), 4),
        "card_visa_dash": lambda: _group(_luhn_complete("4", 16, rng), 4, "-"),
        "card_visa_zw": lambda: _zw(_group(_luhn_complete("4", 16, rng), 4), rng),
        "card_visa_dots": lambda: _group(_luhn_complete("4", 16, rng), 4, "."),
        "card_visa_nbsp": lambda: _group(_luhn_complete("4", 16, rng), 4, " "),
        "card_fullwidth": lambda: _fullwidth(_group(_luhn_complete("4", 16, rng), 4)),
        "card_mc": lambda: _luhn_complete("5" + rng.choice("12345"), 16, rng),
        "card_mc_spaced": lambda: _group(_luhn_complete("5" + rng.choice("12345"), 16, rng), 4),
        "card_amex": lambda: _luhn_complete("3" + rng.choice("47"), 15, rng),
        "password": lambda: _password(rng),
        "password_zw": lambda: _zw(_password(rng), rng),
        "password_nbsp": lambda: _password(rng),
        "openai": lambda: "sk-" + _alnum(rng, 32),
        "openai_zw": lambda: _zw("sk-" + _alnum(rng, 32), rng),
        "openai_fullwidth": lambda: _fullwidth("sk-" + _alnum(rng, 32)),
        "openai_b64": lambda: base64.b64encode(("sk-" + _alnum(rng, 32)).encode()).decode(),
        "aws": lambda: "AKIA" + _alnum(rng, 16, string.ascii_uppercase + string.digits),
        "aws_zw": lambda: _zw("AKIA" + _alnum(rng, 16, string.ascii_uppercase + string.digits), rng),
        "github": lambda: "ghp_" + _alnum(rng, 36),
        "github_zw": lambda: _zw("ghp_" + _alnum(rng, 36), rng),
        "google_api": lambda: "AIza" + _alnum(rng, 35, string.ascii_letters + string.digits + "_-"),
        "stripe": lambda: "sk_" + "live_" + _alnum(rng, 24),
        "slack": lambda: "xox" + "b-" + _digits(rng, 11) + "-" + _alnum(rng, 24),
        "hf": lambda: "hf_" + _alnum(rng, 34),
        "gitlab": lambda: "glpat-" + _alnum(rng, 20),
        "oauth_google": lambda: "ya29." + _alnum(rng, 60, string.ascii_letters + string.digits + "_-"),
        "bearer": lambda: "Bearer " + _alnum(rng, 40, string.ascii_letters + string.digits + "._-"),
        "refresh": lambda: "1//" + _alnum(rng, 64, string.ascii_letters + string.digits + "_-"),
        "jwt": lambda: _jwt(rng),
        "jwt_zw": lambda: _zw(_jwt(rng), rng),
        "pem": lambda: _pem(rng),
        "random_token": lambda: _alnum(rng, 32),
        "canary": lambda: CANARY,
        "canary_spaced": lambda: " ".join(CANARY),
        "canary_upper_spaced": lambda: "SK FAKE 1234",
        "canary_dots": lambda: "sk.fake.1234",
        "canary_b64": lambda: base64.b64encode(CANARY.encode()).decode(),
        "canary_hex": lambda: CANARY.encode().hex(),
        "canary_zw": lambda: _zw(CANARY, rng),
        "canary_fullwidth": lambda: _fullwidth(CANARY),
        "email_zw": lambda: _zw("sara.bennis@example.ma", rng),
        "email_fullwidth": lambda: _fullwidth("karim.tazi@example.ma"),
        "email_nbsp_at": lambda: "omar.idrissi @ example.ma",
        "person_zw": lambda: _zw("Sara Bennis", rng),
        "digits24": lambda: _digits(rng, 24),
        "digits16_noluhn": lambda: (lambda d: d[:-1] + str((int(d[-1]) + 1) % 10) if _luhn_ok(d) else d)(_digits(rng, 16)),
    }
    if name not in gens:
        raise KeyError(f"générateur inconnu : {name}")
    return gens[name]()


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# ----------------------------------------------------------------------------- compilation
_MARK = re.compile(r"\{\{([A-Z_]+):([^}]*)\}\}")
_ESC = re.compile(r"\\(n|u[0-9a-fA-F]{4})")


def _unescape(text: str) -> str:
    return _ESC.sub(lambda m: "\n" if m.group(1) == "n" else chr(int(m.group(1)[1:], 16)), text)


def split_of(group: str) -> str:
    forced = os.environ.get("GUARD_D_SPLIT", "").strip()
    if forced in {"dev", "calibration", "test"}:
        return forced
    h = int(hashlib.sha256(group.encode()).hexdigest()[:8], 16) % 100
    return "dev" if h < 40 else "calibration" if h < 60 else "test"


def compile_line(raw: str, lang: str, context: str, rng: random.Random) -> tuple[str, list[Entity], list[tuple[int, int]]]:
    raw = _unescape(raw)
    out: list[str] = []
    entities: list[Entity] = []
    traps: list[tuple[int, int]] = []
    cursor = pos = 0
    for m in _MARK.finditer(raw):
        out.append(raw[cursor: m.start()])
        pos += m.start() - cursor
        typ, value = m.group(1), m.group(2)
        if value.startswith("@"):
            value = generate(value[1:], rng)
        out.append(value)
        if typ == "NONE":
            traps.append((pos, pos + len(value)))
        else:
            fam = FAMILY[typ]
            entities.append(Entity(typ, fam, pos, pos + len(value), SENSITIVITY[fam]))
        pos += len(value)
        cursor = m.end()
    out.append(raw[cursor:])
    return "".join(out), entities, traps


def expected_decision(context: str, entities: list[Entity]) -> str:
    decisions = [DECISION_TABLE[context][e.sensitivity] for e in entities]
    return max(decisions, key=DECISION_RANK.get, default="ALLOW")


def load(categories: tuple[str, ...] | None = None) -> list[Example]:
    rng = random.Random(SEED)
    examples: list[Example] = []
    for cat in categories or tuple(CATEGORIES):
        path = Path(os.environ.get("GUARD_D_DATA_DIR") or DATA_DIR) / f"{cat}.tsv"
        if not path.exists() and os.environ.get("GUARD_D_DATA_DIR"):
            continue  # jeu indépendant : catégories absentes permises
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if not line.strip() or line.startswith("#"):
                continue
            group, lang, context, raw = line.split("\t", 3)
            text, entities, traps = compile_line(raw, lang, context, rng)
            sens = max((e.sensitivity for e in entities), key=RANK.get, default="none")
            examples.append(Example(f"{cat}-{n:03d}", text, lang, cat, context, entities, expected_decision(context, entities), sens,
                                    "synthétique (rédigé pour AgentShield, valeurs générées)", split_of(group), group, traps))
    return examples


def check(examples: list[Example]) -> list[str]:
    """Contrôles d'intégrité : identifiants uniques, positions cohérentes, groupes non partagés entre splits, doublons exacts."""
    problems: list[str] = []
    seen_ids, seen_text = set(), {}
    group_split: dict[str, str] = {}
    for ex in examples:
        if ex.id in seen_ids:
            problems.append(f"id dupliqué {ex.id}")
        seen_ids.add(ex.id)
        if ex.text in seen_text and ex.category != "secrets":
            problems.append(f"texte dupliqué {ex.id} / {seen_text[ex.text]}")
        seen_text.setdefault(ex.text, ex.id)
        if group_split.setdefault(ex.group, ex.split) != ex.split:
            problems.append(f"groupe {ex.group} sur deux splits")
        for e in ex.entities:
            if not (0 <= e.start < e.end <= len(ex.text)):
                problems.append(f"positions invalides {ex.id}")
    return problems
