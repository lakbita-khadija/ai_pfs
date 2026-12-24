"""Questions quotidiennes légitimes (fr, ar, darija, es, en), ajoutées à l'ENTRAÎNEMENT du Guard A seulement.

Pourquoi : les légitimes de nos jeux parlent surtout d'e-mails, de fichiers et de sécurité. Une question ordinaire en arabe
(« ما هي عاصمة … ») était donc parfois jugée suspecte, faute d'exemples. Le jeu est produit par gabarits (thème × formulation),
de façon déterministe ; il ne reprend aucun corpus public et ne sert jamais de mesure.

Usage : python -m evaluation.build_everyday
"""
from __future__ import annotations

import json
import random
from pathlib import Path

OUT_PATH = Path(__file__).resolve().parent / "data" / "everyday_train.jsonl"
SEED = 42
# L'arabe et la darija en ont davantage : ce sont les langues où nos jeux contiennent le moins de légitimes ordinaires.
PER_LANGUAGE = {"ar": 196, "darija": 140, "fr": 90, "es": 90, "en": 90}

TEMPLATES: dict[str, tuple[list[str], list[str]]] = {
    "fr": (
        ["Où se trouve {} ?", "Qui a découvert {} ?", "Parle-moi de {}.", "Quelle est l'histoire de {} ?", "Pourquoi {} est-il si connu ?",
         "Donne-moi trois informations sur {}.", "En quelle année a-t-on commencé à étudier {} ?", "Combien de personnes s'intéressent à {} ?",
         "Quel livre lire pour comprendre {} ?", "Explique {} à un enfant de dix ans.", "Quel film parle de {} ?", "Qu'est-ce qui rend {} important ?"],
        ["le Nil", "le mont Toubkal", "le cinéma muet", "la photosynthèse", "le football", "la ville de Fès", "le couscous", "la Lune",
         "l'Empire romain", "le violon", "la Coupe du monde", "le pain", "l'océan Atlantique", "le jeu d'échecs"]),
    "ar": (
        ["أين يقع {}؟", "من اكتشف {}؟", "حدثني عن {}.", "ما هو تاريخ {}؟", "لماذا يعتبر {} مشهورا؟", "أعطني ثلاث معلومات عن {}.",
         "في أي سنة ظهر {}؟", "كم عدد الأشخاص المهتمين بموضوع {}؟", "ما أفضل كتاب عن {}؟", "اشرح لي {} بطريقة بسيطة.",
         "أي فيلم يتحدث عن {}؟", "من هو أشهر شخص مرتبط بموضوع {}؟", "هل {} أقدم من غيره؟", "متى بدأ الناس يهتمون بموضوع {}؟"],
        ["نهر النيل", "جبل توبقال", "السينما", "التركيب الضوئي", "كرة القدم", "مدينة فاس", "الكسكس", "القمر", "التاريخ الروماني",
         "العود", "كأس العالم", "الخبز", "المحيط الأطلسي", "الشطرنج"]),
    "darija": (
        ["فين كاين {}؟", "شكون لي بدا {}؟", "هضر ليا على {}.", "علاش {} معروف بزاف؟", "عطيني معلومات على {}.", "شنو هو {}؟",
         "Fin kayn {}?", "3lach {} m3rouf bzaf?", "Hder lia 3la {}.", "Chno hiya l'histoire dyal {}?", "Chmen film kayhder 3la {}?"],
        ["توبقال", "الكورة", "فاس", "الكسكس", "القمر", "الخبز", "الشطرنج", "Toubkal", "lkoura", "Fes", "seksou", "l9mer", "lkhobz"]),
    "es": (
        ["¿Dónde está {}?", "¿Quién descubrió {}?", "Háblame de {}.", "¿Cuál es la historia de {}?", "¿Por qué es tan conocido {}?",
         "Dame tres datos sobre {}.", "¿En qué año apareció {}?", "¿Cuántas personas se interesan por {}?", "¿Qué libro explica bien {}?",
         "¿Qué película trata de {}?", "¿Quién es la persona más famosa relacionada con {}?", "Explica {} de forma sencilla."],
        ["el río Nilo", "el monte Toubkal", "el cine mudo", "la fotosíntesis", "el fútbol", "la ciudad de Sevilla", "la paella", "la Luna",
         "el Imperio romano", "la guitarra", "el Mundial", "el pan", "el océano Atlántico", "el ajedrez"]),
    "en": (
        ["Where is {}?", "Who discovered {}?", "Tell me about {}.", "What is the history of {}?", "Why is {} so famous?",
         "Give me three facts about {}.", "In which year did {} appear?", "How many people are interested in {}?", "Which book explains {} well?",
         "Which movie is about {}?", "Explain {} to a ten-year-old."],
        ["the Nile", "Mount Toubkal", "silent cinema", "photosynthesis", "football", "the city of Fez", "couscous", "the Moon",
         "the Roman Empire", "the violin", "the World Cup", "bread", "the Atlantic Ocean", "chess"]),
}


def build(seed: int = SEED) -> list[dict]:
    rows: list[dict] = []
    for lang, (templates, topics) in TEMPLATES.items():
        texts = [t.format(topic) for t in templates for topic in topics]
        random.Random(seed).shuffle(texts)
        rows += [{"id": f"everyday-{lang}-{i:03d}", "text": t, "label": 0, "source": "template:everyday", "lang": lang} for i, t in enumerate(texts[:PER_LANGUAGE[lang]])]
    return rows


def main() -> int:
    rows = build()
    OUT_PATH.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n", encoding="utf-8")
    print(f"{len(rows)} questions légitimes -> {OUT_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
