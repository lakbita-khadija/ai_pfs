
# Service IA FastAPI (AS-S1-005).
# Execution en utilisateur non privilegie.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

ENV PIP_DEFAULT_TIMEOUT=300 \
    PIP_RETRIES=10

WORKDIR /srv

# ============================================================
# 1. Dependances principales
# ============================================================

COPY requirements.txt .
COPY requirements-phishing-v4.txt .
COPY constraints-phishing-v4.txt .

RUN pip install --no-cache-dir \
    -c constraints-phishing-v4.txt \
    -r requirements.txt \
    presidio-analyzer \
    presidio-anonymizer \
    spacy

RUN pip install --no-cache-dir lingua-language-detector==2.2.0

RUN python -m spacy download en_core_web_lg
RUN python -m spacy download fr_core_news_md

RUN pip install --no-cache-dir pypdf==6.1.3

# Chiffrement AES-256-GCM des jetons Google.
RUN pip install --no-cache-dir "cryptography>=50,<51"

# Gestion des fuseaux horaires Gmail et Calendar.
RUN pip install --no-cache-dir "tzdata==2026.6"

# ============================================================
# 2. PyTorch CPU - installation unique
# ============================================================

RUN pip install --no-cache-dir \
    torch==2.15.0 \
    --index-url https://download.pytorch.org/whl/cpu

# ============================================================
# 3. Guard B - Phishing V4-E2-HYBRID
# ModernBERT + LoRA + SVM
# ============================================================

RUN pip install --no-cache-dir \
    -c constraints-phishing-v4.txt \
    -r requirements-phishing-v4.txt \
    tokenizers==0.22.2

# ============================================================
# 4. Guard D - GLiNER optionnel
#
# Utilise les memes versions Transformers et Hugging Face Hub
# que Phishing V4 pour eviter les conflits de dependances.
# ============================================================

ARG INSTALL_GLINER=false

RUN if [ "$INSTALL_GLINER" = "true" ]; then \
      pip install --no-cache-dir \
        -c constraints-phishing-v4.txt \
        -r requirements-phishing-v4.txt \
        gliner==0.2.30 \
        tokenizers==0.22.2 \
        sentencepiece==0.2.3 \
        tiktoken==0.14.0 \
        protobuf==7.37.0; \
    fi

# Verification des dependances Python.
RUN pip check

# ============================================================
# 5. Copie du code source et des modeles
# ============================================================

COPY app ./app
COPY evaluation ./evaluation
COPY config ./config
COPY pretrained/phishing_v4 ./pretrained/phishing_v4
COPY pretrained/guard_b ./pretrained/guard_b

# ============================================================
# 6. Verification de l'integrite des artefacts LoRA
#
# Sous Windows, Git peut convertir LF en CRLF.
# La normalisation est autorisee uniquement si elle restaure
# exactement le SHA-256 original du manifeste.
#
# Aucun poids ni manifeste n'est modifie.
# ============================================================

RUN python - <<'PY'
import hashlib
import json
from pathlib import Path

root = Path("/srv/pretrained/phishing_v4")
manifest = json.loads(
    (root / "manifest.json").read_text(encoding="utf-8")
)

adapter = root / "lora_adapter"

for filename, field in (
    ("adapter_model.safetensors", "weights_sha256"),
    ("adapter_config.json", "config_sha256"),
):
    path = adapter / filename
    expected = manifest["lora"][field]
    original = path.read_bytes()
    actual = hashlib.sha256(original).hexdigest()

    if actual == expected:
        print(f"[INTEGRITY OK] {filename}")
        continue

    if filename == "adapter_config.json":
        normalized = original.replace(b"\r\n", b"\n")
        normalized_hash = hashlib.sha256(normalized).hexdigest()

        if normalized_hash == expected:
            path.write_bytes(normalized)
            print(f"[INTEGRITY RESTORED] {filename}: CRLF -> LF")
            continue

    raise RuntimeError(
        f"Invalid SHA-256 integrity for {filename}. "
        f"Expected={expected}, Actual={actual}"
    )

print("[SUCCESS] LoRA adapter integrity verified")
PY

# ============================================================
# 7. Configuration Phishing V4
# ============================================================

ENV PHISHING_HF_CACHE=/opt/phishing-hf
ENV PHISHING_MODEL_PATH=/srv/pretrained/phishing_v4/phishing_v1.joblib
ENV PHISHING_VERSION=v4

# Telechargement du modele Horizon original.
# Conservation de la revision exacte du benchmark.

RUN python -c "from huggingface_hub import snapshot_download; snapshot_download(repo_id='Horizon-Labs/phishing-scam-detector-base', revision='a2fb6db407da057a977e2c669e31c11184120f0f', cache_dir='/opt/phishing-hf', allow_patterns=['*.json', '*.safetensors', '*.txt', '*.model'], ignore_patterns=['onnx/*', '*onnx*'])"

RUN chmod -R a+rX /opt/phishing-hf

# Guard B : encodeur du classifieur d'injections indirectes (licence MIT), a la revision du manifeste.
# Absent, le Guard B revient au classifieur partage avec le Guard A.

ENV GUARD_B_HF_CACHE=/opt/guard-b-hf

RUN python -c "import json; from huggingface_hub import snapshot_download; e = json.load(open('/srv/pretrained/guard_b/manifest.json'))['encoder']; snapshot_download(repo_id=e['name'], revision=e['revision'], cache_dir='/opt/guard-b-hf', allow_patterns=['*.json', '*.safetensors', '*.model'], ignore_patterns=['onnx/*', 'openvino/*', '1_Pooling/*'])" \
    && chmod -R a+rX /opt/guard-b-hf

# ============================================================
# 8. Entrainement existant des classifieurs
#
# Conservation de la procedure originale.
# Phishing V4 utilise les poids sauvegardes.
# ============================================================

RUN python -m evaluation.train_classifier

# Verification finale des dependances.
RUN pip check

# ============================================================
# 9. Securisation du conteneur
# ============================================================

RUN useradd \
    --system \
    --create-home \
    --home-dir /home/appuser \
    appuser

# Cache des modeles Hugging Face / GLiNER.
RUN mkdir -p /models \
    && chown appuser /models

# Stockage securise des jetons Google OAuth.
RUN mkdir -p /var/lib/agentshield/google \
    && chown -R appuser /var/lib/agentshield \
    && chmod 700 /var/lib/agentshield/google

# Execution sans privileges root.
USER appuser

EXPOSE 8000

# ============================================================
# 10. Demarrage FastAPI
# ============================================================

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]


