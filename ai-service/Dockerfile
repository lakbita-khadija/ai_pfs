# Service IA FastAPI (AS-S1-005). Execute en utilisateur non privilegie.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
ENV PIP_DEFAULT_TIMEOUT=300 PIP_RETRIES=10
WORKDIR /srv

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt presidio-analyzer presidio-anonymizer spacy
RUN pip install --no-cache-dir lingua-language-detector==2.2.0
RUN python -m spacy download en_core_web_lg
RUN python -m spacy download fr_core_news_md

RUN pip install --no-cache-dir pypdf==6.1.3

# Guard D, option GLiNER (DLP_NER=gliner) : PyTorch CPU + gliner, environ 1 Go de plus. Désactivé par défaut.
# docker compose -p agentshield build --build-arg INSTALL_GLINER=true ai-service
ARG INSTALL_GLINER=false
RUN if [ "$INSTALL_GLINER" = "true" ]; then \
      pip install --no-cache-dir torch --index-url https://download.pytorch.org/whl/cpu \
      && pip install --no-cache-dir "gliner>=0.2.13"; \
    fi

# `app` importe `evaluation.results` : les deux paquets sont necessaires.
COPY app ./app
COPY evaluation ./evaluation
COPY config ./config

# Modeles de detection entraines a la construction (quelques secondes, donnees du depot) : classifieur TF-IDF des
# Guards A/B et detecteur de phishing (jeu synthetique multilingue). Sans eux, les guards sont en mode degrade et, avec
# les outils reels, le contenu des e-mails et documents est retire par prudence.
RUN python -m evaluation.train_classifier \
 && python -m evaluation.phishing.build_data --train 1500 --dev 300 --test 300 \
 && python -m evaluation.phishing.select_best --only tfidf-logreg

RUN useradd --system --create-home --home-dir /home/appuser appuser
RUN mkdir -p /models && chown appuser /models
USER appuser
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
