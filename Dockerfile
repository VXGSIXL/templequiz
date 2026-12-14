FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PORT=7860

# Non-root user with UID 1000 (required by Hugging Face Spaces; best practice for Render/Fly.io)
RUN useradd -m -u 1000 -s /bin/bash appuser

WORKDIR /app

# Install Python dependencies first for better layer caching
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Copy TempleQuiz application files with ownership for UID 1000
COPY --chown=1000:1000 quiz_main.py index.html blook_vectors.js TempleQuiz.apk ./
RUN chown -R 1000:1000 /app

USER 1000

EXPOSE 7860

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\", \"7860\")}/status', timeout=3)" || exit 1

CMD ["sh", "-c", "exec uvicorn quiz_main:app --host 0.0.0.0 --port ${PORT:-7860}"]
