# QRL MVP -- deploy-readiness container image. Pre-patent-filing, private
# repository; do not push this image to a public registry. See README.md
# for the full honest-scope notes (this Dockerfile has NOT been deployed
# or run anywhere outside local `docker build`/`docker run` -- no cloud
# hosting credentials are available in the build environment that produced
# it, so "builds and runs locally" is the extent of what's verified here).
FROM python:3.11-slim

# opencv-python-headless still needs a couple of shared libs at runtime
# even in "headless" form (libGL/libglib for image codecs); zxing-cpp and
# cryptography's wheels are self-contained manylinux, no extra apt deps.
RUN apt-get update && apt-get install -y --no-install-recommends \
        libglib2.0-0 \
        libgl1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Registrant KYC, at-rest encryption, and CSRF all read secrets from env
# vars at import time (QRL_SECRET_KEY, ADMIN_USER/ADMIN_PASSWORD,
# SUPABASE_URL/SUPABASE_KEY, TWILIO_*) -- set them via `docker run -e` /
# your platform's secrets manager, never bake them into the image.
ENV PYTHONUNBUFFERED=1
EXPOSE 8000

# gunicorn, not the Flask dev server -- app.py's `if __name__ == "__main__"`
# block (127.0.0.1, single-threaded) is for local `make run` only. $PORT
# lets platforms that assign their own port (Render, Railway, Fly, Heroku)
# override the default.
#
# IMPORTANT: this defaults to 2 gunicorn workers. app.py's rate limiter
# defaults to in-memory storage, which does NOT share counters across
# workers -- with 2 workers each unaware of the other, an "N per minute"
# limit effectively becomes "2N per minute" in practice. Set
# RATELIMIT_STORAGE_URI to a redis:// URL (see README.md) whenever
# WEB_CONCURRENCY > 1, or the rate limits silently stop meaning what they
# say. Set WEB_CONCURRENCY=1 instead if you'd rather not run Redis yet.
CMD ["sh", "-c", "gunicorn app:app --bind 0.0.0.0:${PORT:-8000} --workers ${WEB_CONCURRENCY:-2} --timeout 60"]
