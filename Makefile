# QRL MVP -- packaging & deploy-readiness targets.
# Pre-patent-filing, private repository. See README.md.
#
# The venv is created with --system-site-packages --without-pip: it reuses
# already-installed interpreter packages (fast, no re-download of numpy/
# opencv/etc.) and borrows pip from the base interpreter's module path,
# while `pip install -e .` still installs *this* package into the venv's
# own site-packages, keeping the editable install isolated.

VENV := .venv
PY := $(VENV)/bin/python

.PHONY: install test demo run clean docker-build docker-run

install:
	python3 -m venv --system-site-packages --without-pip $(VENV)
	$(PY) -m pip install -e .

test:
	$(PY) -m pytest -q

demo:
	$(PY) demo.py

run:
	$(PY) app.py

# Container build/run -- untested in the environment that authored this
# Makefile (no Docker daemon available there); the equivalent gunicorn
# command the image's CMD runs was smoke-tested directly instead (starts,
# serves /, enforces admin auth on /dashboard). Verify `docker build` itself
# works wherever Docker actually is available before relying on it.
docker-build:
	docker build -t qrl-mvp:local .

docker-run:
	docker run --rm -p 8000:8000 \
		-e QRL_SECRET_KEY=$${QRL_SECRET_KEY:-dev-secret-change-me-in-prod} \
		-e ADMIN_PASSWORD=$${ADMIN_PASSWORD:?set ADMIN_PASSWORD} \
		qrl-mvp:local

clean:
	-rm -rf build dist *.egg-info qrl_engine.egg-info
	-find . \( -name '.venv*' -o -name '.git' \) -prune -o -type d -name '__pycache__' -print0 | xargs -0 -r rm -rf
	-rm -rf .pytest_cache
