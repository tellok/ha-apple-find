ARG BASE_IMAGE=python:3.14-slim
ARG LOCKED_BASE_IMAGE_DIGEST=sha256:8548aabd3961a19911cca28aabb3791b9301a018a99af27e5105b49db1b15b12
ARG LOCKED_BASE_IMAGE=python:3.14-slim@${LOCKED_BASE_IMAGE_DIGEST}
ARG INSTALL_MODE=default

FROM ${BASE_IMAGE} AS env-default
WORKDIR /workspace
COPY requirements.txt .github/actions/integration-check/requirements-ha.txt /tmp/
RUN pip install --no-cache-dir -r /tmp/requirements.txt -r /tmp/requirements-ha.txt requests unicorn rich
ENV PYTHONDONTWRITEBYTECODE=1

FROM ${LOCKED_BASE_IMAGE} AS env-locked
ARG LOCKED_BASE_IMAGE_DIGEST=sha256:8548aabd3961a19911cca28aabb3791b9301a018a99af27e5105b49db1b15b12
WORKDIR /workspace
COPY requirements.txt /tmp/apple-find-env/requirements.txt
COPY .github/actions/integration-check/Dockerfile /tmp/apple-find-env/Dockerfile
COPY .github/actions/integration-check/build-locked.sh /tmp/apple-find-env/build-locked.sh
COPY .github/actions/integration-check/requirements-ha.txt /tmp/apple-find-env/requirements-ha.txt
COPY .github/actions/integration-check/requirements.lock /tmp/apple-find-env/requirements.lock
COPY .github/actions/integration-check/environment.py /tmp/apple-find-env/environment.py
RUN pip install --no-cache-dir --require-hashes -r /tmp/apple-find-env/requirements.lock \
 && mkdir -p /opt/apple-find \
 && install -m 0644 /tmp/apple-find-env/environment.py /opt/apple-find/environment.py \
 && python -B /opt/apple-find/environment.py write-build-manifest \
      --out /opt/apple-find/build-manifest.json \
      --base-digest "${LOCKED_BASE_IMAGE_DIGEST}" \
      --target-platform linux/amd64 \
      --dockerfile /tmp/apple-find-env/Dockerfile \
      --build-script /tmp/apple-find-env/build-locked.sh \
      --environment-script /tmp/apple-find-env/environment.py \
      --requirements /tmp/apple-find-env/requirements.txt \
      --requirements-ha /tmp/apple-find-env/requirements-ha.txt \
      --requirements-lock /tmp/apple-find-env/requirements.lock \
 && python -B /opt/apple-find/environment.py verify-requirements \
      --requirements /tmp/apple-find-env/requirements.txt \
      --requirements-ha /tmp/apple-find-env/requirements-ha.txt \
      --lock-file /tmp/apple-find-env/requirements.lock \
 && rm -rf /tmp/apple-find-env
LABEL org.tellok.ha_apple_find.install_mode="locked" \
      org.tellok.ha_apple_find.base_digest="${LOCKED_BASE_IMAGE_DIGEST}" \
      org.tellok.ha_apple_find.target_platform="linux/amd64"
ENV PYTHONDONTWRITEBYTECODE=1 \
    APPLE_FIND_INSTALL_MODE=locked \
    APPLE_FIND_BASE_IMAGE_DIGEST="${LOCKED_BASE_IMAGE_DIGEST}" \
    APPLE_FIND_TARGET_PLATFORM=linux/amd64

FROM env-${INSTALL_MODE} AS final
