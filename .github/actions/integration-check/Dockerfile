FROM python:3.14-slim
WORKDIR /workspace
COPY requirements.txt .github/actions/integration-check/requirements-ha.txt /tmp/
RUN pip install --no-cache-dir -r /tmp/requirements.txt -r /tmp/requirements-ha.txt requests unicorn rich
ENV PYTHONDONTWRITEBYTECODE=1
