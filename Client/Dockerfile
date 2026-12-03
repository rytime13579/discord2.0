FROM debian:trixie-slim

ARG CLIENT_UID=1000
ARG CLIENT_GID=1000
ENV PATH="/opt/client-venv/bin:$PATH" \
    HOME=/home/chat \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates fonts-dejavu-core python3-tk python3-venv \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m venv /opt/client-venv \
    && install -d -m 0750 -o "$CLIENT_UID" -g "$CLIENT_GID" /data /home/chat

WORKDIR /app
COPY Client/requirements.txt /tmp/client-requirements.txt
RUN python -m pip install --no-cache-dir -r /tmp/client-requirements.txt \
    && python -c "import tkinter"
COPY Client/ Client/
COPY Inspector/backend/__init__.py Inspector/backend/capture.py Inspector/backend/
COPY Security/ Security/
COPY demo_config.py .

USER ${CLIENT_UID}:${CLIENT_GID}
CMD ["python", "-m", "Client.client_runner"]
