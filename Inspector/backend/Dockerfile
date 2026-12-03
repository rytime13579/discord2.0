FROM python:3.13-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY Inspector/backend/requirements.txt /tmp/inspector-requirements.txt
RUN python -m pip install --no-cache-dir -r /tmp/inspector-requirements.txt
COPY Inspector/backend/*.py Inspector/backend/
COPY Security/ Security/
COPY Server/__init__.py Server/__init__.py
COPY Server/schemas/ Server/schemas/
COPY demo_config.py .
RUN chmod -R a+rX /app
USER 10001:10001
EXPOSE 8766
CMD ["python", "-m", "Inspector.backend"]
