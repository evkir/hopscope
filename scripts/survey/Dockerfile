FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1
RUN pip install "google-adk[db,gcp,agent-identity]>=2.17,<3" "openai-agents[voice]>=0.30,<1" litellm mcp && useradd --uid 10001 --no-create-home survey
COPY pyproject.toml README.md LICENSE /src/
COPY src /src/src
RUN pip install /src
USER 10001
