FROM ubuntu:26.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    cmake \
    git \
    python3 \
    python3-pip \
    python3-venv \
    xxd \
    zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /boasan
COPY . /boasan

RUN python3 -m venv /opt/boasan-venv \
    && /opt/boasan-venv/bin/pip install --upgrade pip \
    && /opt/boasan-venv/bin/pip install -r requirements-lock.txt \
    && /opt/boasan-venv/bin/pip install -e .

ENV PATH="/opt/boasan-venv/bin:${PATH}"

CMD ["python3", "-m", "pytest", "tests/unit", "-q"]
