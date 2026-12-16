FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    make \
    python3 \
    python3-pytest \
    libasan8 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
COPY . /workspace

RUN make -C /workspace/target clean && make -C /workspace/target

CMD ["pytest", "-v"]