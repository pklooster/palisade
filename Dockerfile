FROM python:3.12-slim AS build

WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN pip install --no-cache-dir build && python -m build --wheel

FROM python:3.12-slim

LABEL org.opencontainers.image.title="palisade" \
      org.opencontainers.image.description="Open-source supply-chain & container security scanner" \
      org.opencontainers.image.source="https://github.com/palisade-sec/palisade" \
      org.opencontainers.image.licenses="Apache-2.0"

RUN groupadd -r palisade && useradd -r -g palisade -m -d /home/palisade palisade

COPY --from=build /build/dist/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl && rm /tmp/*.whl

USER palisade
WORKDIR /workspace
VOLUME ["/workspace", "/home/palisade/.palisade"]

ENTRYPOINT ["palisade"]
CMD ["--help"]
