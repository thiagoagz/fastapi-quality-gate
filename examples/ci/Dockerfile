# Minimal image to run the gate in any CI system that can run containers.
FROM python:3.13-slim
RUN useradd --create-home --uid 10001 fqg
USER fqg
WORKDIR /work
RUN python -m pip install --no-cache-dir --user fastapi-quality-gate
ENV PATH="/home/fqg/.local/bin:${PATH}"
ENTRYPOINT ["fqg"]
CMD ["--help"]
# docker run --rm -v "$PWD:/work:ro" fqg check --openapi openapi.json
