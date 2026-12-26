FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
RUN pip install --no-cache-dir --disable-pip-version-check boto3==1.44.9
RUN useradd --uid 10001 --no-create-home verifier
USER 10001
COPY verify.py scan_public.py /
ENTRYPOINT ["python", "/verify.py"]
