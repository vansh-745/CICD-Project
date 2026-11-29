# Alpine keeps the deployable workload small and its OS package set minimal, so the live
# Trivy scan reflects real findings instead of hundreds of unfixed Debian base-image CVEs.
FROM python:3.13-alpine
WORKDIR /app
COPY __main__.py /app/app.py
USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=2s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=2)"]
CMD ["python", "-B", "/app/app.py", "--host", "0.0.0.0"]
