FROM python:3.12-slim
WORKDIR /app
COPY cti ./cti
COPY data ./data
RUN mkdir /app/output && chown -R 65532:65532 /app/output
USER 65532:65532
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
EXPOSE 8080
CMD ["python", "-m", "cti", "serve", "--host", "0.0.0.0", "--out", "/app/output"]
