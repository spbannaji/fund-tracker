FROM python:3.12-slim
WORKDIR /app
COPY fund_tracker.py .
ENV DATA_DIR=/data PYTHONUNBUFFERED=1
CMD ["python","fund_tracker.py"]
