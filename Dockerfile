FROM python:3.12-alpine
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py store.py sso.py accounts.py ./
COPY static ./static
ENV PORT=8080 CONFIG_DIR=/app/config VM_STORAGE=/vms
VOLUME ["/app/config"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD wget -qO- http://127.0.0.1:8080/login >/dev/null || exit 1
CMD ["python", "-u", "app.py"]
