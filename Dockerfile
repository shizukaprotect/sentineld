# sentineld in a container. Nothing is installed or downloaded beyond the base image.
#
#   docker build -t sentineld .
#   docker run --rm --init -v "$PWD:/logs:ro" sentineld logs /logs/access.log
FROM python:3.13-slim

COPY LICENSE /opt/sentineld/
COPY sentineld /opt/sentineld/sentineld/

# A mounted folder may hold a json.py of its own: PYTHONSAFEPATH keeps the current folder off the import path.
ENV PYTHONPATH=/opt/sentineld PYTHONSAFEPATH=1 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

# Compiled here, since nothing can be written later; readable whatever the umask of the checkout was.
RUN ["python", "-m", "compileall", "-q", "/opt/sentineld"]
RUN ["chmod", "-R", "a+rX", "/opt/sentineld"]

USER 10001:10001
WORKDIR /logs
# Python stops at SIGINT, but as the first process of a container it would not at SIGTERM.
STOPSIGNAL SIGINT
ENTRYPOINT ["python", "-m", "sentineld.cli"]
CMD ["--help"]
