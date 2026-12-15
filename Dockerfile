ARG BASE_IMAGE=python@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3
FROM ${BASE_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONNOUSERSITE=1
WORKDIR /app
COPY requirements-app.lock /app/requirements-app.lock
RUN python -m pip install --no-cache-dir --disable-pip-version-check -r requirements-app.lock
COPY phishkeen_contracts /app/phishkeen_contracts
COPY phishkeen_input /app/phishkeen_input
COPY phishkeen_parser /app/phishkeen_parser
COPY phishkeen_analysis /app/phishkeen_analysis
COPY phishkeen_app /app/phishkeen_app
COPY phishkeen_runtime /app/phishkeen_runtime
COPY docs/contracts/v1/*.json /app/docs/contracts/v1/
USER 10001:20002
CMD ["python", "-B", "-m", "phishkeen_app"]
