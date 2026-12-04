# Build the normal repository image first, then extend it for TokenRequest.
ARG AIRLOCK_IMAGE
FROM ${AIRLOCK_IMAGE}
USER 0
RUN apk add --no-cache kubectl jq
COPY deploy/mcp-servers/kubernetes/token-helper.sh /opt/airlock/bin/token-helper.sh
RUN chmod 0555 /opt/airlock/bin/token-helper.sh
USER 65532:65532
