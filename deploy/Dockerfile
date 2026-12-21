FROM python:3.12-slim

RUN groupadd --gid 10001 edr && \
    useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin edr

WORKDIR /app
COPY --chown=root:edr agent_edr.py anchor_sinks.py audit_chain.py egress_client.py mcp_server.py policy_engine.py policy.json safe_exec.py verify_chain.py /app/
RUN mkdir -p /app/workspace /app/logs && \
    chown -R edr:edr /app/logs && \
    chmod -R a-w /app/*.py /app/policy.json

USER edr
EXPOSE 8090

ENTRYPOINT ["python3", "mcp_server.py"]
CMD ["--http", "--host", "0.0.0.0", "--port", "8090", "--state-file", "/app/logs/state.json", "--anchor-file", "/app/logs/anchor.json"]
