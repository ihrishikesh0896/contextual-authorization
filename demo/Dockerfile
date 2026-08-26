# agent-authz demo sandbox.
#
# A clean Ubuntu box with Python (the engine), the repo, and Claude Code — so the
# hook installs into a PRISTINE ~/.claude, never your real one. The scripted
# spine (demo/steps.py) needs only Python; Node + Claude Code are here for the
# optional live-agent shot.
#
# Build from the REPO ROOT (agent-authz/), not from demo/:
#     docker build -f demo/Dockerfile -t agent-authz-demo .
#
# Run (scripted demo needs no key):
#     docker run --rm -it -p 8787:8787 agent-authz-demo
#
# Run with a live Claude Code agent:
#     docker run --rm -it -p 8787:8787 -e ANTHROPIC_API_KEY=sk-ant-... agent-authz-demo

FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONUNBUFFERED=1

# python3-yaml gives us PyYAML without pip (Ubuntu 24.04 is PEP-668 managed).
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-yaml git curl ca-certificates gnupg \
    && curl -fsSL https://deb.nodesource.com/setup_20.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && npm install -g @anthropic-ai/claude-code \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# Non-root user so ~/.claude and ~/.agent-authz are a realistic clean home.
RUN useradd -ms /bin/bash demo
USER demo
WORKDIR /home/demo/agent-authz

# Copy the repo in (see .dockerignore for what's excluded).
COPY --chown=demo:demo . /home/demo/agent-authz

EXPOSE 8787

# A short welcome so the recording has a clear starting point.
RUN printf '%s\n' \
    'cat <<EOF' \
    '=========================================================' \
    ' agent-authz demo sandbox' \
    '' \
    ' scripted walkthrough (no model needed):' \
    '   python3 demo/steps.py --pause' \
    '' \
    ' the web UI (open http://localhost:8787 on your host):' \
    '   python3 -m webapp.server --port 8787' \
    '' \
    ' install the hook into this clean ~/.claude:' \
    '   python3 -m hook.install            # dry-run' \
    '   python3 -m hook.install --enforce  # armed' \
    '' \
    ' replay the demo corpus against a candidate policy:' \
    '   AGENT_AUTHZ_AUDIT=demo/audit.jsonl \\' \
    '     python3 -m hook.report --against demo/tweaked-policy.yaml' \
    '=========================================================' \
    'EOF' >> /home/demo/.bashrc

CMD ["/bin/bash"]
