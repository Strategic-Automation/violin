FROM kalilinux/kali-rolling:latest

# Install Python 3, build dependencies, and pentest tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    python3-venv \
    python3-pip \
    git \
    curl \
    ca-certificates \
    tini \
    dnsutils \
    whois \
    jq \
    nmap \
    gobuster \
    sqlmap \
    nikto \
    hydra \
    ffuf \
    whatweb \
    wafw00f \
    exploitdb \
    nuclei \
    httpx-toolkit \
    dnsx \
    subfinder \
    wordlists \
    dirb \
    ripgrep \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sf /usr/bin/python3 /usr/bin/python

# The small wordlists and DIRB packages provide candidate lists for discovery;
# the much larger SecLists archive is optional, not baked into the benchmark
# image. Playbooks must check which paths actually exist before use (#222).
#
# Kali ships ProjectDiscovery httpx as `httpx-toolkit` to avoid colliding with
# the PyPI `httpx` client. That console script lands in /opt/hermes/bin, which
# precedes /usr/bin on PATH, so a bare `httpx` silently resolved to the wrong
# tool. Expose the security tool under the name the playbooks use; the Python
# client stays reachable as `python -m httpx`.
RUN mkdir -p /root/.local/bin \
    && ln -sf /usr/bin/httpx-toolkit /root/.local/bin/httpx \
    && ln -sf /usr/bin/httpx-toolkit /usr/local/bin/httpx

# ripgrep backs Hermes' `search_files` tool (bounded broad search) and is in the
# guard's read-only command allowlist, so it is provisioned as tooling rather
# than pulled in as a browser dependency.

# No browser runtime is provisioned here. The previous attempt added nodejs/npm
# plus a global `agent-browser` install (npm was unpinned, and the download grew
# the image from 2.56GB to 4.78GB) for a browser whose redirect/subresource
# scope is not yet enforced (#57) and which was never benchmarked. Do not
# assume browser tools are absent merely because the CLI is missing: verify
# runtime registration separately. Revisit provisioning only after #57 lands
# and the cost and tool exposure are measured.


# Install uv and pinned Hermes v1.0.7 into a Python 3.14 environment.
# Hermes v1.0.7 declares requires-python >=3.11,<3.15 and gates its core
# dependencies on python_version >= '3.14'; keep the CLI runtime on 3.14.
RUN curl -LsSf https://astral.sh/uv/install.sh | sh \
    && ln -sf /root/.local/bin/uv /usr/local/bin/uv \
    && ln -sf /root/.local/bin/uvx /usr/local/bin/uvx
ENV PATH="/root/.local/bin:/root/.cargo/bin:/opt/hermes/bin:${PATH}"
ENV HOME="/root"
ARG HERMES_TAG=v1.0.7
ARG HERMES_COMMIT=364f6582025d4c9c85690e1030924699f175b02d
COPY plugins/violin_guard/plugin.yaml /tmp/violin_guard_plugin.yaml
RUN git clone --depth 1 --branch "$HERMES_TAG" https://github.com/NousResearch/hermes-agent.git /opt/hermes-agent \
    && test "$(git -C /opt/hermes-agent rev-parse HEAD)" = "$HERMES_COMMIT" \
    && UV_PROJECT_ENVIRONMENT=/opt/hermes uv sync --project /opt/hermes-agent --frozen --no-dev --extra ddgs --python 3.14 \
    && /opt/hermes/bin/python -c 'from pathlib import Path; p = Path("/opt/hermes-agent/agent/redact_headers.py"); s = p.read_text(encoding="utf-8"); old = "rf\"((?:Proxy-)?Authorization:\\s*)(?!\\\\s[*+?])(`?[A-Za-z][\\w.+-]*\\s+)?(?!{_AUTH_SCHEME_WORD})([^\\s\\\"'"'"']+)\""; new = "rf\"((?:(?m:^)[ \\t]*(?:Proxy-)?Authorization:[ \\t]+(?!\\\\s[*+?])(`?(?:bearer|basic|bot|token|digest|negotiate|ntlm|oauth)[ \\t]+)?)|(?:(?:Proxy-)?Authorization:[ \\t]+(?!\\\\s[*+?])`?(?:bearer|basic|bot|token|digest|negotiate|ntlm|oauth)[ \\t]+))(?!{_AUTH_SCHEME_WORD})(?!(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)(?=[ \\t]+/))([^\\s\\\"'"'"']+)\""; assert old in s, "unexpected redact_headers.py"; p.write_text(s.replace(old, new, 1), encoding="utf-8")' \
    && uv pip freeze --python /opt/hermes/bin/python | grep -Ev '^-e | @ file://' > /tmp/hermes_constraints.txt \
    && /opt/hermes/bin/python -c "from ruamel.yaml import YAML; data = YAML(typ='safe').load(open('/tmp/violin_guard_plugin.yaml', encoding='utf-8')); print('\n'.join(data['python_dependencies']))" > /tmp/violin_guard_reqs.txt \
    && uv pip install --python /opt/hermes/bin/python --no-upgrade -c /tmp/hermes_constraints.txt -r /tmp/violin_guard_reqs.txt \
    && rm -f /tmp/violin_guard_plugin.yaml /tmp/violin_guard_reqs.txt /tmp/hermes_constraints.txt



# Set up working directory
WORKDIR /violin

# Copy pyproject.toml and lock files first for efficient caching
COPY pyproject.toml uv.lock /violin/

# Copy only the runtime surface (whitelist). Dev-only paths (tests/, docs/,
# .github/, AGENTS.md, .kilo/, .codex/) are never built into the image.
COPY distribution.yaml config.yaml SOUL.md .hermes.md /violin/
COPY README.md LICENSE CHANGELOG.md CONTRIBUTING.md SECURITY.md /violin/
COPY plugins /violin/plugins/
COPY skills /violin/skills/
COPY scripts /violin/scripts/
COPY assets /violin/assets/
COPY benchmark/run.py benchmark/runtime.py benchmark/engagement.py /violin/benchmark/
COPY benchmark/photoview/__init__.py benchmark/photoview/run.py benchmark/photoview/usage.py /violin/benchmark/photoview/
COPY benchmark/targets/duck-store/scope.yaml benchmark/targets/duck-store/engage.md /violin/benchmark/targets/duck-store/

# The image has no tests/ tree (whitelist above), and pytest options live in
# repo-root pytest.ini (never copied here), so Hermes will not inject
# "Verify: pytest" into assessment sessions. Fail the build if tool.pytest ever
# re-enters the distributed pyproject.toml.
RUN ! grep -q 'tool\.pytest' /violin/pyproject.toml

# Install the violin profile into Hermes per official distribution.yaml spec
# The plugin dependency admission cycle (disable then enable) drops
# violin_guard from platform_toolsets.cli, so the toolset must be re-enabled
# explicitly or CLI sessions expose no violin_* tools.
RUN hermes profile install /violin --name violin -y \
    && hermes -p violin plugins disable violin_guard \
    && hermes -p violin plugins enable violin_guard --no-allow-tool-override \
    && hermes -p violin tools enable violin_guard \
    && hermes -p violin plugins doctor /root/.hermes/profiles/violin/plugins/violin_guard --ci

# Create home profile link so script paths resolve consistently under Hermes profile execution
RUN mkdir -p /root/.hermes/profiles/violin/home \
    && ln -sf /root/.hermes /root/.hermes/profiles/violin/home/.hermes

# Sync runtime dependencies only. Dev deps (pytest, ruff) are excluded so the
# agent image carries no test framework and no test suite — a pentest agent
# has no verify loop to run at closeout.
RUN uv sync --no-dev

# Ensure host engagements folder can be mounted
VOLUME ["/violin/engagements"]

# Reap orphaned subprocesses created by benchmark and guard executions.
ENTRYPOINT ["/usr/bin/tini", "--"]

# Default entrypoint
CMD ["uv", "run", "--no-dev", "python", "-m", "benchmark.run"]
