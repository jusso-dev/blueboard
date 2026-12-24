# The board's Function App for the local demo, built from the repo.
# Built from the repo root: docker compose -f docker-compose.demo.yml build api
#
# Runtime: Azure Functions Core Tools (`func start`) on the ASP.NET Core 10 image, running the published app. Why Core
# Tools and not a Functions host image: on the published host images we tested (4.1039 to 4.1055, 19-11-2026) the MCP
# extension's webhook either needs a host key (401) or fails during initialize with no error (500) when run outside
# App Service. Core Tools' host serves MCP correctly, matches local development (`func start`), and is what the demo
# needs; Azure runs the normal Flex Consumption host.
#
# Every stage runs natively on amd64 and arm64 (Apple silicon). Don't pin linux/amd64 here: under QEMU both MSBuild and
# the Functions host crash with a memory access error.
ARG CORE_TOOLS_VERSION=4.17.0
ARG CORE_TOOLS_SHA256_AMD64=39a83314502804bcfb70b5a9f280ae9a1afe7fe6a6c33386a05087a2c424ecd3
ARG CORE_TOOLS_SHA256_ARM64=5cac628fc65beabf8bce9119183bccb0aa5808294f596a9b7cbc839e2e68bfe6

FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY global.json ./
COPY api/Directory.Build.props api/
COPY api/Blueboard.Contracts/ api/Blueboard.Contracts/
COPY api/Blueboard.Api/ api/Blueboard.Api/
COPY api/Blueboard.Tools/ api/Blueboard.Tools/
COPY db/ db/
# Bundled response playbooks: the csproj links ../../playbooks/*.md into the publish output.
COPY playbooks/ playbooks/
RUN rm -f api/Blueboard.Api/local.settings.json \
 && dotnet publish api/Blueboard.Api -c Release -o /out/api \
 && dotnet publish api/Blueboard.Tools -c Release -o /out/tools

FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:10.0 AS coretools
ARG TARGETARCH
ARG CORE_TOOLS_VERSION
ARG CORE_TOOLS_SHA256_AMD64
ARG CORE_TOOLS_SHA256_ARM64
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) arch=x64; sha="$CORE_TOOLS_SHA256_AMD64" ;; \
      arm64) arch=arm64; sha="$CORE_TOOLS_SHA256_ARM64" ;; \
      *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    apt-get update; apt-get install -y --no-install-recommends unzip; rm -rf /var/lib/apt/lists/*; \
    curl -fsSL -o /tmp/ct.zip "https://github.com/Azure/azure-functions-core-tools/releases/download/${CORE_TOOLS_VERSION}/Azure.Functions.Cli.linux-${arch}.${CORE_TOOLS_VERSION}.zip"; \
    echo "${sha}  /tmp/ct.zip" | sha256sum -c -; \
    mkdir /opt/func; unzip -q /tmp/ct.zip -d /opt/func; chmod +x /opt/func/func; rm /tmp/ct.zip

FROM mcr.microsoft.com/dotnet/aspnet:10.0
# curl: the compose health check.
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*
ENV FUNCTIONS_WORKER_RUNTIME=dotnet-isolated \
    FUNCTIONS_CORE_TOOLS_TELEMETRY_OPTOUT=1 \
    DOTNET_CLI_TELEMETRY_OPTOUT=1
# Timer schedules the Functions host needs (Jobs/Timers.cs). Often: a container isn't billed per run.
ENV AGENT_WAKEUP_SCHEDULE="*/2 * * * * *" \
    NOTIFY_SCHEDULE="*/15 * * * * *"
COPY --from=coretools /opt/func /opt/func
COPY --from=build /out/api /home/site/wwwroot
# The operator CLI (migrate, seed-dev): docker compose -f docker-compose.demo.yml exec api blueboard migrate
COPY --from=build /out/tools /opt/blueboard-tools
RUN printf '#!/bin/sh\nexec dotnet /opt/blueboard-tools/blueboard.dll "$@"\n' > /usr/local/bin/blueboard && chmod +x /usr/local/bin/blueboard
COPY policy.example.json /home/site/policy.json
WORKDIR /home/site/wwwroot
EXPOSE 80
# Settings come from the environment (docker-compose.demo.yml); Core Tools reads them like app settings.
# --address: Core Tools binds to loopback by default (4.13+), which nothing outside the container can reach; compose
# publishes the port on the host's 127.0.0.1 only.
# CORS: the web origin allowed to call the API (Core Tools takes it as a flag, not an app setting).
ENV CORS_ORIGIN=http://localhost:3417
ENTRYPOINT ["sh", "-c", "exec /opt/func/func start --address 0.0.0.0 --port 80 --no-build --dotnet-isolated --cors \"$CORS_ORIGIN\""]
