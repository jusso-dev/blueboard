# .NET 11 NativeAOT build for the multi-agent SOC team runner.
# Produces a single stripped native binary (~15-20 MB) on Alpine runtime-deps-extra
# (includes tzdata for Australia/Sydney + ICU + CA certs; zero JIT, zero SDK bloat).
FROM mcr.microsoft.com/dotnet/sdk:11.0-alpine-aot AS build
ARG TARGETARCH
WORKDIR /src
COPY agents/Blueboard.SocTeam/ agents/Blueboard.SocTeam/
RUN RID="linux-musl-${TARGETARCH:-x64}" \
 && if [ "$RID" = "linux-musl-amd64" ]; then RID="linux-musl-x64"; fi \
 && dotnet publish agents/Blueboard.SocTeam/Blueboard.SocTeam.csproj \
      -c Release -r "$RID" -o /out

FROM mcr.microsoft.com/dotnet/runtime-deps:11.0-alpine-extra
WORKDIR /app
COPY --from=build /out/blueboard-soc-team /app/blueboard-soc-team
USER $APP_UID
ENTRYPOINT ["/app/blueboard-soc-team"]
