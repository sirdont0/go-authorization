FROM golang@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS gosu-build
ENV GOTOOLCHAIN=local CGO_ENABLED=0 GOSUMDB=sum.golang.org GOPROXY=https://proxy.golang.org
RUN set -eux; \
    version=v0.0.0-20261025094355-29b939aa5bd4; \
    go mod download -json "github.com/tianon/gosu@$version" > /tmp/gosu-module.json; \
    grep -F '"Sum": "h1:1SHWv8GcArm5ipwzlVf6Xp4e9mAvzBVlfrkxJTCh4jc="' /tmp/gosu-module.json; \
    grep -F '"GoModSum": "h1:qhSq4lQUHixsrEUdDELVut2bDulrl360vkDJwY9iaSM="' /tmp/gosu-module.json; \
    cd "$(go env GOMODCACHE)/github.com/tianon/gosu@$version"; \
    go mod download; go mod verify; \
    mkdir -p /out/licenses; \
    GOBIN=/out go install -trimpath -ldflags '-s -w' "github.com/tianon/gosu@$version"; \
    go mod verify; \
    cp LICENSE /out/licenses/gosu-LICENSE; \
    cp "$(go env GOMODCACHE)/github.com/moby/sys/user@v0.4.1/LICENSE" /out/licenses/moby-sys-user-LICENSE; \
    cp "$(go env GOMODCACHE)/golang.org/x/sys@v0.1.0/LICENSE" /out/licenses/golang-x-sys-LICENSE; \
    cp /usr/local/go/LICENSE /out/licenses/go-LICENSE; \
    go version -m /out/gosu > /out/gosu.buildinfo; \
    grep -F "$version" /out/gosu.buildinfo; \
    /out/gosu --version

FROM postgres@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5
ARG AUTHZ_POSTGRES_BUILD_ID
LABEL org.authz.postgres.build-id="$AUTHZ_POSTGRES_BUILD_ID"
RUN apk add --no-cache busybox=1.38.0-r13 busybox-binsh=1.38.0-r13 ssl_client=1.38.0-r13
COPY --from=gosu-build --chmod=0755 /out/gosu /usr/local/bin/gosu
COPY --from=gosu-build /out/licenses/ /usr/local/share/licenses/authz-gosu/
COPY --from=gosu-build /out/gosu.buildinfo /usr/local/share/authz-gosu.buildinfo
RUN gosu --version && test "$(gosu postgres id -u)" = "$(id -u postgres)" && test "$(gosu postgres id -g)" = "$(id -g postgres)"
USER postgres
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=6 CMD ["pg_isready", "-U", "postgres", "-d", "postgres"]
