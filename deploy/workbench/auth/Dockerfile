# Build from Authelia 4.39.28 at 8da42b2348b0351c6284a2940a9c5eec3d4cd3fd.
# Keep the upstream web lock and base. Patch the vulnerable Go runtime,
# x/net replacement and compression library before publishing the login service.
FROM node:26-alpine@sha256:ef24c5053d50fdc3e4e56eb4e7ddb7861874ab0fdc797046ba897581deb8e868 AS ui
WORKDIR /src/web
COPY web/ ./
RUN npm install -g --ignore-scripts pnpm@12.29.0 && pnpm install --frozen-lockfile --ignore-scripts && pnpm build

FROM golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65 AS backend
WORKDIR /src
ENV GOTOOLCHAIN=local GOMAXPROCS=3
COPY go.mod go.sum ./
RUN go mod edit -replace=golang.org/x/net=golang.org/x/net@v0.64.0 -require=golang.org/x/net@v0.64.0 -require=github.com/klauspost/compress@v1.20.2 && go mod download && go mod verify
COPY cmd/ cmd/
COPY internal/ internal/
COPY --from=ui /src/internal/server/public_html/ internal/server/public_html/
COPY api/ internal/server/public_html/api/
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=1 CGO_CPPFLAGS="-D_FORTIFY_SOURCE=2 -fstack-protector-strong" CGO_LDFLAGS="-Wl,-z,relro,-z,now" \
    go build -mod=mod -trimpath -buildmode=pie -ldflags "-linkmode=external -s -w -X github.com/authelia/authelia/v4/internal/utils.BuildTag=v4.39.28 -X github.com/authelia/authelia/v4/internal/utils.BuildExtra=sbx.1" -o /authelia ./cmd/authelia && go mod verify

FROM authelia/authelia:4.39.28@sha256:a9931f4443882fcc43bc368bffd40b51ff1867045d46c8dc2e87fb2b03a32178
COPY --from=backend --chmod=0555 /authelia /app/authelia
