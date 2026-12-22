FROM golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65 AS build
WORKDIR /src
ENV GOTOOLCHAIN=local CGO_ENABLED=0 GOPROXY=off
COPY go.mod *.go ./
RUN --network=none go test -count=1 ./... && go build -buildvcs=false -trimpath -ldflags="-s -w" -o /edge .

FROM scratch
COPY --from=build /edge /edge
USER 65532:65532
ENTRYPOINT ["/edge"]
