FROM --platform=$BUILDPLATFORM golang:1.27 AS builder

ARG TARGETOS
ARG TARGETARCH

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY api/ api/
COPY cmd/ cmd/
COPY internal/ internal/
COPY pkg/ pkg/

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/ ./cmd/jita-controller ./cmd/jita-web

FROM gcr.io/distroless/static:nonroot

COPY --from=builder /out/jita-controller /jita-controller
COPY --from=builder /out/jita-web /jita-web

USER 65532:65532
ENTRYPOINT ["/jita-controller"]
