FROM --platform=$BUILDPLATFORM golang:1.27 AS builder

ARG TARGETOS
ARG TARGETARCH

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY api/ api/
COPY cmd/ cmd/
COPY deploy/embed.go deploy/embed.go
COPY deploy/policy/validatingadmissionpolicy.yaml deploy/policy/validatingadmissionpolicy.yaml
COPY deploy/providers/talos/validatingadmissionpolicy.yaml deploy/providers/talos/validatingadmissionpolicy.yaml
COPY deploy/providers/talos/node-maintenance/validatingadmissionpolicy.yaml deploy/providers/talos/node-maintenance/validatingadmissionpolicy.yaml
COPY internal/ internal/
COPY pkg/ pkg/

# Every server binary goes into the one image; list a new one here, and pick it
# with the container's command.
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/ \
        ./cmd/jita-controller \
        ./cmd/jita-web

FROM gcr.io/distroless/static:nonroot

COPY --from=builder /out/ /

USER 65532:65532
ENTRYPOINT ["/jita-controller"]
