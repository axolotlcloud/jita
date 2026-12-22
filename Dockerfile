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
COPY deploy/ceph-actuator/validatingadmissionpolicy.yaml deploy/ceph-actuator/validatingadmissionpolicy.yaml
COPY deploy/ceph-actuator/scaffolding/validatingadmissionpolicy.yaml deploy/ceph-actuator/scaffolding/validatingadmissionpolicy.yaml
COPY deploy/ceph-actuator/cephclient/cephclient.yaml deploy/ceph-actuator/cephclient/cephclient.yaml
COPY internal/ internal/
COPY pkg/ pkg/

# Every server binary goes into the one image; list a new one here, and pick it
# with the container's command. jita-ceph-actuator has its own image below.
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/ \
        ./cmd/jita-controller \
        ./cmd/jita-web

FROM builder AS ceph-actuator-builder
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out-ceph/ \
        ./cmd/jita-ceph-actuator

# jita-ceph-actuator runs its observer on the Ceph v19.2.3 image's own Python
# and rados binding, the release Rook runs. Pinned by digest; bump it only
# together with a caps harness run against the new version.
FROM quay.io/ceph/ceph:v19.2.3@sha256:af0c5903e901e329adabe219dfc8d0c3efc1f05102a753902f33ee16c26b6cee AS ceph-actuator

COPY --from=ceph-actuator-builder /out-ceph/jita-ceph-actuator /usr/local/bin/jita-ceph-actuator

USER 65532:65532
ENTRYPOINT ["/usr/local/bin/jita-ceph-actuator"]

FROM gcr.io/distroless/static:nonroot

COPY --from=builder /out/ /

USER 65532:65532
ENTRYPOINT ["/jita-controller"]
