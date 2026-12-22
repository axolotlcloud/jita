// docker/metadata-action fills this target with tags and labels in CI.
target "docker-metadata-action" {}

target "default" {
  inherits   = ["docker-metadata-action"]
  context    = "."
  dockerfile = "Dockerfile"
  platforms  = ["linux/amd64", "linux/arm64"]
}

// jita-ceph-actuator's image: the Ceph v19.2.3 base plus the actuator binary.
target "ceph-actuator" {
  inherits   = ["docker-metadata-action"]
  context    = "."
  dockerfile = "Dockerfile"
  target     = "ceph-actuator"
  platforms  = ["linux/amd64", "linux/arm64"]
}
