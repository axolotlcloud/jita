// docker/metadata-action fills this target with tags and labels in CI.
target "docker-metadata-action" {}

target "default" {
  inherits   = ["docker-metadata-action"]
  context    = "."
  dockerfile = "Dockerfile"
  platforms  = ["linux/amd64", "linux/arm64"]
}
