# The image of the linkchain server (docs/design.md section 13). Build it
# from the root of the repository:
#   docker build -t linkchain .
# The build stage compiles a static binary; the run stage has only the
# binary, on distroless as the user nonroot (65532).

FROM golang:1.27-bookworm AS build
WORKDIR /src
# The module files first: the download layer stays while the code changes.
COPY go.mod go.sum ./
RUN go mod download
# Each local package that cmd/linkchain imports, at its module path: api/,
# and internal/ (internal/store embeds internal/store/migrations).
COPY api/ api/
COPY cmd/ cmd/
COPY internal/ internal/
ENV CGO_ENABLED=0
RUN go build -trimpath -ldflags="-s -w" -o /out/linkchain ./cmd/linkchain

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/linkchain /linkchain
# The numeric UID and GID of nonroot, so that runAsNonRoot can verify the
# user.
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/linkchain"]
