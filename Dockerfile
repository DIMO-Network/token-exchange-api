FROM --platform=$BUILDPLATFORM golang:1.27 AS build
# Runs on the build machine and cross-compiles for the target platform,
# so an arm64 image builds without emulation.
ARG TARGETOS
ARG TARGETARCH
ENV GOOS=$TARGETOS GOARCH=$TARGETARCH
WORKDIR /build
COPY . ./

RUN make tidy
RUN make build

FROM gcr.io/distroless/static-debian13:nonroot AS final

# The :nonroot base defaults to /home/nonroot (0700, uid 65532); the chart runs as
# uid 1000, which cannot enter it. Work from / like the previous base image did.
WORKDIR /
ARG APP_NAME

LABEL maintainer="DIMO <hello@dimo.zone>"

USER nonroot:nonroot

COPY --from=build --chown=nonroot:nonroot /build/bin/${APP_NAME} /app

EXPOSE 8080
EXPOSE 8888

ENTRYPOINT ["/app"]

