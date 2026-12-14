FROM golang:1.27 AS build
WORKDIR /build
COPY . ./

RUN make tidy
RUN make build

FROM gcr.io/distroless/static-debian13:nonroot AS final
ARG APP_NAME

LABEL maintainer="DIMO <hello@dimo.zone>"

USER nonroot:nonroot

COPY --from=build --chown=nonroot:nonroot /build/bin/${APP_NAME} /app

EXPOSE 8080
EXPOSE 8888

ENTRYPOINT ["/app"]

