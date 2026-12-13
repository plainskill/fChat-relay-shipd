# fChat relay for shipd — multi-stage build, static binary, non-root.
# State lives in /data (shipd bind-mounts a persistent dir there);
# the entrypoint resolves the DB to /data/relay.db automatically.
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/fchat-relay .

FROM alpine:3.21
RUN adduser -D -u 10001 app \
 && mkdir -p /data \
 && chown app:app /data
COPY --from=build /out/fchat-relay /usr/local/bin/fchat-relay
USER app
WORKDIR /data
EXPOSE 8080
VOLUME ["/data"]
ENTRYPOINT ["/usr/local/bin/fchat-relay"]
