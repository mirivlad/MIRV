FROM node:22-alpine AS frontend
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY --from=frontend /web/dist/ ./cmd/mirv/webdist/
ARG VERSION=development
ARG COMMIT=unknown
ARG BUILT_AT=unknown
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.builtAt=${BUILT_AT}" -o /out/mirv ./cmd/mirv

FROM alpine:3.23
RUN apk add --no-cache ca-certificates && mkdir -p /var/lib/mirv/attachments /var/lib/mirv/vault-key && chmod 700 /var/lib/mirv/vault-key && chown -R 65532:65532 /var/lib/mirv
COPY --from=build /out/mirv /usr/local/bin/mirv
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/mirv"]
HEALTHCHECK --interval=15s --timeout=5s --start-period=15s CMD ["/usr/local/bin/mirv","healthcheck"]
