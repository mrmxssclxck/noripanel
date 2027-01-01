# syntax=docker/dockerfile:1

# Release builder: produces static nori binaries for amd64 and arm64.
FROM node:24-bookworm-slim AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM golang:1.26-bookworm AS build
ARG VERSION=dev
ARG REPO=mrmxssclxck/noripanel
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/web/dist ./web/dist
RUN mkdir -p /out \
    && for arch in amd64 arm64; do \
         echo "Building nori-linux-$arch ($VERSION)"; \
         CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath \
           -ldflags "-s -w -X main.UpdateRepo=${REPO} -X nori/internal/config.Version=${VERSION}" \
           -o "/out/nori-linux-$arch" ./cmd/nori; \
       done

# Export stage: `docker build --target export --output type=local,dest=dist .`
FROM scratch AS export
COPY --from=build /out /
