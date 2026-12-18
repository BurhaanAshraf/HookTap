FROM golang:1.27.5-alpine AS builder

WORKDIR /src

COPY services/server/go.mod services/server/go.sum* ./services/server/
WORKDIR /src/services/server
RUN go mod download

COPY services/server ./
RUN CGO_ENABLED=0 GOOS=linux go build -o /out/hooktap-server ./cmd/server

FROM alpine:3.21

RUN apk add --no-cache ca-certificates wget

WORKDIR /app
COPY --from=builder /out/hooktap-server /app/hooktap-server
COPY migrations /app/migrations

EXPOSE 8080

ENTRYPOINT ["/app/hooktap-server"]
