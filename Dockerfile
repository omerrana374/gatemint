# ── Stage 1: Build ────────────────────────────────────────────────────────────
FROM golang:1.25-alpine AS builder

WORKDIR /app

# Download dependencies first — cached layer if go.mod/go.sum unchanged
COPY go.mod go.sum ./
RUN go mod download

# Copy source and build a statically linked binary
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o auth-service ./cmd/server

# ── Stage 2: Run ──────────────────────────────────────────────────────────────
FROM alpine:3.21

# ca-certificates: needed for outbound HTTPS (AWS SES)
# tzdata: correct timestamps in logs
RUN apk --no-cache add ca-certificates tzdata

WORKDIR /app

# Copy binary from builder
COPY --from=builder /app/auth-service .

# Copy admin console static files
COPY web/ web/

# Copy RSA keys
COPY keys/ keys/

EXPOSE 8080

CMD ["./auth-service"]
