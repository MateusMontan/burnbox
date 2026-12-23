# Imagem mínima do servidor (burnboxd). Só o servidor: ele não contém a
# criptografia dos segredos (ver internal/archtest).
#
#   docker build -t burnbox .
#   docker run --rm -p 127.0.0.1:8080:8080 -v burnbox-data:/data burnbox
#
# ATENÇÃO: o servidor fala HTTP puro aqui. Em produção ponha um proxy com TLS 1.3
# na frente (ou defina BURNBOX_TLS_CERT/BURNBOX_TLS_KEY).

FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go run ./tools/buildweb \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/burnboxd ./cmd/burnboxd \
 && mkdir /data-dir

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/burnboxd /burnboxd
# Diretório do banco, pertencente ao usuário sem privilégios (uid 65532).
COPY --from=build --chown=65532:65532 /data-dir /data
ENV BURNBOX_ADDR=:8080 \
    BURNBOX_DB=/data/burnbox.db
VOLUME ["/data"]
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/burnboxd"]
