# Image sello/fixtures:<hash>; the build context is the extracted bundle root.
FROM golang:1.27.4-alpine3.23 AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY cmd/fixtures cmd/fixtures
COPY internal/fixtures internal/fixtures
RUN CGO_ENABLED=0 go build -o /fixtures ./cmd/fixtures

FROM alpine:3
COPY --from=build /fixtures /usr/local/bin/fixtures
COPY deploy/keys/idp-oidc.key deploy/keys/idp-oidc-tls.crt deploy/keys/idp-oidc-tls.key deploy/keys/idp-saml.key deploy/keys/idp-saml.crt deploy/keys/saml-sp.crt /keys/
CMD ["fixtures"]
