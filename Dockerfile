FROM golang:1.27.5-alpine3.25 AS build
RUN apk --no-cache add git
WORKDIR /go/src/github.com/owasp-amass/amass
COPY . .
# The version amass reports: the tag being released, or the commit when empty.
ARG VERSION
RUN CGO_ENABLED=0 go install -v \
    -ldflags "-X github.com/owasp-amass/amass/v5/internal/afmt.version=$VERSION" ./...

FROM alpine:3.25
RUN apk --no-cache add bash ca-certificates
RUN apk --no-cache --update upgrade
COPY --from=build /go/bin/amass /bin/amass
COPY --from=build /go/bin/amass-mcp /bin/amass-mcp
COPY --from=build /go/bin/oam_enum /bin/enum
COPY --from=build /go/bin/amass_engine /bin/engine
COPY --from=build /go/bin/ae_isready /bin/ae_isready
COPY --from=build /go/bin/oam_assoc /bin/assoc
ENV HOME=/
RUN addgroup user \
    && adduser user -D -G user \
    && mkdir /.config \
    && chown user:user /.config \
    && mkdir /.config/amass \
    && chown user:user /.config/amass \
    && mkdir /data \
    && chown user:user /data
USER user
WORKDIR /data
STOPSIGNAL SIGINT
ENTRYPOINT ["/bin/amass"]