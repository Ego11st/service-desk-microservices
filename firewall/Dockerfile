FROM alpine:3.22
RUN apk add --no-cache iptables busybox-extras
COPY rules.sh /rules.sh
ENTRYPOINT ["sh", "/rules.sh"]
