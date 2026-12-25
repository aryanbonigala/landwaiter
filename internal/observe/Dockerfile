FROM alpine:3.23
RUN apk add --no-cache nodejs npm python3 py3-pip py3-setuptools py3-wheel py3-hatchling py3-flit-core py3-poetry-core py3-requests \
      bash curl openssl iproute2 strace build-base nodejs-dev python3-dev
RUN adduser -D -u 1000 dev
# A certificate authority that exists only in this image and is trusted only by
# what runs in it, so that the sandbox can read what an artifact tries to send.
RUN mkdir -m 700 /ca && cd /ca \
 && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=sandbox-ca -keyout ca.key -out ca.pem \
 && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=sandbox -keyout leaf.key -out leaf.pem \
 && cp ca.pem /etc/ssl/sandbox-ca.pem && chmod 644 /etc/ssl/sandbox-ca.pem && cat ca.pem >> /etc/ssl/certs/ca-certificates.crt
COPY sandbox.sh sinkhole.py deps.py /
