FROM alpine:3.23
RUN apk add --no-cache nodejs npm python3 py3-pip py3-setuptools py3-wheel py3-hatchling py3-flit-core py3-poetry-core bash strace
RUN adduser -D -u 1000 dev
COPY sandbox.sh /sandbox.sh
