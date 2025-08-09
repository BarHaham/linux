FROM debian:stable-slim

RUN apt-get update && apt-get install -y gcc libc6-dev && rm -rf /var/lib/apt/lists/*

WORKDIR /root

COPY mta-utils-dev-x86_64.deb /tmp/mta-utils.deb
RUN dpkg -i /tmp/mta-utils.deb || (apt-get update && apt-get -y -f install) \
    && rm -f /tmp/mta-utils.deb

COPY decrypter/decrypters.c .
COPY common/common.c common/common.h ./

RUN mkdir -p /var/log && chmod 777 /var/log

RUN gcc decrypters.c common.c -o decrypter -lmta_rand -lmta_crypt

CMD ["/root/decrypter"]
