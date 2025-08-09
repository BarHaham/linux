.PHONY: all clean build images

CC = gcc
CFLAGS =
LDFLAGS = -lmta_rand -lmta_crypt

all: clean build images

build: encrypter decrypter

encrypter: encrypter.c common.c common.h
	$(CC) encrypter.c common.c -o encrypter $(LDFLAGS)

decrypter: decrypters.c common.c common.h
	$(CC) decrypters.c common.c -o decrypter $(LDFLAGS)

images:
	docker build -t mta_crypt_encrypter -f encrypter/Dockerfile .
	docker build -t mta_crypt_decrypter -f decrypter/Dockerfile .

clean:
	-@docker rm -f $$(docker ps -aq) 2>/dev/null || true
	-@docker rmi -f $$(docker images -aq --filter=reference='mta_crypt_*') 2>/dev/null || true
	-@rm -rf /tmp/mtacrypt /tmp/mtacrypt_logs 2>/dev/null || true
	-@test -f ./encrypter && rm -f ./encrypter || true
	-@test -f ./decrypter && rm -f ./decrypter || true
