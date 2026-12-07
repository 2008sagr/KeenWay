ROUTER ?= root@192.168.1.1
PORT   ?= 222
GOARCH ?= mipsle

build:
	GOOS=linux GOARCH=$(GOARCH) GOMIPS=softfloat go build -ldflags="-s -w" -o keenway

test:
	go vet ./... && go test ./...

deploy: test build
	ssh -p$(PORT) $(ROUTER) 'cat > /opt/etc/init.d/S99keenway && chmod +x /opt/etc/init.d/S99keenway' < deploy/S99keenway
	ssh -p$(PORT) $(ROUTER) '/opt/etc/init.d/S99keenway stop >/dev/null; cat > /opt/sbin/keenway.new && mv /opt/sbin/keenway.new /opt/sbin/keenway && chmod +x /opt/sbin/keenway && /opt/etc/init.d/S99keenway start' < keenway

.PHONY: build test deploy
