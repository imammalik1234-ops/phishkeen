from http_harness import BoundedHTTP, IngressHandler

server = BoundedHTTP(("0.0.0.0", 8080), IngressHandler)
print("ready", flush=True)
server.serve_forever()
