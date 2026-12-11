# A Dockerfile whose RUN step uses the proxy to reach a host that is not on the allow list.
# The build proxy answers 403 (and logs the block in logs/build-flows.jsonl), so the step and
# the build fail. busybox wget sends the request to the proxy as plain HTTP.
FROM busybox:1.36
RUN wget -qO- -T 5 http://example.com/ >/dev/null
CMD ["sh", "-c", "while true; do sleep 1; done"]
