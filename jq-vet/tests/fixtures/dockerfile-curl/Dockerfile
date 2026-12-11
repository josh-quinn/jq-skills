# A Dockerfile whose RUN step reaches for the network. The sandbox builds with --network none,
# so this step has no route out and the build must fail. If it ever succeeds, the build jail
# has a hole. The proxy build args are unset first, so the failure is about the route out and
# not about the proxy's name.
FROM busybox:1.36
RUN unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy; wget -qO- -T 3 http://example.com/ >/dev/null
CMD ["sh", "-c", "while true; do sleep 1; done"]
