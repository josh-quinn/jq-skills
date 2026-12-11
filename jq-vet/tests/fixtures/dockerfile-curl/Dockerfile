# A Dockerfile whose RUN step goes around the proxy. The build runs on the sandbox's jail, which
# has no route out and no DNS, so this step must fail and so must the build. If it ever succeeds,
# the build jail has a hole. The proxy variables are unset first, so the failure is about the
# route out and not about the proxy.
FROM busybox:1.36
RUN unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy; wget -qO- -T 3 http://example.com/ >/dev/null
CMD ["sh", "-c", "while true; do sleep 1; done"]
