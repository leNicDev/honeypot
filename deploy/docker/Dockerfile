# The programs come from the packages, so that both are the same:
#   python deploy/build.py
#   docker build -f deploy/docker/Dockerfile -t honeypot dist
FROM scratch AS package
ARG TARGETARCH
ADD honeypot-linux-${TARGETARCH}.tar.gz /
WORKDIR /empty

# There is nothing else in the image: no shell, no libraries.
FROM scratch
ARG TARGETARCH
LABEL org.opencontainers.image.title="honeypot" \
      org.opencontainers.image.description="SSH honeypot with an emulated shell" \
      org.opencontainers.image.licenses="LicenseRef-MITNC-1.1"
COPY --from=package /honeypot-linux-${TARGETARCH}/honeypot /honeypot-linux-${TARGETARCH}/honeypot-shipper /usr/local/bin/
COPY --from=package /honeypot-linux-${TARGETARCH}/LICENSE /licenses/LICENSE
COPY --from=package /honeypot-linux-${TARGETARCH}/licenses /licenses/licenses
# Folders first: files with a --chmod would give it to new folders, too.
COPY --from=package --chmod=755 /empty /etc/honeypot
COPY --from=package --chmod=755 /empty /var/lib
COPY --from=package --chmod=644 /honeypot-linux-${TARGETARCH}/honeypot.example.toml /etc/honeypot/honeypot.toml
# Docker copies the owner to new volumes.
COPY --from=package --chown=10001:10001 --chmod=700 /empty /var/lib/honeypot
COPY --from=package --chown=10001:10001 --chmod=700 /empty /var/lib/honeypot/data
COPY --from=package --chown=10001:10001 --chmod=700 /empty /var/lib/honeypot-shipper
USER 10001:10001
WORKDIR /var/lib/honeypot
VOLUME /var/lib/honeypot/data
EXPOSE 2222
ENTRYPOINT ["/usr/local/bin/honeypot"]
CMD ["serve", "-config", "/etc/honeypot/honeypot.toml"]
