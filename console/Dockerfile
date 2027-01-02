FROM docker.io/library/node:24.21.0@sha256:64af3819f9275802414d7cdc38c27e9d82bd564dec4d4da87d008255d36c63b4 AS builder
WORKDIR /app
# The Next.js command line sends no usage data from the build.
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0 NEXT_TELEMETRY_DISABLED=1
COPY package.json pnpm-lock.yaml ./
RUN corepack pnpm install --frozen-lockfile --ignore-scripts
COPY tsconfig.json next.config.ts proxy.ts ./
COPY app ./app
COPY lib ./lib
COPY areas ./areas
COPY design ./design
COPY public ./public
RUN rm -rf app/design
RUN corepack pnpm build

# Minimal runtime root assembled from the same pinned Node image: the node
# binary, only the shared libraries it links, and the dpkg records of the
# packages that own them (distroless status.d layout) so Trivy still scans them.
FROM docker.io/library/node:24.21.0@sha256:64af3819f9275802414d7cdc38c27e9d82bd564dec4d4da87d008255d36c63b4 AS rootfs
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN mkdir -p /rootfs/usr/local/bin /rootfs/etc /rootfs/var/lib/dpkg/status.d /rootfs/tmp /rootfs/app \
 && cp /usr/local/bin/node /rootfs/usr/local/bin/node \
 && ldd /usr/local/bin/node | awk '$2 == "=>" {print $3} $1 ~ /^\// {print $1}' | sort -u > /tmp/libs \
 && test -s /tmp/libs \
 && xargs -a /tmp/libs -I{} cp --parents -L {} /rootfs/ \
 && while read -r lib; do dpkg-query -S "$lib" 2>/dev/null || dpkg-query -S "$(realpath "$lib")"; done < /tmp/libs | cut -d: -f1 | sort -u > /tmp/pkgs \
 && xargs -a /tmp/pkgs -I{} sh -c 'dpkg-query -s "{}" > "/rootfs/var/lib/dpkg/status.d/{}"' \
 && cp -L /etc/os-release /etc/debian_version /rootfs/etc/ \
 && printf 'app:x:10001:10001::/app:/nonexistent\n' > /rootfs/etc/passwd \
 && printf 'app:x:10001:\n' > /rootfs/etc/group \
 && chmod 1777 /rootfs/tmp

FROM scratch AS runtime
COPY --from=rootfs /rootfs/ /
WORKDIR /app
# HOSTNAME is the address the server listens on: every interface of the container, never the runtime's host name.
ENV NODE_ENV=production PORT=3000 HOSTNAME=0.0.0.0 NEXT_TELEMETRY_DISABLED=1
COPY --from=builder --chown=10001:10001 /app/.next/standalone ./
COPY --from=builder --chown=10001:10001 /app/.next/static ./.next/static
COPY --from=builder --chown=10001:10001 /app/public ./public
USER 10001:10001
EXPOSE 3000
ENTRYPOINT ["/usr/local/bin/node"]
CMD ["server.js"]
