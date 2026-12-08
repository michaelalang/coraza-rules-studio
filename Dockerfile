# Node answers /api/k8s. The httpd image has no shell, so this stage copies
# the Hummingbird node binary into the httpd image below.
FROM registry.access.redhat.com/hi/nodejs:latest AS node
USER 0
RUN set -euo pipefail; \
    mkdir -p /export/lib; \
    cp -L /usr/bin/node-26 /export/node; \
    libnode=$(ldd /usr/bin/node-26 | awk '/libnode\.so/ { print $3; exit }'); \
    test -n "$libnode"; \
    cp -L "$libnode" "/export/lib/$(basename "$libnode")"; \
    ldd "$libnode" | awk '/=> \// { print $1, $3 }' > /tmp/node-libs; \
    while read -r soname path; do \
      case "$soname" in \
        libc.so*|libm.so*|libz.so*|libssl.so*|libcrypto.so*|libgcc_s.so*|libbrotli*|ld-linux*|libnode.so*) continue ;; \
      esac; \
      cp -L "$path" "/export/lib/$soname"; \
    done < /tmp/node-libs

# Apache serves the studio on 8080 and forwards /api/k8s to Node.
FROM registry.access.redhat.com/hi/httpd:latest
COPY --from=node /export/node /usr/bin/node
COPY --from=node /export/lib/ /usr/lib64/
COPY css /usr/local/apache2/htdocs/css
COPY index.html /usr/local/apache2/htdocs/index.html
COPY js /usr/local/apache2/htdocs/js
COPY package.json /usr/local/apache2/htdocs/package.json
COPY vendor /usr/local/apache2/htdocs/vendor
COPY rules.yml /usr/local/apache2/htdocs/examples/rules.yaml
COPY server /opt/studio/server
COPY httpd/nocache.conf /etc/httpd/conf.d/nocache.conf
COPY httpd/api.conf /etc/httpd/conf.d/api.conf
ENV PORT=3000
ENV STUDIO_HTTPD=1
EXPOSE 8080
ENTRYPOINT ["/usr/bin/node"]
CMD ["/opt/studio/server/studio.mjs"]
