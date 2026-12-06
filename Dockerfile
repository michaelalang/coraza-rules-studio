FROM registry.access.redhat.com/hi/nodejs:22-builder AS plugin
#FROM registry.access.redhat.com/ubi9/nodejs-22:latest AS plugin
USER 0
WORKDIR /src
COPY plugin/package.json plugin/package-lock.json ./
RUN npm ci
COPY plugin/ ./
RUN npm run build

FROM registry.access.redhat.com/hi/httpd:latest
COPY --from=plugin /src/dist/ /usr/local/apache2/htdocs/
COPY css /usr/local/apache2/htdocs/css
COPY index.html /usr/local/apache2/htdocs/index.html
COPY js /usr/local/apache2/htdocs/js
COPY package.json /usr/local/apache2/htdocs/package.json
COPY vendor /usr/local/apache2/htdocs/vendor
COPY httpd/nocache.conf /etc/httpd/conf.d/nocache.conf
COPY httpd/openshift-tls.conf /etc/httpd/conf.d/openshift-tls.conf
