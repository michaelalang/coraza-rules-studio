FROM registry.access.redhat.com/hi/httpd:latest
COPY css /usr/local/apache2/htdocs/css
COPY index.html /usr/local/apache2/htdocs/index.html
COPY js /usr/local/apache2/htdocs/js
COPY package.json /usr/local/apache2/htdocs/package.json
COPY vendor /usr/local/apache2/htdocs/vendor
COPY httpd/nocache.conf /etc/httpd/conf.d/nocache.conf
