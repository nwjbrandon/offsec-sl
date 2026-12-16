# Web server for the Networking Fundamentals lab.
# Serves planted flags over plain HTTP on :80 and a second ("hidden") service on :8080.
# Pinned to a specific nginx alpine tag for reproducibility.
FROM nginx:1.27-alpine

# iproute2 gives the web container `ss`, so you can inspect its listening sockets.
RUN apk add --no-cache iproute2

# Two server blocks: :80 (main site) and :8080 (the extra listener learners discover with ss).
COPY default.conf /etc/nginx/conf.d/default.conf

# Content for each service.
COPY html/      /usr/share/nginx/html/
COPY html8080/  /usr/share/nginx/html8080/

EXPOSE 80 8080
