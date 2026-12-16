# Small PHP+Apache image with both PDO drivers so one app can target
# MySQL or PostgreSQL. Base image pinned for reproducibility.
# Build context is this lab/ directory.
FROM php:8.3.14-apache

RUN apt-get update \
 && apt-get install -y --no-install-recommends libpq-dev default-mysql-client postgresql-client \
 && docker-php-ext-install pdo pdo_mysql pdo_pgsql \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/*

COPY app/ /var/www/html/
