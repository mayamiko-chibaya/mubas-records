FROM php:8.2-apache

RUN apt-get update && apt-get install -y default-mysql-client && rm -rf /var/lib/apt/lists/*
RUN docker-php-ext-install pdo_mysql
RUN a2enmod rewrite

COPY . /var/www/html/
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

RUN echo "DirectoryIndex login.php index.php" >> /etc/apache2/apache2.conf

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]

CMD []
