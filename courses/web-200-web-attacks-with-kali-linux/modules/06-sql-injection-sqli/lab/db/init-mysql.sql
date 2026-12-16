-- MySQL seed for the WEB-200 Module 06 SQLi lab.
-- Runs as root via docker-entrypoint-initdb.d, inside database `shopdb`.

CREATE TABLE products (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    name        VARCHAR(100) NOT NULL,
    description VARCHAR(255) NOT NULL,
    price       DECIMAL(8,2) NOT NULL
);

INSERT INTO products (name, description, price) VALUES
    ('Laptop 14"',      'Lightweight travel laptop',       899.00),
    ('Laptop 16"',      'Desktop-replacement laptop',     1399.00),
    ('USB-C Charger',   '65W GaN charger',                  39.99),
    ('Wireless Mouse',  'Silent ergonomic mouse',           24.50),
    ('Mechanical Keyboard', 'Tactile brown switches',        89.00),
    ('Webcam 1080p',    'Clip-on HD webcam',                45.00);

CREATE TABLE users (
    id       INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL,
    password CHAR(32) NOT NULL,          -- md5(plaintext)
    role     VARCHAR(20) NOT NULL,
    secret   VARCHAR(100) NOT NULL
);

-- password column holds md5() of the plaintext shown in comments.
INSERT INTO users (username, password, role, secret) VALUES
    ('admin',      MD5('P@ssw0rd-admin!'), 'admin', 'WEB200{blind_bool_c3d4}'),
    ('jdoe',       MD5('summer2024'),      'user',  'nothing-interesting-here'),
    ('svc_report', MD5('r3p0rt-svc'),      'user',  'nothing-interesting-here');

-- A table the UI never references: the UNION-extraction target.
CREATE TABLE flags (
    id    INT AUTO_INCREMENT PRIMARY KEY,
    label VARCHAR(50) NOT NULL,
    value VARCHAR(100) NOT NULL
);

INSERT INTO flags (label, value) VALUES
    ('union-target', 'WEB200{union_based_1a2b}');

-- File-read/write lab (Exercise 7, "where permitted"):
-- grant the app account the global FILE privilege so LOAD_FILE/INTO OUTFILE work.
-- Many real deployments do NOT grant this; removing this line is the mitigation.
GRANT FILE ON *.* TO 'webapp'@'%';
FLUSH PRIVILEGES;
