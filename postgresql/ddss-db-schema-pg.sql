--
--    =========================================
--    Design and Development of Secure Software
--    ======== Practical Assignment #2 ========
--    =========================================
--    Adapted by: Simao Ribeiro (2026182950)
--    Change vs starter: added users.totp_secret (for the 2FA challenge)
--    and a seeded secure demo user.
--

DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS messages;
DROP TABLE IF EXISTS books;

CREATE TABLE users (
    username     VARCHAR(32)  PRIMARY KEY,
    password     VARCHAR(512) NOT NULL,   -- pbkdf2_sha256$iters$salt$hash
    salt         VARCHAR(512) NOT NULL,
    totp_secret  VARCHAR(64)              -- base32 TOTP secret (nullable)
);

CREATE TABLE messages (
    message_id  SERIAL PRIMARY KEY,
    author      VARCHAR(16),
    message     VARCHAR(256) NOT NULL
);

CREATE TABLE books (
    book_id         SERIAL PRIMARY KEY,
    title           VARCHAR(128),
    authors         VARCHAR(256),
    category        VARCHAR(128),
    price           NUMERIC(8,2),
    book_date       DATE,
    description     VARCHAR(1024),
    keywords        VARCHAR(256),
    notes           VARCHAR(256),
    recomendation   INTEGER
);

-- Seeded secure demo user: alice / password123, TOTP secret below.
-- (password column = pbkdf2_sha256$200000$<salt>$<hash>)
INSERT INTO users (username, password, salt, totp_secret) VALUES (
  'alice',
  'pbkdf2_sha256$200000$a1b2c3d4e5f60718293a4b5c6d7e8f90$4f95e07dadbb2b584ac863acb53af93dc4a449e3fb203477302b3d787ad8f74c',
  'a1b2c3d4e5f60718293a4b5c6d7e8f90',
  'MRSW23ZNONSWKZBNORXXI4BBEE'
);

-- Default data for messages
INSERT INTO messages (author, message) VALUES ('Vulnerable', 'Hi! I wrote this message using Vulnerable Form.');
INSERT INTO messages (author, message) VALUES ('Correct', 'OMG! This form is so correct!!!');
INSERT INTO messages (author, message) VALUES ('Vulnerable', 'Oh really?');

-- Default data for books
INSERT INTO books (title, authors, category, price, book_date, keywords, notes, recomendation, description)
  VALUES ('Web Database Development : Step by Step', 'Jim Buyens', 'Databases', 39.99, '2007-01-01', 'Web; persistence; sql', 'This is a very nice book.', 10,
          'Databases increasingly drive web content. A clear step-by-step tutorial for building data-driven web sites.');
INSERT INTO books (title, authors, category, price, book_date, keywords, notes, recomendation, description)
  VALUES ('Programming Perl (3rd Edition)', 'Larry Wall, Tom Christiansen, Jon Orwant', 'Programming', 39.96, '2009-12-01', 'Perl; scripts; code', 'This is a very nice book.', 9,
          'The undisputed bible of the Perl language, by its inventor and champions.');
INSERT INTO books (title, authors, category, price, book_date, keywords, notes, recomendation, description)
  VALUES ('Perl and CGI for the World Wide Web: Visual QuickStart Guide', 'Elizabeth Castro', 'Programming', 15.19, '2009-06-01', 'Perl; scripts; code', 'This is a very nice book.', 18,
          'A visual guide to installing and customizing CGI scripts for interactive web sites.');
INSERT INTO books (title, authors, category, price, book_date, keywords, notes, recomendation, description)
  VALUES ('Teach Yourself ColdFusion in 21 Days', 'Charles Mohnike', 'HTML & Web design', 31.99, '2009-06-01', 'Client; scripts; code', 'This is a meager book.', 1,
          'Create dynamic database-driven web applications with ColdFusion.');
INSERT INTO books (title, authors, category, price, book_date, keywords, notes, recomendation, description)
  VALUES ('ColdFusion Fast & Easy Web Development', 'T. C. Bradley III', 'HTML & Web design', 31.99, '2009-06-01', 'Cold; scripts; code', 'This is a meager book.', 1,
          'A visual approach to the ColdFusion web application server.');
