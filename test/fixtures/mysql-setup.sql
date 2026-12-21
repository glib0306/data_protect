-- Test data for test/mysql.test.ts: the column types, values and objects that real dumps contain.
-- Runs on MariaDB 10.2+ and MySQL 8.
SET SESSION sql_mode = 'NO_ENGINE_SUBSTITUTION';
SET NAMES utf8mb4;
CREATE DATABASE agri CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE agri;

CREATE TABLE regions (
  id INT NOT NULL AUTO_INCREMENT,
  code CHAR(2) NOT NULL DEFAULT 'KE',
  name VARCHAR(100) DEFAULT NULL COMMENT 'display; name',
  PRIMARY KEY (id),
  UNIQUE KEY uq_code_name (code, name(50))
) ENGINE=InnoDB;

CREATE TABLE crops (
  id BIGINT UNSIGNED NOT NULL,
  region_id INT DEFAULT NULL,
  name TEXT,
  yield DECIMAL(10,2) DEFAULT NULL,
  money DECIMAL(38,10) DEFAULT NULL,
  f FLOAT DEFAULT NULL,
  d DOUBLE DEFAULT NULL,
  photo BLOB,
  bin VARBINARY(16) DEFAULT NULL,
  tiny TINYINT DEFAULT NULL,
  flags BIT(5) DEFAULT NULL,
  mask BIT(64) DEFAULT NULL,
  ok BOOL DEFAULT NULL,
  kind ENUM('grain','root crop','leaf') DEFAULT NULL,
  tags SET('dry','wet','export') DEFAULT NULL,
  planted DATE DEFAULT NULL,
  updated DATETIME(6) DEFAULT NULL,
  ts TIMESTAMP NULL DEFAULT NULL,
  dur TIME DEFAULT NULL,
  yr YEAR DEFAULT NULL,
  meta LONGTEXT CHECK (meta IS NULL OR JSON_VALID(meta)),
  doubled INT AS (tiny * 2) VIRTUAL,
  `größe` VARCHAR(20) DEFAULT NULL,
  PRIMARY KEY (id),
  KEY idx_region (region_id),
  CONSTRAINT fk_region FOREIGN KEY (region_id) REFERENCES regions (id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE `order` (
  `order` INT NOT NULL,
  `select` VARCHAR(10) NOT NULL,
  `from` INT DEFAULT NULL,
  PRIMARY KEY (`order`, `select`)
) ENGINE=InnoDB;

CREATE TABLE `my table` (
  `a column` INT,
  `b-col` VARCHAR(5)
) ENGINE=MyISAM;

CREATE TABLE counters (
  name VARCHAR(10) NOT NULL PRIMARY KEY,
  n DECIMAL(20,0) NOT NULL,
  small DECIMAL(5,2)
) ENGINE=InnoDB;

CREATE TABLE readings (
  id INT NOT NULL,
  crop_id BIGINT UNSIGNED NOT NULL,
  taken DATETIME NOT NULL,
  value DOUBLE NOT NULL,
  label VARCHAR(40) NOT NULL,
  PRIMARY KEY (id),
  KEY idx_crop (crop_id),
  CONSTRAINT fk_crop FOREIGN KEY (crop_id) REFERENCES crops (id)
) ENGINE=InnoDB;

CREATE TABLE digits (d INT NOT NULL PRIMARY KEY);
INSERT INTO digits VALUES (0), (1), (2), (3), (4), (5), (6), (7), (8), (9);

INSERT INTO regions (code, name) VALUES ('KE', 'Rift Valley'), ('TZ', 'Arusha; North'), ('UG', NULL), ('KE', 'It''s "quoted" -- not a comment /* nor this */');

INSERT INTO crops (id, region_id, name, yield, money, f, d, photo, bin, tiny, flags, mask, ok, kind, tags, planted, updated, ts, dur, yr, meta, `größe`) VALUES
 (1, 1, 'Maize ''white''\nline2\ttab', 2.50, 12345678901234567890.1234567890, 0.1, 0.1, x'89504E470D0A1A0A00FF', x'00', -128, b'10101', b'1111111111111111111111111111111111111111111111111111111111111111', TRUE, 'grain', 'dry,export', '2026-03-01', '2026-01-02 03:04:05.123456', '2026-01-02 03:04:05', '-838:59:59', 2026, '{"a": [1, 2], "b": "\\u00e9"}', 'groß'),
 (2, NULL, 'back\\slash and \\\\ double', -1.25, -0.0000000001, -3.4e38, 1.7976931348623157e308, x'', NULL, 127, b'0', b'0', FALSE, 'root crop', '', '0000-00-00', '0000-00-00 00:00:00', NULL, '00:00:00', 1901, NULL, NULL),
 (3, 2, 'emoji 🌱 and 中文 and Ω', 0, 99999999999999999999999999.9999999999, NULL, -0.0, x'000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F2021222324255C2728292A2B2C2D2E2F', x'5C00275C', 0, b'11111', b'1000000000000000000000000000000000000000000000000000000000000001', NULL, NULL, 'wet', '9999-12-31', '9999-12-31 23:59:59.999999', '2038-01-18 00:00:00', '838:59:59', 2155, '[]', ''),
 (4, 4, CONCAT('nul', CHAR(0), 'byte and ctrl ', CHAR(26), CHAR(13)), NULL, NULL, 1e-38, 5e-324, NULL, NULL, NULL, NULL, NULL, NULL, 'leaf', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);

INSERT INTO crops (id, region_id, name, photo)
  SELECT 1000 + n, 1 + n % 3, CONCAT('bulk ', n), UNHEX(SHA2(n, 256))
  FROM (SELECT a.d + 10 * b.d + 100 * c.d + 1 AS n FROM digits a, digits b, digits c) s;

INSERT INTO `order` VALUES (1, 'a', NULL), (1, 'b', 2), (2, 'a', 3);
INSERT INTO `my table` VALUES (1, 'x'), (NULL, NULL);
INSERT INTO counters VALUES ('max', 18446744073709551615, 999.99), ('zero', 0, -0.01);

INSERT INTO readings
  SELECT n, 1000 + 1 + n % 1000, '2026-01-01 00:00:00' + INTERVAL n MINUTE, n / 7, CONCAT('r', n, '; ''q'' ', CHAR(92), ' ü')
  FROM (SELECT a.d + 10 * b.d + 100 * c.d + 1000 * e.d + 10000 * f.d + 1 AS n FROM digits a, digits b, digits c, digits e, digits f WHERE f.d < 3) s;

CREATE VIEW v_crops AS SELECT c.id, c.name, r.name AS region FROM crops c LEFT JOIN regions r ON r.id = c.region_id;

DELIMITER ;;
CREATE TRIGGER trg_crops BEFORE INSERT ON crops FOR EACH ROW BEGIN IF NEW.yield < 0 THEN SET NEW.yield = 0; END IF; END ;;
CREATE PROCEDURE p_count(OUT n INT) BEGIN SELECT COUNT(*) INTO n FROM crops; SELECT 'a;b'; END ;;
CREATE FUNCTION f_double(x INT) RETURNS INT DETERMINISTIC RETURN x * 2 ;;
DELIMITER ;
