-- GRANT ALL PRIVILEGES ON *.* TO 'app'@'%';   (주석 처리된 옛 스크립트)
GRANT SELECT, INSERT ON app.orders TO 'app'@'10.0.%';
CREATE TABLE audit_log (id BIGINT PRIMARY KEY, msg VARCHAR(200));
