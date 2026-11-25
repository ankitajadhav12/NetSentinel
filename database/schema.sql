-- NetSentinel: Normalized MySQL 8.0+ Database Schema

CREATE DATABASE IF NOT EXISTS netsentinel_db
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE netsentinel_db;

CREATE TABLE IF NOT EXISTS users (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(32) NOT NULL UNIQUE,
  email VARCHAR(255) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  role ENUM('admin', 'analyst') NOT NULL DEFAULT 'analyst',
  is_active TINYINT(1) NOT NULL DEFAULT 1,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_login_at DATETIME NULL,
  INDEX idx_users_role (role)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS uploaded_files (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id BIGINT UNSIGNED NULL,
  original_filename VARCHAR(255) NOT NULL,
  stored_filename VARCHAR(255) NOT NULL,
  file_format ENUM('CSV', 'JSON', 'TEXT') NOT NULL,
  file_size_bytes BIGINT UNSIGNED NOT NULL,
  total_records INT UNSIGNED NOT NULL DEFAULT 0,
  parsed_records INT UNSIGNED NOT NULL DEFAULT 0,
  malformed_records INT UNSIGNED NOT NULL DEFAULT 0,
  status VARCHAR(32) NOT NULL DEFAULT 'PROCESSED',
  uploaded_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_uploads_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
  INDEX idx_uploads_time (uploaded_at DESC)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS network_events (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  file_id BIGINT UNSIGNED NULL,
  timestamp DATETIME NOT NULL,
  source_ip VARCHAR(45) NOT NULL,
  destination_ip VARCHAR(45) NOT NULL,
  source_port INT UNSIGNED NULL,
  destination_port INT UNSIGNED NULL,
  protocol VARCHAR(16) NOT NULL,
  http_method VARCHAR(12) NULL,
  status_code SMALLINT UNSIGNED NULL,
  bytes_transferred BIGINT UNSIGNED NOT NULL DEFAULT 0,
  direction ENUM('INBOUND', 'OUTBOUND', 'INTERNAL') NOT NULL DEFAULT 'INBOUND',
  action VARCHAR(24) NOT NULL DEFAULT 'ALLOW',
  is_simulated TINYINT(1) NOT NULL DEFAULT 0,
  raw_summary VARCHAR(255) NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_events_file FOREIGN KEY (file_id) REFERENCES uploaded_files(id) ON DELETE SET NULL,
  INDEX idx_events_timestamp (timestamp),
  INDEX idx_events_source_ip (source_ip),
  INDEX idx_events_dest_ip (destination_ip),
  INDEX idx_events_protocol (protocol),
  INDEX idx_events_simulated (is_simulated)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS detection_rules (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  rule_key VARCHAR(64) NOT NULL UNIQUE,
  name VARCHAR(120) NOT NULL,
  category VARCHAR(48) NOT NULL,
  description TEXT NOT NULL,
  threshold_count INT UNSIGNED NOT NULL,
  time_window_seconds INT UNSIGNED NOT NULL,
  severity ENUM('LOW', 'MEDIUM', 'HIGH', 'CRITICAL') NOT NULL,
  enabled TINYINT(1) NOT NULL DEFAULT 1,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS security_alerts (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  rule_id BIGINT UNSIGNED NULL,
  rule_name VARCHAR(120) NOT NULL,
  category VARCHAR(48) NOT NULL,
  source_ip VARCHAR(45) NOT NULL,
  destination_ip VARCHAR(45) NULL,
  severity ENUM('LOW', 'MEDIUM', 'HIGH', 'CRITICAL') NOT NULL,
  status ENUM('OPEN', 'INVESTIGATING', 'RESOLVED') NOT NULL DEFAULT 'OPEN',
  title VARCHAR(255) NOT NULL,
  description TEXT NOT NULL,
  evidence_json JSON NOT NULL,
  recommended_action TEXT NOT NULL,
  event_count INT UNSIGNED NOT NULL DEFAULT 1,
  first_seen DATETIME NOT NULL,
  last_seen DATETIME NOT NULL,
  assigned_to BIGINT UNSIGNED NULL,
  resolved_at DATETIME NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_alerts_rule FOREIGN KEY (rule_id) REFERENCES detection_rules(id) ON DELETE SET NULL,
  CONSTRAINT fk_alerts_user FOREIGN KEY (assigned_to) REFERENCES users(id) ON DELETE SET NULL,
  INDEX idx_alerts_severity (severity),
  INDEX idx_alerts_status (status),
  INDEX idx_alerts_source_ip (source_ip),
  INDEX idx_alerts_created (created_at DESC)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS suspicious_ips (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  ip_address VARCHAR(45) NOT NULL UNIQUE,
  ip_type ENUM('PRIVATE', 'PUBLIC', 'LOOPBACK', 'LINK_LOCAL', 'RESERVED') NOT NULL,
  risk_score TINYINT UNSIGNED NOT NULL DEFAULT 0,
  total_events INT UNSIGNED NOT NULL DEFAULT 0,
  alert_count INT UNSIGNED NOT NULL DEFAULT 0,
  first_seen DATETIME NOT NULL,
  last_seen DATETIME NOT NULL,
  notes VARCHAR(500) NULL,
  is_blocked TINYINT(1) NOT NULL DEFAULT 0,
  INDEX idx_suspicious_score (risk_score DESC)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS investigation_notes (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  alert_id BIGINT UNSIGNED NOT NULL,
  user_id BIGINT UNSIGNED NULL,
  author_name VARCHAR(32) NOT NULL,
  note TEXT NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_notes_alert FOREIGN KEY (alert_id) REFERENCES security_alerts(id) ON DELETE CASCADE,
  CONSTRAINT fk_notes_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS audit_logs (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id BIGINT UNSIGNED NULL,
  username VARCHAR(64) NOT NULL,
  action VARCHAR(64) NOT NULL,
  target_type VARCHAR(48) NOT NULL,
  target_id VARCHAR(64) NULL,
  details TEXT NULL,
  ip_address VARCHAR(45) NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_audit_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
  INDEX idx_audit_created (created_at DESC)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS traffic_statistics (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  bucket_time DATETIME NOT NULL,
  total_events INT UNSIGNED NOT NULL DEFAULT 0,
  total_bytes BIGINT UNSIGNED NOT NULL DEFAULT 0,
  tcp_count INT UNSIGNED NOT NULL DEFAULT 0,
  udp_count INT UNSIGNED NOT NULL DEFAULT 0,
  icmp_count INT UNSIGNED NOT NULL DEFAULT 0,
  http_count INT UNSIGNED NOT NULL DEFAULT 0,
  alert_count INT UNSIGNED NOT NULL DEFAULT 0,
  is_simulated TINYINT(1) NOT NULL DEFAULT 0,
  UNIQUE KEY uq_bucket_sim (bucket_time, is_simulated)
) ENGINE=InnoDB;

INSERT IGNORE INTO detection_rules (rule_key, name, category, description, threshold_count, time_window_seconds, severity, enabled) VALUES
  ('brute_force', 'Brute Force Authentication Attempts', 'BRUTE_FORCE', 'Detects repeated failed authentication attempts from a single IP within a sliding window.', 5, 300, 'HIGH', 1),
  ('port_scan', 'Multi-Port Reconnaissance Scan', 'PORT_SCAN', 'Detects a source IP probing multiple distinct destination ports within a short window.', 8, 120, 'HIGH', 1),
  ('ddos_spike', 'High-Frequency / DDoS-Like Traffic Spike', 'TRAFFIC_SPIKE', 'Flags elevated request frequencies requiring verification against legitimate traffic.', 35, 60, 'MEDIUM', 1),
  ('suspicious_ip_repeat', 'Repeat Offender IP Escalation', 'SUSPICIOUS_IP', 'Escalates IPs triggering multiple distinct threat categories.', 2, 3600, 'HIGH', 1),
  ('baseline_anomaly', 'Statistical Baseline Traffic Anomaly', 'ANOMALY', 'Flags per-minute traffic volume deviations using historical z-score.', 3, 60, 'MEDIUM', 1);
