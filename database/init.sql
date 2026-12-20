CREATE DATABASE IF NOT EXISTS backlink_mitigation
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;
USE backlink_mitigation;

-- 1. users
CREATE TABLE IF NOT EXISTS users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(100) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  role ENUM('admin', 'operator') NOT NULL DEFAULT 'admin',
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- 2. targets
CREATE TABLE IF NOT EXISTS targets (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(150) NOT NULL,
  base_url VARCHAR(500) NOT NULL,
  allowed_domain VARCHAR(255) NOT NULL,
  max_depth TINYINT UNSIGNED NOT NULL DEFAULT 3,
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  created_by INT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

-- 3. scan_schedules
CREATE TABLE IF NOT EXISTS scan_schedules (
  id INT AUTO_INCREMENT PRIMARY KEY,
  target_id INT NOT NULL,
  cron_expression VARCHAR(100) NOT NULL,
  is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
  last_run_at TIMESTAMP NULL,
  next_run_at TIMESTAMP NULL,
  created_by INT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE,
  FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

-- 4. scan_jobs
CREATE TABLE IF NOT EXISTS scan_jobs (
  id INT AUTO_INCREMENT PRIMARY KEY,
  target_id INT NOT NULL,
  schedule_id INT NULL,
  trigger_type ENUM('scheduled', 'manual', 'rescan') NOT NULL DEFAULT 'manual',
  status ENUM('queued', 'running', 'completed', 'failed') NOT NULL DEFAULT 'queued',
  total_pages INT UNSIGNED NOT NULL DEFAULT 0,
  total_links INT UNSIGNED NOT NULL DEFAULT 0,
  total_spam INT UNSIGNED NOT NULL DEFAULT 0,
  started_at TIMESTAMP NULL,
  finished_at TIMESTAMP NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE,
  FOREIGN KEY (schedule_id) REFERENCES scan_schedules(id) ON DELETE SET NULL
) ENGINE=InnoDB;

-- 5. pages
CREATE TABLE IF NOT EXISTS pages (
  id INT AUTO_INCREMENT PRIMARY KEY,
  scan_job_id INT NOT NULL,
  url VARCHAR(1000) NOT NULL,
  depth TINYINT UNSIGNED NOT NULL DEFAULT 0,
  http_status SMALLINT NULL,
  content_hash CHAR(64) NULL,
  scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (scan_job_id) REFERENCES scan_jobs(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 6. links
CREATE TABLE IF NOT EXISTS links (
  id INT AUTO_INCREMENT PRIMARY KEY,
  page_id INT NOT NULL,
  href VARCHAR(1500) NOT NULL,
  anchor_text TEXT NULL,
  dom_selector VARCHAR(500) NULL,
  inline_style TEXT NULL,
  is_external BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (page_id) REFERENCES pages(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 7. features (vektor JSON fleksibel sampai fitur exact model Rozid terkonfirmasi)
CREATE TABLE IF NOT EXISTS features (
  id INT AUTO_INCREMENT PRIMARY KEY,
  link_id INT NOT NULL,
  is_hidden BOOLEAN NOT NULL DEFAULT FALSE,
  is_offscreen BOOLEAN NOT NULL DEFAULT FALSE,
  is_tiny BOOLEAN NOT NULL DEFAULT FALSE,
  has_keyword BOOLEAN NOT NULL DEFAULT FALSE,
  is_external BOOLEAN NOT NULL DEFAULT FALSE,
  feature_vector JSON NOT NULL,
  extracted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (link_id) REFERENCES links(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 8. prediksi
CREATE TABLE IF NOT EXISTS prediksi (
  id INT AUTO_INCREMENT PRIMARY KEY,
  link_id INT NOT NULL,
  feature_id INT NOT NULL,
  label ENUM('normal', 'spam') NOT NULL,
  confidence_score DECIMAL(6, 5) NOT NULL,
  model_version VARCHAR(100) NULL,
  predicted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (link_id) REFERENCES links(id) ON DELETE CASCADE,
  FOREIGN KEY (feature_id) REFERENCES features(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 9. rules
CREATE TABLE IF NOT EXISTS rules (
  id INT AUTO_INCREMENT PRIMARY KEY,
  rule_code VARCHAR(50) NOT NULL UNIQUE,
  condition_key VARCHAR(100) NOT NULL,
  condition_value VARCHAR(50) NOT NULL DEFAULT 'true',
  action_type ENUM('remove_css_or_element', 'fix_or_remove_offscreen', 'resize_or_remove_tiny', 'remove_spam_keyword_link', 'remove_external_spam_link') NOT NULL,
  action_description TEXT NOT NULL,
  priority INT NOT NULL DEFAULT 10,
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- 10. backups
CREATE TABLE IF NOT EXISTS backups (
  id INT AUTO_INCREMENT PRIMARY KEY,
  page_id INT NULL,
  source_reference VARCHAR(1000) NOT NULL,
  backup_path VARCHAR(1000) NOT NULL,
  checksum_sha256 CHAR(64) NOT NULL,
  created_by INT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (page_id) REFERENCES pages(id) ON DELETE SET NULL,
  FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

-- 11. mitigasi
CREATE TABLE IF NOT EXISTS mitigasi (
  id INT AUTO_INCREMENT PRIMARY KEY,
  prediksi_id INT NOT NULL,
  rule_id INT NOT NULL,
  backup_id INT NULL,
  action_taken VARCHAR(255) NOT NULL,
  status ENUM('pending', 'executed', 'verified_success', 'verified_failed', 'reverted') NOT NULL DEFAULT 'pending',
  rescan_found_spam BOOLEAN NULL,
  executed_at TIMESTAMP NULL,
  verified_at TIMESTAMP NULL,
  FOREIGN KEY (prediksi_id) REFERENCES prediksi(id) ON DELETE CASCADE,
  FOREIGN KEY (rule_id) REFERENCES rules(id) ON DELETE RESTRICT,
  FOREIGN KEY (backup_id) REFERENCES backups(id) ON DELETE SET NULL
) ENGINE=InnoDB;

-- 12. restores
CREATE TABLE IF NOT EXISTS restores (
  id INT AUTO_INCREMENT PRIMARY KEY,
  backup_id INT NOT NULL,
  restored_by INT NULL,
  status ENUM('success', 'failed') NOT NULL,
  notes TEXT NULL,
  restored_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (backup_id) REFERENCES backups(id) ON DELETE RESTRICT,
  FOREIGN KEY (restored_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

-- 13. logs
CREATE TABLE IF NOT EXISTS logs (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  scan_job_id INT NULL,
  user_id INT NULL,
  module VARCHAR(100) NOT NULL,
  level ENUM('INFO', 'WARNING', 'ERROR') NOT NULL DEFAULT 'INFO',
  message TEXT NOT NULL,
  metadata JSON NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (scan_job_id) REFERENCES scan_jobs(id) ON DELETE SET NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

-- 14. report_summaries
CREATE TABLE IF NOT EXISTS report_summaries (
  id INT AUTO_INCREMENT PRIMARY KEY,
  scan_job_id INT NOT NULL,
  total_pages INT UNSIGNED NOT NULL DEFAULT 0,
  total_links INT UNSIGNED NOT NULL DEFAULT 0,
  total_spam_detected INT UNSIGNED NOT NULL DEFAULT 0,
  total_mitigated_target INT UNSIGNED NOT NULL DEFAULT 0,
  total_mitigated_success INT UNSIGNED NOT NULL DEFAULT 0,
  msr_percentage DECIMAL(5, 2) NULL,
  generated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (scan_job_id) REFERENCES scan_jobs(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- Seed 5 aturan awal sesuai Tabel 3.5 proposal
INSERT IGNORE INTO rules (rule_code, condition_key, condition_value, action_type, action_description, priority) VALUES
('R01', 'is_hidden',    'true', 'remove_css_or_element',     'Menghapus atribut CSS yang menyembunyikan backlink atau menghapus elemen backlink.', 1),
('R02', 'is_offscreen', 'true', 'fix_or_remove_offscreen',   'Menghapus atau memperbaiki posisi elemen yang berada di luar area tampilan.', 2),
('R03', 'is_tiny',      'true', 'resize_or_remove_tiny',     'Mengubah ukuran elemen atau menghapus backlink apabila teridentifikasi sebagai spam.', 3),
('R04', 'has_keyword',  'true', 'remove_spam_keyword_link',  'Menghapus backlink yang mengandung kata kunci spam.', 4),
('R05', 'is_external',  'true', 'remove_external_spam_link', 'Menghapus tautan menuju domain eksternal yang teridentifikasi sebagai backlink spam.', 5);