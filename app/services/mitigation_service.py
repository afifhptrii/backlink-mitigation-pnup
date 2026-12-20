from __future__ import annotations

import html
import posixpath
import re
import shlex
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin

from app.services.backup_service import (
    BackupRecord,
    BackupService,
    SSHConnection,
    is_within_root,
    sha256_bytes,
)
from app.services.crawler import normalize_url

_ANCHOR_RE = re.compile(r"<a\b(?P<attrs>[^>]*)>(?P<body>.*?)</a>", re.IGNORECASE | re.DOTALL)
_HREF_ATTR_RE = re.compile(
    r"""\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))""",
    re.IGNORECASE,
)


@dataclass
class MitigationResult:
    page_url: str
    href: str
    raw_href: str
    rule_code: str
    action_taken: str
    status: str  # 'executed' | 'pending' | 'reverted' | 'dry_run'
    matched_files: list[str] = field(default_factory=list)
    backups: list[BackupRecord] = field(default_factory=list)
    removed_count: int = 0
    notes: str = ""
    executed_at: str = ""


def _href_variants(raw_href: str, normalized_href: str) -> set[str]:
    variants: set[str] = set()
    for candidate in (raw_href, normalized_href):
        if not candidate:
            continue
        unescaped = html.unescape(candidate).strip()
        variants.add(unescaped.lower())
        variants.add(unescaped.lower().rstrip("/"))
        if unescaped.lower().startswith(("http://", "https://")):
            norm = normalize_url(unescaped).lower()
            variants.add(norm)
            variants.add(norm.rstrip("/"))
    return {v for v in variants if v}


def _search_needles(raw_href: str, normalized_href: str) -> list[str]:
    needles: list[str] = []
    for candidate in (raw_href, normalized_href):
        cleaned = candidate.strip().rstrip("/")
        if len(cleaned) < 5:
            continue
        if cleaned not in needles:
            needles.append(cleaned)
        escaped = html.escape(cleaned, quote=False)
        if escaped != cleaned and escaped not in needles:
            needles.append(escaped)
    return needles


def remove_matching_anchor_tags(
    content: str,
    page_url: str,
    raw_href: str,
    normalized_href: str,
) -> tuple[str, int]:
    """Menghapus tag <a> yang href-nya cocok tanpa mem-parse/merusak blok PHP lain."""
    targets = _href_variants(raw_href, normalized_href)
    removed = 0

    def _replacer(match: re.Match[str]) -> str:
        nonlocal removed
        attrs = match.group("attrs")
        href_match = _HREF_ATTR_RE.search(attrs)
        if not href_match:
            return match.group(0)

        found_raw = next((g for g in href_match.groups() if g is not None), "")
        unescaped = html.unescape(found_raw).strip()
        candidates = {unescaped.lower(), unescaped.lower().rstrip("/")}

        if unescaped and not unescaped.lower().startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
            resolved = normalize_url(urljoin(page_url, unescaped)).lower()
            candidates.add(resolved)
            candidates.add(resolved.rstrip("/"))

        if candidates & targets:
            removed += 1
            return ""
        return match.group(0)

    updated = _ANCHOR_RE.sub(_replacer, content)
    return updated, removed


def _decode_preserving_bytes(data: bytes) -> tuple[str, str]:
    try:
        return data.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return data.decode("latin-1"), "latin-1"


def _lint_php_if_available(ssh_conn: SSHConnection, remote_path: str) -> tuple[bool, str]:
    if not remote_path.lower().endswith(".php"):
        return True, ""
    cmd = (
        "if command -v php >/dev/null 2>&1; then "
        f"php -l {shlex.quote(remote_path)}; "
        "else echo SKIP_PHP_LINT; fi"
    )
    code, out, err = ssh_conn.run_command(cmd)
    if "SKIP_PHP_LINT" in out:
        return True, "php CLI tidak tersedia di host; lint dilewati."
    if code == 0:
        return True, out.strip()
    return False, (err or out).strip()


class MitigationService:
    def __init__(self, backup_service: BackupService) -> None:
        self.backup_service = backup_service

    def _find_candidate_files(
        self,
        ssh_conn: SSHConnection,
        raw_href: str,
        normalized_href: str,
    ) -> tuple[list[str], list[str]]:
        found: list[str] = []
        warnings: list[str] = []
        for needle in _search_needles(raw_href, normalized_href):
            files, warn = ssh_conn.find_files_containing(self.backup_service.wp_root_path, needle)
            if warn:
                warnings.append(warn)
            for fp in files:
                norm_fp = posixpath.normpath(fp)
                if is_within_root(norm_fp, self.backup_service.wp_root_path) and norm_fp not in found:
                    found.append(norm_fp)
        return found, warnings

    def mitigate_findings(
        self,
        ssh_conn: SSHConnection,
        findings: list[dict[str, Any]],
        dry_run: bool = True,
    ) -> list[MitigationResult]:
        """
        Setiap item di `findings` diharapkan memiliki:
          - page_url, href, raw_href
          - rule_decision (output dari RuleEngine.evaluate)
        Backup dibuat sekali per file sebelum perubahan pertama pada batch ini.
        """
        file_backups: dict[str, BackupRecord] = {}
        results: list[MitigationResult] = []

        for item in findings:
            page_url = item["page_url"]
            href = item["href"]
            raw_href = item.get("raw_href") or href
            decision = item.get("rule_decision") or {}
            primary_rule = decision.get("primary_rule")
            rule_code = primary_rule.rule_code if primary_rule else "MANUAL"
            now_iso = datetime.now(timezone.utc).isoformat()

            if primary_rule is None:
                results.append(
                    MitigationResult(
                        page_url=page_url,
                        href=href,
                        raw_href=raw_href,
                        rule_code=rule_code,
                        action_taken="manual_review",
                        status="pending",
                        notes=decision.get("reason", "Tidak ada aturan mitigasi yang cocok."),
                        executed_at=now_iso,
                    )
                )
                continue

            candidate_files, warnings = self._find_candidate_files(ssh_conn, raw_href, href)
            if not candidate_files:
                note = (
                    "Tautan tidak ditemukan pada file PHP/HTML di dalam WP_ROOT_PATH. "
                    "Kemungkinan berada di database WordPress (wp_posts/wp_options) atau injeksi JS/obfuscated PHP."
                )
                if warnings:
                    note += f" Peringatan grep: {' | '.join(warnings)}"
                results.append(
                    MitigationResult(
                        page_url=page_url,
                        href=href,
                        raw_href=raw_href,
                        rule_code=rule_code,
                        action_taken="not_found_in_files",
                        status="pending",
                        notes=note,
                        executed_at=now_iso,
                    )
                )
                continue

            modified_files: list[str] = []
            used_backups: list[BackupRecord] = []
            total_removed = 0
            notes_parts: list[str] = []
            had_revert = False
            had_error = False

            for remote_path in candidate_files:
                try:
                    original_bytes = ssh_conn.read_remote_bytes(remote_path)
                    original_text, encoding = _decode_preserving_bytes(original_bytes)
                    updated_text, removed_count = remove_matching_anchor_tags(
                        original_text, page_url, raw_href, href
                    )
                    if removed_count == 0:
                        continue

                    if dry_run:
                        modified_files.append(remote_path)
                        total_removed += removed_count
                        notes_parts.append(f"[DRY-RUN] {removed_count} tag <a> di {remote_path}")
                        continue

                    if remote_path not in file_backups:
                        file_backups[remote_path] = self.backup_service.create_backup(ssh_conn, remote_path)
                    backup_rec = file_backups[remote_path]
                    used_backups.append(backup_rec)

                    new_bytes = updated_text.encode(encoding)
                    ssh_conn.write_remote_bytes(remote_path, new_bytes)

                    written_sha = sha256_bytes(ssh_conn.read_remote_bytes(remote_path))
                    expected_sha = sha256_bytes(new_bytes)
                    if written_sha != expected_sha:
                        self.backup_service.restore_backup(
                            ssh_conn, backup_rec.backup_path, remote_path, backup_rec.checksum_sha256
                        )
                        had_revert = True
                        notes_parts.append(f"Hash tulis tidak cocok; {remote_path} dikembalikan dari backup.")
                        continue

                    lint_ok, lint_msg = _lint_php_if_available(ssh_conn, remote_path)
                    if not lint_ok:
                        self.backup_service.restore_backup(
                            ssh_conn, backup_rec.backup_path, remote_path, backup_rec.checksum_sha256
                        )
                        had_revert = True
                        notes_parts.append(f"PHP lint gagal ({lint_msg}); {remote_path} di-revert.")
                        continue

                    modified_files.append(remote_path)
                    total_removed += removed_count
                    detail = f"Hapus {removed_count} tag <a> di {remote_path}"
                    if lint_msg:
                        detail += f" ({lint_msg})"
                    notes_parts.append(detail)
                except PermissionError as exc:
                    had_error = True
                    notes_parts.append(
                        f"PermissionError pada {remote_path}: {exc}. Periksa kepemilikan user file di server."
                    )
                except Exception as exc:
                    had_error = True
                    notes_parts.append(f"Gagal memproses {remote_path}: {exc}")

            if dry_run:
                status = "dry_run" if total_removed > 0 else "pending"
                action = f"dry_run_remove_by_{rule_code}" if total_removed > 0 else "anchor_pattern_not_matched"
            elif had_revert and total_removed == 0:
                status = "reverted"
                action = f"reverted_by_{rule_code}"
            elif total_removed > 0:
                status = "executed"
                action = f"removed_spam_link_by_{rule_code}"
            elif had_error:
                status = "pending"
                action = f"failed_by_{rule_code}"
            else:
                status = "pending"
                action = "anchor_pattern_not_matched"
                notes_parts.append(
                    "String URL ditemukan di file, tetapi tidak dalam format tag <a> statis."
                )

            if warnings:
                notes_parts.append(f"Peringatan grep: {' | '.join(warnings)}")

            results.append(
                MitigationResult(
                    page_url=page_url,
                    href=href,
                    raw_href=raw_href,
                    rule_code=rule_code,
                    action_taken=action,
                    status=status,
                    matched_files=modified_files,
                    backups=used_backups,
                    removed_count=total_removed,
                    notes=" ; ".join(notes_parts),
                    executed_at=now_iso,
                )
            )

        return results