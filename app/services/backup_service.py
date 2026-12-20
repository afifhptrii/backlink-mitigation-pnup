from __future__ import annotations

import hashlib
import posixpath
import re
import shlex
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import paramiko


@dataclass(frozen=True)
class SSHConfig:
    host: str
    port: int
    username: str
    password: str = ""
    key_path: str = ""
    timeout: int = 15

    @classmethod
    def from_app_config(cls, config_cls) -> "SSHConfig":
        return cls(
            host=config_cls.SSH_HOST,
            port=int(config_cls.SSH_PORT),
            username=config_cls.SSH_USER,
            password=config_cls.SSH_PASSWORD or "",
            key_path=(config_cls.SSH_KEY_PATH or "").strip(),
            timeout=int(config_cls.REQUEST_TIMEOUT),
        )


@dataclass
class BackupRecord:
    source_reference: str
    backup_path: str
    checksum_sha256: str
    size_bytes: int
    created_at: str


@dataclass
class RestoreResult:
    source_reference: str
    backup_path: str
    checksum_sha256: str
    status: str  # 'success' | 'failed'
    notes: str


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_within_root(remote_path: str, root_path: str) -> bool:
    root_norm = posixpath.normpath(root_path.rstrip("/"))
    target_norm = posixpath.normpath(remote_path)
    return target_norm == root_norm or target_norm.startswith(root_norm + "/")


class SSHConnection:
    def __init__(self, ssh_config: SSHConfig) -> None:
        self.ssh_config = ssh_config
        self.client: paramiko.SSHClient | None = None
        self.sftp: paramiko.SFTPClient | None = None

    def __enter__(self) -> "SSHConnection":
        self.connect()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def connect(self) -> None:
        if not self.ssh_config.host or not self.ssh_config.username:
            raise ValueError("SSH_HOST dan SSH_USER wajib diisi di file .env.")

        client = paramiko.SSHClient()
        # Untuk server lab privat (10.0.14.90); pada produksi gunakan known_hosts yang terverifikasi.
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        connect_kwargs = {
            "hostname": self.ssh_config.host,
            "port": self.ssh_config.port,
            "username": self.ssh_config.username,
            "timeout": self.ssh_config.timeout,
            "allow_agent": False,
            "look_for_keys": False,
        }

        if self.ssh_config.key_path:
            key_file = Path(self.ssh_config.key_path).expanduser()
            if not key_file.exists():
                raise FileNotFoundError(f"SSH key tidak ditemukan: {key_file}")
            connect_kwargs["key_filename"] = str(key_file)
        elif self.ssh_config.password:
            connect_kwargs["password"] = self.ssh_config.password
        else:
            raise ValueError("Isi SSH_PASSWORD (atau SSH_KEY_PATH) di file .env.")

        client.connect(**connect_kwargs)
        self.client = client
        self.sftp = client.open_sftp()

    def close(self) -> None:
        if self.sftp is not None:
            self.sftp.close()
            self.sftp = None
        if self.client is not None:
            self.client.close()
            self.client = None

    def run_command(self, command: str, timeout: int = 30) -> tuple[int, str, str]:
        if self.client is None:
            raise RuntimeError("SSH belum terhubung.")
        _, stdout, stderr = self.client.exec_command(command, timeout=timeout)
        exit_code = stdout.channel.recv_exit_status()
        out = stdout.read().decode("utf-8", errors="replace")
        err = stderr.read().decode("utf-8", errors="replace")
        return exit_code, out, err

    def read_remote_bytes(self, remote_path: str) -> bytes:
        if self.sftp is None:
            raise RuntimeError("SFTP belum terhubung.")
        with self.sftp.open(remote_path, "rb") as f:
            return f.read()

    def write_remote_bytes(self, remote_path: str, data: bytes) -> None:
        if self.sftp is None:
            raise RuntimeError("SFTP belum terhubung.")
        with self.sftp.open(remote_path, "wb") as f:
            f.write(data)

    def find_files_containing(self, root_path: str, needle: str, timeout: int = 60) -> tuple[list[str], str]:
        if len(needle) < 5:
            return [], "Needle terlalu pendek untuk pencarian aman."

        cmd = (
            "grep -rIlF "
            "--include='*.php' --include='*.html' --include='*.htm' "
            "--include='*.phtml' --include='*.inc' "
            "--exclude-dir='uploads' --exclude-dir='cache' --exclude-dir='upgrade' "
            f"-- {shlex.quote(needle)} {shlex.quote(root_path)}"
        )
        exit_code, out, err = self.run_command(cmd, timeout=timeout)
        if exit_code == 1:
            return [], ""
        files = [line.strip() for line in out.splitlines() if line.strip()]
        warning = err.strip() if exit_code >= 2 else ""
        return files, warning


class BackupService:
    def __init__(self, backup_dir: str, wp_root_path: str) -> None:
        self.backup_dir = Path(backup_dir)
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        self.wp_root_path = posixpath.normpath(wp_root_path.rstrip("/"))

    def _safe_backup_filename(self, remote_path: str, checksum: str) -> str:
        rel = posixpath.relpath(remote_path, self.wp_root_path)
        sanitized = re.sub(r"[^A-Za-z0-9._-]+", "_", rel).strip("_")
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        return f"{stamp}_{checksum[:8]}_{sanitized}.bak"

    def create_backup(self, ssh_conn: SSHConnection, remote_path: str) -> BackupRecord:
        norm_remote = posixpath.normpath(remote_path)
        if not is_within_root(norm_remote, self.wp_root_path):
            raise ValueError(f"Path berada di luar WP_ROOT_PATH: {norm_remote}")

        raw_bytes = ssh_conn.read_remote_bytes(norm_remote)
        checksum = sha256_bytes(raw_bytes)
        filename = self._safe_backup_filename(norm_remote, checksum)
        local_path = self.backup_dir / filename
        local_path.write_bytes(raw_bytes)

        verify_checksum = sha256_bytes(local_path.read_bytes())
        if verify_checksum != checksum:
            local_path.unlink(missing_ok=True)
            raise RuntimeError(f"Verifikasi checksum backup gagal untuk {norm_remote}")

        return BackupRecord(
            source_reference=norm_remote,
            backup_path=str(local_path),
            checksum_sha256=checksum,
            size_bytes=len(raw_bytes),
            created_at=datetime.now(timezone.utc).isoformat(),
        )

    def restore_backup(
        self,
        ssh_conn: SSHConnection,
        backup_path: str,
        remote_path: str,
        expected_checksum: str | None = None,
    ) -> RestoreResult:
        norm_remote = posixpath.normpath(remote_path)
        if not is_within_root(norm_remote, self.wp_root_path):
            return RestoreResult(
                source_reference=norm_remote,
                backup_path=backup_path,
                checksum_sha256="",
                status="failed",
                notes=f"Path tujuan berada di luar WP_ROOT_PATH: {norm_remote}",
            )

        local_file = Path(backup_path)
        if not local_file.exists():
            return RestoreResult(
                source_reference=norm_remote,
                backup_path=backup_path,
                checksum_sha256="",
                status="failed",
                notes=f"File backup lokal tidak ditemukan: {backup_path}",
            )

        try:
            data = local_file.read_bytes()
            checksum = sha256_bytes(data)
            if expected_checksum and checksum != expected_checksum:
                return RestoreResult(
                    source_reference=norm_remote,
                    backup_path=backup_path,
                    checksum_sha256=checksum,
                    status="failed",
                    notes="Checksum file backup lokal tidak cocok dengan catatan database.",
                )

            ssh_conn.write_remote_bytes(norm_remote, data)
            remote_check = sha256_bytes(ssh_conn.read_remote_bytes(norm_remote))
            if remote_check != checksum:
                return RestoreResult(
                    source_reference=norm_remote,
                    backup_path=backup_path,
                    checksum_sha256=checksum,
                    status="failed",
                    notes="Checksum file di server setelah restore tidak cocok.",
                )

            return RestoreResult(
                source_reference=norm_remote,
                backup_path=backup_path,
                checksum_sha256=checksum,
                status="success",
                notes=f"Berhasil mengembalikan {norm_remote} ({len(data)} byte).",
            )
        except Exception as exc:
            return RestoreResult(
                source_reference=norm_remote,
                backup_path=backup_path,
                checksum_sha256="",
                status="failed",
                notes=f"Gagal restore via SFTP: {exc}",
            )