from __future__ import annotations

import argparse
import atexit
import logging
import os
import shlex
import sys
import threading
import time
from collections import Counter, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apscheduler.events import (
    EVENT_JOB_ERROR,
    EVENT_JOB_EXECUTED,
    EVENT_JOB_MISSED,
    JobExecutionEvent,
)
from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger

from app.config import Config
from app.services.backup_service import BackupService, SSHConfig, SSHConnection
from app.services.crawler import RecursiveCrawler
from app.services.feature_extractor import extract_link_features, parse_style_rules
from app.services.mitigation_service import MitigationService
from app.services.rule_engine import RuleEngine
from app.services.verification import VerificationService
from app.services.xgb_detector import XGBSpamDetector

logger = logging.getLogger(__name__)

JOB_ID = "backlink_pipeline_job"
MAX_RUN_HISTORY = 50

_scheduler: BackgroundScheduler | None = None
_scheduler_lock = threading.Lock()
_pipeline_lock = threading.Lock()
_run_history: deque[PipelineResult] = deque(maxlen=MAX_RUN_HISTORY)
_on_complete_callback: Callable[[PipelineResult], None] | None = None
_atexit_registered = False


def _to_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


@dataclass
class PipelineResult:
    run_id: str
    trigger_source: str
    mode: str
    target_url: str
    started_at: str
    finished_at: str = ""
    duration_seconds: float = 0.0
    status: str = "running"  # running | completed | skipped_busy | failed
    error: str | None = None

    pages_crawled: int = 0
    pages_valid: int = 0
    links_extracted: int = 0
    spam_found_total: int = 0
    spam_found_unique: int = 0
    rule_counts: dict[str, int] = field(default_factory=dict)

    mitigation_counts: dict[str, int] = field(default_factory=dict)
    mitigation_items: list[dict[str, Any]] = field(default_factory=list)

    msr_percentage: float | None = None
    verified_success: int = 0
    verified_failed: int = 0
    verified_target: int = 0
    unverifiable: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _get_scheduler_defaults() -> dict[str, Any]:
    return {
        "enabled": _to_bool(getattr(Config, "SCHEDULER_ENABLED", False), default=False),
        "timezone": str(getattr(Config, "SCHEDULER_TIMEZONE", "Asia/Makassar")).strip() or "Asia/Makassar",
        "mode": str(getattr(Config, "SCHEDULER_MODE", "interval")).strip().lower() or "interval",
        "interval_minutes": max(1, int(getattr(Config, "SCHEDULER_INTERVAL_MINUTES", 60))),
        "cron": str(getattr(Config, "SCHEDULER_CRON", "0 2 * * *")).strip() or "0 2 * * *",
        "dry_run": _to_bool(getattr(Config, "SCHEDULER_DRY_RUN", True), default=True),
        "full_rescan": _to_bool(getattr(Config, "SCHEDULER_FULL_RESCAN", False), default=False),
    }


def _build_trigger(
    mode: str,
    interval_minutes: int,
    cron_expr: str,
    tz_name: str,
) -> IntervalTrigger | CronTrigger:
    mode_norm = mode.strip().lower()
    if mode_norm == "interval":
        if interval_minutes < 1:
            raise ValueError("interval_minutes minimal 1 menit.")
        return IntervalTrigger(minutes=interval_minutes, timezone=tz_name)
    if mode_norm == "cron":
        parts = cron_expr.split()
        if len(parts) != 5:
            raise ValueError(
                f"Format cron harus 5 kolom (menit jam tanggal bulan hari), diterima: {cron_expr!r}"
            )
        return CronTrigger.from_crontab(cron_expr, timezone=tz_name)
    raise ValueError(f"Mode scheduler tidak dikenal: {mode!r} (gunakan 'interval' atau 'cron').")


def _on_job_event(event: JobExecutionEvent) -> None:
    if event.job_id != JOB_ID:
        return
    if event.code == EVENT_JOB_EXECUTED:
        logger.info("[SCHEDULER] Job %s selesai dijalankan.", event.job_id)
    elif event.code == EVENT_JOB_MISSED:
        logger.warning("[SCHEDULER] Job %s terlewat jadwalnya (misfire).", event.job_id)
    elif event.code == EVENT_JOB_ERROR:
        logger.error("[SCHEDULER] Job %s mengalami error: %s", event.job_id, event.exception)


def set_on_complete_callback(callback: Callable[[PipelineResult], None] | None) -> None:
    """Daftarkan hook untuk menyimpan hasil run (mis. logging_service MySQL)."""
    global _on_complete_callback
    _on_complete_callback = callback


def run_mitigation_pipeline(
    *,
    trigger_source: str = "scheduler",
    dry_run: bool | None = None,
    skip_ssh: bool = False,
    full_rescan: bool | None = None,
    max_pages: int | None = None,
    max_depth: int | None = None,
    on_complete: Callable[[PipelineResult], None] | None = None,
) -> PipelineResult:
    """Menjalankan pipeline lengkap: crawl -> ekstraksi -> XGBoost -> rule -> backup -> mitigasi -> verifikasi."""
    defaults = _get_scheduler_defaults()
    use_dry_run = defaults["dry_run"] if dry_run is None else dry_run
    use_full_rescan = defaults["full_rescan"] if full_rescan is None else full_rescan
    use_max_pages = Config.MAX_CRAWL_PAGES if max_pages is None else max_pages
    use_max_depth = Config.MAX_CRAWL_DEPTH if max_depth is None else max_depth

    mode_label = "skip_ssh" if skip_ssh else ("dry_run" if use_dry_run else "execute")
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    result = PipelineResult(
        run_id=run_id,
        trigger_source=trigger_source,
        mode=mode_label,
        target_url=Config.TARGET_BASE_URL,
        started_at=_now_iso(),
    )

    acquired = _pipeline_lock.acquire(blocking=False)
    if not acquired:
        result.status = "skipped_busy"
        result.finished_at = _now_iso()
        result.error = "Pipeline sebelumnya masih berjalan; eksekusi dilewati agar tidak tumpang tindih."
        logger.warning("[PIPELINE %s] %s", run_id, result.error)
        _run_history.appendleft(result)
        return result

    t_start = time.time()
    logger.info(
        "[PIPELINE %s] Mulai | trigger=%s | mode=%s | target=%s (depth<=%d, max_pages=%d)",
        run_id,
        trigger_source,
        mode_label,
        Config.TARGET_BASE_URL,
        use_max_depth,
        use_max_pages,
    )

    try:
        # 1. Crawling
        crawler = RecursiveCrawler(
            allowed_domain=Config.ALLOWED_DOMAIN,
            max_depth=use_max_depth,
            max_pages=use_max_pages,
            timeout=Config.REQUEST_TIMEOUT,
            verify_ssl=Config.VERIFY_SSL,
            user_agent=Config.USER_AGENT,
            delay_seconds=Config.CRAWL_DELAY_SECONDS,
        )
        detector = XGBSpamDetector(model_path=Config.MODEL_PATH, threshold=Config.SPAM_THRESHOLD)
        rule_engine = RuleEngine()
        backup_service = BackupService(Config.BACKUP_DIR, Config.WP_ROOT_PATH)
        mitigation_service = MitigationService(backup_service)
        verification_service = VerificationService(crawler, detector)

        pages = crawler.crawl(Config.TARGET_BASE_URL)
        valid_pages = [p for p in pages if not p.error]
        result.pages_crawled = len(pages)
        result.pages_valid = len(valid_pages)
        logger.info(
            "[PIPELINE %s] Crawl selesai: %d halaman (%d valid).",
            run_id,
            result.pages_crawled,
            result.pages_valid,
        )

        # 2. Ekstraksi 7 fitur HTML/CSS
        records = []
        for page in valid_pages:
            style_rules = parse_style_rules(page.html)
            for link in page.links:
                feats = extract_link_features(
                    element=link.element,
                    href=link.href,
                    anchor_text=link.anchor_text,
                    is_external=link.is_external,
                    style_rules=style_rules,
                )
                records.append((link, feats))
        result.links_extracted = len(records)

        # 3. Klasifikasi XGBoost + Evaluasi Rule Engine (R01-R05)
        findings: list[dict[str, Any]] = []
        if records:
            preds = detector.predict_batch([r[1] for r in records])
            for (link, feats), pred in zip(records, preds):
                decision = rule_engine.evaluate(feats, pred)
                if decision is None:
                    continue
                findings.append(
                    {
                        "page_url": link.page_url,
                        "href": link.href,
                        "raw_href": link.raw_href,
                        "anchor_text": link.anchor_text,
                        "features": feats,
                        "prediction": pred,
                        "rule_decision": decision,
                    }
                )

        unique_keys = {(f["href"], f["anchor_text"]) for f in findings}
        rule_counter: Counter[str] = Counter()
        for f in findings:
            primary = f["rule_decision"].get("primary_rule")
            rule_counter[primary.rule_code if primary else "MANUAL"] += 1

        result.spam_found_total = len(findings)
        result.spam_found_unique = len(unique_keys)
        result.rule_counts = dict(rule_counter)

        logger.info(
            "[PIPELINE %s] Deteksi selesai: %d link | %d temuan spam (%d unik) | rules=%s",
            run_id,
            result.links_extracted,
            result.spam_found_total,
            result.spam_found_unique,
            result.rule_counts,
        )

        # 4 & 5. Backup + Mitigasi file (SSH/SFTP) + Verifikasi (Re-scan MSR)
        if findings and not skip_ssh:
            ssh_cfg = SSHConfig.from_app_config(Config)
            with SSHConnection(ssh_cfg) as ssh_conn:
                quoted_root = shlex.quote(Config.WP_ROOT_PATH)
                _, out, _ = ssh_conn.run_command(f"test -d {quoted_root} && echo OK || echo MISSING")
                if "OK" not in out:
                    raise FileNotFoundError(
                        f"WP_ROOT_PATH tidak ditemukan di server: {Config.WP_ROOT_PATH}"
                    )

                # Cache hasil grep SSH agar URL spam berulang hanya dicari 1x per run
                orig_find = ssh_conn.find_files_containing
                find_cache: dict[tuple[str, str], tuple[list[str], str]] = {}

                def cached_find(root_path: str, needle: str, timeout: int = 60):
                    key = (root_path, needle)
                    if key not in find_cache:
                        find_cache[key] = orig_find(root_path, needle, timeout=timeout)
                    return find_cache[key]

                ssh_conn.find_files_containing = cached_find
                mit_results = mitigation_service.mitigate_findings(
                    ssh_conn, findings, dry_run=use_dry_run
                )

            mit_counter: Counter[str] = Counter()
            for res in mit_results:
                mit_counter[res.status] += 1
                result.mitigation_items.append(
                    {
                        "status": res.status,
                        "rule_code": res.rule_code,
                        "href": res.href,
                        "action_taken": res.action_taken,
                        "notes": res.notes,
                        "backups": [
                            {
                                "backup_path": str(b.backup_path),
                                "checksum_sha256": b.checksum_sha256,
                            }
                            for b in res.backups
                        ],
                    }
                )
            result.mitigation_counts = dict(mit_counter)

            logger.info(
                "[PIPELINE %s] Mitigasi (%s) selesai: %s",
                run_id,
                mode_label,
                result.mitigation_counts,
            )

            if not use_dry_run and mit_results:
                report = verification_service.verify_mitigations(
                    mit_results,
                    start_url=Config.TARGET_BASE_URL,
                    full_rescan=use_full_rescan,
                )
                result.msr_percentage = report.msr_percentage
                result.verified_success = report.total_mitigated_success
                result.verified_failed = report.total_mitigated_failed
                result.verified_target = report.total_mitigated_target
                result.unverifiable = report.total_unverifiable
                logger.info(
                    "[PIPELINE %s] Verifikasi selesai: MSR=%.2f%% (%d/%d berhasil, %d gagal, %d tak terverifikasi)",
                    run_id,
                    result.msr_percentage,
                    result.verified_success,
                    result.verified_target,
                    result.verified_failed,
                    result.unverifiable,
                )

        result.status = "completed"
    except Exception as exc:
        result.status = "failed"
        result.error = f"{type(exc).__name__}: {exc}"
        logger.exception("[PIPELINE %s] Gagal: %s", run_id, result.error)
    finally:
        result.duration_seconds = round(time.time() - t_start, 2)
        result.finished_at = _now_iso()
        _run_history.appendleft(result)
        _pipeline_lock.release()

    # Hook penyimpanan persisten (mis. MySQL logging_service)
    hook = on_complete or _on_complete_callback
    if hook is not None:
        try:
            hook(result)
        except Exception:
            logger.exception("[PIPELINE %s] Callback on_complete gagal.", run_id)

    return result


def start_scheduler(
    *,
    mode: str | None = None,
    interval_minutes: int | None = None,
    cron_expr: str | None = None,
    tz_name: str | None = None,
    dry_run: bool | None = None,
    full_rescan: bool | None = None,
    skip_ssh: bool = False,
    run_immediately: bool = False,
    force: bool = False,
    app: Any | None = None,
) -> BackgroundScheduler | None:
    """Memulai BackgroundScheduler APScheduler 3.x dengan guard Flask reloader."""
    global _scheduler, _atexit_registered

    defaults = _get_scheduler_defaults()
    if not force and not defaults["enabled"]:
        logger.info("[SCHEDULER] Nonaktif (SCHEDULER_ENABLED=false).")
        return None

    # Cegah inisialisasi ganda saat Flask debug reloader aktif
    if app is not None and getattr(app, "debug", False):
        if os.environ.get("WERKZEUG_RUN_MAIN") != "true":
            logger.info("[SCHEDULER] Dilewati pada proses reloader induk Flask.")
            return None

    use_mode = defaults["mode"] if mode is None else mode
    use_interval = defaults["interval_minutes"] if interval_minutes is None else interval_minutes
    use_cron = defaults["cron"] if cron_expr is None else cron_expr
    use_tz = defaults["timezone"] if tz_name is None else tz_name
    use_dry_run = defaults["dry_run"] if dry_run is None else dry_run
    use_full_rescan = defaults["full_rescan"] if full_rescan is None else full_rescan

    trigger = _build_trigger(use_mode, use_interval, use_cron, use_tz)

    with _scheduler_lock:
        if _scheduler is None or not _scheduler.running:
            _scheduler = BackgroundScheduler(
                timezone=use_tz,
                job_defaults={
                    "coalesce": True,
                    "max_instances": 1,
                    "misfire_grace_time": 300,
                },
            )
            _scheduler.add_listener(
                _on_job_event,
                EVENT_JOB_EXECUTED | EVENT_JOB_ERROR | EVENT_JOB_MISSED,
            )
            _scheduler.start()
            if not _atexit_registered:
                atexit.register(stop_scheduler)
                _atexit_registered = True

        _scheduler.add_job(
            func=run_mitigation_pipeline,
            trigger=trigger,
            id=JOB_ID,
            name="Backlink Spam Mitigation Pipeline",
            replace_existing=True,
            next_run_time=datetime.now(timezone.utc) if run_immediately else None,
            kwargs={
                "trigger_source": "scheduler",
                "dry_run": use_dry_run,
                "full_rescan": use_full_rescan,
                "skip_ssh": skip_ssh,
            },
        )
        # Jika next_run_time=None, APScheduler 3.x menambahkan job dalam keadaan paused;
        # resume otomatis agar jadwal normal aktif.
        job = _scheduler.get_job(JOB_ID)
        if not run_immediately and job is not None and job.next_run_time is None:
            _scheduler.resume_job(JOB_ID)
            job = _scheduler.get_job(JOB_ID)

        logger.info(
            "[SCHEDULER] Aktif | mode=%s | tz=%s | dry_run=%s | next_run=%s",
            use_mode,
            use_tz,
            use_dry_run,
            job.next_run_time if job else None,
        )
        return _scheduler


def stop_scheduler() -> None:
    global _scheduler
    with _scheduler_lock:
        if _scheduler is not None and _scheduler.running:
            _scheduler.shutdown(wait=False)
            logger.info("[SCHEDULER] Dihentikan.")
        _scheduler = None


def pause_scheduler() -> bool:
    with _scheduler_lock:
        if _scheduler is None or _scheduler.get_job(JOB_ID) is None:
            return False
        _scheduler.pause_job(JOB_ID)
        logger.info("[SCHEDULER] Job dijeda.")
        return True


def resume_scheduler() -> bool:
    with _scheduler_lock:
        if _scheduler is None or _scheduler.get_job(JOB_ID) is None:
            return False
        _scheduler.resume_job(JOB_ID)
        logger.info("[SCHEDULER] Job dilanjutkan.")
        return True


def reschedule_job(
    *,
    mode: str,
    interval_minutes: int | None = None,
    cron_expr: str | None = None,
    tz_name: str | None = None,
) -> dict[str, Any]:
    defaults = _get_scheduler_defaults()
    use_tz = tz_name or defaults["timezone"]
    use_interval = defaults["interval_minutes"] if interval_minutes is None else interval_minutes
    use_cron = defaults["cron"] if cron_expr is None else cron_expr
    trigger = _build_trigger(mode, use_interval, use_cron, use_tz)

    with _scheduler_lock:
        if _scheduler is None or not _scheduler.running:
            raise RuntimeError("Scheduler belum berjalan.")
        if _scheduler.get_job(JOB_ID) is None:
            raise RuntimeError("Job terjadwal belum terdaftar.")
        _scheduler.reschedule_job(JOB_ID, trigger=trigger)
        logger.info("[SCHEDULER] Jadwal diperbarui: %s", trigger)
    return get_scheduler_status()


def trigger_now(
    *,
    dry_run: bool | None = None,
    skip_ssh: bool = False,
    full_rescan: bool | None = None,
) -> dict[str, Any]:
    """Picu eksekusi manual di thread background (non-blocking untuk Flask route)."""
    if _pipeline_lock.locked():
        return {"started": False, "reason": "Pipeline sedang berjalan."}

    worker = threading.Thread(
        target=run_mitigation_pipeline,
        name="manual-backlink-pipeline",
        daemon=True,
        kwargs={
            "trigger_source": "manual",
            "dry_run": dry_run,
            "skip_ssh": skip_ssh,
            "full_rescan": full_rescan,
        },
    )
    worker.start()
    return {"started": True, "reason": "Pipeline dijalankan di background."}


def get_scheduler_status() -> dict[str, Any]:
    defaults = _get_scheduler_defaults()
    running = bool(_scheduler is not None and _scheduler.running)
    job = _scheduler.get_job(JOB_ID) if running and _scheduler is not None else None
    return {
        "running": running,
        "pipeline_busy": _pipeline_lock.locked(),
        "job_registered": job is not None,
        "job_paused": bool(job is not None and job.next_run_time is None),
        "next_run_time": job.next_run_time.isoformat() if (job and job.next_run_time) else None,
        "trigger": str(job.trigger) if job else None,
        "config": defaults,
        "last_run": _run_history[0].to_dict() if _run_history else None,
    }


def get_run_history(limit: int = 20) -> list[dict[str, Any]]:
    return [r.to_dict() for r in list(_run_history)[: max(1, limit)]]


def _cli_main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    parser = argparse.ArgumentParser(
        description="Scheduler otomatis pipeline mitigasi backlink spam (APScheduler 3.x)"
    )
    parser.add_argument("--once", action="store_true", help="Jalankan pipeline 1x lalu keluar")
    parser.add_argument("--execute", action="store_true", help="Nonaktifkan dry-run (ubah file di server)")
    parser.add_argument("--skip-ssh", action="store_true", help="Lewati koneksi SSH/mitigasi")
    parser.add_argument("--full-rescan", action="store_true", help="Full re-scan saat verifikasi MSR")
    parser.add_argument("--mode", choices=["interval", "cron"], help="Mode jadwal (default dari .env)")
    parser.add_argument("--interval", type=int, help="Interval dalam menit (jika mode=interval)")
    parser.add_argument("--cron", type=str, help="Ekspresi cron 5 kolom (jika mode=cron)")
    parser.add_argument("--run-immediately", action="store_true", help="Eksekusi pertama langsung saat start")
    parser.add_argument("--max-pages", type=int, help="Batas maksimum halaman crawl")
    parser.add_argument("--max-depth", type=int, help="Batas kedalaman crawl")
    args = parser.parse_args()

    dry_run = False if args.execute else None

    if args.once:
        res = run_mitigation_pipeline(
            trigger_source="cli",
            dry_run=True if dry_run is None else dry_run,
            skip_ssh=args.skip_ssh,
            full_rescan=args.full_rescan,
            max_pages=args.max_pages,
            max_depth=args.max_depth,
        )
        print(
            f"\n[SELESAI] status={res.status} | mode={res.mode} | durasi={res.duration_seconds}s\n"
            f"  Halaman : {res.pages_crawled} ({res.pages_valid} valid) | Link: {res.links_extracted}\n"
            f"  Spam    : {res.spam_found_total} total ({res.spam_found_unique} unik) | Rules: {res.rule_counts}\n"
            f"  Mitigasi: {res.mitigation_counts}"
            + (f"\n  MSR     : {res.msr_percentage}%" if res.msr_percentage is not None else "")
            + (f"\n  Error   : {res.error}" if res.error else "")
        )
        return

    start_scheduler(
        mode=args.mode,
        interval_minutes=args.interval,
        cron_expr=args.cron,
        dry_run=True if dry_run is None else dry_run,
        full_rescan=args.full_rescan,
        skip_ssh=args.skip_ssh,
        run_immediately=args.run_immediately,
        force=True,
    )
    status = get_scheduler_status()
    print(
        f"Scheduler berjalan | trigger={status['trigger']} | next_run={status['next_run_time']}\n"
        f"Tekan Ctrl+C untuk berhenti."
    )
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nMenghentikan scheduler...")
        stop_scheduler()


if __name__ == "__main__":
    _cli_main()