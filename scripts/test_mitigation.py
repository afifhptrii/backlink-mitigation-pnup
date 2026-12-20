import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.config import Config
from app.services.backup_service import BackupService, SSHConfig, SSHConnection
from app.services.crawler import RecursiveCrawler
from app.services.feature_extractor import extract_link_features, parse_style_rules
from app.services.mitigation_service import MitigationService
from app.services.rule_engine import RuleEngine
from app.services.verification import VerificationService
from app.services.xgb_detector import XGBSpamDetector


def main() -> None:
    parser = argparse.ArgumentParser(description="Uji pipeline deteksi -> rule engine -> backup -> mitigasi -> verifikasi")
    parser.add_argument("--execute", action="store_true", help="Jalankan mitigasi nyata (default: dry-run)")
    parser.add_argument("--full-rescan", action="store_true", help="Lakukan full re-scan saat verifikasi")
    parser.add_argument(
        "--restore",
        nargs=2,
        metavar=("LOCAL_BACKUP", "REMOTE_PATH"),
        help="Kembalikan file di server dari backup lokal",
    )
    args = parser.parse_args()

    ssh_cfg = SSHConfig.from_app_config(Config)
    backup_service = BackupService(Config.BACKUP_DIR, Config.WP_ROOT_PATH)

    if args.restore:
        local_backup, remote_path = args.restore
        with SSHConnection(ssh_cfg) as ssh_conn:
            res = backup_service.restore_backup(ssh_conn, local_backup, remote_path)
            print(f"[RESTORE] status={res.status} | {res.notes}")
        return

    print(f"Target URL   : {Config.TARGET_BASE_URL} (depth <= {Config.MAX_CRAWL_DEPTH})")
    print(f"WP_ROOT_PATH : {Config.WP_ROOT_PATH}")
    print(f"Mode         : {'EXECUTE (mengubah file di server)' if args.execute else 'DRY-RUN (aman, baca saja)'}")

    crawler = RecursiveCrawler(
        allowed_domain=Config.ALLOWED_DOMAIN,
        max_depth=Config.MAX_CRAWL_DEPTH,
        max_pages=Config.MAX_CRAWL_PAGES,
        timeout=Config.REQUEST_TIMEOUT,
        verify_ssl=Config.VERIFY_SSL,
        user_agent=Config.USER_AGENT,
        delay_seconds=Config.CRAWL_DELAY_SECONDS,
    )
    detector = XGBSpamDetector(model_path=Config.MODEL_PATH, threshold=Config.SPAM_THRESHOLD)
    rule_engine = RuleEngine()
    mitigation_service = MitigationService(backup_service)
    verification_service = VerificationService(crawler, detector)

    pages = crawler.crawl(Config.TARGET_BASE_URL)
    records = []
    for page in pages:
        if page.error:
            print(f"  [SKIP] {page.url} -> {page.error}")
            continue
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

    preds = detector.predict_batch([r[1] for r in records])
    findings = []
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

    print(f"\nHalaman di-crawl: {len(pages)} | Total link: {len(records)} | Spam: {len(findings)}")
    if not findings:
        print("Tidak ada backlink spam terdeteksi.")
        return

    for idx, f in enumerate(findings, start=1):
        dec = f["rule_decision"]
        primary = dec["primary_rule"].rule_code if dec["primary_rule"] else "MANUAL"
        print(
            f"  [{idx:02d}] {primary} | prob={f['prediction']['probability_spam']:.4f} "
            f"| {f['href']} | matched={dec['reason']}"
        )

    with SSHConnection(ssh_cfg) as ssh_conn:
        code, out, _ = ssh_conn.run_command(f"test -d '{Config.WP_ROOT_PATH}' && echo OK || echo MISSING")
        if "OK" not in out:
            raise FileNotFoundError(f"WP_ROOT_PATH tidak ditemukan di server: {Config.WP_ROOT_PATH}")

        mit_results = mitigation_service.mitigate_findings(ssh_conn, findings, dry_run=not args.execute)

    print("\n=== Hasil Mitigasi ===")
    for res in mit_results:
        print(f"- [{res.status}] {res.rule_code} | {res.href} | {res.action_taken}")
        print(f"  notes  : {res.notes}")
        for b in res.backups:
            print(f"  backup : {b.backup_path} (sha256={b.checksum_sha256[:12]}...)")

    if args.execute:
        report = verification_service.verify_mitigations(
            mit_results, start_url=Config.TARGET_BASE_URL, full_rescan=args.full_rescan
        )
        print("\n=== Hasil Verifikasi (Re-scan) ===")
        for item in report.items:
            print(f"- [{item.status}] {item.rule_code} | {item.href} | {item.notes}")
        print(
            f"MSR: {report.msr_percentage}% "
            f"({report.total_mitigated_success}/{report.total_mitigated_target} berhasil, "
            f"{report.total_mitigated_failed} gagal, {report.total_unverifiable} tak terverifikasi)"
        )


if __name__ == "__main__":
    main()