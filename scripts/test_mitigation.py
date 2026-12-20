import argparse
import sys
import time
from collections import defaultdict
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
    parser = argparse.ArgumentParser(
        description="Uji pipeline deteksi -> rule engine -> backup -> mitigasi -> verifikasi"
    )
    parser.add_argument("--execute", action="store_true", help="Jalankan mitigasi nyata (default: dry-run)")
    parser.add_argument("--full-rescan", action="store_true", help="Lakukan full re-scan saat verifikasi")
    parser.add_argument("--skip-ssh", action="store_true", help="Hanya jalankan deteksi & rule engine tanpa SSH")
    parser.add_argument("--max-pages", type=int, default=Config.MAX_CRAWL_PAGES, help="Batas halaman crawl")
    parser.add_argument("--max-depth", type=int, default=Config.MAX_CRAWL_DEPTH, help="Batas kedalaman crawl")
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
            print(f"[RESTORE] status={res.status} | {res.notes}", flush=True)
        return

    print(f"Target URL   : {Config.TARGET_BASE_URL} (depth <= {args.max_depth}, max_pages={args.max_pages})", flush=True)
    print(f"WP_ROOT_PATH : {Config.WP_ROOT_PATH}", flush=True)
    mode_label = "DETEKSI SAJA (skip SSH)" if args.skip_ssh else (
        "EXECUTE (mengubah file di server)" if args.execute else "DRY-RUN (aman, baca saja)"
    )
    print(f"Mode         : {mode_label}\n", flush=True)

    crawler = RecursiveCrawler(
        allowed_domain=Config.ALLOWED_DOMAIN,
        max_depth=args.max_depth,
        max_pages=args.max_pages,
        timeout=Config.REQUEST_TIMEOUT,
        verify_ssl=Config.VERIFY_SSL,
        user_agent=Config.USER_AGENT,
        delay_seconds=Config.CRAWL_DELAY_SECONDS,
    )

    orig_fetch = crawler._fetch_page
    crawl_count = 0

    def logged_fetch(url: str, depth: int):
        nonlocal crawl_count
        crawl_count += 1
        t0 = time.time()
        page = orig_fetch(url, depth)
        dt = time.time() - t0
        info = f"SKIP ({page.error})" if page.error else f"HTTP {page.http_status} | {len(page.links)} link"
        print(f"  [CRAWL {crawl_count:03d}/{args.max_pages}] d={depth} ({dt:.2f}s) {url} -> {info}", flush=True)
        return page

    crawler._fetch_page = logged_fetch

    detector = XGBSpamDetector(model_path=Config.MODEL_PATH, threshold=Config.SPAM_THRESHOLD)
    rule_engine = RuleEngine()
    mitigation_service = MitigationService(backup_service)
    verification_service = VerificationService(crawler, detector)

    t_start = time.time()
    pages = crawler.crawl(Config.TARGET_BASE_URL)
    print(f"\nCrawl selesai: {len(pages)} halaman dalam {time.time() - t_start:.2f}s", flush=True)

    t_ext = time.time()
    records = []
    valid_pages = [p for p in pages if not p.error]
    for i, page in enumerate(valid_pages, start=1):
        t_p = time.time()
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
        print(
            f"  [EXTRACT {i:03d}/{len(valid_pages)}] {len(page.links)} link ({time.time() - t_p:.2f}s) -> {page.url}",
            flush=True,
        )

    print(f"Ekstraksi selesai: {len(records)} link dalam {time.time() - t_ext:.2f}s", flush=True)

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

    print(f"\nRingkasan: {len(pages)} halaman | {len(records)} link | {len(findings)} temuan spam", flush=True)
    if not findings:
        print("Tidak ada backlink spam terdeteksi.", flush=True)
        return

    grouped: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for f in findings:
        grouped[(f["href"], f["anchor_text"])].append(f)

    print(f"Temuan spam unik (href + anchor): {len(grouped)}", flush=True)
    for idx, ((href, anchor), items) in enumerate(grouped.items(), start=1):
        sample = items[0]
        dec = sample["rule_decision"]
        primary = dec["primary_rule"].rule_code if dec["primary_rule"] else "MANUAL"
        print(
            f"\n  [{idx:02d}] {primary} | {sample['prediction']['status']} "
            f"prob={sample['prediction']['probability_spam']:.4f} | muncul {len(items)}x\n"
            f"       href    : {href}\n"
            f"       anchor  : {anchor!r}\n"
            f"       contoh  : {sample['page_url']}\n"
            f"       matched : {dec['reason']}\n"
            f"       features: {sample['features']}",
            flush=True,
        )

    if args.skip_ssh:
        return

    print("\nMenghubungkan SSH untuk pencarian file sumber...", flush=True)
    with SSHConnection(ssh_cfg) as ssh_conn:
        _, out, _ = ssh_conn.run_command(f"test -d '{Config.WP_ROOT_PATH}' && echo OK || echo MISSING")
        if "OK" not in out:
            raise FileNotFoundError(f"WP_ROOT_PATH tidak ditemukan di server: {Config.WP_ROOT_PATH}")

        orig_find = ssh_conn.find_files_containing
        find_cache: dict[tuple[str, str], tuple[list[str], str]] = {}

        def cached_find(root_path: str, needle: str, timeout: int = 60):
            key = (root_path, needle)
            if key not in find_cache:
                print(f"  [SSH GREP] mencari {needle!r}...", flush=True)
                t_g = time.time()
                find_cache[key] = orig_find(root_path, needle, timeout=timeout)
                print(f"             -> {len(find_cache[key][0])} file ({time.time() - t_g:.2f}s)", flush=True)
            return find_cache[key]

        ssh_conn.find_files_containing = cached_find
        mit_results = mitigation_service.mitigate_findings(ssh_conn, findings, dry_run=not args.execute)

    print("\n=== Hasil Mitigasi ===", flush=True)
    shown_keys: set[tuple[str, str, str]] = set()
    for res in mit_results:
        key = (res.status, res.href, res.notes)
        if not args.execute and key in shown_keys:
            continue
        shown_keys.add(key)
        print(f"- [{res.status}] {res.rule_code} | {res.href} | {res.action_taken}", flush=True)
        print(f"  notes  : {res.notes}", flush=True)
        for b in res.backups:
            print(f"  backup : {b.backup_path} (sha256={b.checksum_sha256[:12]}...)", flush=True)

    if args.execute:
        report = verification_service.verify_mitigations(
            mit_results, start_url=Config.TARGET_BASE_URL, full_rescan=args.full_rescan
        )
        print("\n=== Hasil Verifikasi (Re-scan) ===", flush=True)
        for item in report.items:
            print(f"- [{item.status}] {item.rule_code} | {item.href} | {item.notes}", flush=True)
        print(
            f"MSR: {report.msr_percentage}% "
            f"({report.total_mitigated_success}/{report.total_mitigated_target} berhasil, "
            f"{report.total_mitigated_failed} gagal, {report.total_unverifiable} tak terverifikasi)",
            flush=True,
        )


if __name__ == "__main__":
    main()