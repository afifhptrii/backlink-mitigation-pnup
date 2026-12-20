from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from app.services.crawler import CrawledPage, RecursiveCrawler, normalize_url
from app.services.feature_extractor import extract_link_features, parse_style_rules
from app.services.mitigation_service import MitigationResult
from app.services.xgb_detector import XGBSpamDetector


@dataclass
class VerificationItem:
    page_url: str
    href: str
    rule_code: str
    status: str  # 'verified_success' | 'verified_failed' | 'unverifiable' | 'skipped'
    rescan_found_spam: bool | None
    verified_at: str
    notes: str = ""


@dataclass
class VerificationReport:
    items: list[VerificationItem] = field(default_factory=list)
    total_mitigated_target: int = 0
    total_mitigated_success: int = 0
    total_mitigated_failed: int = 0
    total_unverifiable: int = 0
    msr_percentage: float | None = None


class VerificationService:
    def __init__(self, crawler: RecursiveCrawler, detector: XGBSpamDetector) -> None:
        self.crawler = crawler
        self.detector = detector

    def _scan_page_spam_hrefs(self, page: CrawledPage) -> tuple[set[str] | None, str]:
        if page.error is not None or page.http_status == 0 or page.http_status >= 400:
            err_msg = page.error or f"HTTP {page.http_status}"
            return None, f"Halaman gagal di-rescan ({err_msg})."

        style_rules = parse_style_rules(page.html)
        if not page.links:
            return set(), ""

        feats = [
            extract_link_features(
                element=link.element,
                href=link.href,
                anchor_text=link.anchor_text,
                is_external=link.is_external,
                style_rules=style_rules,
            )
            for link in page.links
        ]
        preds = self.detector.predict_batch(feats)
        spam_hrefs = {
            normalize_url(link.href).lower().rstrip("/")
            for link, pred in zip(page.links, preds)
            if pred["label"] == "spam"
        }
        return spam_hrefs, ""

    def verify_mitigations(
        self,
        mitigations: list[MitigationResult],
        start_url: str | None = None,
        full_rescan: bool = False,
    ) -> VerificationReport:
        now_iso = datetime.now(timezone.utc).isoformat()
        target_pages = {normalize_url(m.page_url) for m in mitigations if m.status == "executed"}

        pages_map: dict[str, CrawledPage] = {}
        if full_rescan and start_url:
            for p in self.crawler.crawl(start_url):
                pages_map[normalize_url(p.url)] = p
        else:
            for url in target_pages:
                pages_map[url] = self.crawler._fetch_page(url, depth=0)

        spam_cache: dict[str, tuple[set[str] | None, str]] = {}
        for url in target_pages:
            page = pages_map.get(url)
            if page is None:
                spam_cache[url] = (None, "Halaman tidak ditemukan saat full re-scan.")
            else:
                spam_cache[url] = self._scan_page_spam_hrefs(page)

        report = VerificationReport()
        for m in mitigations:
            if m.status != "executed":
                report.items.append(
                    VerificationItem(
                        page_url=m.page_url,
                        href=m.href,
                        rule_code=m.rule_code,
                        status="skipped",
                        rescan_found_spam=None,
                        verified_at=now_iso,
                        notes=f"Tidak diverifikasi karena status mitigasi='{m.status}'.",
                    )
                )
                continue

            report.total_mitigated_target += 1
            norm_page = normalize_url(m.page_url)
            norm_href = normalize_url(m.href).lower().rstrip("/")
            still_spam_set, err_note = spam_cache.get(norm_page, (None, "Halaman tidak di-cache."))

            if still_spam_set is None:
                report.total_unverifiable += 1
                report.items.append(
                    VerificationItem(
                        page_url=m.page_url,
                        href=m.href,
                        rule_code=m.rule_code,
                        status="unverifiable",
                        rescan_found_spam=None,
                        verified_at=now_iso,
                        notes=err_note,
                    )
                )
            elif norm_href not in still_spam_set:
                report.total_mitigated_success += 1
                report.items.append(
                    VerificationItem(
                        page_url=m.page_url,
                        href=m.href,
                        rule_code=m.rule_code,
                        status="verified_success",
                        rescan_found_spam=False,
                        verified_at=now_iso,
                        notes="Tautan spam sudah tidak ditemukan pada hasil re-scan.",
                    )
                )
            else:
                report.total_mitigated_failed += 1
                report.items.append(
                    VerificationItem(
                        page_url=m.page_url,
                        href=m.href,
                        rule_code=m.rule_code,
                        status="verified_failed",
                        rescan_found_spam=True,
                        verified_at=now_iso,
                        notes="Tautan spam masih terdeteksi pada hasil re-scan.",
                    )
                )

        if report.total_mitigated_target > 0:
            report.msr_percentage = round(
                (report.total_mitigated_success / report.total_mitigated_target) * 100.0, 2
            )
        return report