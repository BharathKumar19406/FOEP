import logging
import re
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from foep.credibility.sources import get_source_credibility
from foep.normalize.schema import Evidence

logger = logging.getLogger(__name__)

CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

KNOWN_MALWARE_FAMILIES = {
    "emotet",
    "trickbot",
    "qakbot",
    "qbot",
    "cobaltstrike",
    "cobalt strike",
    "lockbit",
    "conti",
    "ryuk",
    "wannacry",
    "mirai",
    "remcos",
    "agenttesla",
    "agent tesla",
    "redline",
    "vidar",
    "raccoon",
    "icedid",
    "bumblebee",
    "blackcat",
    "alphv",
    "clop",
    "revil",
    "maze",
    "zeus",
    "dridex",
    "formbook",
    "asyncrat",
    "njrat",
    "lokibot",
    "sliver",
    "metasploit",
}

C2_KEYWORDS = {
    "c2",
    "c&c",
    "command and control",
    "command-and-control",
    "command_and_control",
    "botnet",
    "beacon",
    "malware_c2",
    "c2_server",
    "cobalt strike",
    "cobaltstrike",
    "dropper",
    "rat",
}


IGNORED_METADATA_KEYS = {
    "case_id",
    "evidence_id",
    "extracted_from_evidence_id",
    "linkage_group_id",
    "linked_entities",
    "regional_mask",
    "credibility_adjustments",
    "original_credibility_score",
    "custody",
    "chain_of_custody",
}

C2_REGEX = re.compile(
    r"\b(c2|c&c|command\s+and\s+control|command[-_]and[-_]control|botnet|beacon|malware_c2|c2_server|cobalt\s*strike|dropper|rat)\b",
    re.IGNORECASE,
)


class CredibilityScorer:
    """
    Source-aware decay-and-boost credibility scoring engine.

    Combines base source credibility, cross-source corroboration boost,
    threat-intelligence boost (known malware families, C2 infrastructure,
    and high-severity CVEs), time-decay penalty, and conflict penalty.
    """

    def __init__(
        self,
        max_corroboration_bonus: int = 20,
        max_threat_boost: int = 25,
        malware_boost: int = 15,
        c2_boost: int = 15,
        cve_boost: int = 10,
        age_penalty_per_day: int = 2,
        age_grace_days: int = 30,
        max_age_penalty: int = 30,
        conflict_penalty: int = 15,
        min_credibility: int = 10,
    ):
        self.max_corroboration_bonus = max_corroboration_bonus
        self.max_threat_boost = max_threat_boost
        self.malware_boost = malware_boost
        self.c2_boost = c2_boost
        self.cve_boost = cve_boost
        self.age_penalty_per_day = age_penalty_per_day
        self.age_grace_days = max(0, age_grace_days)
        self.max_age_penalty = max_age_penalty
        self.conflict_penalty = conflict_penalty
        self.min_credibility = min_credibility

    def score_evidence_batch(self, evidence_list: List[Evidence]) -> List[Evidence]:
        """Score a batch of Evidence objects using the decay-and-boost model."""
        if not evidence_list:
            return []

        entity_groups = self._group_by_entity(evidence_list)
        conflict_map = self._detect_conflicts(entity_groups)

        scored_evidence = []
        for evidence in evidence_list:
            new_score, breakdown = self._compute_score_with_breakdown(
                evidence, entity_groups, conflict_map
            )

            metadata = dict(evidence.metadata)
            metadata["original_credibility_score"] = evidence.credibility_score
            metadata["credibility_adjustments"] = breakdown

            scored_evidence.append(
                Evidence(
                    evidence_id=evidence.evidence_id,
                    entity_type=evidence.entity_type,
                    entity_value=evidence.entity_value,
                    observation_type=evidence.observation_type,
                    source=evidence.source,
                    metadata=metadata,
                    credibility_score=new_score,
                    sha256_hash=evidence.sha256_hash,
                )
            )

        return scored_evidence

    def _group_by_entity(
        self, evidence_list: List[Evidence]
    ) -> Dict[tuple, List[Evidence]]:
        groups = defaultdict(list)
        for ev in evidence_list:
            case_scope = (ev.metadata or {}).get("case_id") or ""
            key = (case_scope, ev.entity_type, ev.entity_value.lower())
            groups[key].append(ev)
        return groups

    def _detect_conflicts(
        self, entity_groups: Dict[tuple, List[Evidence]]
    ) -> Dict[str, bool]:
        conflicts = {}
        for _, evidence_group in entity_groups.items():
            if len(evidence_group) < 2:
                continue

            scores = [ev.credibility_score for ev in evidence_group]
            if max(scores) - min(scores) > 40:
                for ev in evidence_group:
                    conflicts[ev.evidence_id] = True

            sources = [ev.source for ev in evidence_group]
            has_forensic = any(
                src in {"disk_image", "volatility3", "log_parser"} for src in sources
            )
            has_low_osint = any(
                src not in {"disk_image", "volatility3", "log_parser"}
                and get_source_credibility(src) < 50
                for src in sources
            )
            if has_forensic and has_low_osint:
                for ev in evidence_group:
                    if ev.source not in {"disk_image", "volatility3", "log_parser"}:
                        conflicts[ev.evidence_id] = True

        return conflicts

    def _flatten_metadata_text(self, value: Any, skip_ignored: bool = False) -> str:
        if value is None:
            return ""
        if isinstance(value, str):
            return value.lower()
        if isinstance(value, dict):
            return " ".join(
                f"{str(k).lower()} {self._flatten_metadata_text(v)}"
                for k, v in value.items()
                if not (skip_ignored and str(k) in IGNORED_METADATA_KEYS)
            )
        if isinstance(value, (list, tuple, set)):
            return " ".join(self._flatten_metadata_text(v) for v in value)
        return str(value).lower()

    def _extract_high_severity_cve(self, evidence: Evidence) -> bool:
        meta = evidence.metadata or {}

        for key in ("cvss", "cvss_score", "max_cvss"):
            val = meta.get(key)
            if isinstance(val, (int, float)) and val >= 7.0:
                return True

        threat_intel = meta.get("threat_intel")
        if isinstance(threat_intel, dict):
            for key in ("cvss", "cvss_score", "max_cvss"):
                val = threat_intel.get(key)
                if isinstance(val, (int, float)) and val >= 7.0:
                    return True

        vulns = meta.get("vulnerabilities") or meta.get("vulns") or meta.get("cves")
        if isinstance(vulns, dict):
            for cve_id, info in vulns.items():
                if CVE_PATTERN.search(str(cve_id)):
                    if isinstance(info, dict):
                        cvss = info.get("cvss")
                        if isinstance(cvss, (int, float)) and cvss >= 7.0:
                            return True
                    else:
                        return True
        elif isinstance(vulns, list):
            for item in vulns:
                if isinstance(item, dict):
                    cvss = item.get("cvss") or item.get("cvss_score")
                    sev = str(item.get("severity", "")).lower()
                    if (isinstance(cvss, (int, float)) and cvss >= 7.0) or sev in {
                        "high",
                        "critical",
                    }:
                        return True
                elif isinstance(item, str) and CVE_PATTERN.search(item):
                    return True

        text = f"{evidence.entity_value} {self._flatten_metadata_text(meta)}"
        if CVE_PATTERN.search(text):
            if any(term in text for term in ("critical", "high severity", "high-severity", "rce", "exploit")):
                return True

        return False

    def _compute_threat_boost(self, evidence: Evidence) -> Tuple[int, List[str]]:
        """
        Compute threat boost for indicators tied to known malware families,
        C2 infrastructure, or high-severity CVEs.
        """
        if self.max_threat_boost <= 0:
            return 0, []

        meta = evidence.metadata or {}
        combined_text = f"{evidence.entity_value.lower()} {self._flatten_metadata_text(meta, skip_ignored=True)}"
        boost = 0
        reasons: List[str] = []

        malware_hit = False
        families = meta.get("malware_families") or meta.get("malware_family")
        if families:
            malware_hit = True
        elif any(fam in combined_text for fam in KNOWN_MALWARE_FAMILIES):
            malware_hit = True
        if malware_hit:
            boost += self.malware_boost
            reasons.append("malware_family")

        c2_hit = bool(C2_REGEX.search(combined_text))
        threat_intel = meta.get("threat_intel")
        if isinstance(threat_intel, dict):
            indicators = threat_intel.get("indicators", [])
            if isinstance(indicators, list):
                for ind in indicators:
                    if isinstance(ind, dict):
                        itype = str(ind.get("type", ind.get("indicator_type", ""))).lower()
                        idesc = str(ind.get("description", "")).lower()
                        if any(kw in f"{itype} {idesc}" for kw in C2_KEYWORDS):
                            c2_hit = True
                            break
        if c2_hit:
            boost += self.c2_boost
            reasons.append("c2_infrastructure")

        if self._extract_high_severity_cve(evidence):
            boost += self.cve_boost
            reasons.append("high_severity_cve")

        if boost == 0 and isinstance(threat_intel, dict):
            level = str(threat_intel.get("threat_level", "")).lower()
            if threat_intel.get("is_malicious") and level in {"critical", "high"}:
                boost = min(self.max_threat_boost, 10)
                reasons.append(f"malicious_{level}")

        return min(self.max_threat_boost, boost), reasons

    def _compute_score(
        self,
        evidence: Evidence,
        entity_groups: Dict[tuple, List[Evidence]],
        conflict_map: Dict[str, bool],
    ) -> int:
        score, _ = self._compute_score_with_breakdown(
            evidence, entity_groups, conflict_map
        )
        return score

    def _compute_score_with_breakdown(
        self,
        evidence: Evidence,
        entity_groups: Dict[tuple, List[Evidence]],
        conflict_map: Dict[str, bool],
    ) -> Tuple[int, Dict[str, Any]]:
        base_score = evidence.credibility_score

        corroboration_bonus = 0
        case_scope = (evidence.metadata or {}).get("case_id") or ""
        key = (case_scope, evidence.entity_type, evidence.entity_value.lower())
        group = entity_groups.get(key, [])
        if len(group) > 1:
            unique_sources = len(set(ev.source for ev in group))
            corroboration_bonus = min(
                self.max_corroboration_bonus,
                (unique_sources - 1) * 5,  # 5 points per additional source
            )

        threat_boost, threat_boost_reasons = self._compute_threat_boost(evidence)

        age_penalty = 0
        if self._has_timestamp(evidence):
            age_days = self._get_age_in_days(evidence)
            if age_days is not None and age_days > self.age_grace_days:
                overdue_days = age_days - self.age_grace_days
                age_penalty = min(
                    self.max_age_penalty, overdue_days * self.age_penalty_per_day
                )

        conflict_penalty = (
            self.conflict_penalty if conflict_map.get(evidence.evidence_id) else 0
        )

        raw_score = (
            base_score
            + corroboration_bonus
            + threat_boost
            - age_penalty
            - conflict_penalty
        )
        final_score = max(self.min_credibility, min(100, raw_score))

        breakdown = {
            "original_score": base_score,
            "corroboration_bonus": corroboration_bonus,
            "threat_boost": threat_boost,
            "threat_boost_reasons": threat_boost_reasons,
            "age_penalty": age_penalty,
            "conflict_penalty": conflict_penalty,
            "final_score": final_score,
        }
        return final_score, breakdown

    def _has_timestamp(self, evidence: Evidence) -> bool:
        ts_fields = {
            "timestamp",
            "created_time",
            "modified_time",
            "breach_date",
            "created_at",
        }
        return any(field in evidence.metadata for field in ts_fields)

    def _get_age_in_days(self, evidence: Evidence) -> Optional[int]:
        ts_fields = [
            "timestamp",
            "created_time",
            "modified_time",
            "breach_date",
            "created_at",
        ]

        now_utc = datetime.now(timezone.utc)
        for field in ts_fields:
            if field in evidence.metadata:
                ts_val = evidence.metadata[field]
                if not ts_val:
                    continue

                try:
                    if isinstance(ts_val, str):
                        if "T" in ts_val:
                            dt = datetime.fromisoformat(ts_val.replace("Z", "+00:00"))
                        else:
                            from dateutil import parser

                            dt = parser.parse(ts_val)
                    elif isinstance(ts_val, (int, float)):
                        dt = datetime.fromtimestamp(ts_val, tz=timezone.utc)
                    else:
                        continue

                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    else:
                        dt = dt.astimezone(timezone.utc)

                    age = now_utc - dt
                    return max(0, age.days)
                except Exception:
                    continue

        return None
