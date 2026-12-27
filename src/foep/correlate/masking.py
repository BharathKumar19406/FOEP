from collections import defaultdict, deque
from typing import Any, Dict, List, Optional, Set, Tuple

from foep.normalize.schema import Evidence


class RegionalThreatMasker:
    """
    Regional Threat Masking for knowledge-graph case and actor isolation.

    Preserves high-confidence evidence within the target investigation region
    (defined by case_id and focus entities within max_hops), smoothly fades
    low-confidence or distant nodes, and masks cross-case or unrelated evidence
    to prevent indicator mixing across threat actors and investigations.
    """

    def __init__(
        self,
        confidence_threshold: int = 50,
        fade_factor: float = 0.25,
        max_hops: int = 2,
        isolate_cases: bool = True,
        mask_cutoff: float = 0.1,
    ):
        self.confidence_threshold = confidence_threshold
        self.fade_factor = max(0.0, min(1.0, fade_factor))
        self.max_hops = max(0, max_hops)
        self.isolate_cases = isolate_cases
        self.mask_cutoff = max(0.0, min(1.0, mask_cutoff))

    def _build_adjacency(
        self, evidence_list: List[Evidence]
    ) -> Dict[str, Set[str]]:
        adjacency: Dict[str, Set[str]] = defaultdict(set)
        by_group: Dict[str, List[str]] = defaultdict(list)
        by_entity: Dict[str, List[str]] = defaultdict(list)

        known_ids = {ev.evidence_id for ev in evidence_list}
        for ev in evidence_list:
            adjacency.setdefault(ev.evidence_id, set())
            group_id = ev.metadata.get("linkage_group_id")
            if group_id:
                by_group[str(group_id)].append(ev.evidence_id)
            by_entity[ev.entity_value.lower()].append(ev.evidence_id)
            parent_id = ev.metadata.get("extracted_from_evidence_id")
            if parent_id and parent_id in known_ids:
                adjacency[ev.evidence_id].add(parent_id)
                adjacency[parent_id].add(ev.evidence_id)

        for members in list(by_group.values()) + list(by_entity.values()):
            if len(members) < 2:
                continue
            for i in range(len(members)):
                for j in range(i + 1, len(members)):
                    a, b = members[i], members[j]
                    adjacency[a].add(b)
                    adjacency[b].add(a)

        return adjacency

    def _compute_distances(
        self,
        evidence_list: List[Evidence],
        adjacency: Dict[str, Set[str]],
        focus_entities: Set[str],
    ) -> Dict[str, Optional[int]]:
        distances: Dict[str, Optional[int]] = {ev.evidence_id: None for ev in evidence_list}
        queue: deque[Tuple[str, int]] = deque()

        for ev in evidence_list:
            val = ev.entity_value.lower()
            eid = ev.evidence_id.lower()
            if (
                val in focus_entities
                or eid in focus_entities
                or any(val.endswith("." + f) for f in focus_entities if "." in f)
            ):
                distances[ev.evidence_id] = 0
                queue.append((ev.evidence_id, 0))

        while queue:
            current_id, dist = queue.popleft()
            for neighbor in adjacency.get(current_id, ()):
                if distances[neighbor] is None:
                    distances[neighbor] = dist + 1
                    queue.append((neighbor, dist + 1))

        return distances

    def apply(
        self,
        evidence_list: List[Evidence],
        case_id: Optional[str] = None,
        focus_entities: Optional[List[str]] = None,
    ) -> Tuple[List[Evidence], Dict[str, Any]]:
        """
        Apply Regional Threat Masking to a collection of Evidence objects.

        Returns:
            Tuple of (masked_evidence_list, summary_dict).
        """
        if not evidence_list:
            return [], {
                "total": 0,
                "active": 0,
                "faded": 0,
                "masked": 0,
                "case_isolated": 0,
                "target_case_id": case_id,
                "focus_entities": focus_entities or [],
            }

        normalized_focus = {e.strip().lower() for e in (focus_entities or []) if e.strip()}
        adjacency = self._build_adjacency(evidence_list)
        distances = (
            self._compute_distances(evidence_list, adjacency, normalized_focus)
            if normalized_focus
            else {ev.evidence_id: 0 for ev in evidence_list}
        )

        counts = {"active": 0, "faded": 0, "masked": 0, "case_isolated": 0}
        annotated: List[Evidence] = []

        for ev in evidence_list:
            ev_case = ev.metadata.get("case_id")
            base_weight = ev.credibility_score / 100.0
            dist = distances.get(ev.evidence_id)
            case_isolated = False

            if self.isolate_cases and case_id and ev_case and ev_case != case_id:
                case_isolated = True
                effective_weight = 0.0
                mask_status = "masked"
                counts["case_isolated"] += 1
            elif normalized_focus and dist is None:
                effective_weight = round(base_weight * (self.fade_factor ** 2), 4)
                mask_status = (
                    "masked" if effective_weight < self.mask_cutoff else "faded"
                )
            elif normalized_focus and dist is not None and dist > self.max_hops:
                excess = dist - self.max_hops
                effective_weight = round(base_weight * (self.fade_factor ** excess), 4)
                mask_status = (
                    "masked" if effective_weight < self.mask_cutoff else "faded"
                )
            elif ev.credibility_score < self.confidence_threshold:
                effective_weight = round(base_weight * self.fade_factor, 4)
                mask_status = (
                    "masked" if effective_weight < self.mask_cutoff else "faded"
                )
            else:
                effective_weight = round(base_weight, 4)
                mask_status = "active"

            counts[mask_status] += 1

            metadata = dict(ev.metadata)
            metadata["regional_mask"] = {
                "target_case_id": case_id,
                "mask_status": mask_status,
                "effective_weight": effective_weight,
                "region_distance": dist,
                "case_isolated": case_isolated,
                "confidence_threshold": self.confidence_threshold,
                "fade_factor": self.fade_factor,
            }

            annotated.append(
                Evidence(
                    evidence_id=ev.evidence_id,
                    entity_type=ev.entity_type,
                    entity_value=ev.entity_value,
                    observation_type=ev.observation_type,
                    source=ev.source,
                    metadata=metadata,
                    credibility_score=ev.credibility_score,
                    sha256_hash=ev.sha256_hash,
                )
            )

        summary = {
            "total": len(annotated),
            "active": counts["active"],
            "faded": counts["faded"],
            "masked": counts["masked"],
            "case_isolated": counts["case_isolated"],
            "target_case_id": case_id,
            "focus_entities": sorted(normalized_focus),
            "confidence_threshold": self.confidence_threshold,
            "fade_factor": self.fade_factor,
            "max_hops": self.max_hops,
        }
        return annotated, summary


def apply_regional_threat_masking(
    evidence_list: List[Evidence],
    case_id: Optional[str] = None,
    focus_entities: Optional[List[str]] = None,
    confidence_threshold: int = 50,
    fade_factor: float = 0.25,
    max_hops: int = 2,
    isolate_cases: bool = True,
) -> Tuple[List[Evidence], Dict[str, Any]]:
    """Public helper to apply Regional Threat Masking to Evidence records."""
    masker = RegionalThreatMasker(
        confidence_threshold=confidence_threshold,
        fade_factor=fade_factor,
        max_hops=max_hops,
        isolate_cases=isolate_cases,
    )
    return masker.apply(evidence_list, case_id=case_id, focus_entities=focus_entities)
