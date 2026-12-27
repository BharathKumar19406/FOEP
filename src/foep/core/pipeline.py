import logging
import time
from pathlib import Path
from typing import List, Dict, Any, Optional, Union

from foep.core.config import FOEPConfig
from foep.core.director import AgentTask, FOEPDirector
from foep.ingest.forensic import (
    ingest_disk_image,
    ingest_memory_dump,
    ingest_log_file,
    ingest_logs_directory,
)
from foep.ingest.osint.social import collect_social_osint
from foep.ingest.osint.breaches import collect_breach_osint
from foep.ingest.osint.code_repos import collect_code_repo_osint
from foep.ingest.threat_utils import (
    ThreatDetectionIngest,
    enrich_evidence_with_threat_intel,
    create_threat_summary,
)
from foep.normalize.schema import Evidence, ObservationType
from foep.correlate.extractor import extract_identifiers
from foep.correlate.linker import link_entities
from foep.correlate.graph_db import GraphDatabase
from foep.correlate.masking import RegionalThreatMasker
from foep.credibility.scorer import CredibilityScorer
from foep.report.redactor import Redactor
from foep.report.custody import ChainOfCustody
from foep.report.generator import ReportGenerator

logger = logging.getLogger(__name__)


class FOEPPipeline:
    """
    End-to-end pipeline for the Forensic OSINT-to-Evidence Pipeline (FOEP).

    Orchestrates ingestion, correlation, scoring, and reporting in a forensically sound manner.
    """

    def __init__(
        self,
        config: FOEPConfig,
        case_id: str,
        investigator: str,
        max_concurrency: int = 8,
    ):
        """
        Initialize FOEP pipeline.

        Args:
            config: Validated FOEP configuration
            case_id: Unique case identifier
            investigator: Name of the investigating analyst
            max_concurrency: Max concurrent agent tasks for Director-Agent ingestion
        """
        self.config = config
        self.case_id = case_id
        self.investigator = investigator
        self.director = FOEPDirector(max_concurrency=max_concurrency)
        self.custody = ChainOfCustody(
            investigator=investigator,
            case_id=case_id,
            organization=config.case_defaults.get("organization", "Unknown Org"),
        )
        self.all_evidence: List[Evidence] = []
        self.threat_detections: Dict[str, Any] = {}
        self.masking_summary: Dict[str, Any] = {}

    def _tag_case_id(self, evidence_list: List[Evidence]) -> List[Evidence]:
        tagged = []
        for ev in evidence_list:
            if ev.metadata.get("case_id"):
                tagged.append(ev)
                continue
            metadata = dict(ev.metadata)
            metadata["case_id"] = self.case_id
            tagged.append(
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
        return tagged

    def _apply_threat_detection_to_evidence(self, evidence_list: List[Evidence]) -> List[Evidence]:
        """
        Apply threat detection to evidence items during ingestion.
        
        Args:
            evidence_list: List of evidence to analyze
            
        Returns:
            Evidence list enriched with threat intelligence metadata
        """
        enriched_evidence = []
        
        for evidence in evidence_list:
            try:
                enriched = enrich_evidence_with_threat_intel(evidence)
                enriched_evidence.append(enriched)
                
                if enriched.metadata and 'threat_intel' in enriched.metadata:
                    threat_info = enriched.metadata['threat_intel']
                    logger.warning(
                        f"Threat detected in {evidence.entity_value}: "
                        f"{threat_info['threat_level']} ({threat_info['threat_score']}%)"
                    )
                    
            except Exception as e:
                logger.debug(f"Error applying threat detection to {evidence.evidence_id}: {e}")
                enriched_evidence.append(evidence)
        
        return enriched_evidence

    def run_forensic_ingestion(
        self,
        disk_images: Optional[List[str]] = None,
        memory_dumps: Optional[List[str]] = None,
        log_files: Optional[List[str]] = None,
        log_directories: Optional[List[str]] = None,
    ) -> List[Evidence]:
        """
        Ingest forensic artefacts from disk, memory, and logs.
        
        Applies threat detection to collected evidence during ingestion.

        Args:
            disk_images: List of disk image paths (E01, RAW, etc.)
            memory_dumps: List of memory dump paths
            log_files: List of individual log files
            log_directories: List of directories containing logs

        Returns:
            List of ingested Evidence objects.
        """
        evidence = []
        input_sources = []

        if disk_images:
            for img_path in disk_images:
                logger.info(f"Ingesting disk image: {img_path}")
                input_sources.append(img_path)
                try:
                    evidence.extend(ingest_disk_image(img_path))
                except Exception as e:
                    logger.error(f"Failed to ingest disk image {img_path}: {e}")

        if memory_dumps:
            for mem_path in memory_dumps:
                logger.info(f"Ingesting memory dump: {mem_path}")
                input_sources.append(mem_path)
                try:
                    evidence.extend(ingest_memory_dump(mem_path))
                except Exception as e:
                    logger.error(f"Failed to ingest memory dump {mem_path}: {e}")

        if log_files:
            for log_path in log_files:
                logger.info(f"Ingesting log file: {log_path}")
                input_sources.append(log_path)
                try:
                    evidence.extend(ingest_log_file(log_path))
                except Exception as e:
                    logger.error(f"Failed to ingest log file {log_path}: {e}")

        if log_directories:
            for log_dir in log_directories:
                logger.info(f"Ingesting log directory: {log_dir}")
                input_sources.append(log_dir)
                try:
                    evidence.extend(ingest_logs_directory(log_dir))
                except Exception as e:
                    logger.error(f"Failed to ingest log directory {log_dir}: {e}")

        logger.info(f"Analyzing {len(evidence)} forensic artifacts for threats...")
        evidence = self._apply_threat_detection_to_evidence(evidence)

        logger.info(
            f"Forensic ingestion complete. Collected {len(evidence)} artefacts."
        )
        evidence = self._tag_case_id(evidence)
        self.all_evidence.extend(evidence)
        return evidence

    def _build_osint_tasks(
        self,
        social_queries: Optional[List[Dict[str, str]]] = None,
        breach_queries: Optional[List[Dict[str, str]]] = None,
        code_queries: Optional[List[str]] = None,
        extra_tasks: Optional[List[AgentTask]] = None,
    ) -> List[AgentTask]:
        config_dict = self.config.model_dump()
        tasks: List[AgentTask] = []

        if social_queries:
            for query in social_queries:
                platform = query.get("platform", "").lower()
                identifier = query.get("identifier", "")
                if not platform or not identifier:
                    continue
                tasks.append(
                    AgentTask(
                        source=platform,
                        label=f"social:{platform}:{identifier}",
                        handler=collect_social_osint,
                        args=(platform, identifier, config_dict),
                    )
                )

        if breach_queries:
            for query in breach_queries:
                q = query.get("query", "")
                q_type = query.get("type", "email")
                if not q:
                    continue
                tasks.append(
                    AgentTask(
                        source="breaches",
                        label=f"breach:{q_type}:{q}",
                        handler=collect_breach_osint,
                        args=(q, q_type, config_dict),
                    )
                )

        if code_queries:
            for query in code_queries:
                tasks.append(
                    AgentTask(
                        source="code_repos",
                        label=f"code:{query}",
                        handler=collect_code_repo_osint,
                        args=(query, config_dict),
                    )
                )

        if extra_tasks:
            tasks.extend(extra_tasks)

        return tasks

    async def run_osint_collection_async(
        self,
        social_queries: Optional[List[Dict[str, str]]] = None,
        breach_queries: Optional[List[Dict[str, str]]] = None,
        code_queries: Optional[List[str]] = None,
        extra_tasks: Optional[List[AgentTask]] = None,
    ) -> List[Evidence]:
        """Collect OSINT concurrently across sources using the async Director-Agent engine."""
        tasks = self._build_osint_tasks(
            social_queries=social_queries,
            breach_queries=breach_queries,
            code_queries=code_queries,
            extra_tasks=extra_tasks,
        )
        results = await self.director.dispatch(tasks)
        evidence = self.director.collect_evidence(results)

        logger.info(f"Analyzing {len(evidence)} OSINT items for threats...")
        evidence = self._apply_threat_detection_to_evidence(evidence)
        evidence = self._tag_case_id(evidence)

        logger.info(f"OSINT collection complete. Collected {len(evidence)} items.")
        self.all_evidence.extend(evidence)
        return evidence

    def run_osint_collection(
        self,
        social_queries: Optional[List[Dict[str, str]]] = None,
        breach_queries: Optional[List[Dict[str, str]]] = None,
        code_queries: Optional[List[str]] = None,
        extra_tasks: Optional[List[AgentTask]] = None,
    ) -> List[Evidence]:
        """
        Collect OSINT concurrently via FOEPDirector (synchronous entry point).
        """
        tasks = self._build_osint_tasks(
            social_queries=social_queries,
            breach_queries=breach_queries,
            code_queries=code_queries,
            extra_tasks=extra_tasks,
        )
        results = self.director.dispatch_sync(tasks)
        evidence = self.director.collect_evidence(results)

        logger.info(f"Analyzing {len(evidence)} OSINT items for threats...")
        evidence = self._apply_threat_detection_to_evidence(evidence)
        evidence = self._tag_case_id(evidence)

        logger.info(f"OSINT collection complete. Collected {len(evidence)} items.")
        self.all_evidence.extend(evidence)
        return evidence
    
    def run_threat_analysis(self) -> Dict[str, Any]:
        """
        Perform comprehensive threat analysis on all ingested evidence.
        
        Returns:
            Dictionary containing threat analysis results and statistics
        """
        if not self.all_evidence:
            logger.warning("No evidence available for threat analysis")
            return {}
        
        logger.info("Starting threat analysis phase...")
        
        threat_summary = create_threat_summary(self.all_evidence)
        
        malicious_evidence = [
            ev for ev in self.all_evidence
            if ev.metadata and 'threat_intel' in ev.metadata
            and ev.metadata['threat_intel'].get('is_malicious', False)
        ]
        
        logger.info(f"Threat analysis complete: {threat_summary['total_threats']} threats detected")
        logger.info(f"Critical threats: {threat_summary['threat_levels'].get('critical', 0)}")
        logger.info(f"High threats: {threat_summary['threat_levels'].get('high', 0)}")
        
        self.threat_detections = {
            'summary': threat_summary,
            'malicious_count': len(malicious_evidence),
            'malicious_evidence': malicious_evidence,
        }
        
        return self.threat_detections

    def run_regional_masking(
        self,
        evidence_list: Optional[List[Evidence]] = None,
        focus_entities: Optional[List[str]] = None,
        confidence_threshold: Optional[int] = None,
        fade_factor: Optional[float] = None,
        max_hops: Optional[int] = None,
        isolate_cases: Optional[bool] = None,
    ) -> List[Evidence]:
        """Apply Regional Threat Masking to keep separate threat actors and cases distinct."""
        target = evidence_list if evidence_list is not None else self.all_evidence
        mask_cfg = self.config.threat_masking
        masker = RegionalThreatMasker(
            confidence_threshold=(
                confidence_threshold
                if confidence_threshold is not None
                else mask_cfg.confidence_threshold
            ),
            fade_factor=(
                fade_factor if fade_factor is not None else mask_cfg.fade_factor
            ),
            max_hops=max_hops if max_hops is not None else mask_cfg.max_hops,
            isolate_cases=(
                isolate_cases if isolate_cases is not None else mask_cfg.isolate_cases
            ),
        )
        masked, summary = masker.apply(
            target, case_id=self.case_id, focus_entities=focus_entities
        )
        self.masking_summary = summary
        logger.info(
            f"Regional Threat Masking complete: active={summary['active']}, "
            f"faded={summary['faded']}, masked={summary['masked']}, "
            f"case_isolated={summary['case_isolated']}"
        )
        if evidence_list is None:
            self.all_evidence = masked
        return masked

    def run_correlation_and_scoring(
        self,
        focus_entities: Optional[List[str]] = None,
        apply_masking: Optional[bool] = None,
    ) -> List[Evidence]:
        """
        Perform entity extraction, linking, decay-and-boost scoring,
        Regional Threat Masking, and weighted graph persistence.
        """
        if not self.all_evidence:
            logger.warning("No evidence to correlate")
            return []

        logger.info("Starting correlation and scoring pipeline...")

        logger.info("Extracting identifiers from evidence...")
        extracted_evidence = []
        for ev in self.all_evidence:
            try:
                extracted_evidence.extend(extract_identifiers(ev))
            except Exception as e:
                logger.debug(f"Failed to extract from {ev.evidence_id}: {e}")
        all_with_extracted = self._tag_case_id(self.all_evidence + extracted_evidence)
        logger.info(f"Extracted {len(extracted_evidence)} additional entities")

        logger.info("Linking related entities...")
        linked_evidence = link_entities(all_with_extracted)
        logger.info(f"Created linkage groups for {len(linked_evidence)} evidence items")

        logger.info("Scoring evidence credibility...")
        scorer = CredibilityScorer(
            max_corroboration_bonus=self.config.credibility.max_corroboration_bonus,
            max_threat_boost=self.config.credibility.max_threat_boost,
            malware_boost=self.config.credibility.malware_boost,
            c2_boost=self.config.credibility.c2_boost,
            cve_boost=self.config.credibility.cve_boost,
            age_penalty_per_day=self.config.credibility.age_penalty_per_day,
            age_grace_days=self.config.credibility.age_grace_days,
            max_age_penalty=self.config.credibility.max_age_penalty,
            conflict_penalty=self.config.credibility.conflict_penalty,
            min_credibility=self.config.credibility.min_credibility,
        )
        scored_evidence = scorer.score_evidence_batch(linked_evidence)
        logger.info("Credibility scoring complete")

        do_mask = (
            apply_masking
            if apply_masking is not None
            else self.config.threat_masking.enabled
        )
        if do_mask:
            scored_evidence = self.run_regional_masking(
                evidence_list=scored_evidence,
                focus_entities=focus_entities,
            )

        logger.info("Persisting to weighted Neo4j knowledge graph...")
        try:
            with GraphDatabase(
                uri=self.config.neo4j.uri,
                username=self.config.neo4j.username,
                password=self.config.neo4j.password.get_secret_value(),
                database=self.config.neo4j.database,
            ) as gdb:
                gdb.ingest_evidence_batch(scored_evidence, case_id=self.case_id)
                gdb.create_linkage_relationships(
                    scored_evidence, case_id=self.case_id
                )
                if do_mask:
                    gdb.apply_regional_threat_masking(
                        case_id=self.case_id,
                        confidence_threshold=self.config.threat_masking.confidence_threshold,
                        fade_factor=self.config.threat_masking.fade_factor,
                    )
        except Exception as e:
            logger.error(f"Failed to persist to Neo4j: {e}")

        self.all_evidence = scored_evidence
        return scored_evidence

    def generate_report(
        self,
        output_dir: Union[str, Path],
        format: str = "pdf",
        case_info: Optional[Dict[str, Any]] = None,
    ) -> str:
        """
        Generate a court-admissible forensic report.

        Args:
            output_dir: Directory to save report
            format: "pdf" or "html"
            case_info: Additional case metadata

        Returns:
            Path to generated report file.
        """
        if not self.all_evidence:
            raise ValueError("No evidence to report on")

        default_info = {
            "title": f"FOEP Investigation Report - {self.case_id}",
            "description": self.config.case_defaults.get(
                "description", "Forensic OSINT investigation"
            ),
            "investigator": self.investigator,
            "case_id": self.case_id,
        }
        if case_info:
            default_info.update(case_info)

        redactor = Redactor(
            redact_emails=self.config.redaction.redact_emails,
            redact_ips=self.config.redaction.redact_ips,
            redact_names=self.config.redaction.redact_names,
            redact_usernames=self.config.redaction.redact_usernames,
            preserve_internal_ips=self.config.redaction.preserve_internal_ips,
            allowlist_domains=self.config.redaction.allowlist_domains,
            blocklist_domains=self.config.redaction.blocklist_domains,
        )

        evidence_with_custody = self.custody.add_custody_to_evidence(
            self.all_evidence,
            input_sources=[],
        )

        generator = ReportGenerator(
            redactor=redactor,
            neo4j_uri=self.config.neo4j.uri,
        )

        output_path = Path(output_dir) / f"foep_report_{self.case_id}.{format}"
        report_path = generator.generate_report(
            evidence_list=evidence_with_custody,
            output_path=output_path,
            case_info=default_info,
            custody=self.custody,
            format=format,
        )

        custody_log = self.custody.generate_custody_log(
            evidence_with_custody, Path(output_dir) / f"custody_{self.case_id}.json"
        )

        logger.info(f"Report generated: {report_path}")
        logger.info(f"Custody log: {custody_log}")
        return report_path

    def run_full_pipeline(
        self,
        disk_images: Optional[List[str]] = None,
        memory_dumps: Optional[List[str]] = None,
        log_files: Optional[List[str]] = None,
        log_directories: Optional[List[str]] = None,
        social_queries: Optional[List[Dict[str, str]]] = None,
        breach_queries: Optional[List[Dict[str, str]]] = None,
        code_queries: Optional[List[str]] = None,
        output_dir: Union[str, Path] = "reports",
        report_format: str = "pdf",
        case_info: Optional[Dict[str, Any]] = None,
    ) -> str:
        """
        Execute the complete FOEP pipeline from ingestion to reporting.
        
        Includes threat detection during ingestion phase.

        Returns:
            Path to generated report.
        """
        start_time = time.time()
        logger.info(f"Starting FOEP full pipeline for case: {self.case_id}")

        self.run_forensic_ingestion(
            disk_images=disk_images,
            memory_dumps=memory_dumps,
            log_files=log_files,
            log_directories=log_directories,
        )

        self.run_osint_collection(
            social_queries=social_queries,
            breach_queries=breach_queries,
            code_queries=code_queries,
        )

        self.run_threat_analysis()

        self.run_correlation_and_scoring()

        report_path = self.generate_report(
            output_dir=output_dir,
            format=report_format,
            case_info=case_info,
        )

        elapsed = time.time() - start_time
        logger.info(f"FOEP pipeline completed in {elapsed:.2f} seconds")
        return report_path
