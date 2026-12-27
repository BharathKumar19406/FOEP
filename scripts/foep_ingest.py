import argparse
import json
import logging
import sys
from pathlib import Path
from typing import List, Dict, Any

from foep.core.config import load_config
from foep.core.director import AgentTask
from foep.core.pipeline import FOEPPipeline
from foep.normalize.schema import Evidence

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger("foep_ingest")


def parse_social_queries(social_args: List[str]) -> List[Dict[str, str]]:
    """Parse social media queries from CLI arguments."""
    queries = []
    for arg in social_args:
        if ":" not in arg:
            logger.warning(
                f"Invalid social query format: {arg}. Expected 'platform:identifier'"
            )
            continue
        platform, identifier = arg.split(":", 1)
        queries.append({"platform": platform.strip(), "identifier": identifier.strip()})
    return queries


def parse_breach_queries(breach_args: List[str]) -> List[Dict[str, str]]:
    """Parse breach queries from CLI arguments."""
    queries = []
    for arg in breach_args:
        if ":" not in arg:
            queries.append({"query": arg.strip(), "type": "email"})
        else:
            query_type, value = arg.split(":", 1)
            if query_type.lower() in {"email", "username", "domain"}:
                queries.append({"query": value.strip(), "type": query_type.lower()})
            else:
                logger.warning(
                    f"Invalid breach query type: {query_type}. Using 'email'"
                )
                queries.append({"query": arg.strip(), "type": "email"})
    return queries


def evidence_to_dict(evidence: Evidence) -> Dict[str, Any]:
    """Convert Evidence object to JSON-serializable dict."""
    return {
        "evidence_id": evidence.evidence_id,
        "entity_type": evidence.entity_type.value,
        "entity_value": evidence.entity_value,
        "observation_type": evidence.observation_type.value,
        "source": evidence.source,
        "metadata": evidence.metadata,
        "credibility_score": evidence.credibility_score,
        "sha256_hash": evidence.sha256_hash,
    }


def main():
    parser = argparse.ArgumentParser(
        description="FOEP Evidence Ingestion Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Collect OSINT
  foep_ingest.py --social "github:trailofbits" --domain "microsoft.com" --breach "user@x.com" --output evidence.json

  # Combine forensic and OSINT
  foep_ingest.py --disk disk.img --social "github:attacker" --output combined.json
        """,
    )

    parser.add_argument("--disk", nargs="+", help="Disk image paths (E01, RAW, etc.)")
    parser.add_argument("--memory", nargs="+", help="Memory dump paths")
    parser.add_argument("--log", nargs="+", help="Log file paths")
    parser.add_argument("--log-dir", nargs="+", help="Log directory paths")

    parser.add_argument(
        "--social", nargs="+", help="Social media queries (format: platform:identifier, e.g., 'github:user' or 'twitter:handle')"
    )
    parser.add_argument("--twitter", nargs="+", help="Twitter username searches")
    parser.add_argument("--linkedin", nargs="+", help="LinkedIn profile searches")
    parser.add_argument(
        "--breach",
        nargs="+",
        help="Breach queries (format: [type:]value, e.g., 'email:user@x.com')"
    )
    parser.add_argument("--code", nargs="+", help="Code repository search queries")
    parser.add_argument("--domain", nargs="+", help="Domain for OSINT enrichment")
    parser.add_argument("--vt-hash", nargs="+", help="VirusTotal file hash checks")
    
    parser.add_argument("--otx-ip", nargs="+", help="OTX IP reputation checks")
    parser.add_argument("--otx-domain", nargs="+", help="OTX domain reputation checks")
    parser.add_argument("--otx-hash", nargs="+", help="OTX hash reputation checks")
    
    parser.add_argument("--abuseipdb", nargs="+", help="AbuseIPDB IP reputation checks")
    
    parser.add_argument("--shodan-ip", nargs="+", help="Shodan IP infrastructure checks")
    
    parser.add_argument("--censys-ip", nargs="+", help="Censys IP intelligence")
    parser.add_argument("--censys-cert", nargs="+", help="Censys certificate lookup")
    
    parser.add_argument("--urlscan-url", nargs="+", help="URLScan URL scans")
    parser.add_argument("--urlscan-domain", nargs="+", help="URLScan domain scans")
    
    parser.add_argument("--dumpstar-email", nargs="+", help="DumpStar email leak search")
    parser.add_argument("--dumpstar-username", nargs="+", help="DumpStar username leak search")
    parser.add_argument("--dumpstar-phone", nargs="+", help="DumpStar phone leak search")
    
    parser.add_argument("--archive-org", nargs="+", help="Archive.org URL history search")

    parser.add_argument("--output", required=True, help="Output JSON file path")
    parser.add_argument(
        "--config",
        default="config/config.yaml",
        help="Configuration file path (default: config/config.yaml)",
    )
    parser.add_argument(
        "--case-id",
        default="DEFAULT_CASE",
        help="Case identifier",
    )
    parser.add_argument(
        "--investigator", default="unknown", help="Investigator name"
    )
    parser.add_argument(
        "--max-concurrency",
        type=int,
        default=8,
        help="Max concurrent OSINT collector agents (default: 8)",
    )
    parser.add_argument(
        "--verbose", "-v", action="store_true", help="Enable verbose logging"
    )

    args = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    has_forensic = any([args.disk, args.memory, args.log, args.log_dir])
    has_osint = any([
        args.social, 
        args.twitter,
        args.linkedin,
        args.breach, 
        args.code, 
        args.domain,
        args.vt_hash,
        args.otx_ip,
        args.otx_domain,
        args.otx_hash,
        args.abuseipdb,
        args.shodan_ip,
        args.censys_ip,
        args.censys_cert,
        args.urlscan_url,
        args.urlscan_domain,
        args.dumpstar_email,
        args.dumpstar_username,
        args.dumpstar_phone,
        args.archive_org,
    ])
    if not (has_forensic or has_osint):
        parser.error(
            "At least one input source required (--social, --twitter, --linkedin, --domain, --otx-ip, --shodan-ip, etc.)"
        )

    try:
        config = load_config(args.config)
    except Exception as e:
        logger.error(f"Failed to load configuration: {e}")
        sys.exit(1)

    pipeline = FOEPPipeline(
        config=config,
        case_id=args.case_id,
        investigator=args.investigator,
        max_concurrency=args.max_concurrency,
    )

    all_evidence = []

    if has_forensic:
        logger.info("Starting forensic ingestion...")
        forensic_evidence = pipeline.run_forensic_ingestion(
            disk_images=args.disk,
            memory_dumps=args.memory,
            log_files=args.log,
            log_directories=args.log_dir,
        )
        all_evidence.extend(forensic_evidence)
        logger.info(f"Collected {len(forensic_evidence)} forensic artefacts")

    if has_osint:
        logger.info("Starting concurrent Director-Agent OSINT collection...")
        social_queries = parse_social_queries(args.social) if args.social else None
        breach_queries = parse_breach_queries(args.breach) if args.breach else None
        code_queries = args.code if args.code else None
        config_dict = config.model_dump()
        extra_tasks: List[AgentTask] = []

        if args.domain:
            from foep.ingest.osint.domains import DomainCollector
            domain_collector = DomainCollector(config)
            for domain in args.domain:
                extra_tasks.append(
                    AgentTask(
                        source="domain",
                        label=f"domain:{domain}",
                        handler=domain_collector.check_domain,
                        args=(domain,),
                    )
                )

        if args.vt_hash:
            from foep.ingest.osint.virustotal import collect_vt_hash
            for h in args.vt_hash:
                extra_tasks.append(
                    AgentTask(
                        source="virustotal",
                        label=f"virustotal:{h}",
                        handler=collect_vt_hash,
                        args=(h, config_dict),
                    )
                )

        if args.twitter:
            from foep.ingest.osint.social import TwitterCollector
            twitter_collector = TwitterCollector(config)
            for username in args.twitter:
                extra_tasks.append(
                    AgentTask(
                        source="twitter",
                        label=f"twitter_user:{username}",
                        handler=twitter_collector.collect_user,
                        args=(username,),
                    )
                )
                extra_tasks.append(
                    AgentTask(
                        source="twitter",
                        label=f"twitter_tweets:{username}",
                        handler=twitter_collector.collect_tweets,
                        args=(username,),
                        kwargs={"max_tweets": 10},
                    )
                )

        if args.linkedin:
            from foep.ingest.osint.social import LinkedInCollector
            linkedin_collector = LinkedInCollector(config)
            for profile in args.linkedin:
                extra_tasks.append(
                    AgentTask(
                        source="linkedin",
                        label=f"linkedin:{profile}",
                        handler=linkedin_collector.collect_profile,
                        args=(profile,),
                    )
                )

        if args.otx_ip:
            from foep.ingest.osint.otx import collect_otx_intelligence
            for ip in args.otx_ip:
                extra_tasks.append(
                    AgentTask(
                        source="otx",
                        label=f"otx_ip:{ip}",
                        handler=collect_otx_intelligence,
                        args=(ip, "ip", config_dict),
                    )
                )

        if args.otx_domain:
            from foep.ingest.osint.otx import collect_otx_intelligence
            for domain in args.otx_domain:
                extra_tasks.append(
                    AgentTask(
                        source="otx",
                        label=f"otx_domain:{domain}",
                        handler=collect_otx_intelligence,
                        args=(domain, "domain", config_dict),
                    )
                )

        if args.otx_hash:
            from foep.ingest.osint.otx import collect_otx_intelligence
            for hash_val in args.otx_hash:
                extra_tasks.append(
                    AgentTask(
                        source="otx",
                        label=f"otx_hash:{hash_val}",
                        handler=collect_otx_intelligence,
                        args=(hash_val, "hash", config_dict),
                    )
                )

        if args.abuseipdb:
            from foep.ingest.osint.abuseipdb import collect_abuseipdb_intelligence
            for ip in args.abuseipdb:
                extra_tasks.append(
                    AgentTask(
                        source="abuseipdb",
                        label=f"abuseipdb:{ip}",
                        handler=collect_abuseipdb_intelligence,
                        args=(ip, config_dict),
                    )
                )

        if args.shodan_ip:
            from foep.ingest.osint.shodan import ShodanCollector
            shodan_collector = ShodanCollector(config_dict)
            for ip in args.shodan_ip:
                extra_tasks.append(
                    AgentTask(
                        source="shodan",
                        label=f"shodan:{ip}",
                        handler=shodan_collector.check_ip,
                        args=(ip,),
                    )
                )

        if args.censys_ip:
            from foep.ingest.osint.censys import collect_censys_data
            for ip in args.censys_ip:
                extra_tasks.append(
                    AgentTask(
                        source="censys",
                        label=f"censys_ip:{ip}",
                        handler=collect_censys_data,
                        args=(ip, "ip", config_dict),
                    )
                )

        if args.censys_cert:
            from foep.ingest.osint.censys import collect_censys_data
            for cert in args.censys_cert:
                extra_tasks.append(
                    AgentTask(
                        source="censys",
                        label=f"censys_cert:{cert}",
                        handler=collect_censys_data,
                        args=(cert, "certificate", config_dict),
                    )
                )

        if args.urlscan_url:
            from foep.ingest.osint.urlscan import collect_urlscan_data
            for url in args.urlscan_url:
                extra_tasks.append(
                    AgentTask(
                        source="urlscan",
                        label=f"urlscan_url:{url}",
                        handler=collect_urlscan_data,
                        args=(url, "url", config_dict),
                    )
                )

        if args.urlscan_domain:
            from foep.ingest.osint.urlscan import collect_urlscan_data
            for domain in args.urlscan_domain:
                extra_tasks.append(
                    AgentTask(
                        source="urlscan",
                        label=f"urlscan_domain:{domain}",
                        handler=collect_urlscan_data,
                        args=(domain, "domain", config_dict),
                    )
                )

        if args.dumpstar_email:
            from foep.ingest.osint.dumpstar import collect_dumpstar_leaks
            for email in args.dumpstar_email:
                extra_tasks.append(
                    AgentTask(
                        source="dumpstar",
                        label=f"dumpstar_email:{email}",
                        handler=collect_dumpstar_leaks,
                        args=(email, "email", config_dict),
                    )
                )

        if args.dumpstar_username:
            from foep.ingest.osint.dumpstar import collect_dumpstar_leaks
            for username in args.dumpstar_username:
                extra_tasks.append(
                    AgentTask(
                        source="dumpstar",
                        label=f"dumpstar_username:{username}",
                        handler=collect_dumpstar_leaks,
                        args=(username, "username", config_dict),
                    )
                )

        if args.dumpstar_phone:
            from foep.ingest.osint.dumpstar import collect_dumpstar_leaks
            for phone in args.dumpstar_phone:
                extra_tasks.append(
                    AgentTask(
                        source="dumpstar",
                        label=f"dumpstar_phone:{phone}",
                        handler=collect_dumpstar_leaks,
                        args=(phone, "phone", config_dict),
                    )
                )

        if args.archive_org:
            from foep.ingest.osint.archiveorg import collect_wayback_data
            for url in args.archive_org:
                extra_tasks.append(
                    AgentTask(
                        source="archiveorg",
                        label=f"archiveorg:{url}",
                        handler=collect_wayback_data,
                        args=(url, config_dict),
                    )
                )

        osint_evidence = pipeline.run_osint_collection(
            social_queries=social_queries,
            breach_queries=breach_queries,
            code_queries=code_queries,
            extra_tasks=extra_tasks,
        )

        all_evidence.extend(osint_evidence)
        logger.info(f"Collected {len(osint_evidence)} OSINT items")

    output_path = Path(args.output).resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)

    evidence_dicts = [evidence_to_dict(ev) for ev in all_evidence]

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(evidence_dicts, f, indent=2)

    logger.info(
        f"Ingestion complete. Wrote {len(all_evidence)} evidence items to {output_path}"
    )


if __name__ == "__main__":
    main()
