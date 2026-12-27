#!/usr/bin/env python3

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import List

from foep.core.config import load_config
from foep.core.director import AgentTask
from foep.core.pipeline import FOEPPipeline
from foep.correlate.masking import apply_regional_threat_masking
from foep.normalize.schema import Evidence
from scripts import foep_correlate, foep_ingest, foep_report

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger("foep_cli")


def _dispatch_subcommand(func, argv: List[str]) -> None:
    old_argv = sys.argv
    try:
        sys.argv = [old_argv[0]] + argv
        func()
    finally:
        sys.argv = old_argv


def _build_extra_osint_tasks(args, config) -> List[AgentTask]:
    config_dict = config.model_dump()
    tasks: List[AgentTask] = []

    if args.domain:
        from foep.ingest.osint.domains import DomainCollector
        dc = DomainCollector(config)
        for d in args.domain:
            tasks.append(AgentTask(source="domain", label=f"domain:{d}", handler=dc.check_domain, args=(d,)))

    if args.vt_hash:
        from foep.ingest.osint.virustotal import collect_vt_hash
        for h in args.vt_hash:
            tasks.append(AgentTask(source="virustotal", label=f"virustotal:{h}", handler=collect_vt_hash, args=(h, config_dict)))

    if args.otx_ip:
        from foep.ingest.osint.otx import collect_otx_intelligence
        for ip in args.otx_ip:
            tasks.append(AgentTask(source="otx", label=f"otx_ip:{ip}", handler=collect_otx_intelligence, args=(ip, "ip", config_dict)))

    if args.otx_domain:
        from foep.ingest.osint.otx import collect_otx_intelligence
        for d in args.otx_domain:
            tasks.append(AgentTask(source="otx", label=f"otx_domain:{d}", handler=collect_otx_intelligence, args=(d, "domain", config_dict)))

    if args.otx_hash:
        from foep.ingest.osint.otx import collect_otx_intelligence
        for h in args.otx_hash:
            tasks.append(AgentTask(source="otx", label=f"otx_hash:{h}", handler=collect_otx_intelligence, args=(h, "hash", config_dict)))

    if args.abuseipdb:
        from foep.ingest.osint.abuseipdb import collect_abuseipdb_intelligence
        for ip in args.abuseipdb:
            tasks.append(AgentTask(source="abuseipdb", label=f"abuseipdb:{ip}", handler=collect_abuseipdb_intelligence, args=(ip, config_dict)))

    if args.shodan_ip:
        from foep.ingest.osint.shodan import ShodanCollector
        sc = ShodanCollector(config_dict)
        for ip in args.shodan_ip:
            tasks.append(AgentTask(source="shodan", label=f"shodan:{ip}", handler=sc.check_ip, args=(ip,)))

    if args.censys_ip:
        from foep.ingest.osint.censys import collect_censys_data
        for ip in args.censys_ip:
            tasks.append(AgentTask(source="censys", label=f"censys_ip:{ip}", handler=collect_censys_data, args=(ip, "ip", config_dict)))

    if args.censys_cert:
        from foep.ingest.osint.censys import collect_censys_data
        for c in args.censys_cert:
            tasks.append(AgentTask(source="censys", label=f"censys_cert:{c}", handler=collect_censys_data, args=(c, "certificate", config_dict)))

    if args.urlscan_url:
        from foep.ingest.osint.urlscan import collect_urlscan_data
        for u in args.urlscan_url:
            tasks.append(AgentTask(source="urlscan", label=f"urlscan_url:{u}", handler=collect_urlscan_data, args=(u, "url", config_dict)))

    if args.urlscan_domain:
        from foep.ingest.osint.urlscan import collect_urlscan_data
        for d in args.urlscan_domain:
            tasks.append(AgentTask(source="urlscan", label=f"urlscan_domain:{d}", handler=collect_urlscan_data, args=(d, "domain", config_dict)))

    if args.dumpstar_email:
        from foep.ingest.osint.dumpstar import collect_dumpstar_leaks
        for e in args.dumpstar_email:
            tasks.append(AgentTask(source="dumpstar", label=f"dumpstar_email:{e}", handler=collect_dumpstar_leaks, args=(e, "email", config_dict)))

    if args.dumpstar_username:
        from foep.ingest.osint.dumpstar import collect_dumpstar_leaks
        for u in args.dumpstar_username:
            tasks.append(AgentTask(source="dumpstar", label=f"dumpstar_username:{u}", handler=collect_dumpstar_leaks, args=(u, "username", config_dict)))

    if args.dumpstar_phone:
        from foep.ingest.osint.dumpstar import collect_dumpstar_leaks
        for p in args.dumpstar_phone:
            tasks.append(AgentTask(source="dumpstar", label=f"dumpstar_phone:{p}", handler=collect_dumpstar_leaks, args=(p, "phone", config_dict)))

    if args.archive_org:
        from foep.ingest.osint.archiveorg import collect_wayback_data
        for u in args.archive_org:
            tasks.append(AgentTask(source="archiveorg", label=f"archiveorg:{u}", handler=collect_wayback_data, args=(u, config_dict)))

    return tasks


def _print_summary(evidence: List[Evidence], masking_summary: dict, report_path: str, ev_path: Path) -> None:
    print("\n" + "=" * 76)
    print("FOEP RUN SUMMARY")
    print("=" * 76)
    print(f"  {'ID':<32s} {'Base->Final':<12s} {'+Cor':>4s} {'+Thr':>4s} {'-Age':>4s} {'-Con':>4s}  Mask")
    shown = [e for e in evidence if e.source != "entity_extractor"][:25]
    for ev in shown:
        a = ev.metadata.get("credibility_adjustments", {})
        rm = ev.metadata.get("regional_mask", {})
        tag = "ISOLATED" if rm.get("case_isolated") else rm.get("mask_status", "active").upper()
        eid = ev.evidence_id if len(ev.evidence_id) <= 32 else ev.evidence_id[:29] + "..."
        print(
            f"  {eid:<32s} {a.get('original_score', ev.credibility_score):>3d} -> {ev.credibility_score:<5d} "
            f"{a.get('corroboration_bonus', 0):>4d} {a.get('threat_boost', 0):>4d} "
            f"{a.get('age_penalty', 0):>4d} {a.get('conflict_penalty', 0):>4d}  "
            f"{tag} ({rm.get('effective_weight', 0):.2f})"
        )
    if len(evidence) > len(shown):
        print(f"  ... ({len(evidence)} total items saved in JSON & HTML report)")
    if masking_summary:
        print(
            f"\n  Regional Threat Masking: active={masking_summary.get('active', 0)}, "
            f"faded={masking_summary.get('faded', 0)}, masked={masking_summary.get('masked', 0)}, "
            f"case_isolated={masking_summary.get('case_isolated', 0)}"
        )
    print(f"\n  Report   : {Path(report_path).resolve()}")
    print(f"  Evidence : {ev_path.resolve()}")
    print("=" * 76)


def _cmd_mask(argv: List[str]) -> None:
    parser = argparse.ArgumentParser(
        prog="foep mask",
        description="Apply Regional Threat Masking to correlated evidence JSON",
    )
    parser.add_argument("--input", required=True, help="Input evidence JSON file")
    parser.add_argument("--output", required=True, help="Output masked JSON file")
    parser.add_argument("--case-id", required=True, help="Target case identifier")
    parser.add_argument("--focus", nargs="+", help="Seed entities/IOCs defining the active region")
    parser.add_argument("--confidence-threshold", type=int, default=50)
    parser.add_argument("--fade-factor", type=float, default=0.25)
    parser.add_argument("--max-hops", type=int, default=2)
    parser.add_argument("--no-case-isolation", action="store_true")
    args = parser.parse_args(argv)

    input_path = Path(args.input).resolve()
    if not input_path.exists():
        logger.error(f"Input file not found: {input_path}")
        sys.exit(1)

    evidence = foep_correlate.load_evidence_from_json(input_path)
    masked, summary = apply_regional_threat_masking(
        evidence_list=evidence,
        case_id=args.case_id,
        focus_entities=args.focus,
        confidence_threshold=args.confidence_threshold,
        fade_factor=args.fade_factor,
        max_hops=args.max_hops,
        isolate_cases=not args.no_case_isolation,
    )

    output_path = Path(args.output).resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "summary": summary,
                "evidence": [foep_correlate.evidence_to_dict(ev) for ev in masked],
            },
            f,
            indent=2,
        )

    logger.info(
        f"Regional Threat Masking complete: active={summary['active']}, "
        f"faded={summary['faded']}, masked={summary['masked']}, "
        f"case_isolated={summary['case_isolated']} -> {output_path}"
    )


def _cmd_run(argv: List[str]) -> None:
    parser = argparse.ArgumentParser(
        prog="foep run",
        description="Run the complete real-world FOEP pipeline in one command",
    )
    parser.add_argument("--config", default="config/config.yaml")
    parser.add_argument("--case-id", required=True)
    parser.add_argument("--investigator", default="analyst")
    parser.add_argument("--disk", nargs="+")
    parser.add_argument("--memory", nargs="+")
    parser.add_argument("--log", nargs="+")
    parser.add_argument("--log-dir", nargs="+")
    parser.add_argument("--social", nargs="+", help="Format: platform:identifier (e.g. github:octocat)")
    parser.add_argument("--breach", nargs="+", help="Format: [type:]value")
    parser.add_argument("--code", nargs="+", help="Code repository search queries")
    parser.add_argument("--domain", nargs="+", help="Domains for DNS/OSINT enrichment")
    parser.add_argument("--vt-hash", nargs="+")
    parser.add_argument("--otx-ip", nargs="+")
    parser.add_argument("--otx-domain", nargs="+")
    parser.add_argument("--otx-hash", nargs="+")
    parser.add_argument("--abuseipdb", nargs="+")
    parser.add_argument("--shodan-ip", nargs="+")
    parser.add_argument("--censys-ip", nargs="+")
    parser.add_argument("--censys-cert", nargs="+")
    parser.add_argument("--urlscan-url", nargs="+")
    parser.add_argument("--urlscan-domain", nargs="+")
    parser.add_argument("--dumpstar-email", nargs="+")
    parser.add_argument("--dumpstar-username", nargs="+")
    parser.add_argument("--dumpstar-phone", nargs="+")
    parser.add_argument("--archive-org", nargs="+")
    parser.add_argument("--output-dir", default="reports")
    parser.add_argument("--format", choices=["html", "pdf"], default="html")
    parser.add_argument("--max-concurrency", type=int, default=8)
    parser.add_argument("--focus", nargs="+", help="Focus entities for Regional Threat Masking")
    args = parser.parse_args(argv)

    config = load_config(args.config)
    pipeline = FOEPPipeline(
        config=config,
        case_id=args.case_id,
        investigator=args.investigator,
        max_concurrency=args.max_concurrency,
    )

    social_queries = foep_ingest.parse_social_queries(args.social) if args.social else None
    breach_queries = foep_ingest.parse_breach_queries(args.breach) if args.breach else None
    extra_tasks = _build_extra_osint_tasks(args, config)

    has_forensic = any([args.disk, args.memory, args.log, args.log_dir])
    has_osint = any([social_queries, breach_queries, args.code, extra_tasks])
    if not (has_forensic or has_osint):
        parser.error("Provide at least one real input source (e.g. --domain, --social, --log, --shodan-ip).")

    if has_forensic:
        pipeline.run_forensic_ingestion(
            disk_images=args.disk,
            memory_dumps=args.memory,
            log_files=args.log,
            log_directories=args.log_dir,
        )
    if has_osint:
        pipeline.run_osint_collection(
            social_queries=social_queries,
            breach_queries=breach_queries,
            code_queries=args.code,
            extra_tasks=extra_tasks,
        )

    if not pipeline.all_evidence:
        logger.error("No evidence collected from the specified sources.")
        sys.exit(1)

    pipeline.run_threat_analysis()
    correlated = pipeline.run_correlation_and_scoring(focus_entities=args.focus)

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    ev_path = out_dir / f"evidence_{args.case_id}.json"
    ev_path.write_text(
        json.dumps([foep_correlate.evidence_to_dict(ev) for ev in correlated], indent=2),
        encoding="utf-8",
    )

    report_path = pipeline.generate_report(output_dir=out_dir, format=args.format)
    _print_summary(correlated, pipeline.masking_summary, report_path, ev_path)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="foep",
        description="Unified FOEP CLI (real-world Director-Agent ingestion, correlation, Regional Threat Masking, reporting)",
    )
    parser.add_argument(
        "command",
        choices=["ingest", "correlate", "mask", "report", "run"],
        help="Pipeline stage to execute",
    )
    return parser


def main() -> None:
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        build_parser().print_help()
        sys.exit(0)

    command = sys.argv[1]
    rest = sys.argv[2:]

    if command == "ingest":
        _dispatch_subcommand(foep_ingest.main, rest)
    elif command == "correlate":
        _dispatch_subcommand(foep_correlate.main, rest)
    elif command == "mask":
        _cmd_mask(rest)
    elif command == "report":
        _dispatch_subcommand(foep_report.main, rest)
    elif command == "run":
        _cmd_run(rest)
    else:
        build_parser().error(f"Unknown command: {command}")


if __name__ == "__main__":
    main()
