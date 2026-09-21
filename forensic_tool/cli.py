"""Command-line entry point for repeatable examination workflows."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .analysis.engine import AnalysisEngine
from .analysis.model_registry import provision_default_models
from .exporter import ExportError, export_segment
from .packaging import create_case_package
from .reporting import write_report
from .server import serve
from .storage import EvidenceStore


def _store(args: argparse.Namespace) -> EvidenceStore:
    return EvidenceStore(args.data_dir)


def _print(value) -> None:
    print(json.dumps(value, indent=2, sort_keys=True, default=str))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="forensic-tool",
        description="Sentinel read-only DVR/NVR forensic acquisition and recovery workstation",
    )
    parser.add_argument("--version", action="version", version=f"Sentinel {__version__}")
    parser.add_argument("--data-dir", default="data", help="case database and artifact directory (default: data)")
    commands = parser.add_subparsers(dest="command", required=True)

    serve_parser = commands.add_parser("serve", help="start the local browser workstation")
    serve_parser.add_argument("--host", default="127.0.0.1", help="bind address (loopback by default)")
    serve_parser.add_argument("--port", type=int, default=8000)
    serve_parser.add_argument("--max-upload-bytes", type=int, default=8 * 1024**4)
    serve_parser.add_argument("--max-connections", type=int, default=32)
    serve_parser.add_argument(
        "--allow-insecure-network",
        action="store_true",
        help="allow non-loopback HTTP binding; use only behind a trusted TLS reverse proxy",
    )

    case = commands.add_parser("case", help="create, list, or inspect cases")
    case_sub = case.add_subparsers(dest="case_command", required=True)
    create = case_sub.add_parser("create")
    create.add_argument("title")
    create.add_argument("--investigator", default="")
    create.add_argument("--notes", default="")
    case_sub.add_parser("list")
    show = case_sub.add_parser("show")
    show.add_argument("case_id")

    acquire = commands.add_parser("acquire", help="copy a source image into immutable evidence storage")
    acquire.add_argument("image", type=Path)
    acquire.add_argument("--case", required=True, dest="case_id")
    acquire.add_argument("--name", default=None)
    acquire.add_argument("--source", default="disk-image")
    acquire.add_argument("--source-kind", choices=["disk-image", "physical-disk", "partition", "file", "stream"], default="disk-image")
    acquire.add_argument("--acquisition-method", choices=["streaming-bitstream-copy", "sector-copy", "file-copy", "logical-export"], default="streaming-bitstream-copy")
    acquire.add_argument("--sector-size", type=int, default=512)

    identify = commands.add_parser("identify", help="detect recorder family and filesystem signatures")
    identify.add_argument("evidence_id")

    recover = commands.add_parser("recover", help="parse or carve evidence")
    recover.add_argument("evidence_id")
    recover.add_argument("--mode", choices=["normal", "deleted", "overwritten", "fragmented", "unallocated", "lost_corrupted"], default="normal")

    timeline = commands.add_parser("timeline", help="normalize recovered timestamps and correlate one evidence item")
    timeline.add_argument("evidence_id")
    timeline.add_argument("--tolerance", type=float, default=2.0)

    correlate = commands.add_parser("correlate", help="correlate recovered events across all evidence in a case")
    correlate.add_argument("case_id")
    correlate.add_argument("--tolerance", type=float, default=2.0)

    verify = commands.add_parser("verify", help="re-hash one acquired evidence item and append an integrity event")
    verify.add_argument("evidence_id")

    verify_case = commands.add_parser("verify-case", help="re-hash every source in a case and verify its custody chain")
    verify_case.add_argument("case_id")

    package = commands.add_parser("package", help="build a bounded report and hash manifest handoff ZIP")
    package.add_argument("case_id")

    capabilities = commands.add_parser("capabilities", help="show optional decoder and model availability")

    models = commands.add_parser("models", help="verify or provision the built-in analytics model cache")
    models.add_argument("--offline", action="store_true", help="verify the cache only; do not download missing models")

    analytics = commands.add_parser("analytics", help="run optional post-acquisition media analytics")
    analytics.add_argument("segment_id")
    analytics.add_argument("--kind", choices=["motion", "object", "face"], required=True)
    analytics.add_argument("--model", default="")

    export = commands.add_parser("export", help="copy one segment as exact native, demuxed media, or optional MP4")
    export.add_argument("segment_id")
    export.add_argument("--format", choices=["native", "media", "mp4"], default="native")

    report = commands.add_parser("report", help="write JSON, HTML, and PDF report artifacts")
    report.add_argument("case_id")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "serve":
        try:
            serve(
                args.host,
                args.port,
                args.data_dir,
                auth_token=None,
                max_upload_bytes=args.max_upload_bytes,
                max_connections=args.max_connections,
                allow_insecure_network=args.allow_insecure_network,
            )
        except (OSError, ValueError) as error:
            print(f"error: {error}", file=sys.stderr)
            return 2
        return 0

    store = _store(args)
    try:
        if args.command == "case":
            if args.case_command == "create":
                _print(store.create_case(args.title, args.investigator, args.notes))
            elif args.case_command == "list":
                _print(store.list_cases())
            else:
                _print(store.case_bundle(args.case_id))
        elif args.command == "acquire":
            _print(
                store.ingest_file(
                    args.case_id,
                    args.image,
                    args.name,
                    args.source,
                    args.source_kind,
                    args.sector_size,
                    args.acquisition_method,
                )
            )
        elif args.command == "identify":
            _print(AnalysisEngine(store).identify(args.evidence_id))
        elif args.command == "recover":
            _print(AnalysisEngine(store).recover(args.evidence_id, args.mode))
        elif args.command == "timeline":
            _print(AnalysisEngine(store).timeline(args.evidence_id, args.tolerance))
        elif args.command == "correlate":
            _print(AnalysisEngine(store).correlate_case(args.case_id, args.tolerance))
        elif args.command == "verify":
            _print(store.verify_evidence(args.evidence_id))
        elif args.command == "verify-case":
            _print(store.verify_case(args.case_id))
        elif args.command == "package":
            _print(create_case_package(store, args.case_id))
        elif args.command == "capabilities":
            _print(AnalysisEngine.capabilities())
        elif args.command == "models":
            _print(provision_default_models(args.data_dir, auto_download=not args.offline))
        elif args.command == "analytics":
            _print(AnalysisEngine(store).analytics(args.segment_id, args.kind, args.model))
        elif args.command == "export":
            _print(export_segment(store, args.segment_id, args.format))
        elif args.command == "report":
            _print(write_report(store, args.case_id))
        return 0
    except (KeyError, FileNotFoundError, ValueError, ExportError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
