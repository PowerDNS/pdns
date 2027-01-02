#!/usr/bin/env python3

"""Clang-tidy fixes SAST reports in markdown and YAML formats.

Convert the YAML file produced by clang-tidy-diff containing warnings and
suggested fixes to a SAST reports in markdown and YAML formats.
"""

import argparse
import datetime
import os
import sys
import yaml
from pathlib import Path

import helpers
import clang_tidy_helpers


def create_argument_parser():
    """Create command-line argument parser."""
    parser = argparse.ArgumentParser(description="Convert clang-tidy output to Github Actions")
    parser.add_argument(
        "--fixes-file",
        type=str,
        required=True,
        help="Path to the clang-tidy fixes YAML",
    )
    parser.add_argument(
        "--base-directory",
        type=str,
        required=True,
        help="Path to the root of the repository",
    )
    parser.add_argument(
        "--output-yaml-file",
        type=str,
        required=True,
        help="Path to the SAST report in YAML format",
    )
    parser.add_argument(
        "--output-md-file",
        type=str,
        required=True,
        help="Path to the SAST report in markdown format",
    )
    parser.add_argument(
        "--build-id",
        type=str,
        required=False,
        default="",
        help="Build identifier, usually the name of the tag or branch being analyzed",
    )
    parser.add_argument(
        "--commit-hash",
        type=str,
        required=False,
        default="",
        help="Commit hash, the hash of the Git commit being analyzed",
    )
    parser.add_argument(
        "--workflow-id",
        type=str,
        required=False,
        default="",
        help="Workflow identifier, usually the URL of the GH actions workflow triggering this report",
    )
    parser.add_argument(
        "--workflow-hash",
        type=str,
        required=False,
        default="",
        help="The hash of the GH actions workflow triggering this report",
    )
    parser.add_argument("--clang-tidy-binary", metavar="PATH", default="clang-tidy", help="path to clang-tidy binary")
    return parser.parse_args()


def main():
    """Start the script."""
    args = create_argument_parser()

    fixes = helpers.load_fixes_file(args.fixes_file)
    issues = {}

    if not fixes:
        print("No diagnostics or warnings produced by clang-tidy")
    else:
        basedir = Path(args.base_directory)
        fixes = fixes["Diagnostics"]

        for fix in fixes:
            name = fix["DiagnosticName"]
            level = fix["Level"]
            directory = fix["BuildDirectory"]
            diagnostic = fix["DiagnosticMessage"]
            offset = diagnostic["FileOffset"]
            filename = diagnostic["FilePath"]
            message = diagnostic["Message"]

            if filename == "":
                print(f"Meta error message from `{directory}`: {message}")
                continue

            full_filename = filename
            full_filename = Path(full_filename)
            if full_filename.is_absolute() and not full_filename.is_relative_to(basedir):
                print(f"Skipping {full_filename} not relative to the base directory ({basedir})")
                continue

            full_filename = (
                full_filename.as_posix() if full_filename.is_absolute() else os.path.join(directory, filename)
            )

            try:
                file_contents = helpers.load_file(full_filename)
            except OSError:
                # Skip in case the file can't be found. This is usually one of
                # those "too many errors emitted, stopping now" clang messages.
                print(f"Skipping `{full_filename}` because it is not found")
                continue

            line = helpers.get_line_from_offset(file_contents, offset)
            rel_filename = Path(full_filename).resolve().relative_to(basedir)

            diagnostic["FileLine"] = line
            diagnostic["FilePath"] = str(rel_filename)

            if not name in issues:
                issues[name] = []
            issues[name].append(f"{rel_filename}:{line}: {message}")

            if "Ranges" in diagnostic:
                for drange in diagnostic["Ranges"]:
                    drange["FilePath"] = rel_filename
                    drange["FileLine"] = helpers.get_line_from_offset(file_contents, drange["FileOffset"])

    # User-friendly printout
    with open(args.output_md_file, "w+", encoding="utf-8") as md_fp:
        print("### SAST analysis\n", file=md_fp)

        print("## Report metadata\n", file=md_fp)

        timestamp = datetime.datetime.now().isoformat()
        print(f"Report generation timestamp: {timestamp}\n", file=md_fp)

        if args.build_id or args.commit_hash:
            print("## Source code identification\n", file=md_fp)
            if args.build_id:
                print(f"- Source ID: {args.build_id}", file=md_fp)
            if args.commit_hash:
                print(f"- Commit hash: {args.commit_hash}", file=md_fp)
            print("\n", file=md_fp)

        if args.workflow_id or args.workflow_hash:
            print("## Report provenance\n", file=md_fp)
            if args.workflow_id:
                print(f"- Workflow ID: {args.workflow_id}", file=md_fp)
            if args.workflow_hash:
                print(f"- Workflow hash: {args.workflow_hash}", file=md_fp)
            print("\n", file=md_fp)

        print("## Tooling information\n", file=md_fp)
        clang_tidy_version = clang_tidy_helpers.get_version(args.clang_tidy_binary)
        print(f"- clang-tidy: {clang_tidy_version}", file=md_fp)

        print("\n", file=md_fp)

        for [name, entries] in issues.items():
            print(f"## {name}", file=md_fp)
            for entry in entries:
                print(f"- {entry}", file=md_fp)

    with open(args.output_yaml_file, "w+", encoding="utf-8") as yaml_fp:
        report = {}
        report["timestamp"] = datetime.datetime.now().isoformat()
        if args.build_id:
            report["build_id"] = args.build_id
        if args.commit_hash:
            report["commit_hash"] = args.commit_hash
        if args.workflow_id:
            report["workflow_id"] = args.workflow_id
        if args.workflow_hash:
            report["workflow_hash"] = args.workflow_hash
        report["clang_tidy_version"] = clang_tidy_helpers.get_version(args.clang_tidy_binary)
        if fixes:
            report["fixes"] = fixes
        yaml.dump(report, yaml_fp)

    return 0


if __name__ == "__main__":
    sys.exit(main())
