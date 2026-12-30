"""Static, local-only preflight for Agent Skills and Gemini Apps uploads."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path, PurePosixPath
import stat
import sys
import zipfile

import yaml

__version__ = "0.1.0"

SUPPORTED = set(".docx .pdf .rtf .tex .log .md .rst .txt .markdown .odt .csv .ods .xlsx .odp .pptx .jpg .png .svg .gif .heic .ico .jpeg .tif .webp .py .sh .ipynb .js .css .html .htm .env .json .toml .xml .yaml .yml".split())
UNSUPPORTED = set(".doc .xls .ppt .raw .mp3 .wav .m4a .ogg .flac .mp4 .mov .avi .mkv .webm .zip .tar .gz .tgz .bz2 .xz .7z .rar .skill .cs .kt .kts .php .r .rb .scala .swift .ts .jsx .tsx .sql .pyc".split())
SCRIPTS = {".py", ".sh", ".js", ".ipynb"}
MAX_TOTAL = 100_000_000
MAX_SKILL = 10_000_000
MAX_HEADER = 65_536


class UniqueLoader(yaml.SafeLoader):
    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise yaml.YAMLError("YAML aliases are not supported by this preflight")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        mapping = {}
        for key_node, val_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in mapping:
                raise yaml.YAMLError("Duplicate or non-string YAML key")
            mapping[key] = self.construct_object(val_node, deep=deep)
        return mapping


def inspect(path: Path, target: str) -> dict:
    report = {"target": target, "files": 0, "bytes": 0, "findings": []}

    def finding(code, message, level="error", file=None):
        row = {"severity": level, "code": code, "message": message}
        if file is not None:
            row["file"] = file
        report["findings"].append(row)

    names: dict[str, int] = {}
    root_data = None

    def add(name, size):
        if name in names:
            finding("duplicate-path", "Duplicate package path.", file=name)
        names[name] = size
        report["files"] += 1
        report["bytes"] += size
        if target != "gemini-apps":
            return
        p = PurePosixPath(name)
        ext = p.suffix.lower()
        if p.name == ".env" or ext == ".env":
            finding("credential-review", "Environment files may contain secrets; review before sharing.", "warning", name)
        if ext in UNSUPPORTED or p.name in {"Makefile", ".DS_Store"} or "__pycache__" in p.parts:
            finding("unsupported-extension", "This file type or build artifact is not supported by Gemini Apps.", file=name)
        elif ext not in SUPPORTED and p.name != ".env":
            finding("unlisted-extension", "Type is not in Google's published supported list; confirm manually.", "warning", name)
        if ext in SCRIPTS:
            finding("script-review", "Review dependencies and external requests: Gemini Apps blocks network access during skill execution.", "warning", name)

    def read_root(open_file):
        if names.get("SKILL.md", 0) > MAX_SKILL:
            finding("skill-too-large", "SKILL.md exceeds the 10 MB preflight limit.", "error")
            return None
        with open_file() as stream:
            return stream.read(MAX_SKILL + 1)

    if path.is_symlink():
        finding("symlink", "Symbolic link input is not followed.")
    elif path.is_dir():
        for directory, dirs, files in os.walk(path, followlinks=False):
            dirs.sort()
            files.sort()
            for folder in list(dirs):
                p = Path(directory) / folder
                if p.is_symlink():
                    finding("symlink", "Symbolic link is not followed.", file=p.relative_to(path).as_posix())
                    dirs.remove(folder)
            for item in files:
                p = Path(directory) / item
                name = p.relative_to(path).as_posix()
                if p.is_symlink():
                    finding("symlink", "Symbolic link is not followed.", file=name)
                    continue
                mode = p.stat().st_mode
                if not stat.S_ISREG(mode):
                    finding("special-file", "Non-regular file is not read.", file=name)
                    continue
                add(name, p.stat().st_size)
        if "SKILL.md" in names:
            root_data = read_root(lambda: (path / "SKILL.md").open("rb"))
    elif path.is_file() and (path.suffix.lower() in {".zip", ".skill"}):
        if target == "gemini-apps" and path.suffix.lower() == ".skill":
            finding("archive-extension", "Gemini Apps expects a .zip package, not .skill.")
        with zipfile.ZipFile(path) as archive:
            root_info = None
            for info in archive.infolist():
                name = info.filename
                raw = PurePosixPath(name)
                if not name or not raw.parts or name.startswith(("/", "\\")) or "\\" in name or ":" in raw.parts[0] or ".." in raw.parts or any(x in {"", "."} for x in name.rstrip("/").split("/")):
                    finding("unsafe-path", "Unsafe or noncanonical archive path; no extraction performed.", file=name)
                    continue
                if stat.S_ISLNK(info.external_attr >> 16):
                    finding("symlink", "Symbolic link is not followed.", file=name)
                    continue
                if info.is_dir():
                    continue
                if info.flag_bits & 1:
                    finding("encrypted-file", "Encrypted archive entry cannot be checked.", file=name)
                    continue
                add(name, info.file_size)
                if name == "SKILL.md":
                    root_info = info
            if root_info is not None:
                root_data = read_root(lambda: archive.open(root_info))
    else:
        finding("invalid-input", "Provide a skill directory or .zip/.skill archive.")
        return report

    if "SKILL.md" not in names:
        finding("missing-root-skill", "SKILL.md must be at the package root.")
    if target == "gemini-apps":
        if any(n.endswith("/SKILL.md") for n in names):
            finding("multiple-skills", "Nested SKILL.md may indicate multiple skills in one upload.")
        if report["files"] > 100:
            finding("too-many-files", "Gemini Apps allows at most 100 files in one skill.")
        if report["bytes"] > MAX_TOTAL:
            finding("package-too-large", "Uncompressed file sizes exceed 100 MB.")

    if root_data is None:
        return report
    try:
        doc = root_data.decode("utf-8-sig")
        lines = doc.splitlines()
        if not lines or lines[0].strip() != "---":
            raise yaml.YAMLError("Missing opening frontmatter delimiter")
        end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), None)
        if end is None:
            raise yaml.YAMLError("Missing closing frontmatter delimiter")
        header = "\n".join(lines[1:end])
        if len(header.encode("utf-8")) > MAX_HEADER:
            raise yaml.YAMLError("Frontmatter exceeds local parser safety limit")
        meta = yaml.load(header, Loader=UniqueLoader)
        if not isinstance(meta, dict):
            raise yaml.YAMLError("Frontmatter must be a mapping")
    except (UnicodeError, yaml.YAMLError, RecursionError, TypeError, ValueError):
        finding("invalid-frontmatter", "SKILL.md must contain UTF-8 Markdown and a valid, unique-key YAML mapping.")
        return report

    name = meta.get("name")
    valid_name = isinstance(name, str) and 1 <= len(name) <= 64 and not name.startswith("-") and not name.endswith("-") and "--" not in name and all(c == "-" or c.islower() or c.isdecimal() for c in name)
    if not valid_name:
        finding("invalid-name", "Use 1-64 lowercase letters, digits and single separating hyphens.")
    elif target == "agent-skills" and path.is_dir() and name != path.name:
        finding("directory-name-mismatch", "Agent Skills requires the name to match its directory.")
    description = meta.get("description")
    if not isinstance(description, str) or not description.strip() or len(description) > 1024:
        finding("invalid-description", "Provide a nonempty description of at most 1,024 characters.")
    if "compatibility" in meta:
        c = meta["compatibility"]
        if not isinstance(c, str) or not c.strip() or len(c) > 500:
            finding("invalid-compatibility", "Compatibility must be a nonempty string of at most 500 characters.")
    if "metadata" in meta:
        m = meta["metadata"]
        if not isinstance(m, dict) or not all(isinstance(k,str) and isinstance(v,str) for k,v in m.items()):
            finding("invalid-metadata", "Agent Skills metadata must map strings to strings.")
    if not "\n".join(lines[end+1:]).strip():
        finding("empty-instructions", "Add instructions below the YAML header.")
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    parser.add_argument("--target", choices=["gemini-apps", "agent-skills"], default="gemini-apps")
    parser.add_argument("--json", action="store_true", help="Machine-readable report")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    try:
        report = inspect(args.path, args.target)
    except (OSError, zipfile.BadZipFile, RuntimeError, NotImplementedError, ValueError):
        report = {"target": args.target, "files": 0, "bytes": 0, "findings": [
            {"severity": "error", "code": "read-failed", "message": "Unable to read package; check file permissions and archive validity."}
        ]}
    ok = not any(x["severity"] == "error" for x in report["findings"])
    report["passed"] = ok
    if args.json:
        print(json.dumps(report, ensure_ascii=True, indent=2))
    else:
        print(f"{args.target}: {report['files']} files, {report['bytes']} bytes")
        for item in report["findings"]:
            location = f" [{item['file']}]" if "file" in item else ""
            print(f"{item['severity'].upper()} {item['code']}{location}: {item['message']}")
        print("Static preflight passed (not an upload or execution guarantee)." if ok else "Static preflight failed.")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
