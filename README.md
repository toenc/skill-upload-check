# Skill Upload Check

A small offline command-line preflight for Agent Skills folders and ZIP packages, with an explicit **Gemini Apps upload** target. It helps you spot packaging incompatibilities before you attempt uploads. No model account, API key, server, telemetry or paid service is required.

## Quick start

Python 3.10+ and PyYAML are required. From a local checkout:

```sh
python -m pip install -r requirements.txt
python skillcheck.py ./my-skill
python skillcheck.py ./my-skill.zip --target gemini-apps --json
python skillcheck.py ./my-skill --target agent-skills
```

Exit status 0 means all implemented blocking checks passed; 1 means an error. Warnings are informational. Use `--json` in CI.

## What it checks

* Gemini Apps: one root `SKILL.md`, Markdown metadata, documented file count and size limits, unsupported file extensions, nested skills, and script/environment-file review warnings.
* Agent Skills: core metadata and directory naming requirements. Additional files are allowed; platform-specific restrictions do not apply.
* Both: malformed archives, path traversal, duplicate paths, symbolic links, unsupported file shapes, and malformed YAML. ZIP members are never extracted and scripts are never executed.

The tool uses conservative decimal MB limits and treats unlisted extensions as warnings, not definitive rejections. It will not tell you whether a script actually requires network access, whether a skill is safe, whether a dependency exists, or whether a live service will accept the upload. It does not fetch remote repositories, change files, strip assets, upload files, or silently modify a skill. A successful preflight is **not** a guarantee of runtime compatibility or security. This is an independent community tool, not affiliated with platform providers.

## Source rules

Rules checked against the official documentation on 2026-12-30:

* [Agent Skills specification](https://agentskills.io/specification)
* [Gemini Apps: skill creation and supported files](https://support.google.com/gemini/answer/17094296?hl=en)
* [Gemini Apps: transferring skills from other platforms](https://support.google.com/gemini/answer/18977944?hl=en)

Platforms change over time. Please report discrepancies with a small reproducible package containing no private or confidential data.

## Tests

```sh
python -m unittest discover -s tests -v
```

## Project status

Early release: static package validation only. Contributions to improve target accuracy, fixtures and edge-case coverage are welcome. Real platform upload and skill execution are outside the current scope.

MIT license.
