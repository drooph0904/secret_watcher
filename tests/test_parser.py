import json

from secret_watcher.parser.trufflehog_parser import parse_output, parse_record


def _record():
    return {
        "DetectorName": "AWS",
        "Raw": "AKIAIOSFODNN7EXAMPLE",
        "SourceMetadata": {
            "Data": {
                "Git": {
                    "repository": "https://github.com/example/repo",
                    "file": ".env",
                    "line": 7,
                    "commit": "abc123",
                }
            }
        },
    }


def test_parse_record_extracts_metadata():
    finding = parse_record(_record())
    assert finding is not None
    assert finding.detector_name == "AWS"
    assert finding.raw_secret == "AKIAIOSFODNN7EXAMPLE"
    assert finding.file_path == ".env"
    assert finding.line_number == 7
    assert finding.commit_hash == "abc123"


def test_parse_record_without_raw_returns_none():
    assert parse_record({"DetectorName": "AWS"}) is None


def test_parse_output_skips_noise_and_bad_json():
    lines = [
        "starting trufflehog...",  # non-JSON log noise
        json.dumps(_record()),
        "{ not valid json",
        "",
    ]
    findings = parse_output("\n".join(lines))
    assert len(findings) == 1
    assert findings[0].detector_name == "AWS"
