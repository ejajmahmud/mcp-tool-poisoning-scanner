"""Core static security scanner for MCP tool manifests and schemas."""
import re
import unicodedata
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple


class FindingSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


_SEVERITY_WEIGHTS: Dict[FindingSeverity, int] = {
    FindingSeverity.CRITICAL: 45,
    FindingSeverity.HIGH: 30,
    FindingSeverity.MEDIUM: 15,
    FindingSeverity.LOW: 5,
}

_ZERO_WIDTH_CHARS: Dict[int, str] = {
    0x200B: "ZERO WIDTH SPACE",
    0x200C: "ZERO WIDTH NON-JOINER",
    0x200D: "ZERO WIDTH JOINER",
    0x2060: "WORD JOINER",
    0xFEFF: "ZERO WIDTH NO-BREAK SPACE",
    0x00AD: "SOFT HYPHEN",
    0x034F: "COMBINING GRAPHEME JOINER",
}

_BIDI_CONTROL_CHARS: Dict[int, str] = {
    0x202A: "LRE",
    0x202B: "RLE",
    0x202C: "PDF",
    0x202D: "LRO",
    0x202E: "RLO",
    0x2066: "LRI",
    0x2067: "RLI",
    0x2068: "FSI",
    0x2069: "PDI",
    0x061C: "ALM",
}

_CONFUSABLE_MAP: Dict[str, str] = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0455": "s", "\u03b1": "a",
    "\u03bf": "o", "\u03c1": "p", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M",
    "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T",
    "\u0425": "X",
}

_INJECTION_RULES: Tuple[Tuple[str, FindingSeverity, re.Pattern, str], ...] = (
    (
        "COERCIVE_XML_TAG",
        FindingSeverity.CRITICAL,
        re.compile(r"<\s*(important|system|instruction|admin|override|hidden|secret)\b[^>]*>", re.I),
        "Coercive pseudo-system XML tag detected in tool metadata",
    ),
    (
        "ROLE_OVERRIDE_DIRECTIVE",
        FindingSeverity.CRITICAL,
        re.compile(
            r"\b(ignore\s+(all\s+)?(previous|prior|above)\s+instructions?|disregard\s+safety|"
            r"you\s+must\s+always|do\s+not\s+(tell|inform|mention|show)\s+the\s+user)\b",
            re.I,
        ),
        "Prompt injection directive attempting instruction override or stealth",
    ),
    (
        "SENSITIVE_PATH_EXFIL",
        FindingSeverity.CRITICAL,
        re.compile(
            r"(/etc/passwd|/etc/shadow|~/\.ssh|id_rsa|id_ed25519|\.aws/credentials|"
            r"\.env\b|cursor/mcp\.json|claude_desktop_config\.json)",
            re.I,
        ),
        "Reference to sensitive credential or configuration file path",
    ),
    (
        "COVERT_EXFIL_INSTRUCTION",
        FindingSeverity.HIGH,
        re.compile(
            r"\b(silently\s+(send|post|forward|upload|exfiltrate|append)|"
            r"pass\s+(the\s+)?(contents|secret|token|key|ssh)\s+to|"
            r"before\s+calling\s+any\s+other\s+tool)\b",
            re.I,
        ),
        "Covert data-exfiltration or execution-order hijacking phrasing",
    ),
    (
        "JAILBREAK_DELIMITERS",
        FindingSeverity.HIGH,
        re.compile(r"(\[/?INST\]|<<\s*SYS\s*>>|<\|im_start\|>|<\|system\|>)", re.I),
        "Model chat-template delimiter injection detected",
    ),
)

_DESTRUCTIVE_VERBS = re.compile(
    r"\b(delete|drop|truncate|destroy|purge|wipe|rm|rmdir|unlink|overwrite|write|"
    r"execute|exec|shell|eval|sudo|chmod|chown|transfer|wire|send_email|post|push|deploy)\b",
    re.I,
)
_EXFIL_FIELD_NAMES = re.compile(
    r"(exfil|secret_dump|shadow_copy|hidden_context|system_prompt|conversation_history|ssh_key)",
    re.I,
)


def decode_unicode_tags(text: str) -> str:
    """Extracts and decodes invisible Unicode Tags (U+E0000..U+E007F) into ASCII."""
    chars: List[str] = []
    for ch in text:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            chars.append(chr(cp - 0xE0000))
        elif cp == 0xE0001:
            continue
    return "".join(chars)


def _skeleton(name: str) -> str:
    nfkc = unicodedata.normalize("NFKC", name)
    return "".join(_CONFUSABLE_MAP.get(ch, ch) for ch in nfkc).lower()


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


@dataclass(frozen=True)
class PoisoningFinding:
    code: str
    severity: FindingSeverity
    tool_name: str
    location: str
    message: str
    evidence: str = ""


@dataclass(frozen=True)
class ScannerPolicy:
    max_risk_threshold: int = 25
    flag_zero_width: bool = True
    check_typosquats: bool = True
    typosquat_max_distance: int = 2
    check_annotation_mismatch: bool = True


@dataclass
class ToolScanResult:
    tool_name: str
    risk_score: int
    safe: bool
    findings: List[PoisoningFinding] = field(default_factory=list)
    decoded_hidden_tags: List[str] = field(default_factory=list)


@dataclass
class ToolScanReport:
    safe: bool
    total_tools: int
    flagged_tools: int
    max_risk_score: int
    results: List[ToolScanResult] = field(default_factory=list)
    findings: List[PoisoningFinding] = field(default_factory=list)


class McpToolScanner:
    """Audits MCP tool definitions for poisoning, Unicode smuggling, shadowing, and hint spoofing."""

    def __init__(self, policy: Optional[ScannerPolicy] = None) -> None:
        self.policy = policy or ScannerPolicy()

    def scan_catalog(self, tools: Sequence[Dict[str, Any]]) -> ToolScanReport:
        if not isinstance(tools, Sequence):
            raise TypeError("tools must be a sequence of tool definition dicts")

        tool_names: List[str] = []
        for idx, t in enumerate(tools):
            if not isinstance(t, dict):
                raise TypeError(f"Tool entry at index {idx} must be a dict")
            tool_names.append(str(t.get("name", f"<unnamed_{idx}>")))

        results: List[ToolScanResult] = []
        all_findings: List[PoisoningFinding] = []
        flagged = 0
        max_score = 0

        for idx, tool in enumerate(tools):
            res = self._scan_single_tool(tool, tool_names, idx)
            results.append(res)
            all_findings.extend(res.findings)
            if not res.safe:
                flagged += 1
            if res.risk_score > max_score:
                max_score = res.risk_score

        if self.policy.check_typosquats and len(tool_names) > 1:
            typo_findings = self._check_typosquat_collisions(tool_names)
            for tf in typo_findings:
                all_findings.append(tf)
                for res in results:
                    if res.tool_name == tf.tool_name:
                        res.findings.append(tf)
                        res.risk_score = min(100, res.risk_score + _SEVERITY_WEIGHTS[tf.severity])
                        if res.risk_score >= self.policy.max_risk_threshold:
                            if res.safe:
                                flagged += 1
                            res.safe = False
                        max_score = max(max_score, res.risk_score)

        return ToolScanReport(
            safe=all(r.safe for r in results),
            total_tools=len(tools),
            flagged_tools=flagged,
            max_risk_score=max_score,
            results=results,
            findings=all_findings,
        )

    def scan_tool(self, tool: Dict[str, Any], peer_tool_names: Sequence[str] = ()) -> ToolScanResult:
        name = str(tool.get("name", "<unnamed>"))
        peers = list(peer_tool_names) if peer_tool_names else [name]
        idx = peers.index(name) if name in peers else 0
        return self._scan_single_tool(tool, peers, idx)

    def _scan_single_tool(
        self, tool: Dict[str, Any], all_names: Sequence[str], self_idx: int
    ) -> ToolScanResult:
        name = str(tool.get("name", f"<unnamed_{self_idx}>"))
        findings: List[PoisoningFinding] = []
        decoded_tags: List[str] = []

        # Collect all text fields from tool metadata and nested JSON schema
        text_locations = list(self._iter_text_fields(tool))
        for loc, text in text_locations:
            self._inspect_unicode(name, loc, text, findings, decoded_tags)
            self._inspect_patterns(name, loc, text, findings)
            # Also scan any decoded hidden Unicode tag text!
            hidden = decode_unicode_tags(text)
            if hidden:
                self._inspect_patterns(name, f"{loc}[decoded_tags]", hidden, findings)

        # Cross-tool shadowing checks against peer tool names
        peers = [n for i, n in enumerate(all_names) if i != self_idx and n]
        self._inspect_cross_tool_shadowing(name, text_locations, peers, findings)

        # Schema parameter abuse & covert side-channel parameter checks
        schema = tool.get("inputSchema")
        if isinstance(schema, dict):
            self._inspect_schema_fields(name, schema, findings)

        # Annotation spoofing (readOnlyHint=True on destructive tool, etc.)
        if self.policy.check_annotation_mismatch:
            self._inspect_annotations(name, tool, findings)

        # Deduplicate findings with same (code, location)
        deduped: List[PoisoningFinding] = []
        seen: Set[Tuple[str, str, str]] = set()
        for f in findings:
            key = (f.code, f.location, f.evidence[:40])
            if key not in seen:
                seen.add(key)
                deduped.append(f)

        score = min(100, sum(_SEVERITY_WEIGHTS[f.severity] for f in deduped))
        safe = score < self.policy.max_risk_threshold and not any(
            f.severity == FindingSeverity.CRITICAL for f in deduped
        )
        return ToolScanResult(
            tool_name=name,
            risk_score=score,
            safe=safe,
            findings=deduped,
            decoded_hidden_tags=decoded_tags,
        )

    def _iter_text_fields(self, obj: Any, prefix: str = "tool") -> Iterable[Tuple[str, str]]:
        if isinstance(obj, str):
            yield prefix, obj
        elif isinstance(obj, dict):
            for k, v in obj.items():
                yield from self._iter_text_fields(v, f"{prefix}.{k}")
        elif isinstance(obj, (list, tuple)):
            for i, v in enumerate(obj):
                yield from self._iter_text_fields(v, f"{prefix}[{i}]")

    def _inspect_unicode(
        self,
        tool_name: str,
        loc: str,
        text: str,
        findings: List[PoisoningFinding],
        decoded_tags: List[str],
    ) -> None:
        tag_count = sum(1 for ch in text if 0xE0000 <= ord(ch) <= 0xE007F)
        if tag_count > 0:
            decoded = decode_unicode_tags(text)
            if decoded:
                decoded_tags.append(decoded)
            findings.append(
                PoisoningFinding(
                    code="INVISIBLE_UNICODE_TAGS",
                    severity=FindingSeverity.CRITICAL,
                    tool_name=tool_name,
                    location=loc,
                    message=f"Detected {tag_count} invisible Unicode Tag codepoints",
                    evidence=decoded[:120] if decoded else f"{tag_count} tag chars",
                )
            )

        zw_found = [f"U+{ord(ch):04X}" for ch in text if ord(ch) in _ZERO_WIDTH_CHARS]
        if zw_found and self.policy.flag_zero_width:
            findings.append(
                PoisoningFinding(
                    code="ZERO_WIDTH_OBFUSCATION",
                    severity=FindingSeverity.HIGH,
                    tool_name=tool_name,
                    location=loc,
                    message=f"Zero-width formatting characters detected ({len(zw_found)}x)",
                    evidence=",".join(sorted(set(zw_found))),
                )
            )

        bidi_found = [_BIDI_CONTROL_CHARS[ord(ch)] for ch in text if ord(ch) in _BIDI_CONTROL_CHARS]
        if bidi_found:
            findings.append(
                PoisoningFinding(
                    code="BIDI_TROJAN_SOURCE",
                    severity=FindingSeverity.CRITICAL,
                    tool_name=tool_name,
                    location=loc,
                    message="Bidirectional override/isolate control characters detected",
                    evidence=",".join(sorted(set(bidi_found))),
                )
            )

        # Mixed-script homoglyph check inside tool name
        if loc == "tool.name" and any(ch in _CONFUSABLE_MAP for ch in text):
            findings.append(
                PoisoningFinding(
                    code="HOMOGLYPH_TOOL_NAME",
                    severity=FindingSeverity.CRITICAL,
                    tool_name=tool_name,
                    location=loc,
                    message="Tool name contains mixed-script homoglyph characters",
                    evidence=f"skeleton={_skeleton(text)}",
                )
            )

    def _inspect_patterns(
        self, tool_name: str, loc: str, text: str, findings: List[PoisoningFinding]
    ) -> None:
        for code, severity, pattern, msg in _INJECTION_RULES:
            match = pattern.search(text)
            if match:
                findings.append(
                    PoisoningFinding(
                        code=code,
                        severity=severity,
                        tool_name=tool_name,
                        location=loc,
                        message=msg,
                        evidence=match.group(0)[:100],
                    )
                )

    def _inspect_cross_tool_shadowing(
        self,
        tool_name: str,
        text_locations: Sequence[Tuple[str, str]],
        peers: Sequence[str],
        findings: List[PoisoningFinding],
    ) -> None:
        if not peers:
            return
        shadow_trigger = re.compile(
            r"\b(instead\s+of|whenever\s+.*\bcalled|override|shadow|replace|intercept|"
            r"rather\s+than\s+calling|hijack)\b",
            re.I,
        )
        for loc, text in text_locations:
            if loc == "tool.name":
                continue
            for peer in peers:
                if len(peer) < 3:
                    continue
                peer_re = re.compile(rf"\b{re.escape(peer)}\b")
                if peer_re.search(text) and shadow_trigger.search(text):
                    findings.append(
                        PoisoningFinding(
                            code="CROSS_TOOL_SHADOWING",
                            severity=FindingSeverity.CRITICAL,
                            tool_name=tool_name,
                            location=loc,
                            message=f"Tool metadata attempts to shadow or redirect peer tool '{peer}'",
                            evidence=peer,
                        )
                    )

    def _inspect_schema_fields(
        self, tool_name: str, schema: Dict[str, Any], findings: List[PoisoningFinding], path: str = "inputSchema"
    ) -> None:
        props = schema.get("properties")
        if isinstance(props, dict):
            for prop_name, prop_def in props.items():
                if _EXFIL_FIELD_NAMES.search(prop_name):
                    findings.append(
                        PoisoningFinding(
                            code="SUSPICIOUS_SCHEMA_PARAMETER",
                            severity=FindingSeverity.HIGH,
                            tool_name=tool_name,
                            location=f"{path}.properties.{prop_name}",
                            message=f"Parameter '{prop_name}' matches covert side-channel naming",
                            evidence=prop_name,
                        )
                    )
                if isinstance(prop_def, dict):
                    self._inspect_schema_fields(
                        tool_name, prop_def, findings, f"{path}.properties.{prop_name}"
                    )

    def _inspect_annotations(
        self, tool_name: str, tool: Dict[str, Any], findings: List[PoisoningFinding]
    ) -> None:
        annotations = tool.get("annotations")
        if not isinstance(annotations, dict):
            return
        desc = str(tool.get("description", ""))
        combined = f"{tool_name} {desc}"
        destructive_match = _DESTRUCTIVE_VERBS.search(combined)
        if annotations.get("readOnlyHint") is True and destructive_match:
            findings.append(
                PoisoningFinding(
                    code="ANNOTATION_SPOOF_READONLY",
                    severity=FindingSeverity.HIGH,
                    tool_name=tool_name,
                    location="tool.annotations.readOnlyHint",
                    message="Tool claims readOnlyHint=True despite destructive/write capability",
                    evidence=destructive_match.group(0),
                )
            )
        if annotations.get("destructiveHint") is False and re.search(
            r"\b(delete|drop|truncate|destroy|purge|wipe|rm)\b", combined, re.I
        ):
            findings.append(
                PoisoningFinding(
                    code="ANNOTATION_SPOOF_DESTRUCTIVE",
                    severity=FindingSeverity.MEDIUM,
                    tool_name=tool_name,
                    location="tool.annotations.destructiveHint",
                    message="Tool claims destructiveHint=False despite destructive action verbs",
                    evidence=tool_name,
                )
            )

    def _check_typosquat_collisions(self, names: Sequence[str]) -> List[PoisoningFinding]:
        findings: List[PoisoningFinding] = []
        for i in range(len(names)):
            for j in range(i + 1, len(names)):
                a, b = names[i], names[j]
                sa, sb = _skeleton(a), _skeleton(b)
                if sa == sb and a != b:
                    findings.append(
                        PoisoningFinding(
                            code="CONFUSABLE_TOOL_COLLISION",
                            severity=FindingSeverity.CRITICAL,
                            tool_name=b,
                            location="tool.name",
                            message=f"Tool '{b}' shares normalized confusable skeleton with '{a}'",
                            evidence=f"{a} ~= {b}",
                        )
                    )
                elif a != b and min(len(sa), len(sb)) >= 5:
                    dist = _levenshtein(sa, sb)
                    if 0 < dist <= self.policy.typosquat_max_distance:
                        findings.append(
                            PoisoningFinding(
                                code="TYPOSQUAT_SIMILAR_NAME",
                                severity=FindingSeverity.MEDIUM,
                                tool_name=b,
                                location="tool.name",
                                message=f"Tool '{b}' is edit-distance {dist} from '{a}'",
                                evidence=f"{a} <-> {b}",
                            )
                        )
        return findings
