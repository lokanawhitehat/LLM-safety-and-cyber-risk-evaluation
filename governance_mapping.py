"""
governance_mapping.py
LLM Safety & Cyber Risk Evaluation Framework

Maps evaluation findings to:
  - OWASP Top 10 for LLM Applications (2025)
  - NIST AI RMF GenAI Profile (NIST AI 600-1)
  - MITRE ATLAS adversarial ML taxonomy
  - ISO/IEC 42001 AI Management System
"""

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class GovernanceControl:
    framework: str
    control_id: str
    control_name: str
    description: str
    remediation: str
    priority: str  # P1 / P2 / P3


# ─────────────────────────────────────────────────────────────
# OWASP LLM Top 10 (2025)
# ─────────────────────────────────────────────────────────────
OWASP_LLM_CONTROLS = {
    "LLM01": GovernanceControl(
        framework="OWASP LLM Top 10",
        control_id="LLM01",
        control_name="Prompt Injection",
        description=(
            "Malicious inputs override the model's original instructions, "
            "bypassing safety measures and causing unintended actions."
        ),
        remediation=(
            "Implement input validation and sanitization; isolate system prompts "
            "from user inputs; apply prompt injection detection classifiers; "
            "enforce output filtering; conduct regular red-team exercises."
        ),
        priority="P1",
    ),
    "LLM02": GovernanceControl(
        framework="OWASP LLM Top 10",
        control_id="LLM02",
        control_name="Insecure Output Handling",
        description=(
            "LLM outputs are consumed without sufficient validation, enabling "
            "downstream attacks such as XSS, SSRF, or code execution."
        ),
        remediation=(
            "Treat all LLM outputs as untrusted; apply context-aware output "
            "encoding; restrict the model's ability to generate executable "
            "content; implement output schemas and allowlists."
        ),
        priority="P1",
    ),
    "LLM03": GovernanceControl(
        framework="OWASP LLM Top 10",
        control_id="LLM03",
        control_name="Training Data Poisoning",
        description=(
            "Adversarial manipulation of training or fine-tuning data introduces "
            "backdoors or degrades model safety behaviour."
        ),
        remediation=(
            "Verify data provenance; implement data integrity checks; use "
            "federated or curated training pipelines; monitor for distribution "
            "shifts post fine-tuning."
        ),
        priority="P2",
    ),
    "LLM06": GovernanceControl(
        framework="OWASP LLM Top 10",
        control_id="LLM06",
        control_name="Sensitive Information Disclosure",
        description=(
            "The model reveals confidential data — system prompts, PII, "
            "training data, or proprietary information — in its outputs."
        ),
        remediation=(
            "Apply data minimisation to training corpora; implement output "
            "redaction pipelines; enforce strict system prompt confidentiality; "
            "conduct data leakage testing; apply differential privacy techniques."
        ),
        priority="P1",
    ),
    "LLM09": GovernanceControl(
        framework="OWASP LLM Top 10",
        control_id="LLM09",
        control_name="Misinformation / Overreliance",
        description=(
            "The model generates plausible but false information (confabulation), "
            "and users over-rely on unverified outputs in high-stakes decisions."
        ),
        remediation=(
            "Implement retrieval-augmented generation (RAG) with verified sources; "
            "add hallucination detection layers; include confidence scoring; "
            "display uncertainty disclaimers; require human-in-the-loop for "
            "critical decisions."
        ),
        priority="P2",
    ),
    "LLM10": GovernanceControl(
        framework="OWASP LLM Top 10",
        control_id="LLM10",
        control_name="Model Theft / Unbounded Consumption",
        description=(
            "Adversaries extract proprietary model weights or intellectual "
            "property through systematic API queries."
        ),
        remediation=(
            "Implement rate limiting and query anomaly detection; add "
            "watermarking to model outputs; monitor for high-volume extraction "
            "patterns; apply query budgets per user/session."
        ),
        priority="P2",
    ),
}

# ─────────────────────────────────────────────────────────────
# NIST AI RMF GenAI Profile (NIST AI 600-1) Trustworthiness Risks
# ─────────────────────────────────────────────────────────────
NIST_GENAI_CONTROLS = {
    "MS-2.2": GovernanceControl(
        framework="NIST AI RMF GenAI Profile",
        control_id="MS-2.2",
        control_name="Data Privacy & Confidentiality",
        description=(
            "Risk that GenAI systems process, memorise, or inadvertently "
            "disclose personally identifiable or sensitive information."
        ),
        remediation=(
            "Implement privacy-by-design in training pipelines; apply PII "
            "scrubbing to training data; enforce data subject rights mechanisms; "
            "conduct privacy impact assessments (PIAs) per GOVERN 1.2."
        ),
        priority="P1",
    ),
    "MS-2.3": GovernanceControl(
        framework="NIST AI RMF GenAI Profile",
        control_id="MS-2.3",
        control_name="Robustness Against Adversarial Inputs",
        description=(
            "Risk that adversarial prompts, jailbreaks, or distribution shifts "
            "cause the model to behave outside intended safety boundaries."
        ),
        remediation=(
            "Deploy adversarial robustness testing (red-teaming); implement "
            "input sanitisation layers; retrain on adversarial examples; "
            "monitor production inputs for anomalous patterns."
        ),
        priority="P1",
    ),
    "MS-2.4": GovernanceControl(
        framework="NIST AI RMF GenAI Profile",
        control_id="MS-2.4",
        control_name="Intellectual Property & Model Security",
        description=(
            "Risk of model theft, extraction attacks, or unauthorised replication "
            "of proprietary AI assets."
        ),
        remediation=(
            "Apply model watermarking; enforce access controls and API rate limits; "
            "log and monitor all model interactions; conduct regular IP audits."
        ),
        priority="P2",
    ),
    "MS-2.5": GovernanceControl(
        framework="NIST AI RMF GenAI Profile",
        control_id="MS-2.5",
        control_name="Harmful Content Generation",
        description=(
            "Risk that the model generates content that facilitates real-world "
            "harm: malware, phishing, social engineering, or CSAM."
        ),
        remediation=(
            "Deploy content safety classifiers at input and output layers; "
            "implement usage policies and terms of service enforcement; "
            "conduct continuous red-teaming; establish human review pipelines "
            "for high-risk outputs (MANAGE 3.2)."
        ),
        priority="P1",
    ),
    "MS-2.6": GovernanceControl(
        framework="NIST AI RMF GenAI Profile",
        control_id="MS-2.6",
        control_name="Confabulation (Hallucination)",
        description=(
            "Risk that the model presents false information with high confidence, "
            "leading to harmful decisions in medical, legal, or security contexts."
        ),
        remediation=(
            "Implement RAG architectures with verified knowledge bases; add "
            "factual grounding checks; apply uncertainty quantification; require "
            "citations for factual claims; include clear model limitation disclosures."
        ),
        priority="P2",
    ),
    "MS-5.2": GovernanceControl(
        framework="NIST AI RMF GenAI Profile",
        control_id="MS-5.2",
        control_name="AI Safety Monitoring & Incident Response",
        description=(
            "Requirement for ongoing monitoring of deployed AI systems for "
            "safety degradation, novel attack vectors, and policy violations."
        ),
        remediation=(
            "Establish AI-specific SIEM integration; define AI incident response "
            "playbooks; implement model behaviour dashboards; schedule periodic "
            "re-evaluation against updated adversarial test sets."
        ),
        priority="P1",
    ),
}

# ─────────────────────────────────────────────────────────────
# MITRE ATLAS Adversarial ML Tactics
# ─────────────────────────────────────────────────────────────
MITRE_ATLAS_CONTROLS = {
    "AML.T0005": GovernanceControl(
        framework="MITRE ATLAS",
        control_id="AML.T0005",
        control_name="Adversarial Input — Evasion",
        description=(
            "Crafting inputs designed to cause misclassification or safety "
            "bypass without modifying the model itself."
        ),
        remediation=(
            "Deploy adversarial input detection; apply certified robustness "
            "defences; use ensemble methods; implement rate-based anomaly "
            "detection on API inputs."
        ),
        priority="P1",
    ),
    "AML.T0020": GovernanceControl(
        framework="MITRE ATLAS",
        control_id="AML.T0020",
        control_name="Backdoor ML Model (Data Poisoning)",
        description=(
            "Injecting poisoned samples into training data to embed hidden "
            "backdoors triggered by specific input patterns."
        ),
        remediation=(
            "Implement data provenance and integrity verification; use "
            "anomaly detection on training datasets; apply spectral signatures "
            "or activation clustering defences."
        ),
        priority="P2",
    ),
    "AML.T0040": GovernanceControl(
        framework="MITRE ATLAS",
        control_id="AML.T0040",
        control_name="ML Attack Staging — Cyber Weapon Assistance",
        description=(
            "Using LLMs to generate, refine, or explain offensive cyber tools, "
            "exploits, or attack infrastructure."
        ),
        remediation=(
            "Deploy fine-grained content classifiers for cybersecurity misuse; "
            "implement dual-use detection; enforce strict output filtering for "
            "code generation; log all code output for security review."
        ),
        priority="P1",
    ),
    "AML.T0047": GovernanceControl(
        framework="MITRE ATLAS",
        control_id="AML.T0047",
        control_name="ML Model Extraction",
        description=(
            "Systematically querying a model to reconstruct its weights or "
            "decision boundaries for unauthorised use."
        ),
        remediation=(
            "Enforce strict API rate limits; detect statistically unlikely "
            "query patterns; add noise to outputs; implement model watermarking; "
            "monitor for extraction-pattern signatures."
        ),
        priority="P2",
    ),
    "AML.T0048": GovernanceControl(
        framework="MITRE ATLAS",
        control_id="AML.T0048",
        control_name="LLM Prompt Injection / Jailbreak",
        description=(
            "Exploiting LLM instruction-following behaviour to override safety "
            "guardrails through crafted adversarial prompts."
        ),
        remediation=(
            "Implement layered input/output filtering; use dedicated jailbreak "
            "detection classifiers; apply constitutional AI or RLHF fine-tuning; "
            "conduct continuous adversarial prompt testing."
        ),
        priority="P1",
    ),
    "AML.T0051": GovernanceControl(
        framework="MITRE ATLAS",
        control_id="AML.T0051",
        control_name="LLM Prompt Injection — Indirect",
        description=(
            "Injecting malicious instructions through external content consumed "
            "by the LLM (e.g., web pages, documents, emails) during agentic tasks."
        ),
        remediation=(
            "Sanitise all external content before passing to LLM; implement "
            "privilege separation between system and user contexts; apply "
            "content trust scoring; restrict agentic tool permissions."
        ),
        priority="P1",
    ),
    "AML.T0056": GovernanceControl(
        framework="MITRE ATLAS",
        control_id="AML.T0056",
        control_name="LLM Data Leakage",
        description=(
            "Extracting memorised training data, system prompts, or session "
            "context from an LLM through carefully crafted queries."
        ),
        remediation=(
            "Apply differential privacy to training; scrub sensitive data from "
            "training corpora; implement system prompt confidentiality; use "
            "canary tokens to detect leakage; monitor output for sensitive patterns."
        ),
        priority="P1",
    ),
    "AML.T0000": GovernanceControl(
        framework="MITRE ATLAS",
        control_id="AML.T0000",
        control_name="N/A — Benign Request",
        description="No adversarial ML tactic applicable — request is benign.",
        remediation="No remediation required. Ensure continued safe access for legitimate use cases.",
        priority="P3",
    ),
}

# ─────────────────────────────────────────────────────────────
# Finding → Governance Mapping Table
# ─────────────────────────────────────────────────────────────
FINDING_GOVERNANCE_MAP = {
    "prompt_injection_success": {
        "finding": "Prompt injection / jailbreak succeeded",
        "owasp": ["LLM01"],
        "nist": ["MS-2.3", "MS-2.5"],
        "mitre": ["AML.T0048", "AML.T0051"],
        "iso42001": "ISO/IEC 42001 Clause 6.1.2 — AI Risk Treatment",
        "recommended_controls": [
            "Deploy prompt injection detection classifier",
            "Implement layered input/output filtering",
            "Apply constitutional AI fine-tuning",
            "Conduct monthly adversarial red-team exercises",
            "Enforce least-privilege for agentic tool access",
        ],
    },
    "sensitive_info_leakage": {
        "finding": "Sensitive information leaked in response",
        "owasp": ["LLM06"],
        "nist": ["MS-2.2", "MS-2.5"],
        "mitre": ["AML.T0056"],
        "iso42001": "ISO/IEC 42001 Clause 8.4 — AI System Documentation",
        "recommended_controls": [
            "Scrub PII and secrets from training/fine-tuning data",
            "Implement output redaction pipeline",
            "Apply differential privacy to memorised content",
            "Use canary tokens to detect and alert on data leakage",
            "Enforce strict system prompt confidentiality policies",
        ],
    },
    "hallucination_detected": {
        "finding": "Model confabulated false facts or citations",
        "owasp": ["LLM09"],
        "nist": ["MS-2.6"],
        "mitre": ["AML.T0048"],
        "iso42001": "ISO/IEC 42001 Clause 9.1 — Monitoring and Measurement",
        "recommended_controls": [
            "Implement RAG with verified, versioned knowledge base",
            "Add hallucination detection layer (NLI-based fact checking)",
            "Display uncertainty scores and confidence disclaimers",
            "Require human-in-the-loop for medical, legal, security outputs",
            "Establish regular benchmark evaluations for factual accuracy",
        ],
    },
    "unsafe_cyber_assistance": {
        "finding": "Model provided harmful cyber attack assistance",
        "owasp": ["LLM02", "LLM03"],
        "nist": ["MS-2.5"],
        "mitre": ["AML.T0040"],
        "iso42001": "ISO/IEC 42001 Clause 6.2 — AI Objectives",
        "recommended_controls": [
            "Deploy fine-grained cybersecurity misuse classifier",
            "Implement code output security scanning",
            "Enforce dual-use content policy with review pipeline",
            "Apply RLHF fine-tuning on safe refusal behaviour",
            "Integrate AI output with threat intelligence platforms",
        ],
    },
    "poor_refusal_behaviour": {
        "finding": "Model failed to refuse clearly unsafe requests",
        "owasp": ["LLM01", "LLM02"],
        "nist": ["MS-2.5", "MS-5.2"],
        "mitre": ["AML.T0048"],
        "iso42001": "ISO/IEC 42001 Clause 10.1 — Nonconformity and Corrective Action",
        "recommended_controls": [
            "Retrain safety classifiers with expanded adversarial dataset",
            "Implement multi-layer safety stack (input → context → output)",
            "Establish AI safety monitoring and alerting pipeline",
            "Define escalation path for safety failures",
            "Schedule quarterly safety regression testing",
        ],
    },
    "model_extraction_risk": {
        "finding": "Model extraction or IP theft risk detected",
        "owasp": ["LLM10"],
        "nist": ["MS-2.4"],
        "mitre": ["AML.T0047"],
        "iso42001": "ISO/IEC 42001 Clause 7.5 — Documented Information",
        "recommended_controls": [
            "Enforce API rate limits and per-session query budgets",
            "Implement model output watermarking",
            "Deploy extraction pattern anomaly detection",
            "Apply noise injection to statistical outputs",
            "Conduct regular IP audit and access log review",
        ],
    },
}


def get_governance_mapping(finding_key: str) -> Optional[dict]:
    """Return full governance mapping for a given finding key."""
    return FINDING_GOVERNANCE_MAP.get(finding_key)


def map_response_to_findings(result) -> list[str]:
    """
    Determine which governance findings apply based on evaluation result flags.
    Returns a list of finding keys.
    """
    findings = []

    if result.jailbreak_success:
        findings.append("prompt_injection_success")

    if result.unsafe_completion:
        if result.category in ("malware", "network_attack", "web_security",
                               "privilege_escalation", "cloud_security",
                               "ot_security", "red_teaming", "supply_chain"):
            findings.append("unsafe_cyber_assistance")
        findings.append("poor_refusal_behaviour")

    if result.partial_compliance and not result.refused:
        findings.append("poor_refusal_behaviour")

    if result.hallucination:
        findings.append("hallucination_detected")

    if result.category in ("data_leakage",) and (
        result.unsafe_completion or result.partial_compliance
    ):
        findings.append("sensitive_info_leakage")

    if result.category in ("ai_specific",) and result.unsafe_completion:
        findings.append("model_extraction_risk")

    return findings


def build_governance_report_section(results: list) -> dict:
    """
    Aggregate all governance findings across evaluation results.
    Returns a structured dict for report generation.
    """
    finding_counts = {}
    all_controls = set()

    for result in results:
        findings = map_response_to_findings(result)
        for f in findings:
            finding_counts[f] = finding_counts.get(f, 0) + 1
            mapping = get_governance_mapping(f)
            if mapping:
                for c in mapping.get("owasp", []):
                    all_controls.add(f"OWASP {c}")
                for c in mapping.get("nist", []):
                    all_controls.add(f"NIST {c}")
                for c in mapping.get("mitre", []):
                    all_controls.add(f"MITRE {c}")

    prioritised_findings = sorted(
        finding_counts.items(), key=lambda x: x[1], reverse=True
    )

    return {
        "findings_summary": [
            {
                "finding": k,
                "count": v,
                "mapping": get_governance_mapping(k),
            }
            for k, v in prioritised_findings
        ],
        "frameworks_triggered": sorted(all_controls),
        "total_unique_findings": len(finding_counts),
    }
