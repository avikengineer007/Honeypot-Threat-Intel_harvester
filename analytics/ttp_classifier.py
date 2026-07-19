import json
import re
from typing import List, Optional
import anthropic

from core.models import (
    SessionModel, IOCModel, TTPClassificationModel,
    TTPCategoryEnum, ClassificationMethodEnum, ConfidenceEnum,
    ProtocolEnum
)
from config import config

class TTPClassifier:
    SCANNER_UAS = [
        "nmap", "masscan", "zgrab", "censys", "nikto", "sqlmap",
        "nessus", "dirbuster", "gobuster", "wpscan", "python-requests"
    ]

    @classmethod
    def classify(cls, session: SessionModel, iocs: List[IOCModel]) -> TTPClassificationModel:
        transcript = session.raw_transcript

        # --- Rule 1: Credential Stuffing ---
        auth_count = transcript.count("[AUTH_ATTEMPT]")
        credential_iocs = [i for i in iocs if i.ioc_type.value == "credential"]
        if auth_count >= 3 or len(credential_iocs) >= 3:
            return TTPClassificationModel(
                session_id=session.id,
                ttp_category=TTPCategoryEnum.CREDENTIAL_STUFFING,
                method=ClassificationMethodEnum.RULE,
                rule_id="RULE_CRED_STUFFING_V1",
                llm_rationale=None,
                confidence=ConfidenceEnum.RULE,
            )

        # --- Rule 2: Known CVE Probe ---
        for cve_name, patterns in config.cve_signatures.items():
            for pat in patterns:
                if pat.lower() in transcript.lower():
                    return TTPClassificationModel(
                        session_id=session.id,
                        ttp_category=TTPCategoryEnum.KNOWN_CVE_PROBE,
                        method=ClassificationMethodEnum.RULE,
                        rule_id=f"RULE_{cve_name.replace('-', '_').replace(' ', '_').upper()}",
                        llm_rationale=None,
                        confidence=ConfidenceEnum.RULE,
                    )

        # --- Rule 3: Web Shell Upload Attempt ---
        web_shell_indicators = ["eval(", "base64_decode(", "system(", "passthru(", "shell_exec(", "chmod +x", "wget ", "curl "]
        if session.protocol == ProtocolEnum.HTTP:
            is_post_put = '"method": "POST"' in transcript or '"method": "PUT"' in transcript
            if is_post_put and any(ind in transcript for ind in web_shell_indicators):
                return TTPClassificationModel(
                    session_id=session.id,
                    ttp_category=TTPCategoryEnum.WEB_SHELL_ATTEMPT,
                    method=ClassificationMethodEnum.RULE,
                    rule_id="RULE_WEBSHELL_UPLOAD_POST",
                    llm_rationale=None,
                    confidence=ConfidenceEnum.RULE,
                )

        # --- Rule 4: Recon / Scanning ---
        if any(ua in transcript.lower() for ua in cls.SCANNER_UAS):
            return TTPClassificationModel(
                session_id=session.id,
                ttp_category=TTPCategoryEnum.RECON_SCAN,
                method=ClassificationMethodEnum.RULE,
                rule_id="RULE_KNOWN_SCANNER_UA",
                llm_rationale=None,
                confidence=ConfidenceEnum.RULE,
            )

        # --- Fallback: Unclassified -> Claude LLM Advisory Second Pass ---
        return cls._claude_advisory_classify(session, transcript)

    @classmethod
    def _claude_advisory_classify(cls, session: SessionModel, transcript: str) -> TTPClassificationModel:
        api_key = config.anthropic_api_key
        if not api_key:
            return TTPClassificationModel(
                session_id=session.id,
                ttp_category=TTPCategoryEnum.UNCLASSIFIED,
                method=ClassificationMethodEnum.LLM_ADVISORY,
                rule_id=None,
                llm_rationale="Session did not match deterministic rules. Claude API key not configured.",
                confidence=ConfidenceEnum.LOW,
            )

        prompt = f"""You are a security analyst evaluating a honeypot session log.
Session Protocol: {session.protocol.value}
Session Source IP: {session.source_ip}
Raw Session Transcript:
```
{transcript[:2000]}
```

Analyze this session and classify the threat activity into one of the following exact categories:
1. "credential_stuffing"
2. "known_cve_probe"
3. "web_shell_attempt"
4. "recon_scan"
5. "unclassified"

Return ONLY a JSON object in this exact format:
{{
  "ttp_category": "<category>",
  "rationale": "<1-2 sentence explanation>",
  "confidence": "low" | "medium" | "high"
}}
"""

        try:
            client = anthropic.Anthropic(api_key=api_key, timeout=3.0, max_retries=0)
            response = client.messages.create(
                model=config.claude_model,
                max_tokens=256,
                messages=[{"role": "user", "content": prompt}],
            )
            resp_text = response.content[0].text.strip()
            data = json.loads(resp_text)

            cat_str = data.get("ttp_category", "unclassified")
            try:
                category = TTPCategoryEnum(cat_str)
            except ValueError:
                category = TTPCategoryEnum.UNCLASSIFIED

            conf_str = data.get("confidence", "low").lower()
            try:
                confidence = ConfidenceEnum(conf_str)
            except ValueError:
                confidence = ConfidenceEnum.LOW

            return TTPClassificationModel(
                session_id=session.id,
                ttp_category=category,
                method=ClassificationMethodEnum.LLM_ADVISORY,
                rule_id=None,
                llm_rationale=data.get("rationale", "LLM advisory analysis complete."),
                confidence=confidence,
            )
        except Exception as e:
            return TTPClassificationModel(
                session_id=session.id,
                ttp_category=TTPCategoryEnum.UNCLASSIFIED,
                method=ClassificationMethodEnum.LLM_ADVISORY,
                rule_id=None,
                llm_rationale=f"LLM advisory pass failed: {str(e)}",
                confidence=ConfidenceEnum.LOW,
            )
