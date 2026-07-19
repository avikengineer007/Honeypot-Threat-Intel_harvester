import re
import json
from typing import List
from core.models import SessionModel, IOCModel, IOCTypeEnum, ProtocolEnum

class IOCExtractor:
    # Regex patterns for IOC extraction
    IPV4_PATTERN = re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b')
    URL_PATTERN = re.compile(r'https?://[^\s\'"<>]+', re.IGNORECASE)
    BASE64_PATTERN = re.compile(r'\b[A-Za-z0-9+/]{24,}={0,2}\b')
    CREDENTIAL_PATTERN = re.compile(r'\[AUTH_ATTEMPT\]\s+username=(?P<user>\S+)\s+password=(?P<pass>\S+)')
    SHELL_PAYLOAD_PATTERN = re.compile(
        r'\b(curl|wget|chmod\s+\+x|bash\s+-i|/bin/sh|nc\s+-e|eval\(|base64_decode|system\(|passthru\()\b',
        re.IGNORECASE
    )

    @classmethod
    def extract(cls, session: SessionModel) -> List[IOCModel]:
        iocs: List[IOCModel] = []
        transcript = session.raw_transcript

        # 1. Credentials from SSH or HTTP
        for match in cls.CREDENTIAL_PATTERN.finditer(transcript):
            user = match.group('user')
            pwd = match.group('pass')
            iocs.append(IOCModel(
                session_id=session.id,
                ioc_type=IOCTypeEnum.CREDENTIAL,
                value=f"{user}:{pwd}"
            ))

        # 2. URLs / Malicious Download Targets
        urls = set(cls.URL_PATTERN.findall(transcript))
        for url in urls:
            iocs.append(IOCModel(
                session_id=session.id,
                ioc_type=IOCTypeEnum.PAYLOAD,
                value=f"download_url:{url}"
            ))

        # 3. Base64 Payload Encoded Strings
        b64_matches = set(cls.BASE64_PATTERN.findall(transcript))
        for b64 in b64_matches:
            # Exclude standard SSH pubkey headers if any
            if "AAAAB3NzaC1yc2E" not in b64 and len(b64) < 500:
                iocs.append(IOCModel(
                    session_id=session.id,
                    ioc_type=IOCTypeEnum.PAYLOAD,
                    value=f"base64_blob:{b64}"
                ))

        # 4. Shell / Command Invocation Artifacts
        shell_matches = set(cls.SHELL_PAYLOAD_PATTERN.findall(transcript))
        for cmd_artifact in shell_matches:
            iocs.append(IOCModel(
                session_id=session.id,
                ioc_type=IOCTypeEnum.PAYLOAD,
                value=f"command_artifact:{cmd_artifact}"
            ))

        # 5. Protocol-specific extraction
        if session.protocol == ProtocolEnum.HTTP:
            try:
                data = json.loads(transcript)
                if isinstance(data, dict):
                    path = data.get("path")
                    if path:
                        iocs.append(IOCModel(
                            session_id=session.id,
                            ioc_type=IOCTypeEnum.PATH,
                            value=f"http_path:{path}"
                        ))
                    
                    user_agent = data.get("user_agent")
                    if user_agent:
                        iocs.append(IOCModel(
                            session_id=session.id,
                            ioc_type=IOCTypeEnum.FINGERPRINT,
                            value=f"user_agent:{user_agent}"
                        ))
                    
                    headers = data.get("headers", {})
                    for h_key in ["Authorization", "Cookie", "X-Forwarded-For", "Host"]:
                        if h_key in headers:
                            iocs.append(IOCModel(
                                session_id=session.id,
                                ioc_type=IOCTypeEnum.HEADER,
                                value=f"header:{h_key}={headers[h_key][:64]}"
                            ))
            except Exception:
                pass

        return iocs
