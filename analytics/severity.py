from typing import List, Dict
from core.models import TTPCategoryEnum, IOCModel, IOCTypeEnum

class SeverityCalculator:
    TTP_WEIGHTS: Dict[str, int] = {
        TTPCategoryEnum.WEB_SHELL_ATTEMPT.value: 35,
        TTPCategoryEnum.KNOWN_CVE_PROBE.value: 30,
        TTPCategoryEnum.CREDENTIAL_STUFFING.value: 25,
        TTPCategoryEnum.RECON_SCAN.value: 10,
        TTPCategoryEnum.UNCLASSIFIED.value: 5,
    }

    @classmethod
    def calculate_score(
        cls,
        session_count: int,
        ttp_counts: Dict[str, int],
        iocs: List[IOCModel]
    ) -> int:
        """
        Calculates a deterministic 0-100 severity score for an IP address based on
        interaction volume, TTP danger levels, and extracted high-risk IOC artifacts.
        """
        # 1. Base score from volume
        volume_score = min(session_count * 5, 30)

        # 2. TTP category contributions
        ttp_score = 0
        for ttp_cat, count in ttp_counts.items():
            weight = cls.TTP_WEIGHTS.get(ttp_cat, 5)
            # Apply weighted score with diminishing returns for repeat TTPs
            ttp_score += min(count * weight, weight * 2)

        # 3. Artifact severity bonus
        payload_count = sum(
            1 for ioc in iocs
            if ioc.ioc_type in (IOCTypeEnum.CREDENTIAL, IOCTypeEnum.PAYLOAD)
        )
        artifact_score = min(payload_count * 5, 20)

        total_score = volume_score + ttp_score + artifact_score
        return max(0, min(100, total_score))
